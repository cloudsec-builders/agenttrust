"""Weekly summary of the internal agent runs, from their `agent-report-*` artifacts. No LLM.

Usage: python weekly_report.py [--days 7] [--json report.json]   (Markdown on stdout)
Env: GITHUB_TOKEN (actions: read), GITHUB_REPOSITORY, optional GITHUB_API_URL.
Lists the runs of the agent workflows created in the window, downloads each run's report and
totals them. A run without a readable report is listed as such, never dropped. Report content is
treated as untrusted: only known fields, numbers and short plain strings are kept. Exits 1 on an
API error, since an incomplete summary must not look complete.
"""

import argparse
import datetime
import io
import json
import math
import os
import re
import sys
import urllib.error
import urllib.request
import zipfile

WORKFLOWS = ("agent-cto.yml", "agent-ciso.yml", "agent-run.yml")
BASE_URL = os.environ.get("GITHUB_API_URL", "https://api.github.com").rstrip("/")
API = f"{BASE_URL}/repos/{os.environ['GITHUB_REPOSITORY']}"
LOCAL = "http://127.0.0.1:"  # tests only
if not API.startswith(("https://", LOCAL)):
    sys.exit("GITHUB_API_URL must be https (or http://127.0.0.1 in tests)")
HEADERS = {"Authorization": "Bearer " + os.environ["GITHUB_TOKEN"], "Accept": "application/vnd.github+json"}
MAX_ZIP = 1 << 20  # bytes downloaded per artifact
MAX_REPORT = 64 << 10  # bytes of agent-report.json once unzipped
SAFE = re.compile(r"[A-Za-z0-9_./-]{1,64}")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):  # the artifact URL redirects to storage: never send it the token
        return None


OPENER = urllib.request.build_opener(NoRedirect)


def get(path: str) -> dict:
    req = urllib.request.Request(API + path, headers=HEADERS)  # noqa: S310 - scheme checked above
    with OPENER.open(req, timeout=30) as resp:
        return json.loads(resp.read())


def download(artifact_id: int) -> bytes:
    req = urllib.request.Request(f"{API}/actions/artifacts/{artifact_id}/zip", headers=HEADERS)  # noqa: S310
    try:
        with OPENER.open(req, timeout=30) as resp:  # GitHub answers 302; a 200 is read as is
            return resp.read(MAX_ZIP + 1)
    except urllib.error.HTTPError as e:
        if e.code not in (301, 302, 303, 307, 308):
            raise
        location = e.headers.get("Location", "")
    if not location.startswith(("https://", LOCAL)):
        raise ValueError("artifact redirect is not https")
    with urllib.request.urlopen(urllib.request.Request(location), timeout=60) as resp:  # noqa: S310 - no token
        return resp.read(MAX_ZIP + 1)


def text(v: object) -> str | None:
    return v if isinstance(v, str) and SAFE.fullmatch(v) else None


def count(v: object) -> int | float | None:
    ok = isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v) and v >= 0
    return v if ok else None


def parse_report(data: bytes) -> dict:
    """The fields the summary uses, validated; raises ValueError on anything unexpected."""
    if len(data) > MAX_ZIP:
        raise ValueError("artifact too large")
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        info = z.getinfo("agent-report.json")
        if info.file_size > MAX_REPORT:
            raise ValueError("report too large")
        raw = z.read(info)
    r = json.loads(raw)
    if not isinstance(r, dict):
        raise ValueError("report is not an object")
    out = {k: count(r.get(k)) for k in ("allowed", "denied", "checks_failed", "turns", "cost_usd", "duration_ms")}
    if None in (out["allowed"], out["denied"], out["checks_failed"]):
        raise ValueError("report lacks its counts")
    tokens = r.get("tokens") if isinstance(r.get("tokens"), dict) else {}
    out["tokens"] = sum(t for t in (count(tokens.get(k)) for k in ("input_tokens", "output_tokens")) if t) or None
    out["role"] = text(r.get("role"))
    out["target"] = text(r.get("issue")) or text(r.get("pr"))
    out["log_verified"] = r.get("log_verified") is True
    denials = r.get("denials") if isinstance(r.get("denials"), list) else []
    out["denials"] = [
        [text(d[0]) or "?", text(d[1]) or "?"] if isinstance(d, list) and len(d) == 2 else ["?", "?"] for d in denials
    ]
    return out


def collect(since: str) -> list[dict]:
    runs = []
    for wf in WORKFLOWS:
        listed = get(f"/actions/workflows/{wf}/runs?created=%3E%3D{since}&per_page=100")
        if listed.get("total_count", 0) > 100:
            raise ValueError(f"{wf}: more than 100 runs in the window; shorten --days")
        for run in listed.get("workflow_runs", []):
            run_id = int(run["id"])
            created = str(run.get("created_at", ""))[:19]
            row = {
                "workflow": wf,
                "run_id": run_id,
                "created_at": created if re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}", created) else "?",
                "conclusion": text(run.get("conclusion")) or text(run.get("status")) or "?",
            }
            artifacts = [
                a
                for a in get(f"/actions/runs/{run_id}/artifacts").get("artifacts", [])
                if str(a.get("name", "")).startswith("agent-report-") and not a.get("expired")
            ]
            if not artifacts:
                row["report"] = "no report"
            else:
                try:
                    row |= parse_report(download(int(artifacts[0]["id"])))
                    row["report"] = "ok"
                except (ValueError, KeyError, zipfile.BadZipFile) as e:
                    row["report"] = f"invalid report ({type(e).__name__})"
            runs.append(row)
    return sorted(runs, key=lambda r: r["created_at"])


def totals(runs: list[dict]) -> dict:
    ok = [r for r in runs if r["report"] == "ok"]
    costed = [r["cost_usd"] for r in ok if r.get("cost_usd") is not None]
    denials: dict[str, int] = {}
    for r in ok:
        for _, reason in r["denials"]:
            denials[reason] = denials.get(reason, 0) + 1
    return {
        "runs": len(runs),
        "with_report": len(ok),
        "without_report": len(runs) - len(ok),
        "failed_runs": sum(r["conclusion"] not in ("success", "in_progress", "queued", "waiting") for r in runs),
        "failed_checks": sum(r["checks_failed"] for r in ok),
        "allowed": sum(r["allowed"] for r in ok),
        "denied": sum(r["denied"] for r in ok),
        "denials_by_reason": dict(sorted(denials.items())),
        "cost_usd": round(sum(costed), 4),
        "cost_per_llm_run_usd": round(sum(costed) / len(costed), 4) if costed else None,
    }


def markdown(runs: list[dict], t: dict, since: str) -> str:
    def cell(v: object) -> str:
        return "" if v is None else str(v)

    lines = [
        f"## Agent runs since {since} (UTC)",
        "",
        f"{t['runs']} runs ({t['with_report']} with a report, {t['without_report']} without); "
        f"{t['failed_runs']} not successful; {t['failed_checks']} failed checks.",
        f"Calls: {t['allowed']} allowed, {t['denied']} denied"
        + (" (" + ", ".join(f"{k}: {v}" for k, v in t["denials_by_reason"].items()) + ")" if t["denied"] else "")
        + ".",
        f"Cost reported by Claude Code (an estimate, not the bill): ${t['cost_usd']}"
        + (f", ${t['cost_per_llm_run_usd']} per LLM run." if t["cost_per_llm_run_usd"] is not None else "."),
        "",
        "| Created (UTC) | Workflow | Run | Result | Role | Issue/PR | Turns | Cost $ | Tokens (in+out) "
        "| Allowed | Denied | Failed checks | Log | Report |",
        "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for r in runs:
        log = ("ok" if r.get("log_verified") else "NOT VERIFIED") if r["report"] == "ok" else ""
        cells = [r["created_at"], r["workflow"], r["run_id"], r["conclusion"], r.get("role"), r.get("target"),
                 r.get("turns"), r.get("cost_usd"), r.get("tokens"), r.get("allowed"), r.get("denied"),
                 r.get("checks_failed"), log, r["report"]]  # fmt: skip
        lines.append("| " + " | ".join(cell(c) for c in cells) + " |")
    return "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--days", type=int, default=7, choices=range(1, 91), metavar="1-90")
    ap.add_argument("--json", help="also write the summary as JSON to this file")
    args = ap.parse_args()
    since = (datetime.datetime.now(datetime.UTC) - datetime.timedelta(days=args.days)).strftime("%Y-%m-%d")
    try:
        runs = collect(since)
    except (urllib.error.URLError, ValueError, KeyError, OSError) as e:
        print(f"weekly report incomplete: {type(e).__name__}: {e}", file=sys.stderr)
        return 1
    t = totals(runs)
    sys.stdout.write(markdown(runs, t, since))
    if args.json:
        with open(args.json, "w") as f:
            json.dump({"since": since, "totals": t, "runs": runs}, f, indent=2)
    return 0


if __name__ == "__main__":
    sys.exit(main())
