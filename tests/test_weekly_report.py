"""tools/agent-run/weekly_report.py: the weekly summary built from the agent runs' report artifacts."""

import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import zipfile
from http.server import BaseHTTPRequestHandler, HTTPServer

from conftest import ROOT

SCRIPT = ROOT / "tools" / "agent-run" / "weekly_report.py"
TOKEN = "ghs_synthetic_CANARY"
CTO = {
    "role": "cto", "issue": "53", "pr": None, "allowed": 4, "denied": 1, "checks_failed": 0, "log_verified": True,
    "denials": [["merge_pull_request", "tool_not_permitted"]], "turns": 8, "cost_usd": 0.12, "duration_ms": 30000,
    "tokens": {"input_tokens": 100, "output_tokens": 20, "cache_read_input_tokens": 999},
}  # fmt: skip
SCRIPTED = {"role": "cto", "issue": "7", "allowed": 4, "denied": 4, "checks_failed": 0, "log_verified": True,
            "denials": [["write_file", "explicit_deny"]] * 4}  # fmt: skip


def zipped(report: object, name: str = "agent-report.json") -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(name, report if isinstance(report, str) else json.dumps(report))
    return buf.getvalue()


def run_report(
    runs: dict[str, list[dict]], blobs: dict[int, bytes], error: bool = False, redirect: str | None = None
) -> tuple[int, str, dict | None, list[str | None]]:
    """runs: workflow file -> [{"id", "conclusion", "artifact"?}]. Returns (exit, stdout, json, blob auth headers)."""
    blob_auth: list[str | None] = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _send(self, body: bytes, code: int = 200, headers: dict | None = None):
            self.send_response(code)
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            assert self.path.startswith("/blob/") or self.headers["Authorization"] == f"Bearer {TOKEN}"
            if error:
                return self._send(b"{}", 500)
            path = self.path.removeprefix("/repos/acme/agenttrust")
            if path.startswith("/actions/workflows/"):
                wf = path.split("/")[3]
                listed = [
                    {"id": r["id"], "conclusion": r["conclusion"], "created_at": f"2026-12-1{i}T10:00:00Z"}
                    for i, r in enumerate(runs.get(wf, []))
                ]
                return self._send(json.dumps({"total_count": len(listed), "workflow_runs": listed}).encode())
            if path.startswith("/actions/runs/"):
                run_id = int(path.split("/")[3])
                arts = [
                    {"id": r["id"], "name": r["artifact"], "expired": False}
                    for rs in runs.values()
                    for r in rs
                    if r["id"] == run_id and r.get("artifact")
                ]
                return self._send(json.dumps({"artifacts": arts}).encode())
            if path.startswith("/actions/artifacts/"):
                art = int(path.split("/")[3])
                location = redirect or f"http://127.0.0.1:{self.server.server_port}/blob/{art}"
                return self._send(b"", 302, {"Location": location})
            if self.path.startswith("/blob/"):
                blob_auth.append(self.headers.get("Authorization"))
                return self._send(blobs[int(self.path.split("/")[2])])
            self._send(b"{}", 404)

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    tmp = tempfile.TemporaryDirectory()
    out = os.path.join(tmp.name, "weekly.json")
    env = {
        **os.environ,
        "GITHUB_API_URL": f"http://127.0.0.1:{server.server_port}",
        "GITHUB_TOKEN": TOKEN,
        "GITHUB_REPOSITORY": "acme/agenttrust",
    }
    try:
        proc = subprocess.run(
            [sys.executable, str(SCRIPT), "--json", out], env=env, capture_output=True, timeout=30, text=True
        )
        data = json.load(open(out)) if os.path.exists(out) else None
    finally:
        server.shutdown()
        tmp.cleanup()
    assert TOKEN not in proc.stdout + proc.stderr
    return proc.returncode, proc.stdout, data, blob_auth


def test_totals_and_runs_without_a_report():
    runs = {
        "agent-cto.yml": [{"id": 1, "conclusion": "success", "artifact": "agent-report-cto"}],
        "agent-run.yml": [{"id": 2, "conclusion": "success", "artifact": "agent-report-scripted"}],
        "agent-ciso.yml": [{"id": 3, "conclusion": "failure"}],  # failed before writing its report
    }
    code, md, data, blob_auth = run_report(runs, {1: zipped(CTO), 2: zipped(SCRIPTED)})
    assert code == 0
    t = data["totals"]
    assert (t["runs"], t["with_report"], t["without_report"], t["failed_runs"]) == (3, 2, 1, 1)
    assert (t["allowed"], t["denied"]) == (8, 5)
    assert t["denials_by_reason"] == {"explicit_deny": 4, "tool_not_permitted": 1}
    assert (t["cost_usd"], t["cost_per_llm_run_usd"]) == (0.12, 0.12)  # the scripted run has no cost
    cto = next(r for r in data["runs"] if r["run_id"] == 1)
    assert (cto["target"], cto["tokens"], cto["report"]) == ("53", 120, "ok")
    assert "| no report |" in md and "3 runs (2 with a report, 1 without)" in md
    assert blob_auth == [None, None]  # the token never follows the redirect to storage


def test_untrusted_report_content_is_validated():
    hostile = {**CTO, "cost_usd": float("inf"), "role": "<img src=x onerror=alert(1)>", "issue": "[x](https://evil.example)",
               "denials": [["a|b", "reason"], "junk"]}  # fmt: skip
    runs = {
        "agent-cto.yml": [
            {"id": 1, "conclusion": "success", "artifact": "agent-report-cto"},
            {"id": 2, "conclusion": "success", "artifact": "agent-report-cto"},
            {"id": 3, "conclusion": "success", "artifact": "agent-report-cto"},
            {"id": 4, "conclusion": "success", "artifact": "agent-report-cto"},
        ]
    }
    blobs = {
        1: zipped(hostile),
        2: zipped({"role": "cto"}),  # no counts
        3: zipped("x" * (65 << 10)),  # larger than any real report
        4: b"not a zip",
    }
    code, md, data, _ = run_report(runs, blobs)
    assert code == 0
    assert "<img" not in md and "evil" not in md and "a|b" not in md
    rows = {r["run_id"]: r for r in data["runs"]}
    assert rows[1]["cost_usd"] is None and data["totals"]["cost_usd"] == 0
    assert rows[1]["report"] == "ok" and rows[1]["role"] is None and rows[1]["denials"] == [["?", "reason"], ["?", "?"]]
    assert rows[2]["report"] == "invalid report (ValueError)"
    assert rows[3]["report"] == "invalid report (ValueError)"
    assert rows[4]["report"] == "invalid report (BadZipFile)"
    assert data["totals"]["with_report"] == 1


def test_redirect_outside_https_is_refused():
    runs = {"agent-cto.yml": [{"id": 1, "conclusion": "success", "artifact": "agent-report-cto"}]}
    code, _, data, blob_auth = run_report(runs, {1: zipped(CTO)}, redirect="http://evil.example/blob/1")
    assert code == 0 and data["runs"][0]["report"] == "invalid report (ValueError)" and blob_auth == []


def test_api_error_fails_the_report():
    code, md, data, _ = run_report({}, {}, error=True)
    assert code == 1 and md == "" and data is None
