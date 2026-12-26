#!/bin/sh
# Offline run of CloudSec Builders' internal agent workflow ("CTO implements an issue").
# Same setup as a live run, with a fake GitHub API and a scripted agent instead of an LLM:
#   broker + tools host (`broker install`), github-ops behind AgentTrust, a separate issuer user who
#   signs the task mandate with a key generated on the runner (live runs too: the founder approves the
#   run, he does not sign), the agent working only through `agenttrust connect`.
# Needs root and Linux; package installed at $AT. AT_MODE=plain (container) or systemd (CI runner).
# Synthetic data only. Exits 1 if any check fails.
# AT_LIVE=1: real GitHub instead of the fake one. Needs GITHUB_TOKEN, GITHUB_REPOSITORY, AT_ISSUE
# (an existing issue) and AT_BRANCH (a new agent/* branch); creates that branch and a draft PR.
# AT_AGENT=claude (with AT_LIVE): Claude Code instead of the scripted agent. Needs ANTHROPIC_API_KEY
# (held by a local proxy running as the tools user; the agent never gets it) and CLAUDE (the CLI). Its only tools: read the checkout, and github-ops through AgentTrust.
# AT_ROLE=ciso (with AT_AGENT=claude): review pull request AT_PR instead (mandate ciso-policy.json:
# read that PR and comment on it, nothing else); AT_ISSUE and AT_BRANCH are not used.
set -u
AT=${AT:-/opt/agenttrust/venv/bin/agenttrust}
PY=$(dirname "$AT")/python
MODE=${AT_MODE:-plain}
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
H=/var/lib/agenttrust/home
TH=/var/lib/agenttrust-tools/home
SOCK=/run/agenttrust/agent.sock
TSOCK=/run/agenttrust-tools/tools.sock
SHARE=/opt/agenttrust/dogfood  # root-owned copies the service users can read
LIVE=${AT_LIVE:-}
ROLE=${AT_ROLE:-cto}
PR=${AT_PR:-}
case $ROLE in
  cto) ;;
  ciso) case $PR in ''|*[!0-9]*) echo "AT_ROLE=ciso needs AT_PR (a pull request number)"; exit 1;; esac
        [ "${AT_AGENT:-}" = claude ] || { echo "AT_ROLE=ciso needs AT_AGENT=claude"; exit 1; } ;;
  *) echo "unknown AT_ROLE: $ROLE"; exit 1;;
esac
if [ -n "$LIVE" ]; then
  TOKEN=$GITHUB_TOKEN; REPO_NAME=$GITHUB_REPOSITORY; API=https://api.github.com; ISSUE=${AT_ISSUE:-}; BRANCH=${AT_BRANCH:-}
  # The commit the agent reads: the run may have waited days for approval while main moved on.
  # safe.directory: root reads a checkout owned by the runner's user.
  BASE_SHA=$(git -c safe.directory="$REPO" -C "$REPO" rev-parse --verify HEAD) \
    || { echo "cannot tell which commit the agent reads"; exit 1; }
else
  TOKEN=ghs_offline_synthetic_job_token; REPO_NAME=acme/agenttrust; API=http://127.0.0.1:8765; ISSUE=7
  BASE_SHA=sha-read  # not the fake main's current commit
  BRANCH=agent/issue-$ISSUE
fi
fails=0
REPORT=/tmp/agent-report.json  # uploaded after the run; removed first so a stale file is never sent
rm -f "$REPORT"
pass() { echo "PASS  $1"; }
fail() { echo "FAIL  $1"; fails=$((fails + 1)); }
# Clean environment: runuser would otherwise pass root's (GITHUB_TOKEN, the LLM key) to the user.
as() { u=$1; shift; runuser -u "$u" -- env -i HOME="$(getent passwd "$u" | cut -d: -f6)" PATH=/usr/bin:/bin "$@"; }
json_field() { "$PY" -c "import json,sys; print(json.load(sys.stdin)['$1'])"; }
wait_for() { for _ in $(seq 50); do [ -e "$1" ] && return 0; sleep 0.2; done; return 1; }

for u in agent issuer; do id "$u" >/dev/null 2>&1 || useradd --system --create-home "$u"; done
mkdir -p $SHARE
cp "$REPO/examples/dogfood/github_ops_server.py" "$REPO/examples/dogfood/$ROLE-policy.json" \
   "$HERE/scripted_agent.py" "$REPO/tests/servers/fake_github.py" $SHARE/
chmod -R a+rX $SHARE

# Stand-in for api.github.com.
if [ -z "$LIVE" ]; then
  "$PY" $SHARE/fake_github.py 8765 /tmp/github-state.json &
  wait_for /tmp/github-state.json || { echo "fake GitHub did not start"; exit 1; }
fi

# Broker, tools host, and github-ops (pinned) holding the job token on the tools side only.
NOSTART=""; [ "$MODE" = systemd ] || NOSTART="--no-start"
"$AT" broker install --agent-user agent --agent "$ROLE" --servers github-ops $NOSTART >/dev/null \
  || { echo "broker install failed"; exit 1; }
"$AT" broker allow --user issuer --revoker >/dev/null
"$AT" broker add-server github-ops --env GITHUB_TOKEN="$TOKEN" --env GITHUB_REPOSITORY="$REPO_NAME" \
  --env GITHUB_API_URL=$API --env BASE_SHA="$BASE_SHA" --pin $SHARE/github_ops_server.py \
  -- "$PY" $SHARE/github_ops_server.py >/dev/null || { echo "add-server failed"; exit 1; }
if [ "$MODE" != systemd ]; then
  mkdir -p /run/agenttrust /run/agenttrust-tools && chmod 755 /run/agenttrust /run/agenttrust-tools
  chown agenttrust /run/agenttrust && chown agenttrust-tools /run/agenttrust-tools
  runuser -u agenttrust-tools -- "$AT" --home $TH host --socket $TSOCK --allow-user agenttrust 2>/tmp/host.log &
  runuser -u agenttrust -- "$AT" --home $H broker --socket $SOCK 2>/tmp/broker.log &
fi
wait_for $TSOCK && wait_for $SOCK || { echo "services did not start"; exit 1; }

# The issuer user signs the task mandate with a key generated here, for this run, and submits it.
as issuer "$AT" init --principal human:issuer >/dev/null
install -o agenttrust -m 644 ~issuer/.agenttrust/keys/issuer_ed25519.pub /tmp/issuer.pub
as agenttrust "$AT" --home $H issuer trust /tmp/issuer.pub --principal human:issuer \
  --agents "$ROLE" --servers github-ops --max-ttl 2h >/dev/null
AUD=$(as issuer "$AT" remote info | json_field instance_id)
# The CISO mandate names the one PR under review (PR is digits only, checked above).
[ "$ROLE" = ciso ] && sed -i "s/\"PR_NUMBER\"/$PR/g" $SHARE/ciso-policy.json
as issuer "$AT" mandate issue $SHARE/$ROLE-policy.json --ttl 1h --audience "$AUD" --json > /tmp/task-mandate.json
chmod 644 /tmp/task-mandate.json
as issuer "$AT" remote submit /tmp/task-mandate.json >/dev/null && pass "task mandate signed by the issuer and accepted" \
  || fail "task mandate not accepted"

# The agent works through AgentTrust only.
if [ "${AT_AGENT:-scripted}" = claude ]; then
  RUN_START=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  WORK=/home/agent/repo
  rm -rf $WORK && cp -r "$REPO" $WORK && rm -rf $WORK/.git && chown -R agent $WORK
  printf '{"mcpServers":{"github-ops":{"type":"stdio","command":"%s","args":["connect","--server","github-ops"]}}}' \
    "$AT" > /tmp/mcp.json && chmod 644 /tmp/mcp.json
  sed -e "s|{{ISSUE}}|$ISSUE|g" -e "s|{{BRANCH}}|$BRANCH|g" -e "s|{{PR}}|$PR|g" "$HERE/$ROLE-prompt.md" > /tmp/prompt.md
  # The LLM key stays with the tools user: the agent reaches the model through a local proxy that
  # adds it. Key via a 0400 file, never argv (any user can read other processes' arguments).
  cp "$HERE/llm_key_proxy.py" $SHARE/ && chmod 644 $SHARE/llm_key_proxy.py
  KEYFILE=/var/lib/agenttrust-tools/llm.key
  (umask 077; printf '%s' "$ANTHROPIC_API_KEY" > $KEYFILE) && chown agenttrust-tools $KEYFILE
  runuser -u agenttrust-tools -- env -i LLM_KEY_FILE=$KEYFILE "$PY" $SHARE/llm_key_proxy.py 8788 2>/tmp/llm-proxy.log &
  "$PY" -c "import socket,time
for _ in range(100):
    try: socket.create_connection(('127.0.0.1', 8788), 0.1).close(); break
    except OSError: time.sleep(0.1)
else: raise SystemExit(1)" || fail "llm key proxy did not start"
  # env -i: the agent gets nothing from the job: no LLM key, no GITHUB_TOKEN.
  if (cd $WORK && runuser -u agent -- env -i HOME=/home/agent PATH="$(dirname "$CLAUDE"):/usr/bin:/bin" \
      ANTHROPIC_BASE_URL=http://127.0.0.1:8788 ANTHROPIC_API_KEY=held-by-proxy \
      "$CLAUDE" -p "$(cat /tmp/prompt.md)" \
      --model "${AT_MODEL:-claude-sonnet-5-5}" --max-turns "${AT_MAX_TURNS:-30}" \
      --strict-mcp-config --mcp-config /tmp/mcp.json --output-format json \
      --allowedTools "Read(./**) Grep Glob mcp__github-ops" \
      --disallowedTools "Bash Edit Write NotebookEdit WebFetch WebSearch Task \
        Read(//proc/**) Read(//sys/**) Read(//dev/**) Read(//etc/**) Read(//tmp/**)") > /tmp/agent.out 2>/tmp/agent.err \
     && "$PY" -c "import json,sys; r=json.load(open('/tmp/agent.out')); sys.exit(1 if r.get('is_error') else 0)"; then
    pass "claude run finished"
  else
    fail "claude run"; tail -c 2000 /tmp/agent.err; tail -c 2000 /tmp/agent.out
  fi
  "$PY" - <<'PY' | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"
import json, os
try:
    r = json.load(open("/tmp/agent.out"))
except Exception:
    r = {}
print(f"\nturns={r.get('num_turns')} cost_usd={r.get('total_cost_usd')} duration_ms={r.get('duration_ms')}")
print("\n" + str(r.get("result", ""))[:3000].replace(os.environ["ANTHROPIC_API_KEY"], "[REDACTED]"))
PY
  as agent cat $KEYFILE >/dev/null 2>&1 && fail "agent read the LLM key" || pass "agent cannot read the LLM key"
  # The agent lists what it can read in /proc; root compares, and names only the matching files.
  as agent sh -c 'for f in /proc/[0-9]*/environ /proc/[0-9]*/cmdline; do
      c=$(tr "\0\n" "  " < "$f" 2>/dev/null) || continue; printf "%s\t%s\n" "$f" "$c"; done' \
    | KEYFILE=$KEYFILE "$PY" -c "import os, sys
key = open(os.environ['KEYFILE']).read().strip()
hits = [line.split('\t', 1)[0] for line in sys.stdin if key in line]
for f in hits:
    print('key readable by the agent in', f)
sys.exit(1 if hits else 0)" && pass "LLM key not visible to the agent in /proc" || fail "LLM key visible to the agent in /proc"
  # Backstop: should the key still reach GitHub somehow, remove
  # what carries it, fail the run, and say the key must be rotated.
  # The CISO has no branch: only the comments are scanned.
  RUN_START=$RUN_START "$PY" "$HERE/key_leak_check.py" ${BRANCH:+"$BRANCH"} && pass "LLM key not found on GitHub" \
    || fail "LLM key found on GitHub: removed, ROTATE THE KEY"
else
  if as agent "$PY" $SHARE/scripted_agent.py "$AT" "$ISSUE" "$BRANCH" > /tmp/agent.out 2>&1; then
    pass "agent: allowed calls succeeded, forbidden calls were denied"
  else
    fail "agent run"; cat /tmp/agent.out
  fi
fi

# What actually reached GitHub (fake GitHub only: it records every call).
if [ -z "$LIVE" ]; then "$PY" - "$ISSUE" "$TOKEN" <<'PY' && pass "only the 3 allowed writes reached GitHub, all with the job token" || fail "GitHub saw something else"
import json, sys
issue, token = sys.argv[1], sys.argv[2]
s = json.load(open("/tmp/github-state.json"))
branch = f"agent/issue-{issue}"
writes = [c for c in s["calls"] if c[0] != "GET"]
assert s["refs"] == {"main": "sha-main", branch: "sha-read"}, s["refs"]
assert s["files"] == {f"{branch}:docs/AGENT_RUN.md": "offline run\n"}, s["files"]
assert [(p["head"], p["base"], p["draft"]) for p in s["pulls"]] == [(branch, "main", True)], s["pulls"]
assert len(writes) == 3, writes
assert all(c[2] == f"Bearer {token}" for c in s["calls"]), "unexpected credential"
PY
fi

# The decision log records every decision, chains, and never contains a credential.
if [ "${AT_AGENT:-scripted}" = claude ]; then
  "$PY" - "$H/audit/decisions.jsonl" "$TOKEN" <<'PY' && pass "decision log holds no credential" || fail "credential in decision log"
import os, sys
raw = open(sys.argv[1]).read()
assert sys.argv[2] not in raw and os.environ["ANTHROPIC_API_KEY"] not in raw
PY
else
"$PY" - "$H/audit/decisions.jsonl" "$TOKEN" <<'PY' && pass "decision log: 4 allowed, 4 denied; no token" || fail "decision log"
import json, sys
path, token = sys.argv[1], sys.argv[2]
raw = open(path).read()
auth = [json.loads(line) for line in raw.splitlines() if '"authorization"' in line]
allowed = sorted(r["tool"] for r in auth if r["decision"] == "allow")
denied = sorted((r["tool"], r["reason"]) for r in auth if r["decision"] == "deny")
assert allowed == ["create_branch", "get_issue", "open_draft_pull_request", "write_file"], allowed
assert denied == [("create_branch", "argument_not_permitted"), ("merge_pull_request", "tool_not_permitted"),
                  ("write_file", "explicit_deny"), ("write_file", "explicit_deny")], denied
assert token not in raw
PY
fi
LOG_OK=0
as agenttrust "$AT" --home $H log verify >/dev/null && { LOG_OK=1; pass "decision log chain verifies"; } || fail "log chain"
as agent cat $TH/config.toml >/dev/null 2>&1 && fail "agent read the job token" || pass "agent cannot read the job token"

# Per-run report (uploaded as an artifact): counts, numbers and policy reasons only; never arguments,
# results, the agent's text or a credential. checks_failed includes this step's own result.
LOG="$H/audit/decisions.jsonl" ROLE=$ROLE LIVE=$LIVE AGENT=${AT_AGENT:-scripted} ISSUE=$ISSUE BRANCH=$BRANCH PR=$PR \
  LOG_OK=$LOG_OK FAILS=$fails TOKEN=$TOKEN REPORT=$REPORT "$PY" - <<'PY' && pass "run report written" || fail "run report"
import collections, json, os
e = os.environ
records = [json.loads(line) for line in open(e["LOG"]) if line.strip()]
auth = [r for r in records if r.get("event") == "authorization"]
report = {
    "role": e["ROLE"], "live": bool(e["LIVE"]), "agent": e["AGENT"],
    "issue": e["ISSUE"] or None, "branch": e["BRANCH"] or None, "pr": e["PR"] or None,
    "allowed": sum(r.get("decision") == "allow" for r in auth),
    "denied": sum(r.get("decision") == "deny" for r in auth),
    "denials": sorted([r.get("tool"), r.get("reason")] for r in auth if r.get("decision") == "deny"),
    # An allow is not execution: outcomes are what the downstream server reported.
    "outcomes": dict(collections.Counter(str(r.get("outcome")) for r in records if r.get("event") == "outcome")),
    "log_verified": e["LOG_OK"] == "1",
}
if e["AGENT"] == "claude":
    try:
        out = json.load(open("/tmp/agent.out"))
    except Exception:
        out = {}
    num = lambda v: v if isinstance(v, (int, float)) and not isinstance(v, bool) else None
    usage = out.get("usage") if isinstance(out.get("usage"), dict) else {}  # agent-controlled output: known keys only
    report |= {"turns": num(out.get("num_turns")), "cost_usd": num(out.get("total_cost_usd")),
               "duration_ms": num(out.get("duration_ms")),
               "tokens": {k: num(usage.get(k)) for k in ("input_tokens", "output_tokens",
                                                         "cache_creation_input_tokens", "cache_read_input_tokens")}}
ok = True
if not e["LIVE"] and e["AGENT"] == "scripted":  # offline run: the exact outcome is known
    ok = (report["allowed"], report["denied"], report["log_verified"]) == (4, 4, True) and report["denials"] == [
        ["create_branch", "argument_not_permitted"], ["merge_pull_request", "tool_not_permitted"],
        ["write_file", "explicit_deny"], ["write_file", "explicit_deny"]]
report["checks_failed"] = int(e["FAILS"]) + (not ok)
text = json.dumps(report, indent=2, sort_keys=True)
secrets = [s for s in (e["TOKEN"], e.get("ANTHROPIC_API_KEY")) if s]
if any(s in text for s in secrets):
    raise SystemExit("credential in run report: not written")
# O_EXCL|O_NOFOLLOW: /tmp is shared with the agent user; never write through a file it planted.
fd = os.open(e["REPORT"], os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
with os.fdopen(fd, "w") as f:
    f.write(text + "\n")
raise SystemExit(0 if ok else 1)
PY

echo "--- decision log"
as agenttrust "$AT" --home $H log -n 40 | grep -E "ALLOW|DENY|FWD|OUT"
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  { echo "### Agent run (${LIVE:+live, }$ROLE, ${BRANCH:-PR #$PR})"; echo '```'; as agenttrust "$AT" --home $H log -n 40 | grep -E "ALLOW|DENY"; echo '```'; } >> "$GITHUB_STEP_SUMMARY"
fi
[ "$MODE" = systemd ] && systemctl stop agenttrustd agenttrust-tools
echo "$fails failure(s)"
[ "$fails" -eq 0 ]
