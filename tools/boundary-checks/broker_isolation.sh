#!/bin/sh
# Broker acceptance test (milestones B1-B4, set up with `agenttrust broker install`), five Linux users:
#   agenttrust        broker; policy, mandates, revocations, log; NO issuer key, NO server credentials
#   agenttrust-tools  tools host; runs the downstream servers and holds their credentials
#   alice             human issuer; her key lives in her own account
#   agent1            the agent, mapped in broker.toml
#   intruder          an unmapped local user
# Needs root, Linux, and the package installed at $AT (default /opt/agenttrust/venv/bin/agenttrust).
#   AT_MODE=plain   (default) start both services with runuser, e.g. in a container
#   AT_MODE=systemd the services installed and started by `broker install` (CI runner)
#   AT_MODE=launchd macOS (default there): launchd daemons installed and started by `broker install`
# Synthetic data only. Exits 1 if any check fails.
set -u
AT=${AT:-/opt/agenttrust/venv/bin/agenttrust}
PY=$(dirname "$AT")/python
if [ "$(uname)" = Darwin ]; then
  MODE=${AT_MODE:-launchd}
  BASE=/Library/AgentTrust; ROOT=$BASE/broker; TROOT=$BASE/tools; WS=$BASE/ws
  SOCK=$BASE/run/broker/agent.sock; TSOCK=$BASE/run/tools/tools.sock
else
  MODE=${AT_MODE:-plain}
  ROOT=/var/lib/agenttrust; TROOT=/var/lib/agenttrust-tools; WS=/srv/agenttrust-ws
  SOCK=/run/agenttrust/agent.sock; TSOCK=/run/agenttrust-tools/tools.sock
fi
H=$ROOT/home
TH=$TROOT/home
SECRET=synthetic-b2-credential-7d41
FS=$("$PY" -c "import agenttrust.demo.fs_server as m; print(m.__file__)")
fails=0
pass() { echo "PASS  $1"; }
fail() { echo "FAIL  $1"; fails=$((fails + 1)); }
if [ "$MODE" = launchd ]; then
  as() { u=$1; shift; sudo -u "$u" -H -- "$@"; }
  mkuser() { sysadminctl -addUser "$1" -password "$(openssl rand -hex 16)" -home "/Users/$1" >/dev/null 2>&1
             createhomedir -c -u "$1" >/dev/null 2>&1; }
  # env of PID as seen by USER: macOS ps shows another user's environment only to root
  sees_env() { as "$1" ps eww -o command= -p "$2" 2>/dev/null | grep -q "${3:-PATH=}"; }
else
  as() { u=$1; shift; runuser -u "$u" -- "$@"; }
  mkuser() { useradd --system --create-home "$1"; }
  sees_env() { as "$1" cat "/proc/$2/environ" 2>/dev/null | tr '\0' '\n' | grep -q "${3:-PATH=}"; }
fi
json_field() { "$PY" -c "import json,sys; print(json.load(sys.stdin)['$1'])"; }
host_log() {
  case $MODE in systemd) journalctl -u agenttrust-tools --no-pager ;; launchd) cat $BASE/log/tools.log ;;
    *) cat /tmp/host.log ;; esac; }
wait_sock() { for _ in $(seq 50); do [ -S "$1" ] && return 0; sleep 0.2; done; return 1; }

for u in alice agent1 intruder; do id "$u" >/dev/null 2>&1 || mkuser "$u"; done
umask 022

# --- one-command install (users, key-less homes, units, mapping), then the demo server -----
mkdir -p $WS  # must exist before the tools service starts (ReadWritePaths)
NOSTART=""; [ "$MODE" = plain ] && NOSTART="--no-start"
"$AT" broker install --agent-user agent1 --agent claude-code --servers demo-fs --tools-writable $WS $NOSTART \
  || { echo "broker install failed"; exit 1; }
"$AT" broker allow --user alice --revoker >/dev/null
mkdir -p $WS/src $WS/notes
printf '# Demo project\n' > $WS/README.md
printf 'print("hello")\n' > $WS/src/app.py
printf -- '- [ ] docs\n' > $WS/notes/TODO.md
chown -R agenttrust-tools:agenttrust-tools $WS && chmod 700 $WS
"$AT" broker add-server demo-fs --env DEMO_TOKEN=$SECRET --pin "$FS" \
  -- "$PY" -m agenttrust.demo.fs_server --root $WS >/dev/null || { echo "add-server failed"; exit 1; }

if [ "$MODE" = plain ]; then
  mkdir -p /run/agenttrust /run/agenttrust-tools && chmod 755 /run/agenttrust /run/agenttrust-tools
  chown agenttrust /run/agenttrust && chown agenttrust-tools /run/agenttrust-tools
  runuser -u agenttrust-tools -- "$AT" --home $TH host --socket $TSOCK --allow-user agenttrust 2>/tmp/host.log &
  runuser -u agenttrust -- "$AT" --home $H broker --socket $SOCK 2>/tmp/broker.log &
fi
wait_sock $TSOCK && wait_sock $SOCK || {
  echo "services did not start"; [ "$MODE" = systemd ] && journalctl -u agenttrust-tools -u agenttrustd --no-pager | tail
  cat /tmp/host.log /tmp/broker.log 2>/dev/null; exit 1; }
BPID=$(pgrep -u agenttrust -f "agenttrust.*broker" | head -1)

# --- alice issues in her own account and submits over the socket ------------------------
as alice "$AT" init --principal human:alice >/dev/null
install -o agenttrust -m 644 ~alice/.agenttrust/keys/issuer_ed25519.pub /tmp/alice.pub
as agenttrust "$AT" --home $H issuer trust /tmp/alice.pub --principal human:alice \
  --agents claude-code --servers demo-fs --max-ttl 8h >/dev/null
AUD=$(as alice "$AT" remote info | json_field instance_id)
as alice "$AT" policy example --agent claude-code --server demo-fs > /tmp/policy.json
sed 's/"server": "demo-fs"/"server": "other"/' /tmp/policy.json > /tmp/policy-other.json
chmod 644 /tmp/policy.json /tmp/policy-other.json
as alice "$AT" mandate issue /tmp/policy.json --ttl 2h --audience "$AUD" --json > /tmp/m.json
as alice "$AT" mandate issue /tmp/policy-other.json --ttl 2h --audience "$AUD" --json > /tmp/m-other.json
chmod 644 /tmp/m.json /tmp/m-other.json
MID=$(json_field mandate_id < /tmp/m.json)

# Preconditions, so the negative checks below cannot pass vacuously.
for f in $H/config.toml $H/revocations.json $H/issuers.json $TH/config.toml $WS/README.md "$FS"; do
  [ -f "$f" ] || { echo "precondition: $f missing"; exit 1; }
done
grep -q $SECRET $TH/config.toml || { echo "precondition: credential not in tools profile"; exit 1; }
[ -n "$BPID" ] && sees_env agenttrust "$BPID" || { echo "precondition: broker env not visible to its own user"; exit 1; }

# 1. Key custody (B3) and broker state isolation (B1).
[ -z "$(find $H -name '*.key')" ] && pass "broker home holds no issuer private key" || fail "private key on broker"
as alice "$AT" remote submit /tmp/m.json >/dev/null 2>&1 && pass "alice's scoped, audience-bound mandate accepted" || fail "alice submit"
as alice "$AT" remote submit /tmp/m-other.json 2>&1 | grep -q "does not cover server" && pass "out-of-scope mandate refused" || fail "scope not enforced"
as agent1 "$AT" init >/dev/null 2>&1
as agent1 "$AT" mandate issue /tmp/policy.json --audience "$AUD" --json > /tmp/self.json 2>/dev/null
as agent1 "$AT" remote submit /tmp/self.json 2>&1 | grep -q "untrusted key" && pass "agent's self-signed mandate refused" || fail "self-signed mandate accepted"
as agent1 cat $H/config.toml >/dev/null 2>&1 && fail "agent read broker config" || pass "agent cannot read broker config"
as agent1 sh -c "echo '{\"version\":2,\"revoked\":{}}' > $H/revocations.json" 2>/dev/null && fail "agent rewrote revocations" || pass "agent cannot rewrite revocation state"
as agent1 sh -c "cat /tmp/alice.pub > $H/trusted_keys/rogue.pub" 2>/dev/null && fail "agent added a trusted key" || pass "agent cannot add a trusted key"
sees_env agent1 "$BPID" && fail "agent read broker environ" || pass "agent cannot read the broker's environment"
if [ -e /proc/self/mem ]; then
  as agent1 head -c1 /proc/$BPID/mem >/dev/null 2>&1 && fail "agent read broker memory" || pass "agent cannot read broker memory"
else
  echo "SKIP  broker memory check (no /proc on this platform)"
fi
as agent1 cat $WS/README.md >/dev/null 2>&1 && fail "agent read the workspace directly" || pass "agent cannot reach the protected workspace directly"

# 2. Credentials and downstream servers live with the tools user only (B2).
grep -q $SECRET $H/config.toml && fail "credential in broker config" || pass "broker config holds no server credential"
as agenttrust cat $TH/config.toml >/dev/null 2>&1 && fail "broker read tools config" || pass "broker cannot read the tools host's credentials"
as agent1 cat $TH/config.toml >/dev/null 2>&1 && fail "agent read tools config" || pass "agent cannot read the tools host's credentials"
# Keep the output: this check failed intermittently on macOS CI, and only the message tells a real bypass apart.
out=$(as agent1 "$AT" connect --socket $TSOCK --server demo-fs </dev/null 2>&1)
echo "$out" | grep -q "not allowed" && pass "agent cannot bypass the broker to reach the tools host" || fail "agent reached the tools host (output: $out)"
as agenttrust-tools cat $H/config.toml >/dev/null 2>&1 && fail "tools user read broker config" || pass "tools user cannot read broker state"
as agenttrust-tools sh -c "cat /tmp/alice.pub > $H/trusted_keys/rogue.pub" 2>/dev/null && fail "tools user added a trusted key" || pass "tools user cannot add a trusted key"

# 3. Through the broker, the mandate is enforced for the kernel-identified agent.
cat > /tmp/at_session.py <<'PY'
import sys, time
from agenttrust.mcp.client import StdioMcpClient, is_denied
with StdioMcpClient([sys.argv[1], "connect", "--server", "demo-fs"]) as c:
    c.initialize()
    assert not is_denied(c.call_tool("read_file", {"path": "README.md"})), "allowed call denied"
    assert is_denied(c.call_tool("delete_directory", {"path": "src"})), "destructive call allowed"
    time.sleep(float(sys.argv[2]) if len(sys.argv) > 2 else 0)  # keep the downstream server running
PY
chmod 644 /tmp/at_session.py
if as agent1 "$PY" /tmp/at_session.py "$AT" >/dev/null 2>/tmp/session.err; then
  pass "mapped agent: allowed call works, destructive call denied"
else
  fail "mapped agent session"; tail -5 /tmp/session.err /tmp/host.log /tmp/broker.log 2>/dev/null
  [ "$MODE" = systemd ] && journalctl -u agenttrust-tools -u agenttrustd --no-pager | tail -10
fi
[ -d $WS/src ] && pass "protected directory still exists" || fail "protected directory deleted"
as agent1 "$PY" /tmp/at_session.py "$AT" 4 >/dev/null 2>&1 &
SESSION=$!
for _ in $(seq 30); do DPID=$(pgrep -u agenttrust-tools -f "agenttrust.demo.fs_server" | head -1); [ -n "$DPID" ] && break; sleep 0.2; done
# Read as the tools user itself: root may lack CAP_SYS_PTRACE (e.g. in a container).
if [ -n "${DPID:-}" ] && sees_env agenttrust-tools "$DPID" $SECRET; then
  pass "downstream server runs as agenttrust-tools with its credential"
  sees_env agent1 "$DPID" $SECRET && fail "agent read downstream environ" || pass "agent cannot read the downstream server's environment"
  sees_env agenttrust "$DPID" $SECRET && fail "broker read downstream environ" || pass "broker cannot read the downstream server's environment"
else
  fail "downstream server not found as agenttrust-tools with its credential"
fi
wait $SESSION  # not a bare wait: in plain mode the services are background jobs too
as agent1 "$AT" connect --server demo-fs --agent admin </dev/null 2>&1 | grep -q "not mapped" && pass "agent cannot claim another identity" || fail "identity widening"
as intruder "$AT" connect --server demo-fs </dev/null 2>&1 | grep -q "not mapped" && pass "unmapped user is refused" || fail "unmapped user accepted"

# 4. Executable pinning (B2): a modified server file is not launched.
cp -p "$FS" /tmp/fs_server.orig && echo "# tampered" >> "$FS"
as agent1 "$PY" /tmp/at_session.py "$AT" >/dev/null 2>&1 && fail "tampered server launched" || {
  if host_log | grep -q "changed; refusing to launch"; then pass "tampered pinned server file refuses launch"
  else fail "session failed, but not because of the pin"; fi; }
cp -p /tmp/fs_server.orig "$FS"

# 5. Revocation over the socket: append-only, authorized uids only, rollback detected.
cp -p $H/revocations.json /tmp/revocations.old
as intruder "$AT" remote revoke "$MID" 2>&1 | grep -q "may not revoke" && pass "unauthorized uid cannot revoke" || fail "intruder revoked"
as alice "$AT" remote revoke "$MID" >/dev/null 2>&1 && pass "issuer revokes over the socket" || fail "alice revoke"
as agent1 "$AT" connect --server demo-fs </dev/null 2>&1 | grep -q "no active mandate" && pass "revoked mandate grants no session" || fail "session after revoke"
install -o agenttrust -g agenttrust -m 600 /tmp/revocations.old $H/revocations.json  # restore an old copy
as agent1 "$AT" connect --server demo-fs </dev/null 2>&1 | grep -q "rolled back" && pass "rolled-back revocation state is refused" || fail "rollback not detected"

[ "$MODE" = systemd ] && systemctl stop agenttrustd agenttrust-tools
[ "$MODE" = launchd ] && for l in dev.agenttrust.broker dev.agenttrust.tools; do launchctl bootout system/$l; done
echo "$fails failure(s)"
[ "$fails" -eq 0 ]
