#!/bin/sh
# B1 acceptance test: broker, mapped agent and unmapped intruder as three Linux users.
# Needs root, Linux, and the package installed at $AT (default /opt/agenttrust/venv/bin/agenttrust).
#   AT_MODE=plain   (default) start the broker with runuser, e.g. in a container
#   AT_MODE=systemd start it with packaging/systemd/agenttrustd.service (CI runner)
# Synthetic data only. Exits 1 if any check fails.
set -u
AT=${AT:-/opt/agenttrust/venv/bin/agenttrust}
PY=$(dirname "$AT")/python
MODE=${AT_MODE:-plain}
ROOT=/var/lib/agenttrust
H=$ROOT/home
SOCK=/run/agenttrust/agent.sock
fails=0
pass() { echo "PASS  $1"; }
fail() { echo "FAIL  $1"; fails=$((fails + 1)); }
as() { u=$1; shift; runuser -u "$u" -- "$@"; }

for u in agenttrust agent1 intruder; do id "$u" >/dev/null 2>&1 || useradd --system --create-home "$u"; done
mkdir -p $ROOT && chown agenttrust:agenttrust $ROOT && chmod 700 $ROOT
as agenttrust "$AT" --home $H demo setup --workspace $ROOT/ws --agent claude-code >/dev/null || { echo "setup failed"; exit 1; }
printf '[[clients]]\nuid = %s\nagent = "claude-code"\nservers = ["demo-fs"]\n' "$(id -u agent1)" > /tmp/broker.toml
install -o agenttrust -g agenttrust -m 600 /tmp/broker.toml $H/broker.toml && rm /tmp/broker.toml

if [ "$MODE" = systemd ]; then
  cp "$(dirname "$0")/../../packaging/systemd/agenttrustd.service" /etc/systemd/system/
  systemctl daemon-reload && systemctl start agenttrustd
else
  mkdir -p /run/agenttrust && chown agenttrust /run/agenttrust && chmod 755 /run/agenttrust
  runuser -u agenttrust -- "$AT" --home $H broker --socket $SOCK 2>/tmp/broker.log &
fi
for _ in $(seq 50); do [ -S $SOCK ] && break; sleep 0.2; done
[ -S $SOCK ] || { echo "broker did not start"; [ "$MODE" = systemd ] && journalctl -u agenttrustd --no-pager | tail; exit 1; }
BPID=$(pgrep -u agenttrust -f "agenttrust.*broker" | head -1)

# Preconditions, so the negative checks below cannot pass vacuously.
for f in $H/keys/issuer_ed25519.key $H/config.toml $H/revocations.json $ROOT/ws/README.md; do
  [ -f "$f" ] || { echo "precondition: $f missing"; exit 1; }
done
[ -n "$BPID" ] && [ -r /proc/$BPID/environ ] || { echo "precondition: broker pid not found"; exit 1; }

# 1. The agent cannot read or change broker state, credentials or memory.
as agent1 cat $H/keys/issuer_ed25519.key >/dev/null 2>&1 && fail "agent read the issuer key" || pass "agent cannot read the issuer key"
as agent1 cat $H/config.toml >/dev/null 2>&1 && fail "agent read config.toml" || pass "agent cannot read server credentials (config.toml)"
as agent1 sh -c "echo '{\"version\":2,\"revoked\":{}}' > $H/revocations.json" 2>/dev/null && fail "agent rewrote revocations" || pass "agent cannot rewrite revocation state"
as agent1 cat /proc/$BPID/environ >/dev/null 2>&1 && fail "agent read broker environ" || pass "agent cannot read broker /proc environ"
as agent1 head -c1 /proc/$BPID/mem >/dev/null 2>&1 && fail "agent read broker memory" || pass "agent cannot read broker memory"
as agent1 cat $ROOT/ws/README.md >/dev/null 2>&1 && fail "agent read the workspace directly" || pass "agent cannot reach the protected workspace directly"
as agent1 "$AT" --home $H serve --server demo-fs --agent claude-code </dev/null >/dev/null 2>&1 && fail "agent ran its own proxy on broker state" || pass "agent cannot run its own proxy on broker state"

# 2. Through the broker, the mandate is enforced for the kernel-identified agent.
cat > /tmp/at_session.py <<'PY'
import sys
from agenttrust.mcp.client import StdioMcpClient, is_denied
at, expect = sys.argv[1], sys.argv[2]
with StdioMcpClient([at, "connect", "--server", "demo-fs"]) as c:
    c.initialize()
    ok = c.call_tool("read_file", {"path": "README.md"})
    bad = c.call_tool("delete_directory", {"path": "src"})
    got = "allow" if not is_denied(ok) else "deny"
    assert is_denied(bad), "destructive call allowed"
    assert got == expect, (got, ok)
PY
chmod 644 /tmp/at_session.py
as agent1 "$PY" /tmp/at_session.py "$AT" allow >/dev/null 2>&1 && pass "mapped agent: allowed call works, destructive call denied" || fail "mapped agent session"
[ -d $ROOT/ws/src ] && pass "protected directory still exists" || fail "protected directory deleted"
as agent1 "$AT" connect --server demo-fs --agent admin </dev/null 2>&1 | grep -q "not mapped" && pass "agent cannot claim another identity" || fail "identity widening"
as intruder "$AT" connect --server demo-fs </dev/null 2>&1 | grep -q "not mapped" && pass "unmapped user is refused" || fail "unmapped user accepted"

# 3. Revocation by the broker owner applies to the next session.
as agenttrust "$AT" --home $H revoke --all >/dev/null
as agent1 "$AT" connect --server demo-fs </dev/null 2>&1 | grep -q "no active mandate" && pass "after revoke --all, no session is granted" || fail "session after revoke --all"

[ "$MODE" = systemd ] && systemctl stop agenttrustd
echo "$fails failure(s)"
[ "$fails" -eq 0 ]
