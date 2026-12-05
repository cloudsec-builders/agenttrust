#!/bin/sh
# Broker acceptance test (milestones B1 + B3) with four Linux users:
#   agenttrust  broker; owns the state, holds NO issuer private key
#   alice       human issuer; her key lives in her own account
#   agent1      the agent, mapped in broker.toml
#   intruder    an unmapped local user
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
json_field() { "$PY" -c "import json,sys; print(json.load(sys.stdin)['$1'])"; }

for u in agenttrust alice agent1 intruder; do id "$u" >/dev/null 2>&1 || useradd --system --create-home "$u"; done
umask 022

# --- broker side: key-less home, demo server, uid mapping -------------------------------
mkdir -p $ROOT/ws/src $ROOT/ws/notes
printf '# Demo project\n' > $ROOT/ws/README.md
printf 'print("hello")\n' > $ROOT/ws/src/app.py
printf -- '- [ ] docs\n' > $ROOT/ws/notes/TODO.md
chown -R agenttrust:agenttrust $ROOT && chmod 700 $ROOT
as agenttrust "$AT" --home $H init --no-issuer-key >/dev/null || { echo "broker init failed"; exit 1; }
as agenttrust "$AT" --home $H server add demo-fs -- "$PY" -m agenttrust.demo.fs_server --root $ROOT/ws >/dev/null
printf 'revokers = [%s]\n\n[[clients]]\nuid = %s\nagent = "claude-code"\nservers = ["demo-fs"]\n' \
  "$(id -u alice)" "$(id -u agent1)" > /tmp/broker.toml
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
for f in $H/config.toml $H/revocations.json $H/issuers.json $ROOT/ws/README.md; do
  [ -f "$f" ] || { echo "precondition: $f missing"; exit 1; }
done
[ -n "$BPID" ] && [ -r /proc/$BPID/environ ] || { echo "precondition: broker pid not found"; exit 1; }

# 1. Key custody (B3) and broker state isolation (B1).
[ -z "$(find $H -name '*.key')" ] && pass "broker home holds no issuer private key" || fail "private key on broker"
as alice "$AT" remote submit /tmp/m.json >/dev/null 2>&1 && pass "alice's scoped, audience-bound mandate accepted" || fail "alice submit"
as alice "$AT" remote submit /tmp/m-other.json 2>&1 | grep -q "does not cover server" && pass "out-of-scope mandate refused" || fail "scope not enforced"
as agent1 "$AT" init >/dev/null 2>&1
as agent1 "$AT" mandate issue /tmp/policy.json --audience "$AUD" --json > /tmp/self.json 2>/dev/null
as agent1 "$AT" remote submit /tmp/self.json 2>&1 | grep -q "untrusted key" && pass "agent's self-signed mandate refused" || fail "self-signed mandate accepted"
as agent1 cat $H/config.toml >/dev/null 2>&1 && fail "agent read config.toml" || pass "agent cannot read server credentials (config.toml)"
as agent1 sh -c "echo '{\"version\":2,\"revoked\":{}}' > $H/revocations.json" 2>/dev/null && fail "agent rewrote revocations" || pass "agent cannot rewrite revocation state"
as agent1 sh -c "cat /tmp/alice.pub > $H/trusted_keys/rogue.pub" 2>/dev/null && fail "agent added a trusted key" || pass "agent cannot add a trusted key"
as agent1 cat /proc/$BPID/environ >/dev/null 2>&1 && fail "agent read broker environ" || pass "agent cannot read broker /proc environ"
as agent1 head -c1 /proc/$BPID/mem >/dev/null 2>&1 && fail "agent read broker memory" || pass "agent cannot read broker memory"
as agent1 cat $ROOT/ws/README.md >/dev/null 2>&1 && fail "agent read the workspace directly" || pass "agent cannot reach the protected workspace directly"

# 2. Through the broker, the mandate is enforced for the kernel-identified agent.
cat > /tmp/at_session.py <<'PY'
import sys
from agenttrust.mcp.client import StdioMcpClient, is_denied
with StdioMcpClient([sys.argv[1], "connect", "--server", "demo-fs"]) as c:
    c.initialize()
    assert not is_denied(c.call_tool("read_file", {"path": "README.md"})), "allowed call denied"
    assert is_denied(c.call_tool("delete_directory", {"path": "src"})), "destructive call allowed"
PY
chmod 644 /tmp/at_session.py
as agent1 "$PY" /tmp/at_session.py "$AT" >/dev/null 2>&1 && pass "mapped agent: allowed call works, destructive call denied" || fail "mapped agent session"
[ -d $ROOT/ws/src ] && pass "protected directory still exists" || fail "protected directory deleted"
as agent1 "$AT" connect --server demo-fs --agent admin </dev/null 2>&1 | grep -q "not mapped" && pass "agent cannot claim another identity" || fail "identity widening"
as intruder "$AT" connect --server demo-fs </dev/null 2>&1 | grep -q "not mapped" && pass "unmapped user is refused" || fail "unmapped user accepted"

# 3. Revocation over the socket: append-only, authorized uids only, rollback detected.
cp -p $H/revocations.json /tmp/revocations.old
as intruder "$AT" remote revoke "$MID" 2>&1 | grep -q "may not revoke" && pass "unauthorized uid cannot revoke" || fail "intruder revoked"
as alice "$AT" remote revoke "$MID" >/dev/null 2>&1 && pass "issuer revokes over the socket" || fail "alice revoke"
as agent1 "$AT" connect --server demo-fs </dev/null 2>&1 | grep -q "no active mandate" && pass "revoked mandate grants no session" || fail "session after revoke"
install -o agenttrust -g agenttrust -m 600 /tmp/revocations.old $H/revocations.json  # restore an old copy
as agent1 "$AT" connect --server demo-fs </dev/null 2>&1 | grep -q "rolled back" && pass "rolled-back revocation state is refused" || fail "rollback not detected"

[ "$MODE" = systemd ] && systemctl stop agenttrustd
echo "$fails failure(s)"
[ "$fails" -eq 0 ]
