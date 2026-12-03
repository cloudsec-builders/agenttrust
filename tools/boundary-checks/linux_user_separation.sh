#!/bin/sh
# Validates Linux boundaries assumed by docs/BROKER_ARCHITECTURE.md, using synthetic data only.
# Run inside a disposable Linux environment (needs root and network to install packages):
#   docker run --rm -i --cap-add NET_ADMIN alpine:3.20 sh -s < tools/boundary-checks/linux_user_separation.sh
# Expected: 1-3 "Permission denied", 4 shows uid=1002, 5a 200, 5b refused, 5c 200, 6 shows the key (root wins).
set -u
apk add -q python3 iptables shadow util-linux >/dev/null 2>&1
adduser -D -u 1001 broker; adduser -D -u 1002 agent
mkdir -p /srv/agenttrust && echo synthetic-issuer-key > /srv/agenttrust/issuer.key
chown -R broker:broker /srv/agenttrust && chmod 700 /srv/agenttrust && chmod 600 /srv/agenttrust/issuer.key
cat > /srv/broker.py <<'PY'
import os, socket, struct
path = "/run/agenttrust.sock"
s = socket.socket(socket.AF_UNIX); s.bind(path); os.chmod(path, 0o666); s.listen(1)
c, _ = s.accept()
pid, uid, gid = struct.unpack("3i", c.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
c.sendall(f"peer pid={pid} uid={uid} gid={gid}\n".encode()); c.close()
PY
mkdir -p /run && chmod 777 /run
su broker -s /bin/sh -c 'BROKER_SECRET=synthetic-env-secret python3 /srv/broker.py' &
sleep 1
BPID=$(pgrep -u broker python3 | head -1)
echo "1. agent reads broker key file:      $(su agent -s /bin/sh -c 'cat /srv/agenttrust/issuer.key 2>&1')"
echo "2. agent reads broker /proc environ:  $(su agent -s /bin/sh -c "cat /proc/$BPID/environ 2>&1" | tr '\0' ' ' | head -c 80)"
echo "3. agent reads broker memory:         $(su agent -s /bin/sh -c "head -c 1 /proc/$BPID/mem 2>&1")"
echo "4. broker sees authenticated peer:    $(su agent -s /bin/sh -c 'python3 -c "import socket;s=socket.socket(socket.AF_UNIX);s.connect(\"/run/agenttrust.sock\");print(s.recv(100).decode().strip())"')"
python3 -m http.server 8080 --bind 127.0.0.1 >/dev/null 2>&1 &
sleep 1
echo "5a. agent reaches 'downstream API' (no egress rule): $(su agent -s /bin/sh -c 'python3 -c "import urllib.request;print(urllib.request.urlopen(\"http://127.0.0.1:8080\",timeout=2).status)" 2>&1 | tail -1')"
iptables -A OUTPUT -m owner --uid-owner 1002 -p tcp --dport 8080 -j REJECT 2>&1 | head -1
echo "5b. same, with owner-match egress rule:          $(su agent -s /bin/sh -c 'python3 -c "import urllib.request;print(urllib.request.urlopen(\"http://127.0.0.1:8080\",timeout=2).status)" 2>&1 | tail -1')"
echo "5c. broker still reaches it:                     $(su broker -s /bin/sh -c 'python3 -c "import urllib.request;print(urllib.request.urlopen(\"http://127.0.0.1:8080\",timeout=2).status)" 2>&1 | tail -1')"
echo "6. root in the same namespace reads key:         $(cat /srv/agenttrust/issuer.key)"
