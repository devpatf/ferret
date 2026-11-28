#!/bin/sh
set -eu
mkdir -p /etc/ssh/keys
[ -f /etc/ssh/keys/ssh_host_ed25519_key ] || ssh-keygen -q -t ed25519 -N '' -f /etc/ssh/keys/ssh_host_ed25519_key
if [ -n "${FERRET_TARGET_CA:-}" ]; then
  printf '%s\n' "$FERRET_TARGET_CA" > /etc/ssh/ferret_target_ca.pub
fi
[ -s /etc/ssh/ferret_target_ca.pub ] || { echo "FERRET_TARGET_CA not set" >&2; touch /etc/ssh/ferret_target_ca.pub; }
# tiny TCP echo service on 5432 for port-forward tests
python3 -c '
import socket, threading
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", 5432)); s.listen(8)
def h(c):
    with c:
        while (d := c.recv(4096)): c.sendall(d)
while True:
    c, _ = s.accept(); threading.Thread(target=h, args=(c,), daemon=True).start()
' &
echo "fingerprint: $(ssh-keygen -lf /etc/ssh/keys/ssh_host_ed25519_key.pub)"
exec /usr/sbin/sshd -D -e
