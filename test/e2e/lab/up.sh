#!/usr/bin/env bash
# Deploy the Ferret e2e lab on two Docker hosts that reach each other (and this machine) over a
# private network.
#
#   FERRET_LAB_HUB=root@192.0.2.10   FERRET_LAB_HUB_IP=10.42.42.10 \
#   FERRET_LAB_EDGE=root@192.0.2.11  FERRET_LAB_EDGE_IP=10.42.42.11 \
#   test/e2e/lab/up.sh
#
# hub:  ferret (ssh :2222, http :8443), dex (:5556), RustFS with object lock (:9100)
# edge: two OpenSSH targets (:2201, :2202) trusting Ferret's target CA
# Everything binds to the *_IP addresses only. Secrets live in test/e2e/lab/.lab/ (git-ignored).
set -euo pipefail
: "${FERRET_LAB_HUB:?}" "${FERRET_LAB_HUB_IP:?}" "${FERRET_LAB_EDGE:?}" "${FERRET_LAB_EDGE_IP:?}"
cd "$(dirname "$0")"
LAB=$PWD
ROOT=$(cd ../../.. && pwd)
STATE=$LAB/.lab
REMOTE=/opt/ferret-lab
SSH="ssh -o BatchMode=yes"
mkdir -p "$STATE" && chmod 700 "$STATE"

secret() { [[ -s "$STATE/$1" ]] || head -c 24 /dev/urandom | base64 | tr -d '/+=' > "$STATE/$1"; cat "$STATE/$1"; }
OIDC_SECRET=$(secret oidc_secret)
S3_SECRET=$(secret s3_secret)
ALICE_PW=$(secret alice_password)
BOB_PW=$(secret bob_password)
[[ -s "$STATE/master.key" ]] || head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$STATE/master.key"

echo "==> building ferret (web + binary)"
if [[ "${SKIP_BUILD:-0}" != 1 ]]; then
  "$ROOT/scripts/build.sh" amd64
  (cd "$ROOT" && sudo docker build -q -f deploy/Dockerfile.prebuilt -t ferret:lab . >/dev/null)
  sudo docker build -q -t ferret-target:lab "$ROOT/test/e2e/target" >/dev/null
fi

echo "==> bcrypt hashes for dex"
HASHES=$(cd "$ROOT" && scripts/go run ./test/e2e/lab/bcrypt "$ALICE_PW" "$BOB_PW")
ALICE_HASH=$(sed -n 1p <<<"$HASHES"); BOB_HASH=$(sed -n 2p <<<"$HASHES")

render() { # render <template> <out> with the lab variables
  HUB_IP=$FERRET_LAB_HUB_IP OIDC_SECRET=$OIDC_SECRET ALICE_HASH=$ALICE_HASH BOB_HASH=$BOB_HASH \
    python3 -c 'import os,sys,string; print(string.Template(open(sys.argv[1]).read()).substitute(os.environ), end="")' "$1" > "$2"
}
render hub/ferret.yaml.tmpl "$STATE/ferret.yaml"
render hub/dex.yaml.tmpl "$STATE/dex.yaml"
printf 'HUB_IP=%s\nS3_SECRET=%s\n' "$FERRET_LAB_HUB_IP" "$S3_SECRET" > "$STATE/hub.env"

echo "==> shipping images"
sudo docker save ferret:lab | gzip -1 | $SSH "$FERRET_LAB_HUB" 'gunzip | docker load -q'
sudo docker save ferret-target:lab | gzip -1 | $SSH "$FERRET_LAB_EDGE" 'gunzip | docker load -q'

echo "==> hub"
$SSH "$FERRET_LAB_HUB" "mkdir -p $REMOTE && chmod 700 $REMOTE"
scp -q -o BatchMode=yes hub/compose.yaml "$FERRET_LAB_HUB:$REMOTE/compose.yaml"
scp -q -o BatchMode=yes "$STATE/ferret.yaml" "$STATE/dex.yaml" "$FERRET_LAB_HUB:$REMOTE/"
scp -q -o BatchMode=yes "$STATE/hub.env" "$FERRET_LAB_HUB:$REMOTE/.env"
scp -q -o BatchMode=yes "$STATE/master.key" "$FERRET_LAB_HUB:$REMOTE/master.key"
printf '%s' "$OIDC_SECRET" | $SSH "$FERRET_LAB_HUB" "cat > $REMOTE/oidc_secret"
# the container runs as uid 65532 (distroless nonroot)
$SSH "$FERRET_LAB_HUB" "cd $REMOTE && chown 65532:65532 master.key oidc_secret && chmod 600 master.key oidc_secret .env \
  && docker compose -p ferret-lab up -d --remove-orphans --force-recreate"

echo "==> waiting for ferret"
for _ in $(seq 1 60); do
  curl -sf "http://$FERRET_LAB_HUB_IP:8443/readyz" >/dev/null && break
  sleep 1
done
curl -sf "http://$FERRET_LAB_HUB_IP:8443/readyz" >/dev/null || { $SSH "$FERRET_LAB_HUB" "cd $REMOTE && docker compose -p ferret-lab logs --tail 50 ferret"; exit 1; }

# One-time outputs of the first start (setup token, seal verification key) are kept in .lab/.
LOGS=$($SSH "$FERRET_LAB_HUB" "cd $REMOTE && docker compose -p ferret-lab logs --no-log-prefix ferret 2>&1")
grep -o 'fsk1:[^ ]*' <<<"$LOGS" | head -1 > "$STATE/seal_key.new" || true
[[ -s "$STATE/seal_key.new" ]] && mv "$STATE/seal_key.new" "$STATE/seal_key" || rm -f "$STATE/seal_key.new"
grep -o 'setup?token=[a-z0-9]*' <<<"$LOGS" | tail -1 | cut -d= -f2 > "$STATE/setup_token" || true

echo "==> bucket with object lock"
$SSH "$FERRET_LAB_HUB" "docker run --rm --network ferret-lab_default -e AWS_ACCESS_KEY_ID=ferretlab -e AWS_SECRET_ACCESS_KEY=$S3_SECRET \
  -e AWS_DEFAULT_REGION=us-east-1 amazon/aws-cli:latest --endpoint-url http://s3:9000 s3api create-bucket --bucket ferret-audit \
  --object-lock-enabled-for-bucket >/dev/null 2>&1 || true"

echo "==> edge (targets trust the Ferret target CA)"
CA=$(curl -sf "http://$FERRET_LAB_HUB_IP:8443/api/v1/ca/target.pub" | tr -d "\n")
[[ "$CA" == ssh-* ]] || { echo "could not obtain target CA: $CA" >&2; exit 1; }
printf '%s\n' "$CA" > "$STATE/target_ca.pub"
$SSH "$FERRET_LAB_EDGE" "mkdir -p $REMOTE"
scp -q -o BatchMode=yes edge/compose.yaml "$FERRET_LAB_EDGE:$REMOTE/compose.yaml"
printf 'EDGE_IP=%s\nFERRET_TARGET_CA=%s\n' "$FERRET_LAB_EDGE_IP" "$CA" | $SSH "$FERRET_LAB_EDGE" "cat > $REMOTE/.env"
$SSH "$FERRET_LAB_EDGE" "cd $REMOTE && docker compose -p ferret-lab up -d --remove-orphans --force-recreate"

cat <<EOF
==> lab is up
  web:    http://$FERRET_LAB_HUB_IP:8443
  ssh:    ssh -p 2222 <login>@<target>@$FERRET_LAB_HUB_IP
  dex:    http://$FERRET_LAB_HUB_IP:5556/dex   (alice / bob, passwords in $STATE)
  setup:  $(cat "$STATE/setup_token" 2>/dev/null | sed "s#^#http://$FERRET_LAB_HUB_IP:8443/setup?token=#")
  run the e2e suite:  test/e2e/lab/verify.sh
EOF
