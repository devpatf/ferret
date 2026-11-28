#!/usr/bin/env bash
# Run the end-to-end suite against a lab deployed with up.sh.
#   FERRET_LAB_HUB_IP=10.42.42.10 FERRET_LAB_EDGE_IP=10.42.42.11 test/e2e/lab/verify.sh [-run Name]
set -euo pipefail
: "${FERRET_LAB_HUB_IP:?}" "${FERRET_LAB_EDGE_IP:?}"
cd "$(dirname "$0")/../../.."
export FERRET_E2E_URL="http://$FERRET_LAB_HUB_IP:8443"
export FERRET_E2E_SSH="$FERRET_LAB_HUB_IP:2222"
export FERRET_E2E_EDGE_IP="$FERRET_LAB_EDGE_IP"
export FERRET_E2E_STATE="$PWD/test/e2e/lab/.lab"
export FERRET_E2E_BIN="$PWD/dist/ferret-linux-amd64"
exec scripts/go test -tags e2e -count=1 -timeout 15m -v ./test/e2e/lab/labtest "$@"
