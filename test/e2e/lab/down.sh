#!/usr/bin/env bash
# Remove the e2e lab (containers, volumes, files) from both hosts. Local secrets in .lab/ stay
# unless --purge is given.
set -euo pipefail
: "${FERRET_LAB_HUB:?}" "${FERRET_LAB_EDGE:?}"
cd "$(dirname "$0")"
for h in "$FERRET_LAB_HUB" "$FERRET_LAB_EDGE"; do
  ssh -o BatchMode=yes "$h" 'cd /opt/ferret-lab 2>/dev/null && docker compose -p ferret-lab down -v --remove-orphans; rm -rf /opt/ferret-lab' || true
done
[[ "${1:-}" == --purge ]] && rm -rf .lab
echo "lab removed"
