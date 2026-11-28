#!/usr/bin/env bash
# Build the web UI (if web/ exists) and static ferret binaries into dist/.
#   scripts/build.sh [amd64|arm64 ...]
set -euo pipefail
cd "$(dirname "$0")/.."
VERSION="${VERSION:-$(git describe --tags --always --dirty 2>/dev/null || echo dev)}"
COMMIT="$(git rev-parse --short HEAD 2>/dev/null || true)"
if [[ -f web/package.json && "${SKIP_WEB:-0}" != 1 ]]; then
  (cd web && { [[ -d node_modules ]] || npm ci --no-audit --no-fund; } && npm run build)
fi
mkdir -p dist
for arch in "${@:-amd64}"; do
  CGO_ENABLED=0 GOOS=linux GOARCH="$arch" scripts/go build -trimpath \
    -ldflags "-s -w -X github.com/devpatf/ferret/internal/buildinfo.Version=${VERSION} -X github.com/devpatf/ferret/internal/buildinfo.Commit=${COMMIT}" \
    -o "dist/ferret-linux-${arch}" ./cmd/ferret
  echo "built dist/ferret-linux-${arch} (${VERSION})"
done
