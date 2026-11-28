#!/usr/bin/env bash
# Tag a release and push the tag; GitHub Actions (release.yml) does the rest.
#   scripts/release.sh v0.1.0            # runs the local checks first
#   scripts/release.sh v0.2.0-rc.1 --skip-checks
set -euo pipefail
cd "$(dirname "$0")/.."
tag=${1:?usage: scripts/release.sh vX.Y.Z[-pre] [--skip-checks]}
[[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] || { echo "tag must be vX.Y.Z[-pre]" >&2; exit 1; }
[[ "$(git branch --show-current)" == main ]] || { echo "release from main" >&2; exit 1; }
git diff --quiet && git diff --cached --quiet || { echo "working tree not clean" >&2; exit 1; }
git fetch -q origin main
[[ "$(git rev-parse HEAD)" == "$(git rev-parse origin/main)" ]] || { echo "main is not in sync with origin/main" >&2; exit 1; }
git rev-parse -q --verify "refs/tags/$tag" >/dev/null && { echo "tag $tag exists" >&2; exit 1; }
if [[ "${2:-}" != --skip-checks ]]; then
  (cd web && npm ci --no-audit --no-fund >/dev/null && npm run typecheck && npm run lint && npm run test && npm run build)
  out=$(gofmt -l $(git ls-files '*.go')); [[ -z "$out" ]] || { echo "gofmt: $out" >&2; exit 1; }
  scripts/go vet ./... && scripts/go test -count=1 ./...
fi
prev=$(git describe --tags --abbrev=0 2>/dev/null || true)
echo "changes since ${prev:-the beginning}:"
git log --oneline ${prev:+$prev..}HEAD | head -40
read -r -p "tag and push $tag? [y/N] " ok
[[ "$ok" == y ]] || exit 1
git tag -a "$tag" -m "Ferret ${tag#v}"
git push origin "$tag"
echo "pushed $tag – follow the release under Actions → release"
