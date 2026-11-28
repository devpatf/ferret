# Releasing

CI/CD runs on GitHub Actions and is triggered **only by version tags** (and by hand): pushes to `main` run
nothing, so run the checks locally before tagging (`scripts/release.sh` does that).

## Cutting a release

```bash
git switch main && git pull
scripts/release.sh v0.1.0          # local checks, shows the changes, asks, then tags and pushes
```

Pre-releases use a suffix: `v0.2.0-rc.1` (no `:x.y`/`:latest` image tags, marked as pre-release on GitHub).
Without the script: `git tag -a v0.1.0 -m "Ferret 0.1.0" && git push origin v0.1.0`.

## What `release.yml` does

1. **checks** – `ci.yml`: web (typecheck, lint, tests, build) and Go (gofmt, vet, `go test -race`,
   govulncheck). Nothing is published if they fail. `ci.yml` can also be run by hand (*Actions → ci → Run
   workflow*).
2. **binaries** – static `ferret` binaries with the web UI embedded for linux/amd64, linux/arm64,
   darwin/amd64 and darwin/arm64 (the server runs on Linux; the CLI – `ferret login`, `ssh`, `config`,
   `audit verify` – also on macOS) as `ferret-<version>-<os>-<arch>.tar.gz`, plus an SPDX SBOM.
3. **image** – `ghcr.io/devpatf/ferret:<version>`, `:<major.minor>` and `:latest` for linux/amd64 + arm64,
   signed keyless with cosign (Sigstore, GitHub OIDC identity of the release workflow).
4. **github-release** – release with generated notes (commits since the previous tag), all archives, the
   SBOM, `SHA256SUMS` and its Sigstore bundle `SHA256SUMS.sigstore.json`.

A failed run can be re-run from the Actions tab; an existing release only gets its assets replaced.

## Verifying a release

```bash
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-identity-regexp '^https://github.com/devpatf/ferret/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing

cosign verify ghcr.io/devpatf/ferret:<version> \
  --certificate-identity-regexp '^https://github.com/devpatf/ferret/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## Versioning

Semantic versioning. The audit format (`docs/audit-format.md`) is versioned independently; a release that
changes it must say so in the notes, and `ferret audit verify` keeps verifying all older formats.
