# Ferret

**Ferret** is an SSH bastion host in a single Go binary — inspired by [Warpgate](https://github.com/warp-tech/warpgate),
with a focus on **SSO** and a **tamper-evident audit log**.

- Works with any stock OpenSSH client — `ssh`, `scp`, `sftp`, `rsync`, `ansible` — directly
  (`ssh -l root@db01 ferret.example.com`) or via `ProxyJump` (`ssh root@db01.ferret`), where Ferret takes over
  the inner connection transparently so it is recorded and authorized per channel.
- SSO via OIDC, also for SSH: confirm a login in the browser, or get a short-lived certificate with
  `ferret login`. Local accounts with TOTP and passkeys, break-glass accounts, SSO-only mode.
- No static keys on targets: Ferret logs in with per-connection certificates (2 minutes) from its own CA.
- Policies with default-deny, deny rules, time windows, source networks, MFA requirements, just-in-time access
  with approvals, one-time tickets and a simulator that explains every decision.
- Session recording (asciicast v2) with playback, live view, termination and full-text search; SFTP operations
  are audited with paths and SHA-256.
- Audit log as a hash chain with forward-secure sealing, signed checkpoints, RFC 3161 timestamps and immediate
  shipping to WORM storage (S3 Object Lock), syslog or webhooks — verifiable offline with `ferret audit verify`,
  including truncation and rewrite detection against the WORM copy.
- Separation of duties: admins configure, auditors audit (mutually exclusive roles), four-eyes approval for
  integrity-relevant changes.

## Quick start (Docker Compose)

```bash
mkdir -p /opt/ferret && cd /opt/ferret
for f in docker-compose.yml .env.example setup.sh; do
  curl -fsSLO https://raw.githubusercontent.com/devpatf/ferret/main/deploy/$f
done
chmod +x setup.sh && ./setup.sh https://ferret.example.com ferret.example.com:2222
docker compose up -d && docker compose logs ferret   # setup URL + audit seal verification key
```

Put a TLS reverse proxy in front of the web port. Details, SSO, targets, backups and updates:
[deploy/README.md](deploy/README.md).

## Documentation

- [Design spec](docs/superpowers/specs/2026-11-28-ferret-v1-design.md) (German)
- [Audit format](docs/audit-format.md) — normative, for third-party verifiers
- [WORM storage with S3 Object Lock](docs/worm-s3.md)
- [API](docs/openapi.yaml) · [Contracts between components](docs/contracts.md)
- [Releasing and verifying releases](docs/releasing.md)

## Development

```bash
cd web && npm ci && npm run dev        # Vite dev server, API proxied to :8080; or npm run dev:mock
scripts/go test ./...                  # Go tests (the wrapper serialises Go builds on shared machines)
scripts/build.sh                       # web + static binary into dist/
test/e2e/lab/up.sh && test/e2e/lab/verify.sh   # end-to-end lab on two Docker hosts (see the script)
```

## License

[Apache-2.0](LICENSE)
