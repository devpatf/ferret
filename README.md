# Ferret

**Ferret** is an SSH bastion host in a single Go binary — inspired by [Warpgate](https://github.com/warp-tech/warpgate),
with a focus on **SSO** and a **tamper-evident audit log**.

> Status: design phase. Nothing to run yet.

- Works with any stock OpenSSH client — `ssh`, `scp`, `sftp`, `rsync`, `ansible` — directly or via `ProxyJump`.
- SSO via OIDC, also for SSH: confirm a login in the browser, or get a short-lived certificate with `ferret login`.
- No static keys on targets: Ferret logs in with per-connection certificates from its own CA.
- Policies with default-deny, time windows, source networks, approvals (just-in-time access) and a simulator.
- Session recording (asciicast v2) with playback, live view and search.
- Audit log as a hash chain with forward-secure sealing, signed checkpoints, RFC 3161 timestamps and immediate
  shipping to WORM storage (S3 Object Lock), syslog or webhooks — verifiable offline with `ferret audit verify`.

See the [v1 design spec](docs/superpowers/specs/2026-11-28-ferret-v1-design.md) (German).

## License

[Apache-2.0](LICENSE)
