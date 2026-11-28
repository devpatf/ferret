# Deploying Ferret

## Docker Compose (recommended)

Everything a host needs is `docker-compose.yml`, `.env.example` and `setup.sh` from this directory:

```bash
mkdir -p /opt/ferret && cd /opt/ferret
curl -fsSLO https://raw.githubusercontent.com/devpatf/ferret/main/deploy/docker-compose.yml
curl -fsSLO https://raw.githubusercontent.com/devpatf/ferret/main/deploy/.env.example
curl -fsSLO https://raw.githubusercontent.com/devpatf/ferret/main/deploy/setup.sh && chmod +x setup.sh
./setup.sh https://ferret.example.com ferret.example.com:2222   # writes .env (0600) with a fresh master key
docker compose up -d
docker compose logs ferret
```

On the **first start** the log contains two things you need exactly once:

1. **The setup URL** (`…/setup?token=…`): open it right away to create the first administrator
   (password + TOTP or passkey). It is valid until the first user exists.
2. **The audit seal verification key** (`fsk1:…`): store it offline (password manager, paper). It is
   not stored anywhere; it lets you verify the forward-secure seals of the audit log later
   (`ferret audit verify … --seal-key fsk1:…`). Remove it from your log aggregation if you ship
   container logs elsewhere.

Back up `FERRET_MASTER_KEY` from `.env` – it encrypts the CA keys, target secrets and the audit
signing key in the database.

### Reverse proxy

Ferret's web UI listens on `127.0.0.1:${FERRET_HTTP_PORT}` (default 8080). Terminate TLS in a reverse
proxy (Caddy, Traefik, nginx, Pangolin …) and set:

- `FERRET_PUBLIC_URL` to the https URL users open (passkeys need a domain name),
- `FERRET_TRUSTED_PROXIES` to the proxy's address or Docker network (CIDR) – otherwise the audit log
  records the proxy's address instead of the client's,
- WebSockets must be passed through (web terminal, live view) and responses must not be buffered
  (`/api/v1/events` is Server-Sent Events).

If the proxy runs in Docker, you can drop the host port and attach the `ferret` service to the proxy's
network instead (compose override with `networks:`).

The SSH port (`FERRET_SSH_PORT`, default 2222) is published directly. Behind a TCP load balancer enable
`FERRET_PROXY_PROTOCOL=true` so the audit log sees real client addresses.

### SSO

One OIDC provider can be configured in `.env` (`FERRET_OIDC_*`); register the redirect URI
`<FERRET_PUBLIC_URL>/auth/oidc/<FERRET_OIDC_ID>/callback` with your IdP. For several providers or other
advanced settings mount a `ferret.yaml` (see `ferret.example.yaml`) and set
`FERRET_CONFIG=/etc/ferret/ferret.yaml`; environment variables override the file.

### Targets

Targets trust Ferret's target CA. Fetch the public key and add it to each target's `sshd_config`:

```bash
curl -fsS https://ferret.example.com/api/v1/ca/target.pub | sudo tee /etc/ssh/ferret_target_ca.pub
echo 'TrustedUserCAKeys /etc/ssh/ferret_target_ca.pub' | sudo tee /etc/ssh/sshd_config.d/ferret.conf
sudo systemctl reload ssh
```

Then add the target in the web UI, run *Test connection* and pin its host key.

### Updates

```bash
docker compose pull && docker compose up -d        # FERRET_TAG=latest, or pin FERRET_TAG=0.1.0
```

Migrations run automatically on start. Downgrades are not supported.

### Backups

The volume `ferret-data` holds `ferret.db` (state), `audit.db` (audit chain), `seal.key` (current
forward-secure seal key), the SSH host key and `recordings/`. A consistent snapshot while Ferret runs:

```bash
docker compose exec -T ferret ferret admin backup -o - > ferret-$(date +%F).tar.gz
```

The audit chain in a backup can be checked offline with `ferret audit verify audit.db`. For tamper
evidence configure an S3 sink with Object Lock (`docs/worm-s3.md`) – backups are no substitute for the
WORM copy, and restoring an older `audit.db` is detected against it.

### Break-glass

Local admin commands need exclusive access to the data directory (the audit chain has one writer):

```bash
docker compose stop ferret
docker compose run --rm ferret admin user create rescue --admin --breakglass
docker compose up -d
```

## Other ways

- **Build from source:** `docker compose -f docker-compose.yml -f docker-compose.build.yml up -d --build`
- **systemd:** `ferret.service` + `ferret.example.yaml` with the binary from a release archive.
- **Release images** are signed with cosign, see `docs/releasing.md`.
