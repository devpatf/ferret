#!/bin/sh
# Create deploy/.env with a fresh master key (never overwrites an existing .env).
#   ./setup.sh https://ferret.example.com [ferret.example.com:2222]
#   docker compose up -d
set -eu
cd "$(dirname "$0")"

[ $# -ge 1 ] || { echo "usage: $0 <public https url> [ssh host:port]" >&2; exit 2; }
url=$1
sshhost=${2:-$(printf '%s' "$url" | sed -E 's#^[a-z]+://##; s#[:/].*$##'):2222}

[ -e .env ] && { echo ".env already exists — not touching it" >&2; exit 1; }
[ -f .env.example ] || { echo ".env.example missing (copy it next to docker-compose.yml)" >&2; exit 1; }
command -v openssl >/dev/null || { echo "openssl is required" >&2; exit 1; }

umask 077
sed -e "s|^FERRET_PUBLIC_URL=.*|FERRET_PUBLIC_URL=$url|" \
    -e "s|^FERRET_SSH_PUBLIC_HOST=.*|FERRET_SSH_PUBLIC_HOST=$sshhost|" \
    -e "s|^FERRET_MASTER_KEY=.*|FERRET_MASTER_KEY=$(openssl rand -hex 32)|" \
    .env.example > .env

echo "wrote $(pwd)/.env (FERRET_PUBLIC_URL=$url, ssh $sshhost)"
echo "back up FERRET_MASTER_KEY from it — it encrypts the keys and secrets in the database"
echo "next: docker compose up -d, then open the setup URL from 'docker compose logs ferret'"
echo "      and store the audit seal verification key printed on the first start offline"
