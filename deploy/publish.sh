#!/usr/bin/env bash
# Build the static web demo and publish it to a VPS over rsync+ssh.
#
#   VPS=ubuntu@203.0.113.10 SSH_KEY=~/.ssh/id_ed25519 ./deploy/publish.sh
#
# Idempotent: rebuilds, syncs (deleting stale hashed assets), reloads nginx.
set -euo pipefail

: "${VPS:?set VPS=user@host}"
: "${SSH_KEY:?set SSH_KEY=/path/to/key}"
REMOTE_DIR="${REMOTE_DIR:-/var/www/forgetproxy}"
SSH=(ssh -i "$SSH_KEY" -o StrictHostKeyChecking=accept-new)
SCP_RSYNC=(rsync -az --delete -e "ssh -i $SSH_KEY -o StrictHostKeyChecking=accept-new")

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

echo "==> build"
npm run build:web

echo "==> upload -> $VPS:$REMOTE_DIR"
"${SSH[@]}" "$VPS" "sudo -n mkdir -p '$REMOTE_DIR'"
"${SCP_RSYNC[@]}" apps/web/dist/ "$VPS:/tmp/forgetproxy-dist/"
"${SSH[@]}" "$VPS" "sudo -n rsync -a --delete /tmp/forgetproxy-dist/ '$REMOTE_DIR/' && sudo -n chmod -R a+rX '$REMOTE_DIR'"

echo "==> reload nginx"
"${SSH[@]}" "$VPS" "sudo -n nginx -t && sudo -n systemctl reload nginx"

echo "==> live"
# VPS is user@host (ssh form) — strip the user for the HTTPS probe, or set HOST.
HOST_ONLY="${HOST:-${VPS#*@}}"
curl -sS -o /dev/null -w 'HTTP %{http_code}\n' "https://${HOST_ONLY}/"
