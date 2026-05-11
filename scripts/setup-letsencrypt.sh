#!/usr/bin/env bash
# setup-letsencrypt.sh — provision a Let's Encrypt TLS certificate for HUNTER
#
# Prerequisites:
#   • The host must be publicly reachable on port 80 (HTTP-01 challenge)
#   • certbot must be installed: apt install certbot
#   • The domain must point to this server's public IP
#   • HUNTER nginx proxy must NOT be running on port 80 during initial issue
#     (certbot standalone mode takes over port 80 briefly)
#
# Usage:
#   sudo bash scripts/setup-letsencrypt.sh --domain hunter.example.com --email admin@example.com
#
# After running:
#   1. Replace the self-signed certs in ./nginx/tls/ with the Let's Encrypt certs
#   2. Restart the nginx proxy:  docker compose restart nginx
#   3. A renewal cron is installed automatically by certbot

set -euo pipefail

DOMAIN=""
EMAIL=""
CERT_DIR="./nginx/tls"
COMPOSE_FILE="./docker-compose.yml"

usage() {
  echo "Usage: $0 --domain <domain> --email <email>"
  exit 1
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --domain) DOMAIN="$2"; shift 2 ;;
    --email)  EMAIL="$2";  shift 2 ;;
    *) usage ;;
  esac
done

[[ -z "$DOMAIN" || -z "$EMAIL" ]] && usage

echo "[letsencrypt] Stopping nginx proxy to free port 80..."
docker compose -f "$COMPOSE_FILE" stop nginx 2>/dev/null || true

echo "[letsencrypt] Requesting certificate for $DOMAIN..."
certbot certonly \
  --standalone \
  --non-interactive \
  --agree-tos \
  --email "$EMAIL" \
  --domain "$DOMAIN"

CERT_PATH="/etc/letsencrypt/live/$DOMAIN"

echo "[letsencrypt] Copying certs to $CERT_DIR..."
mkdir -p "$CERT_DIR"
cp "$CERT_PATH/fullchain.pem" "$CERT_DIR/hunter.crt"
cp "$CERT_PATH/privkey.pem"   "$CERT_DIR/hunter.key"
chmod 600 "$CERT_DIR/hunter.key"

echo "[letsencrypt] Updating HUNTER_TLS_CERT_CN in .env..."
if grep -q "HUNTER_TLS_CERT_CN" .env; then
  sed -i "s/HUNTER_TLS_CERT_CN=.*/HUNTER_TLS_CERT_CN=$DOMAIN/" .env
else
  echo "HUNTER_TLS_CERT_CN=$DOMAIN" >> .env
fi

echo "[letsencrypt] Updating ALLOWED_ORIGINS in .env..."
sed -i "s|ALLOWED_ORIGINS=.*|ALLOWED_ORIGINS=https://$DOMAIN|" .env

echo "[letsencrypt] Restarting nginx proxy..."
docker compose -f "$COMPOSE_FILE" start nginx

echo "[letsencrypt] Installing renewal hook..."
HOOK_DIR="/etc/letsencrypt/renewal-hooks/deploy"
mkdir -p "$HOOK_DIR"
cat > "$HOOK_DIR/hunter-reload.sh" <<HOOK
#!/bin/sh
# Auto-deployed by hunter setup-letsencrypt.sh
HUNTER_DIR="$(pwd)"
cp /etc/letsencrypt/live/$DOMAIN/fullchain.pem  "\$HUNTER_DIR/$CERT_DIR/hunter.crt"
cp /etc/letsencrypt/live/$DOMAIN/privkey.pem    "\$HUNTER_DIR/$CERT_DIR/hunter.key"
chmod 600 "\$HUNTER_DIR/$CERT_DIR/hunter.key"
docker compose -f "\$HUNTER_DIR/$COMPOSE_FILE" exec -T nginx nginx -s reload
HOOK
chmod +x "$HOOK_DIR/hunter-reload.sh"

echo ""
echo "Done. Certificate for $DOMAIN is active."
echo "  Cert: $CERT_DIR/hunter.crt"
echo "  Key:  $CERT_DIR/hunter.key"
echo ""
echo "Certbot will auto-renew before expiry and reload nginx via:"
echo "  $HOOK_DIR/hunter-reload.sh"
echo ""
echo "To test renewal:"
echo "  certbot renew --dry-run"
