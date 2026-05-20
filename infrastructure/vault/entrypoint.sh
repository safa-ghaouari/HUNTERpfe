#!/bin/sh
# Vault entrypoint: file storage, auto-init on first run, auto-unseal on restart.
# Secrets are populated from env vars on every start (idempotent KV puts).

INIT_FILE="/vault/data/.vault-init.json"
if [ -n "${VAULT_SERVICE_TOKEN_FILE:-}" ] && [ -f "$VAULT_SERVICE_TOKEN_FILE" ]; then
    CUSTOM_TOKEN="$(cat "$VAULT_SERVICE_TOKEN_FILE")"
else
    CUSTOM_TOKEN="${VAULT_SERVICE_TOKEN_ID:-${VAULT_DEV_ROOT_TOKEN_ID:-hunter-vault-root-token-2026}}"
fi

# Clear any env-injected VAULT_TOKEN so it doesn't interfere with vault CLI calls
unset VAULT_TOKEN
export VAULT_ADDR="http://127.0.0.1:8200"

# ── 1. Start Vault server in background ────────────────────────────────────
vault server -config=/vault/config/vault.hcl &
VAULT_PID=$!

# ── 2. Wait for Vault API to respond (any HTTP response = ready) ───────────
echo "[vault] Waiting for API..."
until curl -so /dev/null http://127.0.0.1:8200/v1/sys/init; do
    sleep 1
done
echo "[vault] API is up."

# ── 3. Initialize on first run ─────────────────────────────────────────────
INITIALIZED=$(curl -s http://127.0.0.1:8200/v1/sys/init | jq -r '.initialized')
if [ "$INITIALIZED" != "true" ]; then
    echo "[vault] First run — initializing..."
    vault operator init -key-shares=3 -key-threshold=2 -format=json > "$INIT_FILE"
    chmod 600 "$INIT_FILE"
    echo "[vault] Initialized. Keys saved."
fi

# ── 4. Unseal if sealed ────────────────────────────────────────────────────
SEALED=$(curl -s http://127.0.0.1:8200/v1/sys/seal-status | jq -r '.sealed')
if [ "$SEALED" = "true" ]; then
    UNSEAL_THRESHOLD=$(jq -r '.unseal_threshold // 1' "$INIT_FILE")
    UNSEAL_KEY_COUNT=$(jq -r '.unseal_keys_b64 | length' "$INIT_FILE")
    if [ "$UNSEAL_KEY_COUNT" -lt "$UNSEAL_THRESHOLD" ]; then
        echo "[vault] ERROR: init file has $UNSEAL_KEY_COUNT unseal keys but threshold is $UNSEAL_THRESHOLD." >&2
        kill "$VAULT_PID"
        exit 1
    fi

    echo "[vault] Unsealing (requires $UNSEAL_THRESHOLD of $UNSEAL_KEY_COUNT keys)..."
    i=0
    while [ "$i" -lt "$UNSEAL_THRESHOLD" ]; do
        UNSEAL_KEY=$(jq -r ".unseal_keys_b64[$i] // empty" "$INIT_FILE")
        if [ -z "$UNSEAL_KEY" ]; then
            echo "[vault] ERROR: unseal key $i is missing." >&2
            kill "$VAULT_PID"
            exit 1
        fi
        vault operator unseal "$UNSEAL_KEY" > /dev/null
        i=$((i + 1))
    done
    echo "[vault] Unsealed."
fi

# ── 5. Login with the generated root token ────────────────────────────────
export VAULT_TOKEN=$(jq -r '.root_token' "$INIT_FILE")

# ── 6. Enable KV v2 mounts (idempotent) ───────────────────────────────────
_ensure_kv_mount() {
    mount_path="$1"
    if vault secrets list -format=json | jq -e --arg path "$mount_path/" '.[$path]' >/dev/null; then
        echo "[vault] KV v2 ($mount_path) already enabled."
        return
    fi
    vault secrets enable -path="$mount_path" kv-v2 >/dev/null
    echo "[vault] KV v2 ($mount_path) enabled."
}

_ensure_kv_mount "secret"
_ensure_kv_mount "hunter"

# ── 7. Ensure our fixed service token exists ──────────────────────────────
if vault token lookup "$CUSTOM_TOKEN" > /dev/null 2>&1; then
    echo "[vault] Service token OK."
else
    vault token create \
        -id="$CUSTOM_TOKEN" \
        -policy=root \
        -orphan=true \
        -no-default-policy \
        -ttl=8760h \
        > /dev/null
    echo "[vault] Service token created."
fi

# ── 8. Populate secrets from environment (idempotent) ─────────────────────
echo "[vault] Writing secrets..."
_put() {
    if vault kv put "secret/$1" "$2" > /dev/null 2>&1; then
        echo "[vault]   $1 OK"
    fi
}

[ -n "$OTX_API_KEY" ]        && _put "sources/4dc8cfff-9309-4fdf-833c-afafc8b9291f" "api_key=$OTX_API_KEY"
[ -n "$VIRUSTOTAL_API_KEY" ] && _put "enrichment/virustotal"  "api_key=$VIRUSTOTAL_API_KEY"
[ -n "$SHODAN_API_KEY" ]     && _put "enrichment/shodan"      "api_key=$SHODAN_API_KEY"
[ -n "$ABUSEIPDB_API_KEY" ]  && _put "enrichment/abuseipdb"   "api_key=$ABUSEIPDB_API_KEY"

echo "[vault] Ready."

# ── 9. Keep vault running ──────────────────────────────────────────────────
wait $VAULT_PID
