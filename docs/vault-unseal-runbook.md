# Vault Unseal Runbook

## Overview

HUNTER uses HashiCorp Vault for secret storage. Vault uses **Shamir secret sharing** with **3 key shares** and a **threshold of 2**. This means any 2 of the 3 unseal key holders can unseal Vault independently, and no single person can unseal it alone.

The service token has a **1-year TTL** (8760 h). Set a calendar reminder to renew it before expiry.

---

## First-Time Initialization

This happens automatically on first start. The init file is written to:
```
/vault/data/.vault-init.json   (inside the container)
```

**Back up this file immediately:**
```bash
docker exec hunter-vault cat /vault/data/.vault-init.json
```

The JSON contains:
- `unseal_keys_b64` — 3 base64-encoded unseal keys (share each with a different trusted person)
- `root_token` — root token (store offline; rotate after initial setup)

**Distribute keys immediately after init:**
| Key index | Holder       |
|-----------|--------------|
| `[0]`     | SOC Team Lead |
| `[1]`     | Platform Ops Lead |
| `[2]`     | CISO / Backup |

Delete the init file from the host once keys are distributed (keys live in Vault storage, not in this file — it is only a bootstrap record).

---

## Normal Restart (Vault Sealed)

After a host reboot or `docker compose restart vault`, Vault starts **sealed**. The container's `entrypoint.sh` automatically unseals using key indices `[0]` and `[1]` from the init file stored at `/vault/data/.vault-init.json`.

If the auto-unseal fails (e.g., init file not present), unseal manually:

```bash
# From the host, with two different key holders each running one command:
docker exec -it hunter-vault vault operator unseal
# Paste key [0] → Enter
docker exec -it hunter-vault vault operator unseal
# Paste key [1] → Enter
```

Verify:
```bash
docker exec hunter-vault curl -sf http://127.0.0.1:8200/v1/sys/seal-status | python3 -m json.tool
# "sealed": false means success
```

---

## Service Token Renewal

The HUNTER backend uses the service token set in `.env` (`VAULT_TOKEN`). It expires after **8760 hours (1 year)** from first creation.

**Check expiry:**
```bash
docker exec hunter-vault sh -c 'VAULT_TOKEN=$(jq -r .root_token /vault/data/.vault-init.json) vault token lookup '"${VAULT_TOKEN}"
```

**Renew (before expiry):**
```bash
# On the host:
ROOT_TOKEN=$(docker exec hunter-vault jq -r .root_token /vault/data/.vault-init.json)
docker exec hunter-vault sh -c \
  "VAULT_TOKEN=${ROOT_TOKEN} vault token renew -increment=8760h ${VAULT_TOKEN}"
```

If the token has already expired, create a new one and update `.env`:
```bash
ROOT_TOKEN=$(docker exec hunter-vault jq -r .root_token /vault/data/.vault-init.json)
NEW_TOKEN=$(docker exec hunter-vault sh -c \
  "VAULT_TOKEN=${ROOT_TOKEN} vault token create -policy=root -orphan=true -no-default-policy -ttl=8760h -format=json | jq -r .auth.client_token")
# Update .env VAULT_TOKEN and VAULT_DEV_ROOT_TOKEN_ID, then restart the backend:
docker compose restart backend celery-worker celery-beat
```

---

## Rekeying (Changing Unseal Keys)

If a key holder leaves the organization, rekey to revoke their share:

```bash
# Start rekey (requires current threshold of 2 unseal keys)
docker exec hunter-vault vault operator rekey -init -key-shares=3 -key-threshold=2

# Each existing key holder provides their key:
docker exec -it hunter-vault vault operator rekey
# (paste old key — repeat until threshold reached)

# New key shares are printed — distribute to new holders immediately
```

---

## Emergency: Root Token Rotation

```bash
# Generate a new root token using 2 unseal keys
docker exec -it hunter-vault vault operator generate-root -init
# Follow the prompts with 2 unseal keys, then decode the encoded token
```

---

## Moving Enrichment API Keys to Vault Only

After Vault is initialized and stable, remove enrichment keys from `.env`:

1. Verify they are in Vault:
   ```bash
   ROOT_TOKEN=$(docker exec hunter-vault jq -r .root_token /vault/data/.vault-init.json)
   docker exec hunter-vault sh -c \
     "VAULT_TOKEN=${ROOT_TOKEN} vault kv get secret/enrichment/shodan"
   ```
2. If present, remove from `.env`:
   - Delete `OTX_API_KEY`, `VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY`, `SHODAN_API_KEY` lines
3. The entrypoint.sh step 8 will no longer write them on restart (variables are absent), but the secrets remain in Vault storage.

---

## Backup and Disaster Recovery

Vault data is stored in the `vault_data` Docker volume at `/vault/data`.

**Daily backup (run from the host):**
```bash
docker run --rm \
  -v hunter_vault_data:/vault/data:ro \
  -v $(pwd)/vault-backup:/backup \
  alpine sh -c "cp -a /vault/data /backup/vault-$(date +%Y%m%d)"
```

**Restore:**
1. Stop Vault: `docker compose stop vault`
2. Clear the volume: `docker volume rm hunter_platform_vault_data`
3. Restore the backup into a new volume
4. Start Vault: `docker compose start vault`
5. Unseal with 2 of 3 keys

---

## Checklist After Host Restart

- [ ] `docker compose up -d vault` — starts and auto-unseals
- [ ] Verify sealed=false: `docker exec hunter-vault curl -sf http://127.0.0.1:8200/v1/sys/seal-status`
- [ ] `docker compose up -d backend celery-worker celery-beat` — services that depend on Vault
- [ ] Check service token TTL (yearly task)
