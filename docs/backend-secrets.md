# HUNTER Backend Secrets

Phase 16 hardens secret handling without removing legacy database columns or
changing existing environment variables.

## Vault-First Policy

New secret writes should go to Vault. PostgreSQL stores only operational
metadata:

- `vault_path`
- connector IDs and environment IDs
- public base URLs and endpoint paths
- scheduling, status, and health metadata
- public VPN metadata such as peer public keys and allowed IP ranges

Vault stores:

- API keys
- bearer/access/refresh tokens
- basic-auth passwords
- OAuth client secrets
- Secureworks client secrets
- OpenVAS passwords
- enrichment provider keys
- VPN private keys and preshared keys
- certificates and private key material

If Vault is unavailable, routes that need to write or read a secret must return
a clean error and must not store the raw secret in PostgreSQL as a fallback.

## Connector Secrets

Generic connector auth profiles accept optional `secret_values`. These values
are written to Vault only and excluded from `ConnectorAuthProfileRead`.

`headers_config` should contain metadata or Vault references such as:

```json
{
  "Authorization": "secret:bearer_token"
}
```

Raw secret-looking header values are rejected on auth profile create/update, and
read responses mask any raw secret-like values that already exist.

## Secureworks And OpenVAS

New Secureworks credentials are written to the client's Vault path. The legacy
`secureworks_configs.secureworks_client_secret` column remains only as a
deprecated read fallback for existing installations.

OpenVAS connector credentials are loaded from Vault through connector/client
Vault paths. PostgreSQL stores scanner URL and metadata, not passwords.

Manual migration for old Secureworks rows:

1. Export each client's `secureworks_client_id` and
   `secureworks_client_secret` from `secureworks_configs`.
2. Write them to that client's Vault path using keys
   `secureworks_client_id` and `secureworks_client_secret`.
3. Test the connector using `/admin/connectors/{connector_id}/test` or the
   legacy Secureworks test route.
4. After verification and backup, clear the old DB secret column through a
   reviewed maintenance migration or manual SQL change.

Do not clear old DB secrets automatically from application startup.

## VPN Secrets

Environment-aware VPN provisioning writes WireGuard private keys and preshared
keys to Vault. `vpn_connections` and `vpn_peers` store public metadata and
`vault_path` only.

The legacy WireGuard config download route still reconstructs a client config
from Vault for admin users. This is preserved for compatibility and should be
treated as intentional one-time secret disclosure.

## Enrichment Provider Keys

Enrichment provider create/update routes accept `api_key` only when a
`vault_path` is supplied. The key is written to Vault and never returned by the
API or stored in PostgreSQL.

Legacy environment variables such as `VIRUSTOTAL_API_KEY`,
`ABUSEIPDB_API_KEY`, `SHODAN_API_KEY`, and `OTX_API_KEY` remain compatibility
fallbacks for reads only.

## Sanitization

Backend sanitization lives in `backend/services/secrets.py`.

It redacts secret-looking keys such as:

- `authorization`
- `api_key`
- `x-api-key`
- `password`
- `token`
- `client_secret`
- `private_key`
- `preshared_key`
- `credential`
- `certificate`
- `vault_path`

It is used for:

- MITRE/correlation evidence
- alert evidence summaries
- enrichment `result` and `raw_response`
- report structured sections
- connector header metadata
- generic connector error messages

Admin APIs may expose `vault_path` where operationally required, but client
schemas and client routes must not expose Vault paths or raw secret values.

## Known Limitations

- Legacy environment variables still hold several platform secrets for
  compatibility. They should eventually move to Vault through a documented
  deployment migration.
- The legacy Secureworks DB secret column remains until old deployments have
  migrated and verified Vault reads.
- Some external provider raw responses may contain unusual secret key names.
  The sanitizer is conservative and key-based; provider-specific adapters
  should continue to avoid storing request headers or credentials in
  `raw_response`.
