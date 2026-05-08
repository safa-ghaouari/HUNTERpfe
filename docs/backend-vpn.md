# Backend VPN Integration

HUNTER models VPN access with environment-aware records:

- `vpn_connections`: public VPN metadata for a client environment.
- `vpn_peers`: public peer metadata such as public key and assigned peer IP.
- `vpn_health_checks`: recorded reachability checks and failures.
- `client_connectors.vpn_connection_id`: optional pointer used by `API_VIA_VPN`
  and `VPN` connectors.

Plain `API` connectors use their configured `base_url` directly. `API_VIA_VPN`
connectors should use an internal/private `base_url` and reference a
`vpn_connection_id` that belongs to the same client environment.

WireGuard is the first implemented VPN type. The existing legacy routes are
preserved:

- `POST /admin/vpn/{client_id}/provision`
- `DELETE /admin/vpn/{client_id}/peer`
- `GET /admin/vpn/{client_id}/config`
- `GET /admin/vpn/{client_id}/status`

The environment-aware VPN routes are:

- `GET /admin/clients/{client_id}/vpn-connections`
- `POST /admin/clients/{client_id}/vpn-connections`
- `GET /admin/vpn-connections/{vpn_connection_id}`
- `PATCH /admin/vpn-connections/{vpn_connection_id}`
- `POST /admin/vpn-connections/{vpn_connection_id}/revoke`
- `POST /admin/vpn-connections/{vpn_connection_id}/health-check`
- `GET /admin/vpn-connections/{vpn_connection_id}/health`

All VPN routes are admin-only. Client users cannot list VPN metadata, download
VPN configs, revoke peers, or read Vault paths through client APIs.

Private keys, preshared keys, certificates, and sensitive client configuration
must be stored in Vault. PostgreSQL stores only metadata and `vault_path`.
Environment-aware VPN APIs do not return private keys or preshared keys.
Vault read/write failures return explicit API errors and do not fall back to
PostgreSQL secret storage.
VPN connection create/update, WireGuard peer generation, revoke, and health
check actions create sanitized audit records.

Health checks do not fake success. If no endpoint or peer IP is available, the
check is stored as `unavailable`. If a target is configured, HUNTER performs a
lightweight reachability probe and records `connected` or `vpn_down`.

Manual review:

- Decide how the frontend should handle one-time WireGuard client config
  delivery for environment-aware VPN connections. The legacy client-level
  endpoint still supports config download.
- Existing client-level WireGuard fields remain for compatibility and should
  not be removed until old routes and deployments have migrated.
