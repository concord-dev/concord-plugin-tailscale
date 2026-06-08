# concord-plugin-tailscale

Concord collector for Tailscale tailnets. v0.1.0 calls the **real
Tailscale Admin API** (`api.tailscale.com/api/v2`); fixture mode is
the offline / CI fallback.

## Evidence types

| Type | What it actually does in live mode |
|---|---|
| `tailscale_devices` | `GET /api/v2/tailnet/{tailnet}/devices`. Per device, flags unauthorized devices, external (shared) devices, devices with `keyExpiryDisabled=true`, expired key, and keys expiring within `params.expiry_warning_days` (default 14). |
| `tailscale_acl` | `GET /api/v2/tailnet/{tailnet}/acl`. Flags empty ACL doc and any `accept` rule whose `src=["*"]` and `dst=["*"]`. |
| `tailscale_auth_keys` | `GET /api/v2/tailnet/{tailnet}/keys`. Flags non-revoked keys older than `params.max_key_age_days` (default 90) and keys with no expiry set. |

Each handler emits the canonical resource envelope:

```json
{
  "fetched_at": "2026-06-08T20:00:00Z",
  "tailnet": "example.com",
  "resources": [
    { "name": "laptop-1",   "compliant": true,  "detail": {...} },
    { "name": "old-server", "compliant": false, "reason": "device key expires in 72h0m0s" }
  ]
}
```

## Auth

| Env var | Required | Notes |
|---|---|---|
| `TAILSCALE_API_KEY` | live mode | API access token (`tskey-api-...`) or OAuth client secret with `devices:read`, `acl:read`, `keys:read` |
| `TAILSCALE_TAILNET` | live mode | Tailnet name (e.g. `example.com`) or `-` for the default of the authenticating user |
| `TAILSCALE_API_BASE` | optional | Override base URL (Headscale, on-prem) |
| `CONCORD_TAILSCALE_FIXTURE_DIR` | offline / CI | When set, reads `<type>.json` from this directory |

`Probe()` calls the devices endpoint with the configured tailnet so a
misconfigured token or wrong tailnet fails at plugin start.

## Wire to a control

```yaml
spec:
  evidence:
    - id: ts_devices
      source: tailscale
      type: tailscale_devices
      params:
        tailnet: example.com
        expiry_warning_days: 14
```

## Status

- v0.1.0 — **real Tailscale Admin API**, devices + ACL + auth keys ← current
