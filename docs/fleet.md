# Fleet: central config, heartbeat, enrollment (optional)

The Sidecar is standalone by default. Adding a `control_plane:` block
opts one Sidecar into a fleet: it enrolls with a control plane,
heartbeats, and pulls central config — outbound only, no inbound
ports, no Gateway. Remove the block and the Sidecar is standalone
again, unchanged.

```yaml
log_level: info
mask: {mode: strict, entities: [EMAIL_ADDRESS, US_SSN]}
policy: {hold_at: 50, block_at: 90, approver_token: {env: CURLIX_APPROVER_TOKEN}, approver_listen: 127.0.0.1:18091}
listeners:
  - {name: orders-db, protocol: postgres, listen: 127.0.0.1:15432, upstream: db.internal:5432}

control_plane:
  url: https://control.example.com   # https required (http only for 127.0.0.1/localhost)
  enrollment_token: {env: CURLIX_ENROLLMENT_TOKEN}  # {env:}/{file:} reference only; inline secrets are rejected
  name: orders-db                    # optional; default is the hostname
  heartbeat_seconds: 30              # optional, 5..3600
  config_pull: true                  # optional, default true
```

`curlix sidecar --config curlix.yaml --validate` checks the block
offline (no network): URL scheme, token reference, heartbeat range.

## How it works

1. **Enroll** — `POST {url}/api/fleet/enroll` with the enrollment
   token, Sidecar name, binary version, and listener name/protocol
   pairs (never upstream addresses or payloads). The response issues
   a `sidecar_id` and a fleet token, kept **in memory only** — never
   written to disk, logs, or audit records. Restarting re-enrolls.
2. **Heartbeat** — `POST {url}/api/fleet/heartbeat` with
   `Authorization: Bearer <fleet_token>`, the applied
   `config_version`, and listener name/protocol pairs. The control
   plane may return a new heartbeat interval and/or a new config.
3. **Config pull** — a returned config
   (`mask_entities`, `hold_at`, `block_at`, `deny_words`, `version`)
   is validated, then merged **tighten-only** against the local
   floor and applied live:
   - mask entities: union with local (masking only grows),
   - `hold_at` / `block_at`: the lower of local and central,
   - deny words: union; a statement containing one is blocked.

   Central config can never loosen local policy. A pulled config
   that fails validation is ignored (payload-free warning logged)
   and the last good config keeps applying. With
   `config_pull: false`, the Sidecar enrolls and heartbeats but
   ignores pulled config.

Central config carries policy only (`mask_entities`, `hold_at`,
`block_at`, `deny_words`, `version`). A pulled config carrying a
customer endpoint or secret field (Presidio/LLM URLs, API keys,
tokens) is rejected whole and the last good config keeps applying:
endpoints and secrets are YAML only, never central. Preview the
merge with `curlix sidecar --config curlix.yaml
--print-effective-config` (local YAML vs central vs merged, secrets
as references only).

Applied live: mask entities (local and remote maskers), statement
gate hold/block thresholds, and deny words on statement text. A
central `hold_at` with no local approver configured fails closed
(held statements are blocked, never released). Masking mode `off`
locally stays off; central entities do not turn masking on.

## Offline behavior

Fleet is optional and never gates traffic:

- Enrollment failure at startup: logged, listeners keep serving
  standalone, enrollment retries in the background with capped
  exponential backoff.
- Heartbeat/link loss: last good config keeps applying, retries
  back off (capped at 5 minutes). A 401/403 drops the fleet token
  and re-enrolls.
- The control plane being down never opens traffic, never loosens
  policy, and never stops a listener.

## Trust model, plainly

Pulled config is **not signed**. The channel is authenticated by TLS
to the configured URL plus the bearer fleet token; the tighten-only
merge bounds what even a compromised control plane can do to a
Sidecar (it can make policy stricter and deny more, never weaker).
Tokens are never logged. Enrollment/heartbeat payloads carry names,
protocols, version, and config version only — no statements, no
result data, no upstream addresses.
