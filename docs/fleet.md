# Fleet: central config, heartbeat, enrollment (optional)

The Sidecar and Agent are standalone by default. Adding a `control_plane:` block
opts one Sidecar or Agent into a fleet: it enrolls with a control plane,
heartbeats, and pulls central config — outbound only, no inbound
ports, no Gateway. Remove the block and the process is standalone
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
   token, name, role (`sidecar` or `agent`), binary version, and listener name/protocol
   pairs (never upstream addresses or payloads). The response issues
   a `sidecar_id` and a fleet token, kept **in memory only** — never
   written to disk, logs, or audit records. Restarting re-enrolls.
2. **Heartbeat** — `POST {url}/api/fleet/heartbeat` with
   `Authorization: Bearer <fleet_token>`, the applied
   `config_version`, and listener name/protocol pairs. The control
   plane may return a new heartbeat interval and/or a new config.
3. **Config pull** — a returned config (the full effective masking
   object: `mask_entities`, `mask_mode`, `hold_at`, `block_at`,
   `deny_words`, `resource_overrides`, `default_score_threshold`,
   `language`, `ignored_entities`, `allow_list`, `ner_enabled`,
   `column_rules`, `column_rule_scopes`, `field_rules`,
   `detection_rules`, `recognizers`, `entity_bundles`,
   `attribute_ids`, `secret_refs`, `name`, `description`, and an
   integer or string `version`) is validated fail-closed — unknown
   strategy/match-by/mask-mode, bad thresholds, or an uncompilable
   recognizer regex reject the whole config — then merged
   **tighten-only** against the local floor and applied live:
   - mask entities (including detection-rule entity types, bundles,
     recognizer entities, NER types when `ner_enabled`, and matching
     `resource_overrides`): union with local (masking only grows),
   - per-entity strategy: strongest of local and central
     (`redact` > `hash` > `mask` > `partial`), applied in-process;
     a hash salt never leaves this process,
   - `column_name` rules, `column_rules` pii/sql_pii names, and
     `field_rules` pii fields: mandatory whole-value masking for
     matching column names,
   - recognizer patterns/deny lists: custom spans detected
     in-process on local and remote paths alike,
   - `mask_mode: strict` central: masker failures fail closed even
     when local mode is `best-effort`, and masking turns on when
     local mode is `off`; central `best-effort` never loosens local
     strict,
   - `default_score_threshold`: the lower of local and central;
     `language`: central when local is unset/default,
   - `ignored_entities` / `allow_list`: suppress only central-added
     entities/values, never the local floor,
   - `attribute_ids` non-empty: applies to all resources (the
     attribute catalog is central; applying everywhere only adds
     masking),
   - `secret_refs`: purpose -> store path only (`ssm:/path`,
     `secrets-manager:name#key`, `vault:path#key`, `env:NAME`,
     `file:/path`), resolved customer-side with this process's own
     identity; an unresolvable reference rejects the whole config,
   - `hold_at` / `block_at`: the lower of local and central,
   - deny words: union; a statement containing one is blocked.

   Central config can never loosen local policy. A pulled config
   that fails validation is ignored (payload-free warning logged)
   and the last good config keeps applying. With
   `config_pull: false`, the Sidecar enrolls and heartbeats but
   ignores pulled config.

Central config carries policy only. A pulled config carrying a
customer endpoint or secret-value field at any depth (Presidio/LLM
URLs, API keys, tokens) is rejected whole and the last good config
keeps applying: endpoints and secret values are YAML only, never
central. Column names being masked (for example a `payment_token`
field rule) are policy subjects, not values, and are allowed. Preview the
merge with `curlix sidecar --config curlix.yaml
--print-effective-config` (local YAML vs central vs merged, secrets
as references only).

Applied live: the full masking overlay above (local and remote
maskers), statement gate hold/block thresholds, and deny words on
statement text. A central `hold_at` with no local approver
configured fails closed (held statements are blocked, never
released). Central policy tightens over local masking mode `off`:
central-added masking turns on, while standalone (no central
config applied) `off` remains an explicit opt-out.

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
