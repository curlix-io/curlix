# Changelog

Curlix is released via [goreleaser](./.goreleaser.yaml) on every tag push, and GitHub
auto-generates per-release notes from commit history. See
[Releases](https://github.com/curlix-io/curlix/releases) for the authoritative, per-version
changelog rather than a hand-maintained duplicate here.

For unreleased work, see commits on `main` since the latest tag.

## Unreleased

- Fleet: Agent role also enrolls/pulls central config when
  `control_plane:` is set (role reported at enroll/heartbeat), and
  the full central masking object is enforced tighten-only
  (detection/column/field rules, recognizers, bundles, strategies,
  strict mode, resource overrides, secret_refs resolved
  customer-side). See `docs/fleet.md`.

- Masking entities 19 -> 48 known types: 31 new opt-in local
  recognizers with checksum/context validators (national IDs,
  VIN, SWIFT/BIC, GPS, BTC/ETH, AWS/API keys, JWT, private keys,
  passport/driver-license/date-of-birth context cues); default
  set unchanged. `ner.models_dir` loads a deterministic
  `gazetteer.json` in the stock build (fail closed when missing
  or corrupt). See `docs/entity-detection.md`.

- Adoption pack: one-command seeded Docker demo with sample app,
  copy-paste database templates, Claude/Cursor/MCP examples, Helm
  production/demo values with existing-Secret and NetworkPolicy
  support, Terraform modules/examples for Curlix Agent and self-hosted
  Curlix Gateway, migration and troubleshooting guides, release and
  community docs. See `docs/adoption.md`.

- Clean-break naming: Agent/Gateway only, Query dispatch naming
  throughout code, config, deploy, and docs. Flat env-map YAML and
  the CloudFormation `AgentId`/`EdgeImage` alias parameters
  are removed (use nested `curlix.yaml`, `CurlixAgentId`, `AgentImage`).
  Coordinated control-plane renames: Redis namespace
  `curlix:query_gateway`, envelope purposes `query-work`/`query-events`,
  SPIFFE trust domain `curlix.query-agent`, and native-access routes
  under `/api/v1/query/`. The versioned gRPC wire packages are
  unchanged: renaming them is a wire-breaking change for a future `v2`.

- Bundled entity detection, recording UI, and persistent stores:
  in-process PERSON/LOCATION/ORGANIZATION masking in free text
  (embedded rules/gazetteer engine, labels only, optional model
  backend interface; see `docs/entity-detection.md`), a local
  recording web UI (session list, redacted replay, hash-chain
  verify) on the approver listener, and restart-surviving
  approval/grant/recording stores with bare-format migration
  (see `docs/recording-and-grants.md`).

- SAML login + SCIM provisioning in the Agent (`agent.auth` in
  `curlix.yaml`): SP metadata, login redirect and signed-assertion
  ACS with group RBAC, plus SCIM user/group provisioning behind an
  `{env:}`/`{file:}` bearer token. See `docs/identity.md`.

- Session recording + replay and time-bound access grants in the
  Agent (`agent.recording` / `agent.accessGrants` in `curlix.yaml`):
  redacted, hash-chained recording of governed HTTP-listener and
  statement-gate decisions with retention and CLI/API replay, plus
  request/approve/reject/revoke grants with expiry and fail-closed
  `requireGrant` enforcement. See `docs/recording-and-grants.md`.

- One binary `curlix` (`cmd/curlix`) with roles `agent` (Agent) and
  `gateway` (Gateway); `CURLIX_AGENT_*`/`CURLIX_GATEWAY_*` env,
  `curlix.yaml` config, and `curlix://…?agent_id=` identity keys.
- Nested YAML config (`--config` / `CURLIX_AGENT_CONFIG`) with strict fields and
  secret references, `config validate|print --redacted`, and `doctor`
  preflight. Precedence: CLI > env > YAML > defaults.
- Image `ghcr.io/curlix-io/curlix`. See `docs/configuration.md`.
