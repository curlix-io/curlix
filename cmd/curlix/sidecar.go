package main

// sidecarHelpText is the default-role help: one binary next to the
// resource, listeners in one curlix.yaml, no Gateway/Agent/control
// plane. Agent+Gateway remains the fallback (see agentHelpText and
// docs/sidecar.md).
const sidecarHelpText = `curlix sidecar — Curlix Sidecar (default): run one binary next to
the resource. Clients connect to the Sidecar listener; the Sidecar
connects to the upstream. Safety Rules, configured masking, statement
holds with a local approver, and local risk-score analyzer thresholds
(where a listener supports them) run inline in this process. Audit
records go to stdout. No Curlix Gateway, no Agent call-home, no
control plane, and no CURLIX_AGENT_KEY are required.

Usage:
  curlix sidecar --config curlix.yaml [--validate | --print-effective-config]

Configuration: --config <yaml> (or CURLIX_AGENT_CONFIG), CURLIX_AGENT_*
env vars, or CLI flags (--listen, --upstream, --db-type, --mask-mode,
--log-level). Precedence: CLI > env > YAML > defaults. One config:

  log_level: info
  mask: {mode: strict, entities: [EMAIL_ADDRESS, US_SSN, CREDIT_CARD]}
  policy: {hold_at: 50, block_at: 90, approver_token: {env: CURLIX_APPROVER_TOKEN}, approver_listen: 127.0.0.1:18091}
  listeners:
    - {name: localdb, protocol: postgres, listen: 127.0.0.1:15432, upstream: db.internal:5432}

  listeners: one entry per resource, all bound by this one Sidecar,
  sharing masking, Safety Rules, and the approver. protocol is
  postgres | mysql | mongodb | mssql | http | mcp | ssh |
  kubernetes. http/mcp entries add caller_token ({env:}/{file:});
  mcp adds allow_tools/hold_tools/block_tools (unlisted tools are
  blocked); ssh adds upstream_user, upstream_password or
  upstream_key_file, upstream_host_key, and caller_password or
  authorized_keys; kubernetes adds credential_exchange_url and
  client_tls_cert_file/client_tls_key_file (or
  client_tls_self_signed: true). Full per-listener options stay in
  agent.httpListeners / agent.mcpListeners / agent.sshListeners;
  see docs/sidecar.md.

Config file may be JSON (curlix.json, same schema); x- extension
keys are allowed and ignored, every other unknown field is
rejected. The file is hot-reloaded on change (validate-then-swap,
last-good kept on error): log_level and telemetry.sample_ratio
apply live, everything else needs a restart and is reported as an
audit event. Optional trust: {ca_file, ca_dir} adds upstream TLS
roots; optional telemetry: {endpoint, headers secret refs,
sample_ratio} enables an OTLP exporter (off by default, labels
only, never statement text). See docs/configuration.md.

Optional fleet: a control_plane: block (url, enrollment_token as an
{env:}/{file:} reference, optional name/heartbeat_seconds/config_pull)
enrolls outbound, heartbeats, and pulls tighten-only central config;
absent, the Sidecar is fully standalone. See docs/fleet.md.

One place: OSS is YAML only. Paid central policy (mask entities,
hold/block thresholds, deny words) is tighten-only over YAML;
customer endpoints/secrets (Presidio/LLM URLs, key refs) are YAML
only, never central. --print-effective-config shows local YAML vs
central vs merged per field with source, secrets as refs only
(add --central-config <file.json> to preview a pulled config);
--validate warns when YAML masking/policy sits under control_plane.

Fail closed: Gateway identity or addresses, tunnel mode,
query dispatch, RDP listeners, session recording/replay, access
grants, and SAML/SCIM identity config are rejected in Sidecar mode —
remove them, or run the fallback: curlix agent (customer network,
dials out) + curlix gateway (central) for human identity/access
requests, session replay/runbooks, RDP, generic TCP/web terminal,
managed credentials, and central policy/approvals/audit. Curlix Cloud
(Paid) is the optional managed control plane/console for that path and
for fleet management; Sidecar does not require it.

Masking and Safety Rules apply on configured, supported governed
paths only. Keep direct network access to the resource closed so the
Sidecar listener is the only path.
`
