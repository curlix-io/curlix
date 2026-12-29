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
  curlix sidecar --config curlix.yaml [--validate]

Configuration: --config <yaml> (or CURLIX_AGENT_CONFIG), CURLIX_AGENT_*
env vars, or CLI flags (--listen, --upstream, --db-type, --mask-mode,
--log-level). Precedence: CLI > env > YAML > defaults. One config:

  log_level: info
  mask: {mode: strict, entities: [EMAIL_ADDRESS, US_SSN, CREDIT_CARD]}
  policy: {hold_at: 50, block_at: 90, approver_token: {env: CURLIX_APPROVER_TOKEN}, approver_listen: 127.0.0.1:18091}
  listeners:
    - {name: localdb, protocol: postgres, listen: 127.0.0.1:15432, upstream: db.internal:5432}

  listeners: protocol is postgres | mysql | mongodb | mssql. Add one
  entry per database — one Sidecar binds them all, sharing masking,
  Safety Rules, and the local approver. HTTP APIs, MCP, SSH, and
  Kubernetes use agent.httpListeners / agent.mcpListeners /
  agent.sshListeners / agent.k8s.apiListenAddr in the same file; see
  docs/sidecar.md, docs/http-listener.md, docs/mcp-listener.md,
  docs/ssh-rdp-wasm.md.

Optional fleet: a control_plane: block (url, enrollment_token as an
{env:}/{file:} reference, optional name/heartbeat_seconds/config_pull)
enrolls outbound, heartbeats, and pulls tighten-only central config;
absent, the Sidecar is fully standalone. See docs/fleet.md.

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
