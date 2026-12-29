# Curlix Sidecar (default) and Agent + Gateway (fallback)

Curlix is one binary with three roles. **Sidecar is the default.** Start
there; move to Agent + Gateway only when you need what the fallback adds.

## Sidecar — default

One binary next to the resource. Clients connect to the Sidecar listener;
the Sidecar connects to the upstream resource. Listeners, masking, and
Safety Rules/policy live in one `curlix.yaml`. No Curlix Gateway, no Agent
call-home, no control plane, and no `CURLIX_AGENT_KEY` are required.

```bash
curlix sidecar --config curlix.yaml --validate
curlix sidecar --config curlix.yaml
```

```yaml
log_level: info

mask:
  mode: strict
  entities: [EMAIL_ADDRESS, US_SSN, CREDIT_CARD]

policy:
  hold_at: 50
  block_at: 90
  approver_token: {env: CURLIX_APPROVER_TOKEN}
  approver_listen: 127.0.0.1:18091
  approval_ttl: 15m

listeners:
  - name: localdb
    protocol: postgres        # postgres | mysql | mongodb | mssql
    listen: 127.0.0.1:15432   # where clients connect
    upstream: db.internal:5432
  - name: events
    protocol: mongodb
    listen: 127.0.0.1:27018
    upstream: mongo.internal:27017
```

One Sidecar binds every `listeners:` entry in the one process — add
PostgreSQL, MySQL, MongoDB, and SQL Server side by side. Each listener
has its own listen port and upstream; masking, Safety Rules, and the
local approver are shared. A listener with a missing or duplicate
listen address fails startup closed instead of being silently skipped.

Supported Sidecar resources: PostgreSQL, MySQL, MongoDB, and SQL Server
(`listeners:` above, many native database listeners in one Sidecar process),
HTTP APIs (`agent.httpListeners`, [http-listener.md](http-listener.md)),
MCP (`agent.mcpListeners`, [mcp-listener.md](mcp-listener.md)), SSH
(`agent.sshListeners`, [ssh-rdp-wasm.md](ssh-rdp-wasm.md)), and Kubernetes
(`agent.k8s.apiListenAddr`) — all in the same `curlix.yaml`.

Safety Rules, configured masking, statement-gate hold/block with a local
approver or Slack Approve/Reject buttons (`policy.slack`, see
[connect-database.md](connect-database.md)), and local risk-score
analyzer thresholds (where a listener
supports `analyzer.holdAt`/`blockAt`) run inline in the Sidecar process,
directly on the governed path. Audit records go to stdout. An optional
Paid control plane/console (Curlix Cloud) can manage a fleet and central
policy; Sidecar does not require it. To opt one Sidecar into a fleet
(outbound enrollment, heartbeat, tighten-only central config), add a
`control_plane:` block — see [fleet.md](fleet.md).

Sidecar fails closed: Gateway identity or addresses (the optional
`control_plane:` fleet block in [fleet.md](fleet.md) is the one allowed
control-plane connection, outbound only), tunnel
mode, query dispatch, RDP listeners, session recording/replay, access
grants, and SAML/SCIM identity config are rejected at startup and by
`--validate`, with a message naming the fallback. Sidecar never silently
becomes Agent or Gateway. It also requires at least one listener.

Honest limits: Sidecar has no human identity/access-request flow, no
session replay or runbooks, no RDP, no generic TCP or web terminal, and
no managed-credential injection. Masking and Safety Rules apply on
configured, supported governed paths only; keep direct network access to
the resource closed so the Sidecar listener is the only path.

## Agent + Gateway — fallback

```bash
curlix agent --config curlix.yaml [--validate]    # customer network, dials out
curlix gateway --config curlix.yaml [--validate]  # central
```

The Agent runs in your network and dials out to the Gateway; no inbound
firewall rules. Use this path when you need human identity and access
requests, session replay/runbooks, RDP, generic TCP/web terminal, managed
credentials, or central policy, approvals, and audit across many
resources. Curlix Cloud (Paid) is the managed control plane/console for
this path, or self-host the Gateway with your own certificates, listeners,
and control-plane integration.

## Which one?

| | Sidecar (default) | Agent + Gateway (fallback) |
|---|---|---|
| Command | `curlix sidecar --config curlix.yaml` | `curlix agent` + `curlix gateway` |
| Placement | Next to the resource | Agent in your network, Gateway central |
| Client connects to | Sidecar listener | Admitted session via Gateway |
| Gateway / control plane | Not required | Required (Paid Curlix Cloud or self-hosted) |
| Safety Rules / masking | Inline in the Sidecar | Inline in the Agent, policy central |
| Approvals | Local approver or Slack buttons | Central approvals |
| Human identity / access requests | No | Yes |
| Session replay / runbooks | No | Yes |
| RDP / generic TCP / web terminal | No | Yes |
| Managed credentials | No | Yes |
| Audit | Stdout, local | Central audit record |

Start with [connect-database.md](connect-database.md) for a database,
[install.md](install.md) for install paths, and
[configuration.md](configuration.md) for the full config reference.
