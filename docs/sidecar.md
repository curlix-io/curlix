# Curlix Sidecar OR Agent + Gateway

Curlix is one binary with three roles. **Choose one per resource /
use case — either/or, not a fallback.** Option 1 is the Sidecar;
Option 2 is Agent + Gateway. Diagram + how to choose:
[Sidecar or Agent?](https://curlix.io/documentation/introduction/architecture/#sidecar-or-agent).

## Option 1 — Sidecar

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

One Sidecar binds every `listeners:` entry in the one process — all
popular resources side by side in the same list: PostgreSQL, MySQL,
MongoDB, SQL Server, HTTP APIs, MCP tools, SSH, and Kubernetes. Each
listener has its own listen port and upstream; the shared `mask:` and
`policy:` sections supply masking entities, hold/block thresholds,
and the approver to every listener that supports them. A listener
with a missing or duplicate listen address, a field that does not
apply to its protocol, or missing caller credentials fails startup
closed instead of being silently skipped or left anonymous. If any
listener dies, the process stops rather than serving a partial
surface. Ready-to-copy all-in-one file:
[examples/all-listeners/curlix.yaml](../examples/all-listeners/curlix.yaml).

```yaml
listeners:
  - {name: orders, protocol: postgres, listen: 127.0.0.1:15432, upstream: db.internal:5432}
  - name: api
    protocol: http
    listen: 127.0.0.1:18080
    upstream: https://api.internal:8443/v1
    caller_token: {env: CURLIX_CALLER_TOKEN}   # no anonymous access
    read_only: true                            # optional; writes blocked
  - name: tools
    protocol: mcp
    listen: 127.0.0.1:18090
    upstream: https://tools.internal/mcp
    caller_token: {env: CURLIX_CALLER_TOKEN}
    allow_tools: [read_*]                      # unlisted tools blocked
    hold_tools: [delete_*]
  - name: bastion
    protocol: ssh
    listen: 127.0.0.1:12222
    upstream: host.internal:22
    upstream_user: svc
    upstream_password: {env: UPSTREAM_SSH_PASSWORD}
    upstream_host_key: "ssh-ed25519 AAAA..."   # pinned, required
    caller_password: {env: CALLER_SSH_PASSWORD}
    approver_listen: 127.0.0.1:18092           # own port for SSH holds
  - name: cluster
    protocol: kubernetes
    listen: 127.0.0.1:18443
    upstream: kubernetes.default.svc:443
    credential_exchange_url: https://control.internal/k8s/exchange
    client_tls_cert_file: /etc/curlix/k8s-cert.pem
    client_tls_key_file: /etc/curlix/k8s-key.pem
```

Every listener also accepts `max_conns` (default 200, `-1` unlimited),
`idle_timeout`, `network: tcp|unix` (unix socket path, `0600`),
`downstream_tls` (cert/key secret refs or files, TLS 1.2 floor; not
SSH), and — for http/mcp — `caller_token: {header, env/file}`,
`identity_header`, and `passthrough_users`. See the listener table in
[configuration.md](configuration.md#per-listener-limits-tls-and-identity).

Per-protocol detail: [http-listener.md](http-listener.md),
[mcp-listener.md](mcp-listener.md), [ssh-rdp-wasm.md](ssh-rdp-wasm.md),
[kubernetes.md](kubernetes.md). Full per-listener options (OIDC
callers, Slack/Teams approvals, bounds) stay in the advanced
`agent.httpListeners` / `agent.mcpListeners` / `agent.sshListeners`
form; mixing the simple and advanced form of one protocol is
rejected — keep one. One Kubernetes listener per Sidecar.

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
`--validate`, with a message naming the Agent option. Sidecar never silently
becomes Agent or Gateway. It also requires at least one listener.

Honest limits: Sidecar has no human identity/access-request flow, no
session replay or runbooks, no RDP, no generic TCP or web terminal, and
no managed-credential injection. Masking and Safety Rules apply on
configured, supported governed paths only; keep direct network access to
the resource closed so the Sidecar listener is the only path.

## Option 2 — Agent + Gateway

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

| | Option 1 — Sidecar | Option 2 — Agent + Gateway |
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
