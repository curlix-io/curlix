# Curlix configuration

One binary, `curlix`, three roles. **Sidecar is the default**
([sidecar.md](sidecar.md)):

- **Sidecar** (`curlix sidecar --config curlix.yaml`) — one binary next
  to the resource; local listeners, Safety Rules, masking, and local
  approvals inline. No Gateway, control plane, or key required.
  Gateway/control-plane identity, tunnel mode, RDP, recording/replay,
  access grants, and SAML/SCIM config are rejected fail-closed.
- **Agent** (`curlix agent`) — fallback: runs in the customer network,
  dials out to the Gateway.
- **Gateway** (`curlix gateway`) — fallback: central, terminates Agent
  connections and native-client listeners.
- **Cloud Control Plane** — the separate Paid SaaS service the Gateway
  talks to (session recording, admission, target resolution). Not a role
  of this binary, and not required for Sidecar.

## Precedence

Highest first; the first source that sets a value wins:

1. CLI flags (`--config`, `--org-id`, `--agent-id`, `--gateway-addr`,
   `--listen`, `--upstream`, `--db-type`, `--mode`, `--mask-mode`,
   `--log-level`; gateway: `--agent-listen`, `--control-plane-url`,
   `--mux-listen`)
2. Env: `CURLIX_AGENT_*` (agent) / `CURLIX_GATEWAY_*` (gateway),
   plus `CURLIX_AGENT_KEY` and
   `CURLIX_AGENT_CONFIG` / `CURLIX_GATEWAY_CONFIG`
3. YAML config file (`--config <file>` or the config env var above)
4. Built-in defaults

Inspect resolution (secrets always redacted, source per field):

```bash
curlix config print --redacted --config curlix.yaml
curlix sidecar --config curlix.yaml --validate   # default role
curlix agent --config agent.yaml --validate      # fallback role
```

## YAML schema (nested, canonical)

```yaml
identity:
  orgId: org-example
  agentId: agent-example-1
  key: {env: CURLIX_AGENT_KEY}        # secrets: {env: NAME} or {file: /path} only
gateway:
  addr: enroll.curlix.io:8010
  dispatchAddr: gateway.curlix.io:8010
targets:
  - {name: main, addr: db.internal:5432, type: postgres, listen: ":15432"}
masking:
  mode: strict                       # strict | best-effort | off
  entities: [EMAIL_ADDRESS, US_SSN]
observability:
  logLevel: info
```

Sections: `identity`, `controlPlane` (`url`, `token` ref), `gateway`,
`agent` (mode/listen/upstream/dbType/k8s/dispatch/httpListeners/
mcpListeners/grpcListeners/sshListeners/rdpListeners/plugins/
statementGate/recording/accessGrants/auth — see
[`recording-and-grants.md`](recording-and-grants.md),
[`identity.md`](identity.md), and
[`ssh-rdp-wasm.md`](ssh-rdp-wasm.md)), `gateway`
(agentListen/clients/rateLimits/mux/redisUrl ref), `targets`, `tls`,
`masking`, `observability`, and `env:` — an env-name escape hatch.
Unknown fields are rejected. Inline secrets are rejected in the nested
schema; use `{env:}`/`{file:}` references. See
[`examples/curlix/`](../examples/curlix/) for complete files.

Env-only configuration with no file at all is also supported. The
standalone Sidecar example at
[`examples/standalone/curlix.yaml`](../examples/standalone/curlix.yaml)
validates without starting anything:

```bash
curlix sidecar --config examples/standalone/curlix.yaml --validate
```

Role inference for `config print`: listener-only YAML infers `sidecar`;
identity/Gateway-dial YAML infers `agent`; gateway/control-plane YAML
infers `gateway`. The CLI subcommand is authoritative.

`--validate` prints the resolved gateway/native-proxy/mask-mode summary and
exits. Environment variables still win over file values.

## Listeners and statement gate

The simple `listeners:` list fronts every popular resource from one
Sidecar — `protocol: postgres|mysql|mongodb|mssql|http|mcp|ssh|kubernetes`,
one entry each, shared `mask:`/`policy:` (see [sidecar.md](sidecar.md)).
The advanced per-listener form is under `agent:` in the nested YAML:

- `agent.httpListeners[]` — managed-agent HTTP proxy listeners
  ([http-listener.md](http-listener.md)); JSON form
  `CURLIX_AGENT_HTTP_LISTENERS`.
- `agent.grpcListeners[]` — generic gRPC proxy listeners
  ([grpc-listener.md](grpc-listener.md)); JSON form
  `CURLIX_AGENT_GRPC_LISTENERS`.
- `agent.sshListeners[]` — governed SSH proxy listeners: caller
  auth, command safety rules/approval holds, session recording
  ([ssh-rdp-wasm.md](ssh-rdp-wasm.md)); JSON form
  `CURLIX_AGENT_SSH_LISTENERS`.
- `agent.rdpListeners[]` — governed RDP TCP proxy listeners:
  connection-request policy, session metadata recording
  ([ssh-rdp-wasm.md](ssh-rdp-wasm.md)); JSON form
  `CURLIX_AGENT_RDP_LISTENERS`.
- `agent.plugins[]` — WASM safety rule/masking hooks, sandboxed and
  fail-closed when enforced; safety rules judge SSH commands and
  database statements (native + SQL listeners), mask plugins
  transform already-masked result cells
  ([ssh-rdp-wasm.md](ssh-rdp-wasm.md));
  JSON form `CURLIX_AGENT_PLUGINS`.
- `agent.statementGate` — hold/block risky native database
  statements and MongoDB write/delete commands for local approval
  ([native-protocols.md](native-protocols.md)); JSON form
  `CURLIX_AGENT_STATEMENT_GATE`. Optional `storeDir` persists
  approval records across restart
  ([recording-and-grants.md](recording-and-grants.md)). Optional
  `slack` block (`botToken`/`signingSecret` refs, `channel`,
  `approverUserIds`) posts held statements to Slack with
  Approve/Reject buttons; the simple schema spells it
  `policy.slack` with snake_case fields
  ([connect-database.md](connect-database.md)).
- `masking.entities` may include `PERSON`, `LOCATION`, and
  `ORGANIZATION` for bundled in-process entity detection in free
  text ([entity-detection.md](entity-detection.md)).

## LLM labelling (`masking.llm`, opt-in)

First-class YAML for the LLM/NER labeller — no env escape hatch
needed. Absent means off and nothing changes; writing the block
enables it (`enabled: false` disables). The model only *proposes*
labels for steward confirmation: proposals never redact on their
own, and the deterministic masking/Safety Rules floor is unchanged.

```yaml
masking:
  mode: strict
  analyzeUrl: http://presidio-analyzer.internal:3000/analyze
  anonymizeUrl: http://presidio-anonymizer.internal:3000/anonymize
  entities: [EMAIL_ADDRESS, US_SSN, CREDIT_CARD, PERSON]
  llm:
    endpoint: http://llm.internal:8080/complete  # your model/gateway
    model: label-model-1                          # optional
    categories: [pii, secret, financial]          # required taxonomy
    apiKey: {env: CURLIX_LLM_API_KEY}             # {env:}/{file:} only
    minConfidence: 0.5                            # default 0.5, 0..1
    timeout: 10s                                  # optional, max 5m
```

`endpoint` and `categories` are required when the block is set;
`--validate` errors name the fix. Inline `apiKey` values are
rejected. The endpoint is operator-configured — a private/customer
endpoint is the intended deployment, like `analyzeUrl` — but
cloud-metadata hosts and URL-embedded credentials are rejected.
Env equivalents (`CURLIX_AGENT_LABELLER_LLM_ENDPOINT` / `_MODEL` /
`_API_KEY` / `_CATEGORIES` / `_MIN_CONFIDENCE` / `_TIMEOUT`) still
win over YAML by the precedence above. Sampled values go only to
the endpoint you configure; keep it inside your network if samples
must not leave it.

The listener values carry tokens/passwords (secret refs in YAML), are treated as
secrets, and are redacted in `config print`.

## Identity key DSN

`curlix://<org>:<token>@enroll.curlix.io:8010?agent_id=<id>&ca=<base64-pem>`

## Naming

One name per surface; there are no aliases.

| Surface | Name |
|---|---|
| Binary | `curlix` (`cmd/curlix`) |
| Roles | `sidecar` (default), `agent`, `gateway` |
| Env | `CURLIX_AGENT_*`, `CURLIX_GATEWAY_*`, `CURLIX_AGENT_KEY` |
| Config file | `curlix.yaml` (nested schema above) |
| DSN | `curlix://…?agent_id=` |
| Image | `ghcr.io/curlix-io/curlix` |
| Helm chart | `deploy/helm/curlix-agent` |
| Go module | `github.com/curlix-io/curlix` |

Ports and hosts: [gateway-ports.md](gateway-ports.md).

Statement-gated SQL listeners for ClickHouse, Oracle, and Spanner
(`agent.sqlListeners`, carried as JSON in
`CURLIX_AGENT_SQL_LISTENERS`; Helm: `sqlListeners.listenersJson`,
rendered into the chart Secret) are documented in
[sql-listeners.md](sql-listeners.md); native database protocols in
[native-protocols.md](native-protocols.md).

## Fleet (`control_plane:`)

Optional outbound fleet enrollment/heartbeat/config pull for the
Sidecar; absent means fully standalone. See [fleet.md](fleet.md).
The resolved block is carried internally as `CURLIX_AGENT_FLEET`
(JSON, treated as secret and redacted in `config print`); operators
configure the YAML `control_plane:` block, not the env value.
