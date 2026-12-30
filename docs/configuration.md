# Curlix configuration reference

Every option in `curlix.yaml`, in one place. One binary, `curlix`,
three roles. **Sidecar is the default** ([sidecar.md](sidecar.md)):

- **Sidecar** (`curlix sidecar --config curlix.yaml`) — next to the
  resource; listeners, Safety Rules, masking, and local approvals
  inline. No Gateway, control plane, or key required. Gateway
  identity, tunnel mode, RDP, recording/replay, access grants, and
  SAML/SCIM config are rejected fail-closed in this role.
- **Agent** (`curlix agent`) — fallback: in the customer network,
  dials out to the Gateway.
- **Gateway** (`curlix gateway`) — fallback: central, terminates
  Agent connections and native-client listeners.

Two schemas, one file. Start with the **simple schema**
(`log_level`, `mask`, `policy`, `listeners`, optional
`control_plane`). The **advanced schema** (`identity`,
`controlPlane`, `gateway`, `agent`, `targets`, `tls`, `masking`,
`observability`, `env`) adds identity, Gateway, and per-listener
options. Unknown fields are rejected — a typo fails startup, it is
never silently ignored.

## Quick start (simple schema)

```yaml
log_level: info                 # debug | info (default) | warn | error

mask:
  mode: strict                  # strict (default) | best-effort | off
  entities: [EMAIL_ADDRESS, US_SSN, CREDIT_CARD]

policy:
  hold_at: 50                   # risk score at/above: hold for approval
  block_at: 90                  # risk score at/above: refuse
  approver_token: {env: CURLIX_APPROVER_TOKEN}
  approver_listen: 127.0.0.1:18091
  approval_ttl: 15m

listeners:
  - name: orders
    protocol: postgres          # postgres | mysql | mongodb | mssql |
                                # http | mcp | ssh | kubernetes
    listen: 127.0.0.1:15432     # where clients connect
    upstream: db.internal:5432  # the real resource
```

Validate before running (offline, starts nothing):

```bash
curlix sidecar --config curlix.yaml --validate
curlix config print --redacted --config curlix.yaml   # resolved, secrets redacted
```

## Precedence

Highest first; the first source that sets a value wins:

1. CLI flags (`--config`, `--org-id`, `--agent-id`, `--gateway-addr`,
   `--listen`, `--upstream`, `--db-type`, `--mode`, `--mask-mode`,
   `--log-level`; gateway: `--agent-listen`, `--control-plane-url`,
   `--mux-listen`)
2. Env: `CURLIX_AGENT_*` (agent/sidecar) / `CURLIX_GATEWAY_*`
   (gateway), plus `CURLIX_AGENT_KEY` and
   `CURLIX_AGENT_CONFIG` / `CURLIX_GATEWAY_CONFIG`
3. YAML file (`--config <file>` or the config env var)
4. Built-in defaults

Env-only configuration with no file is also supported. Role
inference for `config print`: listener-only YAML infers `sidecar`;
identity/Gateway-dial YAML infers `agent`; gateway/control-plane
YAML infers `gateway`. The CLI subcommand is authoritative.

## One place: where each field is set

One source of truth per tier. The same field is never edited in two
places with undefined precedence:

| Field | OSS Sidecar | Paid (central policy) | Paid YAML role |
|---|---|---|---|
| Mask entities | `mask.entities` / `masking.entities` | Console policy, pulled as `mask_entities` | Local floor; central only adds (union) |
| Mask mode | `mask.mode` / `masking.mode` | Not central | YAML only; `off` stays off |
| Hold / block thresholds | `policy.hold_at` / `policy.block_at` | Console policy, pulled as `hold_at` / `block_at` | Local floor; central only lowers |
| Deny words | Listener `deny_words` | Console policy, pulled as `deny_words` | Local floor; central only adds (union) |
| Presidio URLs / language | `masking.analyzeUrl` / `anonymizeUrl` / `language` | Never central, never console | YAML only (customer endpoint) |
| LLM endpoint / model / key ref | `masking.llm.*` | Never central, never console | YAML only (customer endpoint, `{env:}`/`{file:}` key ref) |
| Approver / enrollment tokens | `{env:}`/`{file:}` refs in YAML | Never central | YAML only, refs only |
| Listeners / upstreams | `listeners:` | Not central | YAML only (wiring) |
| Fleet enrollment | — (standalone) | `control_plane:` opts in | YAML bootstrap: URL + enrollment token ref |

Precedence, stated once: **OSS is YAML only. Paid central policy
(mask entities, hold/block thresholds, deny words) is tighten-only
over YAML — it can add entities/deny words and lower thresholds,
never loosen what YAML set. Customer endpoints and secrets
(Presidio/LLM URLs, key references) are YAML only, never central
and never set from a console.** A pulled central config carrying an
endpoint or secret field is rejected whole and the last good config
keeps applying.

See the merge before you run it (offline, read-only, secrets shown
as references only):

```bash
curlix sidecar --config curlix.yaml --print-effective-config
# preview a central config file against your YAML floor:
curlix sidecar --config curlix.yaml --print-effective-config --central-config central.json
```

Each row shows local YAML vs central vs merged with its source.
`--validate` warns when masking/policy is set in YAML while
`control_plane:` is also set, because YAML then acts as the local
floor that central policy can only tighten.

## Secrets

Secrets are references only, never inline values:

```yaml
approver_token: {env: CURLIX_APPROVER_TOKEN}   # from environment
approver_token: {file: /run/secrets/approver}  # from file
```

Exactly one of `env`/`file`. An inline secret string, a missing env
var, or an unreadable file fails startup. `config print` always
redacts secret values. Keep the config file `chmod 600` when it
references secrets.

## Masking: entities, Presidio, LLM

`mask.entities` (simple) or `masking.entities` (advanced) lists what
to mask. Default entity set when unset: `EMAIL_ADDRESS`,
`PHONE_NUMBER`, `CREDIT_CARD`, `US_SSN`, `IP_ADDRESS`, `IBAN_CODE`,
`CRYPTO` — detected in-process, no external service. Add
`PERSON`, `LOCATION`, `ORGANIZATION` for bundled free-text entity
detection ([entity-detection.md](entity-detection.md)). Anything
not listed is not masked by entity detection; remove an entity only
if you accept that data staying visible. Do not set both
`mask.entities` and `masking.entities` — pick one schema.

`mask.ignored` / `masking.ignored` subtracts entity types from the
entities/default set. `mask.ner` / `masking.ner` (`enabled`,
`models_dir`/`modelsDir`, `threads` >= 1; enabled with a missing
model fails closed) configures bundled free-text detection; see
[entity-detection.md](entity-detection.md) for the full 19-type
table. Unknown entity names and a type in both `entities` and
`ignored` are startup errors. Env:
`CURLIX_AGENT_MASK_IGNORED_ENTITIES`,
`CURLIX_AGENT_MASK_NER_ENABLED`, `CURLIX_AGENT_MASK_NER_MODELS_DIR`,
`CURLIX_AGENT_MASK_NER_THREADS`.

Modes: `strict` (default) fails closed — unknown lineage or a
masker failure withholds the result. `best-effort` and `off` are
explicit escape hatches that weaken masking.

### Mask strategies

`mask.rules[]` (simple schema, snake_case) and `masking.rules[]`
(advanced schema, camelCase) set how each detected entity is
rewritten on governed paths (native databases, HTTP, MCP, gRPC,
and SQL listeners). Per-listener `masking.rules[]` under
`agent.httpListeners` / `mcpListeners` / `grpcListeners` /
`sqlListeners` merge over the top-level rules. Rule count is
unlimited; a rule with no `entity`/`entities` applies to every
entity. Unknown strategies and invalid options are rejected at
config load.

```yaml
mask:
  mode: strict
  rules:
    - {name: emails, entity: EMAIL_ADDRESS, strategy: hash, salt: {env: CURLIX_HASH_SALT}}
    - {name: ssns, entity: US_SSN, strategy: partial}            # keep_last: 4 (default)
    - {name: cards, entity: CREDIT_CARD, strategy: mask, mask_char: "#"}
    - {name: phones, entity: PHONE_NUMBER, strategy: redact}
```

| Strategy | Options | Example (`123-45-6789`) |
|---|---|---|
| `redact` (default) | — | `[REDACTED:US_SSN]` |
| `partial` | `keep_last` 0–64 (default 4), `mask_char` (default `*`) | `*******6789` |
| `hash` | `salt` secret ref `{env:}`/`{file:}` (optional) | `sha256:<64 hex>` |
| `mask` | `mask_char` single character (default `*`) | `***********` |

`partial` fully masks values no longer than `keep_last`, so a
short secret is never revealed whole. `hash` is deterministic
(SHA-256, or HMAC-SHA-256 keyed by the salt) and one-way; the
salt is a secret reference only, is applied in-process, and is
never logged or sent to a remote anonymize service. Advanced
spelling: `keepLast` / `maskChar` / `salt`.

Your own Presidio (advanced schema, same file):

```yaml
masking:
  mode: strict
  analyzeUrl: http://presidio-analyzer.internal:3000/analyze
  anonymizeUrl: http://presidio-anonymizer.internal:3000/anonymize
  language: en
  entities: [EMAIL_ADDRESS, US_SSN, CREDIT_CARD, PERSON]
  allowList: []                       # values never masked
  recognizersFile: /etc/curlix/recognizers.yaml
```

Both URLs are required for remote Presidio; empty means bundled
in-process masking. `recognizersFile` uses Presidio's own
recognizer YAML shape (`recognizers:` list with `name`,
`supported_language`, `patterns`, `context`, `supported_entity`).

## Model risk analyzer (`analyzer:`, opt-in)

First-class YAML for optional model risk scoring on top of the
deterministic analyzer floor (the `policy:` hold/block thresholds).
The model only *advises*: `actions` map its risk level onto the
existing floor (`require_approval` = hold for a human, `warn` =
proceed but audit-marked, `block`, `allow`) and can only tighten a
decision, never lower a hold or block. Absent means off and nothing
changes; writing the block enables it (`enabled: false` disables).

There is no hosted-model default: `provider`, `model`, and an
explicit `endpoint` are all required, so statements only ever go to
an endpoint you configure — keep it customer-side. `api_key` is a
secret reference only; inline values are rejected, as are
cloud-metadata hosts and URL-embedded credentials. `fail_open`
defaults to `false`: if the model is unavailable or times out, the
call blocks instead of silently allowing (set `fail_open: true`
only to fall back to the deterministic floor alone).

```yaml
analyzer:
  provider: openai-compatible   # openai-compatible | anthropic | ollama | custom
  model: risk-model-1           # required, no default model
  endpoint: http://model.internal:8080/v1  # required, your endpoint
  api_key: {env: CURLIX_ANALYZER_API_KEY}  # secret ref only
  timeout: 5s                   # default 10s, max 5m
  max_calls: 1000               # total model-call cap; unset = uncapped
  rate_limit: 60/min            # or 2/s, 3600/hour
  cache: {enabled: true, ttl: 5m, max_entries: 512}
  fail_open: false              # default false (fail closed)
  actions: {high: block, medium: require_approval, low: warn}
  trigger:                      # which calls get scored (default: all)
    operations: [delete, update]
    tables: ["payments_*"]
    exclude: {tables: [payments_archive]}
listeners:
  - name: localdb
    protocol: postgres
    listen: 127.0.0.1:15432
    upstream: db.internal:5432
    analyzer_trigger: {any: true, exclude: {operations: [select]}}
```

`actions` default to `high: require_approval`, `medium: warn`,
`low: allow`, and must not get stricter as risk drops. A trigger
matches when any listed dimension matches (case-insensitive glob);
`any: true` scores every call; `exclude` always wins. A
per-listener `analyzer_trigger` overrides `analyzer.trigger` for
that listener and requires an enabled `analyzer:` block — it is an
error otherwise, never silently ignored. `--validate` errors name
the fix. The resolved block is carried as `CURLIX_AGENT_ANALYZER`
(JSON, never containing the key) with the key in
`CURLIX_AGENT_ANALYZER_API_KEY`; env still wins over YAML.

Staged wiring, stated plainly: this block is validated and carried
to the agent, and the decision/budget rules above are enforced by
`internal/analyzer` (`Actions.Decide`, `Trigger.Matches`, `Limiter`,
fail-closed `OnModelError`). Listener invocation of the model call
itself is not enabled by this block yet, so no statement leaves the
process because of it and the deterministic floor is unchanged
until that wiring lands.

The listener values carry tokens/passwords (secret refs in YAML), are treated as
secrets, and are redacted in `config print`.
LLM labelling (opt-in; labels only, never redacts on its own, the
deterministic masking/policy floor is unchanged):

```yaml
masking:
  llm:
    endpoint: https://model.internal/v1/completions
    model: your-model
    categories: [pii, secret, financial]
    apiKey: {env: CURLIX_LLM_API_KEY}
    minConfidence: 0.5
```

`endpoint` and `categories` are required when `masking.llm` is set.
The endpoint must be http(s) with a host, no embedded credentials,
no fragment, and must not point at a cloud-metadata address.

## Policy and Slack approvals

`policy.hold_at` / `policy.block_at` are risk-score thresholds
(1–100): at/above `hold_at` a call waits for a human, at/above
`block_at` it is refused. `policy.approver_token` +
`policy.approver_listen` expose the local approver API
(`GET /_curlix/statements`, approve/reject by id).
`policy.approval_ttl` bounds how long a held call waits;
`policy.max_pending` caps the queue.

Slack instead of (or beside) the approver API — held calls post
Approve/Reject buttons; the statement itself is never posted:

```yaml
policy:
  slack:
    bot_token: {env: SLACK_BOT_TOKEN}
    signing_secret: {env: SLACK_SIGNING_SECRET}
    channel: C0123456789
    approver_user_ids: [U0123456789]
```

The advanced schema spells the same block
`agent.statementGate.slack` with camelCase fields. Do not set both
`policy` and `agent.statementGate` — keep one.

## Safety Rules (`policy.mode` / `policy.rules`)

Typed Safety Rules sit next to the risk-score thresholds in the
simple `policy:` section. Each rule has a `name`, a `type`, an
optional operator `message` shown to the caller when it blocks, and
an `action`: `deny` (default) or `hold` (wait for the approver).
`policy.mode` is `enforce` (default) or `observe`. In observe mode a
matching rule is audited as `would_deny` / `would_hold` (rule name,
type, and detail in the audit record) and the request is forwarded,
so a rule can be measured before it is enforced. Observe applies to
rules only: `hold_at` / `block_at` thresholds, caller safety rules,
and write actions keep enforcing exactly as before in both modes.
Rules only tighten: a match can turn an allow into a hold or a deny,
never loosen another decision. When several rules match, deny wins
over hold. An invalid rule (unknown type/action/mode, a field that
does not belong to the type, a bad pattern/status/entity, a
duplicate name, or a hold rule with no approver) fails startup and
`--validate` closed; nothing is silently ignored.

```yaml
policy:
  mode: observe            # enforce (default) | observe
  hold_at: 50              # existing thresholds, unchanged
  block_at: 90
  approver_token: {env: CURLIX_APPROVER_TOKEN}
  approver_listen: 127.0.0.1:18091
  rules:
    # table: name pattern (glob * ?), access read|write (empty: both).
    # Judged on database statements; a MongoDB collection is a table.
    - {name: no-payments-write, type: table, table: "payments*", access: write,
       action: deny, message: "payments tables are read-only here"}
    - {name: hold-ledger-read, type: table, table: "ledger", access: read, action: hold}
    # http_resource: path pattern (glob * crosses /), optional
    # access (read = GET/HEAD/OPTIONS) and/or method.
    - {name: no-admin-api, type: http_resource, resource: "/admin/*", action: deny}
    - {name: hold-export, type: http_resource, resource: "/customers/*/export",
       access: read, action: hold}
    # http_status: upstream response status code(s). Deny withholds
    # the response; hold stores the masked response for approval
    # (the upstream call already ran) and releases it to the
    # approver on approve, like a held write.
    - {name: hold-server-errors, type: http_status, statuses: [500, 502, 503], action: hold}
    # http_header: header name plus optional value glob (empty:
    # present). phase request|response; empty checks both.
    - {name: no-debug-header, type: http_header, header: X-Debug, action: deny}
    - {name: hold-internal-response, type: http_header, header: X-Internal,
       value: "true", phase: response, action: hold}
    # pii: detector entities found in the request (SQL statement
    # text; HTTP path/query/body/header values, credentials
    # excluded). Audit carries the entity type only, never the value.
    - {name: no-ssn-in-request, type: pii, entities: [US_SSN, CREDIT_CARD], action: deny}
    # metadata: key/value glob. Keys: protocol, caller, listener,
    # method, subject, command/collection (MongoDB), or an
    # X-Curlix-Metadata-<key> request header (HTTP).
    - {name: hold-prod-caller, type: metadata, key: environment, value: "prod*", action: hold}
```

Where each type is enforced:

| Type | Database statement gate | HTTP listener |
|---|---|---|
| `table` | PostgreSQL/MySQL/SQL Server statements (lexical table extraction, read/write per table) and MongoDB collections; SQL listeners via `statementGate` | — |
| `http_resource` | — | request, before upstream |
| `http_status` | — | response, before caller |
| `http_header` | — | request and/or response phase |
| `pii` | SQL statement text | path/query/body/header values |
| `metadata` | `protocol` (MongoDB also `command`, `collection`) | `caller`/`listener`/`method`/`subject`/`protocol` + `X-Curlix-Metadata-*` headers |

Honest limits: table extraction is a conservative lexical scan, not
a full SQL parser (literals/comments blanked, CTE names excluded,
unknown verbs count as read+write); `pii` does not scan MongoDB
documents, gRPC messages, SSH commands, or MCP tool calls, whose
summaries stay value-free; rules do not apply to MCP, SSH,
Kubernetes, gRPC, or RDP listeners in this release. A rule whose
type does not apply to a listener simply does not fire there; keep
direct network access to the resource closed so the governed
listener is the only path.

The advanced form carries the same entries:
`agent.statementGate.mode` / `.rules` for database statements,
`agent.sqlListeners[].statementGate.mode` / `.rules`, and
`agent.httpListeners[].rulePolicy.mode` / `.rules` per HTTP
listener. Rule entries keep the snake_case field names above in
every form.

## Listeners per protocol (simple schema)

One `listeners:` list, one Sidecar process, shared `mask:`/`policy:`.
Every entry needs `name`, `protocol`, `listen`, `upstream`.
Protocol-specific fields on the wrong protocol are rejected.
Full example: [`examples/all-listeners/`](../examples/all-listeners/).

| Protocol | Extra fields | Required extras |
|---|---|---|
| `postgres` `mysql` `mongodb` `mssql` | — | — |
| `http` | `caller_name`, `caller_token`, `upstream_token`, `read_only`, `write_action`, `allowed_paths`, `blocked_paths`, `deny_words` | caller token |
| `mcp` | `caller_name`, `caller_token`, `upstream_token`, `allow_tools`, `hold_tools`, `block_tools` | caller token; unlisted tools blocked by default |
| `ssh` | `caller_name`, `upstream_user`, `upstream_password`, `upstream_key_file`, `upstream_host_key`, `host_key_file`, `caller_password`, `authorized_keys`, `blocked_patterns`, `hold_patterns`, `approver_listen` | pinned `upstream_host_key`, caller auth |
| `kubernetes` | `credential_exchange_url`, `client_tls_self_signed`, `client_tls_cert_file`, `client_tls_key_file` | credential-exchange URL + client TLS; one per Sidecar |

Mixing the simple and advanced form of one protocol is rejected
(e.g. `listeners` http + `agent.httpListeners`), as is setting both
`listeners` and `targets`. Duplicate `listen` addresses fail
startup closed.

### Per-listener limits, TLS, and identity

Every `listeners:` entry (PostgreSQL, MySQL, MongoDB, SQL Server, HTTP,
MCP, SSH, Kubernetes) accepts the same shared knobs. The advanced form
spells them camelCase (`maxConns`, `idleTimeout`, `network`,
`downstreamTls`, `identityHeader`, `callerTokenHeader`,
`passthroughUsers`) on `agent.httpListeners` / `agent.mcpListeners` /
`agent.sshListeners` / `targets[]`. Invalid values fail startup and
`--validate` — nothing silently falls back to a weaker listener.

| Field | Default | Applies to | Meaning |
|---|---|---|---|
| `max_conns` | `200` | all | Concurrent-connection cap. `-1` is unlimited; `0`, below `-1`, or above `100000` is rejected. Over-cap connections are refused; established ones keep serving. SSH `maxSessions` (default 64) still applies on top. |
| `idle_timeout` | off (HTTP/MCP keep their 2m keep-alive idle) | all | Go duration (`30s`, `5m`, max `24h`). A connection with no read/write activity for this long is closed; activity resets the clock. |
| `network` | `tcp` | all | `tcp` (`listen` is host:port) or `unix` (`listen` is an absolute socket path, created `0600`, removed on shutdown). An existing socket path is never unlinked or reused — startup fails until the operator removes a stale socket. |
| `downstream_tls` | off | all except SSH | Client-facing TLS, TLS 1.2 floor. `cert`/`key` each take a secret ref (`{env:}`/`{file:}`) or `cert_file`/`key_file`; exactly one source each, and the pair must load at startup. Database/Kubernetes engines terminate it in their protocol handshake (e.g. `sslmode=require`); HTTP/MCP wrap the socket. SSH is already encrypted, so `downstream_tls` there is rejected. For Kubernetes it replaces `client_tls_*` (set only one form). |
| `caller_token: {header, env/file}` | `Authorization: Bearer` or `X-Curlix-Caller-Token` | http, mcp | Read the caller token only from the named header (optional `Bearer ` prefix). Also `{header: X-Api-Key, secret: {env: NAME}}`. The header is stripped before forwarding upstream. |
| `identity_header` | off | http, mcp | Header carrying the end-user identity for recording attribution (audit logs carry its byte count only, never the raw value); forwarded upstream only as `X-Curlix-Agent-Identity`, never as the raw header. **Not authentication**: the caller token still gates every request, and anyone holding it can claim any identity — only trust this header when the downstream hop is trusted (for example a local proxy that sets it and strips client-supplied values). A missing identity is refused. |
| `passthrough_users` | off | http, mcp | Allowlist of `identity_header` values that may pass through; any other identity is refused with 403. Requires `identity_header`. Masking and Safety Rules still apply to listed users. |

```yaml
listeners:
  - name: orders
    protocol: postgres
    listen: 127.0.0.1:15432
    upstream: db.internal:5432
    max_conns: 25
    idle_timeout: 5m
    downstream_tls:
      cert: {file: /etc/curlix/orders-cert.pem}
      key: {env: ORDERS_TLS_KEY_PEM}
  - name: api
    protocol: http
    listen: /run/curlix/api.sock
    network: unix
    upstream: https://api.internal:8443/v1
    max_conns: -1
    identity_header: X-User
    passthrough_users: [alice, bob]
    caller_token: {header: X-Api-Key, env: API_CALLER_TOKEN}
```

Database/Kubernetes options are carried internally as
`CURLIX_AGENT_LISTENER_OPTIONS` (JSON keyed by listener name, treated
as a secret and redacted in `config print` because it may hold a
resolved TLS key); operators configure the YAML fields above, not the
env value. Options naming no configured listener fail startup.

## Fleet (`control_plane:`)

Optional outbound enrollment/heartbeat/config pull for the Sidecar;
absent means fully standalone. See [fleet.md](fleet.md).

```yaml
control_plane:
  url: https://fleet.example.com
  enrollment_token: {env: CURLIX_ENROLLMENT_TOKEN}
  name: orders-sidecar
  heartbeat_seconds: 30         # default 30, range 5..3600
  config_pull: true             # default true
```

`url` must be https (http only for loopback), with no credentials
or fragment. This is distinct from the Gateway role's
`controlPlane` section.


## Admin surface and audit knobs (`admin:` / `audit:`)

Opt-in, Sidecar/Agent local only. Absent means no admin surface and
audit records to stdout as before.

```yaml
admin:
  listen: 127.0.0.1:18092        # default when admin: is present (loopback only)
  token: {env: CURLIX_ADMIN_TOKEN}  # secret reference; required if listen is not loopback
audit:
  file: /var/log/curlix/audit.log  # append, mode 0600; absent = stdout
  redact_statements: true        # default: statements stored as sha256 hash + byte count
  max_statement_bytes: 8192      # default; truncation cap when redaction is off
  async_queue_size: 0            # default 0 = synchronous writes
  memory_buffer: 1024            # default; in-memory events served by the admin API
  fail_open: false               # default: audit failure stops serving (fail closed)
```

Admin endpoints (GET only, rate-limited per client IP):
`/healthz` (minimal, unauthenticated), `/stats`, `/config`
(redacted resolved config only — never raw values or secrets),
`/events?limit=100` (recent audit records, already redacted), and
`/metrics` (Prometheus text). When `admin.token` is set, every
endpoint except `/healthz` requires `Authorization: Bearer <token>`;
a non-loopback `admin.listen` without a token is a startup error.

`audit.fail_open: true` and `audit.redact_statements: false` are
explicit operator choices and produce startup warnings: the first
drops audit records on write failure instead of blocking, the
second writes statement text (truncated) to the audit destination.
Secret-shaped audit fields are stripped either way. The resolved
block is carried internally as `CURLIX_AGENT_ADMIN_AUDIT` (JSON,
treated as secret and redacted in `config print`); operators
configure the YAML blocks, not the env value. Helm:
`adminAudit.configJson`, rendered into the chart Secret.

## Advanced schema

`identity` / `gateway` / `agent` / `targets` / `tls` configure the
Agent + Gateway fallback: org/agent identity and key, Gateway
addresses and rate limits, per-protocol listeners
(`agent.httpListeners`, `agent.mcpListeners`, `agent.grpcListeners`,
`agent.sqlListeners`, `agent.sshListeners`, `agent.rdpListeners`),
WASM `agent.plugins`, `agent.statementGate`, `agent.recording`,
`agent.accessGrants`, and `agent.auth` (SAML/SCIM). Per-listener
detail: [http-listener.md](http-listener.md),
[mcp-listener.md](mcp-listener.md),
[grpc-listener.md](grpc-listener.md),
[sql-listeners.md](sql-listeners.md),
[ssh-rdp-wasm.md](ssh-rdp-wasm.md),
[native-protocols.md](native-protocols.md),
[recording-and-grants.md](recording-and-grants.md),
[identity.md](identity.md). Complete files:
[`examples/curlix/`](../examples/curlix/).

`env:` is an escape hatch: a map of recognized
`CURLIX_AGENT_*`/`CURLIX_GATEWAY_*` names to values. Unknown names
are rejected; secret-looking names warn if set inline.

Identity key DSN:
`curlix://<org>:<token>@enroll.curlix.io:8010?agent_id=<id>&ca=<base64-pem>`

## Validation errors

`--validate` fails closed and names the fix. Common cases:

| Error | Fix |
|---|---|
| `unknown top-level field` | Remove/rename it; fields are listed in the error |
| `secrets must be a reference` | Use `{env: NAME}` or `{file: /path}` |
| `secret env var … is not set` | Export it, or point the ref at a file |
| `listeners[i]: X does not apply to protocol Y` | Remove the field from that listener |
| `listeners and targets both set` | Keep one |
| `policy and agent.statementGate both set` | Keep one |
| `mask.rules[i]: unsupported strategy` | Use `redact`, `partial`, `hash`, or `mask` |
| `control_plane.url …` | https, host required, no credentials/fragment |
| `control_plane.heartbeat_seconds … out of range` | Use 5..3600 |
| `masking.llm.endpoint …` | http(s) URL with host, no credentials/fragment/metadata |
| `env.X: unknown environment variable` | Use a recognized `CURLIX_*` name |

## Field reference

Every YAML field. `required*` means required when its section or
protocol is used. Types: `secret ref` is `{env:}`/`{file:}` only;
durations are Go duration strings (`15m`, `30s`); addresses are
`host:port`.

### `log_level`

| Field | Type | Required | Default | Env equivalent | Notes |
|---|---|---|---|---|---|
| `log_level` | string | optional | info | `CURLIX_AGENT_LOG_LEVEL` |  |

### `mask`

| Field | Type | Required | Default | Env equivalent | Notes |
|---|---|---|---|---|---|
| `mask` | object/list | optional | — | — |  |
| `mask.enabled` | bool | optional | — | — |  |
| `mask.mode` | string | optional | strict | `CURLIX_AGENT_MASK_MODE` | strict (default) | best-effort | off |
| `mask.entities` | list of string | optional | — | `CURLIX_AGENT_MASK_ENTITIES` |  |
| `mask.ignored` | list of string | optional | — | `CURLIX_AGENT_MASK_IGNORED_ENTITIES` | subtracted from entities/default set |
| `mask.ner.enabled` | bool | optional | — | `CURLIX_AGENT_MASK_NER_ENABLED` |  |
| `mask.ner.models_dir` | string | optional | — | `CURLIX_AGENT_MASK_NER_MODELS_DIR` | missing model fails closed when enabled |
| `mask.ner.threads` | int | optional | — | `CURLIX_AGENT_MASK_NER_THREADS` | >= 1 |
| `mask.rules` | object/list | optional | — | — |  |
| `mask.rules[].name` | string | optional | — | — |  |
| `mask.rules[].entity` | string | optional | — | — |  |
| `mask.rules[].entities` | list of string | optional | — | — |  |
| `mask.rules[].strategy` | string | optional | redact | — | redact | partial | hash | mask |
| `mask.rules[].keep_last` | int | optional | 4 | — | partial only, 0-64 |
| `mask.rules[].mask_char` | string | optional | * | — | partial/mask, single character |
| `mask.rules[].salt` | secret ref | optional | — | — | hash only, secret reference only |

### `policy`

| Field | Type | Required | Default | Env equivalent | Notes |
|---|---|---|---|---|---|
| `policy` | object/list | optional | — | — |  |
| `policy.hold_at` | int | optional | 50 in examples | — |  |
| `policy.block_at` | int | optional | 90 in examples | — |  |
| `policy.approver_token` | secret ref | optional | — | — |  |
| `policy.approver_listen` | string | optional | — | — |  |
| `policy.approval_ttl` | string | optional | 15m in examples | — |  |
| `policy.max_pending` | int | optional | — | — |  |
| `policy.slack` | object/list | optional | — | — |  |
| `policy.slack.bot_token` | secret ref | optional | — | — | Slack bot token |
| `policy.slack.signing_secret` | secret ref | optional | — | — | Slack signing secret |
| `policy.slack.channel` | string | optional | — | — | channel id |
| `policy.slack.approver_user_ids` | list of string | optional | — | — | allowed approver user ids |
| `policy.slack.api_base_url` | string | optional | — | — | Slack API base override |
| `policy.mode` | string | optional | enforce | — | enforce \| observe (rules audited would_deny/would_hold, forwarded) |
| `policy.rules` | list | optional | — | — | typed Safety Rules; invalid rule fails startup closed |
| `policy.rules[].name` | string | required* | — | — | unique rule name |
| `policy.rules[].type` | string | required* | — | — | table \| http_resource \| http_status \| http_header \| pii \| metadata |
| `policy.rules[].action` | string | optional | deny | — | deny \| hold (hold needs an approver) |
| `policy.rules[].message` | string | optional | — | — | operator message shown when the rule blocks |
| `policy.rules[].table` | string | required* | — | — | table type: name glob |
| `policy.rules[].access` | string | optional | both | — | table/http_resource: read \| write |
| `policy.rules[].resource` | string | required* | — | — | http_resource: path glob |
| `policy.rules[].method` | string | optional | — | — | http_resource: HTTP method |
| `policy.rules[].statuses` | list of int | required* | — | — | http_status: upstream status codes |
| `policy.rules[].header` | string | required* | — | — | http_header: header name |
| `policy.rules[].value` | string | optional | — | — | http_header/metadata: value glob |
| `policy.rules[].phase` | string | optional | both | — | http_header: request \| response |
| `policy.rules[].entities` | list of string | required* | — | — | pii: detector entities in the request |
| `policy.rules[].key` | string | required* | — | — | metadata: key name |

### `listeners`

| Field | Type | Required | Default | Env equivalent | Notes |
|---|---|---|---|---|---|
| `listeners` | object/list | optional | — | — |  |
| `listeners[].name` | string | required* | — | — | unique listener name |
| `listeners[].protocol` | string | required* | — | — | postgres | mysql | mongodb | mssql | snowflake | http | mcp | ssh | kubernetes |
| `listeners[].listen` | string | required* | — | — | local bind host:port |
| `listeners[].upstream` | string | required* | — | — | real resource host:port or URL |
| `listeners[].caller_name` | string | optional | — | — | http/mcp/ssh caller identity name |
| `listeners[].caller_token` | secret ref | optional | — | — | http/mcp caller bearer token |
| `listeners[].upstream_token` | secret ref | optional | — | — | http/mcp upstream token |
| `listeners[].read_only` | bool | optional | — | — | http only |
| `listeners[].write_action` | string | optional | — | — | http: block (default) | hold | allow |
| `listeners[].allowed_paths` | list of string | optional | — | — | http path allowlist |
| `listeners[].blocked_paths` | list of string | optional | — | — | http path blocklist |
| `listeners[].deny_words` | list of string | optional | — | — | http deny words |
| `listeners[].allow_tools` | list of string | optional | — | — | mcp allow patterns |
| `listeners[].hold_tools` | list of string | optional | — | — | mcp hold patterns |
| `listeners[].block_tools` | list of string | optional | — | — | mcp block patterns; unlisted blocked by default |
| `listeners[].upstream_user` | string | optional | — | — | ssh upstream user |
| `listeners[].upstream_password` | secret ref | optional | — | — | ssh upstream password |
| `listeners[].upstream_key_file` | string | optional | — | — | ssh upstream key file |
| `listeners[].upstream_host_key` | string | optional | — | — | ssh pinned host key (required) |
| `listeners[].host_key_file` | string | optional | — | — | ssh listener host key file |
| `listeners[].caller_password` | secret ref | optional | — | — | ssh caller password |
| `listeners[].authorized_keys` | list of string | optional | — | — | ssh caller authorized keys |
| `listeners[].blocked_patterns` | list of string | optional | — | — | ssh blocked command patterns |
| `listeners[].hold_patterns` | list of string | optional | — | — | ssh hold command patterns |
| `listeners[].approver_listen` | string | optional | — | — | ssh approver API listen |
| `listeners[].credential_exchange_url` | string | optional | — | — | kubernetes credential-exchange URL (required) |
| `listeners[].client_tls_self_signed` | bool | optional | — | — | kubernetes client TLS self-signed |
| `listeners[].client_tls_cert_file` | string | optional | — | — | kubernetes client cert file |
| `listeners[].client_tls_key_file` | string | optional | — | — | kubernetes client key file |
| `listeners[].max_conns` | int | optional | 200 | — | concurrent-connection cap (max 100000); -1 unlimited, 0 rejected |
| `listeners[].idle_timeout` | duration | optional | off | — | silent connections close; max 24h |
| `listeners[].network` | string | optional | tcp | — | tcp \| unix (absolute socket path, 0600) |
| `listeners[].downstream_tls` | object | optional | off | — | client-facing TLS, TLS 1.2 floor; not ssh |
| `listeners[].downstream_tls.cert` | secret ref | optional | — | — | exactly one of cert / cert_file |
| `listeners[].downstream_tls.key` | secret ref | optional | — | — | exactly one of key / key_file |
| `listeners[].downstream_tls.cert_file` | string | optional | — | — | certificate file path |
| `listeners[].downstream_tls.key_file` | string | optional | — | — | key file path |
| `listeners[].caller_token.header` | string | optional | Authorization | — | http/mcp: header the caller token is read from |
| `listeners[].caller_token.secret` | secret ref | optional | — | — | http/mcp: caller token secret |
| `listeners[].identity_header` | string | optional | — | — | http/mcp: end-user identity header (attribution, not auth) |
| `listeners[].passthrough_users` | list of string | optional | — | — | http/mcp: identity allowlist; requires identity_header |

### `control_plane`

| Field | Type | Required | Default | Env equivalent | Notes |
|---|---|---|---|---|---|
| `control_plane` | object/list | optional | — | — |  |
| `control_plane.url` | string | required* | — | — | https required (http loopback only); no credentials/fragment |
| `control_plane.enrollment_token` | secret ref | required* | — | — | required when control_plane set |
| `control_plane.name` | string | optional | — | — | fleet display name |
| `control_plane.heartbeat_seconds` | int | optional | 30 | — | default 30, range 5..3600 |
| `control_plane.config_pull` | bool | optional | true | — | default true |
| `analyzer.enabled` | bool | optional | true when set | — | writing block enables unless false |
| `analyzer.provider` | string | required* | — | — | openai-compatible, anthropic, ollama, custom; no hosted default |
| `analyzer.model` | string | required* | — | — | model name at your endpoint |
| `analyzer.endpoint` | string | required* | — | — | http(s), no credentials/fragment/metadata host |
| `analyzer.api_key` | secret ref | optional | — | `CURLIX_AGENT_ANALYZER_API_KEY` | secret reference only |
| `analyzer.timeout` | string | optional | 10s | — | duration, max 5m |
| `analyzer.max_calls` | int | optional | — | — | total model-call cap |
| `analyzer.rate_limit` | string | optional | — | — | e.g. 60/min, 2/s, 3600/hour |
| `analyzer.cache.enabled` | bool | optional | false | — | score cache opt-in |
| `analyzer.cache.ttl` | string | optional | 5m | — | duration, max 24h |
| `analyzer.cache.max_entries` | int | optional | 1024 | — | positive |
| `analyzer.fail_open` | bool | optional | false | — | false blocks on model error |
| `analyzer.actions.high` | string | optional | require_approval | — | allow, warn, block, require_approval |
| `analyzer.actions.medium` | string | optional | warn | — | must not exceed high |
| `analyzer.actions.low` | string | optional | allow | — | must not exceed medium |
| `analyzer.trigger` | object | optional | all calls | — | operations/tables/resources/any/exclude |
| `listeners[].analyzer_trigger` | object | optional | — | — | per-listener override, needs enabled analyzer |

### `admin` / `audit`

| Field | Type | Required | Default | Env equivalent | Notes |
|---|---|---|---|---|---|
| `admin` | object | optional | — | — | absent = no admin surface |
| `admin.listen` | string | optional | 127.0.0.1:18092 | — | non-loopback requires `admin.token` |
| `admin.token` | secret ref | optional | — | — | bearer <redacted> for all endpoints except `/healthz` |
| `audit` | object | optional | — | — | absent = audit to stdout |
| `audit.file` | string | optional | — | — | append, mode 0600 |
| `audit.redact_statements` | bool | optional | true | — | statements stored as sha256 hash + byte count |
| `audit.max_statement_bytes` | int | optional | 8192 | — | truncation cap when redaction is off |
| `audit.async_queue_size` | int | optional | 0 | — | 0 = synchronous writes |
| `audit.memory_buffer` | int | optional | 1024 | — | in-memory events for the admin API |
| `audit.fail_open` | bool | optional | false | — | false = audit failure stops serving (fail closed) |

### `identity`

| Field | Type | Required | Default | Env equivalent | Notes |
|---|---|---|---|---|---|
| `identity` | object/list | optional | — | — |  |
| `identity.orgId` | string | optional | — | `CURLIX_AGENT_ORG_ID` |  |
| `identity.agentId` | string | optional | — | `CURLIX_AGENT_ID` |  |
| `identity.key` | secret ref | optional | — | `CURLIX_AGENT_KEY` |  |
| `identity.token` | secret ref | optional | — | — |  |
| `identity.trustDomain` | string | optional | — | — |  |
| `identity.tlsDir` | string | optional | — | — |  |

### `controlPlane`

| Field | Type | Required | Default | Env equivalent | Notes |
|---|---|---|---|---|---|
| `controlPlane` | object/list | optional | — | — |  |
| `controlPlane.url` | string | optional | — | — |  |
| `controlPlane.token` | secret ref | optional | — | — |  |

### `gateway`

| Field | Type | Required | Default | Env equivalent | Notes |
|---|---|---|---|---|---|
| `gateway` | object/list | optional | — | — |  |
| `gateway.addr` | string | optional | — | — | Agent call-home (enroll) endpoint |
| `gateway.enrollAddr` | string | optional | — | — | enroll endpoint override |
| `gateway.dispatchAddr` | string | optional | — | `CURLIX_AGENT_GATEWAY_ADDR` | Gateway dispatch endpoint |
| `gateway.nativeAddr` | string | optional | — | — | native tunnel endpoint |
| `gateway.caBundleFile` | string | optional | — | — |  |
| `gateway.caBundle` | secret ref | optional | — | — | public CA cert; ref form for consistency |
| `gateway.insecure` | bool | optional | — | — |  |
| `gateway.agentListen` | string | optional | — | — |  |
| `gateway.requireOrgId` | bool | optional | — | — |  |
| `gateway.sniOrgResolution` | bool | optional | — | — |  |
| `gateway.sniOrgSuffix` | string | optional | — | — |  |
| `gateway.muxListen` | string | optional | — | — |  |
| `gateway.muxRoutes` | string | optional | — | — |  |
| `gateway.clients` | object/list | optional | — | — |  |
| `gateway.clients[].addr` | string | optional | — | — |  |
| `gateway.clients[].orgId` | string | optional | — | — |  |
| `gateway.clients[].target` | string | optional | — | — |  |
| `gateway.rateLimits` | object/list | optional | — | — |  |
| `gateway.rateLimits.clientConnPerMin` | int | optional | — | — |  |
| `gateway.rateLimits.orgConnPerMin` | int | optional | — | — |  |
| `gateway.rateLimits.orgMaxConcurrentClients` | int | optional | — | — |  |
| `gateway.rateLimits.agentConnPerMin` | int | optional | — | — |  |
| `gateway.redisUrl` | secret ref | optional | — | — |  |

### `agent`

| Field | Type | Required | Default | Env equivalent | Notes |
|---|---|---|---|---|---|
| `agent` | object/list | optional | — | — |  |
| `agent.listen` | string | optional | — | `CURLIX_AGENT_LISTEN` |  |
| `agent.upstream` | string | optional | — | `CURLIX_AGENT_UPSTREAM` |  |
| `agent.dbType` | string | optional | postgres | `CURLIX_AGENT_DB_TYPE` |  |
| `agent.injectCredentials` | bool | optional | — | — |  |
| `agent.credentialExchangeUrl` | string | optional | — | — |  |
| `agent.k8s` | object/list | optional | — | — |  |
| `agent.k8s.kubeconfig` | string | optional | — | — |  |
| `agent.k8s.context` | string | optional | — | — |  |
| `agent.k8s.binary` | string | optional | — | — |  |
| `agent.k8s.apiListenAddr` | string | optional | — | — |  |
| `agent.k8s.apiUpstreamAddr` | string | optional | — | — |  |
| `agent.dispatch` | object/list | optional | — | — |  |
| `agent.dispatch.targetsJson` | string | optional | — | — |  |
| `agent.dispatch.maxSessions` | int | optional | — | — |  |
| `agent.dispatch.dbUser` | string | optional | — | — |  |
| `agent.dispatch.dbPassword` | secret ref | optional | — | — |  |
| `agent.httpListeners` | object/list | optional | — | — |  |
| `agent.httpListeners[].name` | string | optional | — | — |  |
| `agent.httpListeners[].listen` | string | optional | — | — |  |
| `agent.httpListeners[].upstream` | string | optional | — | — |  |
| `agent.httpListeners[].upstreamToken` | secret ref | optional | — | — |  |
| `agent.httpListeners[].callers` | object/list | optional | — | — |  |
| `agent.httpListeners[].callers[].name` | string | optional | — | — |  |
| `agent.httpListeners[].callers[].token` | secret ref | optional | — | — |  |
| `agent.httpListeners[].callers[].oidc` | object/list | optional | — | — |  |
| `agent.httpListeners[].callers[].requireGrant` | bool | optional | — | — |  |
| `agent.httpListeners[].callers[].safetyRules` | object/list | optional | — | — |  |
| `agent.httpListeners[].callers[].safetyRules.readOnly` | bool | optional | — | — |  |
| `agent.httpListeners[].callers[].safetyRules.writeAction` | string | optional | — | — | block (default) | hold | allow |
| `agent.httpListeners[].callers[].safetyRules.allowedPaths` | list of string | optional | — | — |  |
| `agent.httpListeners[].callers[].safetyRules.blockedPaths` | list of string | optional | — | — |  |
| `agent.httpListeners[].callers[].safetyRules.allowedMethods` | list of string | optional | — | — |  |
| `agent.httpListeners[].callers[].safetyRules.denyWords` | list of string | optional | — | — |  |
| `agent.httpListeners[].masking` | object/list | optional | — | — |  |
| `agent.httpListeners[].masking.enabled` | bool | optional | — | — |  |
| `agent.httpListeners[].masking.entities` | list of string | optional | — | — |  |
| `agent.httpListeners[].masking.fields` | list of string | optional | — | — |  |
| `agent.httpListeners[].analyzer` | object/list | optional | — | — |  |
| `agent.httpListeners[].analyzer.holdAt` | int | optional | — | — |  |
| `agent.httpListeners[].analyzer.blockAt` | int | optional | — | — |  |
| `agent.httpListeners[].approverToken` | secret ref | optional | — | — |  |
| `agent.httpListeners[].approverOidc` | object/list | optional | — | — |  |
| `agent.httpListeners[].approvalTtl` | string | optional | — | — |  |
| `agent.httpListeners[].maxPending` | int | optional | — | — |  |
| `agent.httpListeners[].maxRequestBytes` | int | optional | — | — |  |
| `agent.httpListeners[].maxResponseBytes` | int | optional | — | — |  |
| `agent.httpListeners[].upstreamTimeout` | string | optional | — | — |  |
| `agent.httpListeners[].upstreamInsecureSkipVerify` | bool | optional | — | — |  |
| `agent.mcpListeners` | object/list | optional | — | — |  |
| `agent.mcpListeners[].name` | string | optional | — | — |  |
| `agent.mcpListeners[].listen` | string | optional | — | — |  |
| `agent.mcpListeners[].upstream` | string | optional | — | — |  |
| `agent.mcpListeners[].upstreamToken` | secret ref | optional | — | — |  |
| `agent.mcpListeners[].callers` | object/list | optional | — | — |  |
| `agent.mcpListeners[].callers[].name` | string | optional | — | — |  |
| `agent.mcpListeners[].callers[].token` | secret ref | optional | — | — |  |
| `agent.mcpListeners[].callers[].requireGrant` | bool | optional | — | — |  |
| `agent.mcpListeners[].tools` | object/list | optional | — | — |  |
| `agent.mcpListeners[].tools[].name` | string | optional | — | — |  |
| `agent.mcpListeners[].tools[].action` | string | optional | — | — | allow | block | hold |
| `agent.mcpListeners[].defaultAction` | string | optional | — | — | block (default) | hold | allow |
| `agent.mcpListeners[].analyzer` | object/list | optional | — | — |  |
| `agent.mcpListeners[].analyzer.holdAt` | int | optional | — | — |  |
| `agent.mcpListeners[].analyzer.blockAt` | int | optional | — | — |  |
| `agent.mcpListeners[].masking` | object/list | optional | — | — |  |
| `agent.mcpListeners[].masking.enabled` | bool | optional | — | — |  |
| `agent.mcpListeners[].masking.entities` | list of string | optional | — | — |  |
| `agent.mcpListeners[].masking.fields` | list of string | optional | — | — |  |
| `agent.mcpListeners[].approverToken` | secret ref | optional | — | — |  |
| `agent.mcpListeners[].slack` | object/list | optional | — | — |  |
| `agent.mcpListeners[].slack.botToken` | secret ref | optional | — | — |  |
| `agent.mcpListeners[].slack.signingSecret` | secret ref | optional | — | — |  |
| `agent.mcpListeners[].slack.channel` | string | optional | — | — |  |
| `agent.mcpListeners[].slack.approverUserIds` | list of string | optional | — | — |  |
| `agent.mcpListeners[].slack.apiBaseUrl` | string | optional | — | — |  |
| `agent.mcpListeners[].teams` | object/list | optional | — | — |  |
| `agent.mcpListeners[].teams.appId` | string | optional | — | — |  |
| `agent.mcpListeners[].teams.appPassword` | secret ref | optional | — | — |  |
| `agent.mcpListeners[].teams.serviceUrl` | string | optional | — | — |  |
| `agent.mcpListeners[].teams.conversationId` | string | optional | — | — |  |
| `agent.mcpListeners[].teams.approverIds` | list of string | optional | — | — |  |
| `agent.mcpListeners[].teams.tokenUrl` | string | optional | — | — |  |
| `agent.mcpListeners[].teams.issuer` | string | optional | — | — |  |
| `agent.mcpListeners[].teams.jwksUrl` | string | optional | — | — |  |
| `agent.mcpListeners[].approvalTtl` | string | optional | — | — |  |
| `agent.mcpListeners[].maxPending` | int | optional | — | — |  |
| `agent.mcpListeners[].maxRequestBytes` | int | optional | — | — |  |
| `agent.mcpListeners[].maxResponseBytes` | int | optional | — | — |  |
| `agent.mcpListeners[].upstreamTimeout` | string | optional | — | — |  |
| `agent.mcpListeners[].upstreamInsecureSkipVerify` | bool | optional | — | — |  |
| `agent.grpcListeners` | object/list | optional | — | — |  |
| `agent.grpcListeners[].name` | string | optional | — | — |  |
| `agent.grpcListeners[].listen` | string | optional | — | — |  |
| `agent.grpcListeners[].upstream` | string | optional | — | — |  |
| `agent.grpcListeners[].upstreamToken` | secret ref | optional | — | — |  |
| `agent.grpcListeners[].callers` | object/list | optional | — | — |  |
| `agent.grpcListeners[].callers[].name` | string | optional | — | — |  |
| `agent.grpcListeners[].callers[].token` | secret ref | optional | — | — |  |
| `agent.grpcListeners[].callers[].requireGrant` | bool | optional | — | — |  |
| `agent.grpcListeners[].callers[].safetyRules` | object/list | optional | — | — |  |
| `agent.grpcListeners[].callers[].safetyRules.readOnly` | bool | optional | — | — |  |
| `agent.grpcListeners[].callers[].safetyRules.writeAction` | string | optional | — | — | block (default) | hold | allow |
| `agent.grpcListeners[].callers[].safetyRules.allowedMethods` | list of string | optional | — | — |  |
| `agent.grpcListeners[].callers[].safetyRules.blockedMethods` | list of string | optional | — | — |  |
| `agent.grpcListeners[].masking` | object/list | optional | — | — |  |
| `agent.grpcListeners[].masking.enabled` | bool | optional | — | — |  |
| `agent.grpcListeners[].masking.entities` | list of string | optional | — | — |  |
| `agent.grpcListeners[].masking.fields` | list of int | optional | — | — | protobuf field numbers, any depth |
| `agent.grpcListeners[].masking.strict` | bool | optional | — | — |  |
| `agent.grpcListeners[].analyzer` | object/list | optional | — | — |  |
| `agent.grpcListeners[].analyzer.holdAt` | int | optional | — | — |  |
| `agent.grpcListeners[].analyzer.blockAt` | int | optional | — | — |  |
| `agent.grpcListeners[].approverToken` | secret ref | optional | — | — |  |
| `agent.grpcListeners[].approverListen` | string | optional | — | — |  |
| `agent.grpcListeners[].approvalTtl` | string | optional | — | — |  |
| `agent.grpcListeners[].maxPending` | int | optional | — | — |  |
| `agent.grpcListeners[].maxMessageBytes` | int | optional | — | — |  |
| `agent.grpcListeners[].upstreamTls` | bool | optional | — | — |  |
| `agent.grpcListeners[].upstreamCaFile` | string | optional | — | — |  |
| `agent.grpcListeners[].upstreamServerName` | string | optional | — | — |  |
| `agent.grpcListeners[].upstreamInsecureSkipVerify` | bool | optional | — | — |  |
| `agent.grpcListeners[].listenCertFile` | string | optional | — | — |  |
| `agent.grpcListeners[].listenKeyFile` | string | optional | — | — |  |
| `agent.sqlListeners` | object/list | optional | — | — |  |
| `agent.sqlListeners[].name` | string | optional | — | — |  |
| `agent.sqlListeners[].dialect` | string | optional | — | — | clickhouse | oracle | spanner |
| `agent.sqlListeners[].listen` | string | optional | — | — |  |
| `agent.sqlListeners[].upstream` | string | optional | — | — |  |
| `agent.sqlListeners[].clientToken` | secret ref | optional | — | — |  |
| `agent.sqlListeners[].upstreamUser` | string | optional | — | — |  |
| `agent.sqlListeners[].upstreamPassword` | secret ref | optional | — | — |  |
| `agent.sqlListeners[].upstreamToken` | secret ref | optional | — | — |  |
| `agent.sqlListeners[].upstreamDatabase` | string | optional | — | — |  |
| `agent.sqlListeners[].writeAction` | string | optional | — | — | block (default) | hold | allow |
| `agent.sqlListeners[].masking` | object/list | optional | — | — |  |
| `agent.sqlListeners[].masking.enabled` | bool | optional | — | — |  |
| `agent.sqlListeners[].masking.entities` | list of string | optional | — | — |  |
| `agent.sqlListeners[].masking.fields` | list of string | optional | — | — |  |
| `agent.sqlListeners[].statementGate` | object/list | optional | — | — |  |
| `agent.sqlListeners[].statementGate.holdAt` | int | optional | — | — |  |
| `agent.sqlListeners[].statementGate.blockAt` | int | optional | — | — |  |
| `agent.sqlListeners[].statementGate.approverToken` | secret ref | optional | — | — |  |
| `agent.sqlListeners[].statementGate.approverListen` | string | optional | — | — |  |
| `agent.sqlListeners[].statementGate.approvalTtl` | string | optional | — | — |  |
| `agent.sqlListeners[].statementGate.maxPending` | int | optional | — | — |  |
| `agent.sqlListeners[].maxRequestBytes` | int | optional | — | — |  |
| `agent.sqlListeners[].maxResponseBytes` | int | optional | — | — |  |
| `agent.sqlListeners[].upstreamTimeout` | string | optional | — | — |  |
| `agent.sqlListeners[].upstreamInsecureSkipVerify` | bool | optional | — | — |  |
| `agent.sshListeners` | object/list | optional | — | — |  |
| `agent.sshListeners[].name` | string | optional | — | — |  |
| `agent.sshListeners[].listen` | string | optional | — | — |  |
| `agent.sshListeners[].upstream` | string | optional | — | — |  |
| `agent.sshListeners[].upstreamUser` | string | optional | — | — |  |
| `agent.sshListeners[].upstreamPassword` | secret ref | optional | — | — |  |
| `agent.sshListeners[].upstreamKeyFile` | string | optional | — | — |  |
| `agent.sshListeners[].upstreamHostKey` | string | optional | — | — |  |
| `agent.sshListeners[].upstreamInsecureSkipVerify` | bool | optional | — | — |  |
| `agent.sshListeners[].hostKeyFile` | string | optional | — | — |  |
| `agent.sshListeners[].callers` | object/list | optional | — | — |  |
| `agent.sshListeners[].callers[].name` | string | optional | — | — |  |
| `agent.sshListeners[].callers[].authorizedKeys` | list of string | optional | — | — |  |
| `agent.sshListeners[].callers[].password` | secret ref | optional | — | — |  |
| `agent.sshListeners[].blockedPatterns` | list of string | optional | — | — |  |
| `agent.sshListeners[].holdPatterns` | list of string | optional | — | — |  |
| `agent.sshListeners[].analyzer` | object/list | optional | — | — |  |
| `agent.sshListeners[].analyzer.holdAt` | int | optional | — | — |  |
| `agent.sshListeners[].analyzer.blockAt` | int | optional | — | — |  |
| `agent.sshListeners[].approverToken` | secret ref | optional | — | — |  |
| `agent.sshListeners[].approverListen` | string | optional | — | — |  |
| `agent.sshListeners[].approvalTtl` | string | optional | — | — |  |
| `agent.sshListeners[].maxPending` | int | optional | — | — |  |
| `agent.sshListeners[].allowedSubsystems` | list of string | optional | — | — |  |
| `agent.sshListeners[].allowPortForward` | bool | optional | — | — |  |
| `agent.sshListeners[].dialTimeout` | string | optional | — | — |  |
| `agent.sshListeners[].maxSessions` | int | optional | — | — |  |
| `agent.rdpListeners` | object/list | optional | — | — |  |
| `agent.rdpListeners[].name` | string | optional | — | — |  |
| `agent.rdpListeners[].listen` | string | optional | — | — |  |
| `agent.rdpListeners[].upstream` | string | optional | — | — |  |
| `agent.rdpListeners[].allowedUsers` | list of string | optional | — | — |  |
| `agent.rdpListeners[].blockedUsers` | list of string | optional | — | — |  |
| `agent.rdpListeners[].requireNla` | bool | optional | — | — |  |
| `agent.rdpListeners[].strict` | bool | optional | — | — |  |
| `agent.rdpListeners[].handshakeTimeout` | string | optional | — | — |  |
| `agent.rdpListeners[].dialTimeout` | string | optional | — | — |  |
| `agent.rdpListeners[].idleTimeout` | string | optional | — | — |  |
| `agent.rdpListeners[].maxSessionDuration` | string | optional | — | — |  |
| `agent.rdpListeners[].maxSessions` | int | optional | — | — |  |
| `agent.plugins` | object/list | optional | — | — |  |
| `agent.plugins[].name` | string | optional | — | — |  |
| `agent.plugins[].path` | string | optional | — | — |  |
| `agent.plugins[].hooks` | list of string | optional | — | — |  |
| `agent.plugins[].enforced` | bool | optional | — | — |  |
| `agent.plugins[].timeout` | string | optional | — | — |  |
| `agent.plugins[].memoryPages` | int | optional | — | — |  |
| `agent.plugins[].maxOutputBytes` | int | optional | — | — |  |
| `agent.statementGate` | object/list | optional | — | — |  |
| `agent.statementGate.holdAt` | int | optional | — | — |  |
| `agent.statementGate.blockAt` | int | optional | — | — |  |
| `agent.statementGate.approverToken` | secret ref | optional | — | — |  |
| `agent.statementGate.approverListen` | string | optional | — | — |  |
| `agent.statementGate.approvalTtl` | string | optional | — | — |  |
| `agent.statementGate.maxPending` | int | optional | — | — |  |
| `agent.statementGate.storeDir` | string | optional | — | — |  |
| `agent.statementGate.slack` | object/list | optional | — | — |  |
| `agent.recording` | object/list | optional | — | — |  |
| `agent.recording.enabled` | bool | optional | — | — |  |
| `agent.recording.dir` | string | optional | — | — |  |
| `agent.recording.retention` | string | optional | — | — |  |
| `agent.recording.maxSummaryBytes` | int | optional | — | — |  |
| `agent.accessGrants` | object/list | optional | — | — |  |
| `agent.accessGrants.enabled` | bool | optional | — | — |  |
| `agent.accessGrants.listen` | string | optional | — | — |  |
| `agent.accessGrants.dir` | string | optional | — | — |  |
| `agent.accessGrants.approverToken` | secret ref | optional | — | — |  |
| `agent.accessGrants.requesterToken` | secret ref | optional | — | — |  |
| `agent.accessGrants.approverOidc` | object/list | optional | — | — |  |
| `agent.accessGrants.maxTtl` | string | optional | — | — |  |
| `agent.accessGrants.defaultTtl` | string | optional | — | — |  |
| `agent.accessGrants.requestTtl` | string | optional | — | — |  |
| `agent.accessGrants.resources` | list of string | optional | — | — |  |
| `agent.auth` | object/list | optional | — | — |  |
| `agent.auth.listen` | string | optional | — | — |  |
| `agent.auth.saml` | object/list | optional | — | — |  |
| `agent.auth.scim` | object/list | optional | — | — |  |
| `agent.auth.scim.token` | secret ref | optional | — | — |  |
| `agent.statementGate.slack.botToken` | secret ref | optional | — | — | Slack bot token |
| `agent.statementGate.slack.signingSecret` | secret ref | optional | — | — | Slack signing secret |
| `agent.statementGate.slack.channel` | string | optional | — | — | channel id |
| `agent.statementGate.slack.approverUserIds` | list of string | optional | — | — | allowed approver user ids |
| `agent.statementGate.slack.apiBaseUrl` | string | optional | — | — | Slack API base override |
| `agent.auth.saml.entityId` | string | optional | — | — | SP entity id |
| `agent.auth.saml.acsUrl` | string | optional | — | — | assertion consumer URL |
| `agent.auth.saml.idpEntityId` | string | optional | — | — | IdP entity id |
| `agent.auth.saml.idpSsoUrl` | string | optional | — | — | IdP SSO URL |
| `agent.auth.saml.idpCertFile` | string | optional | — | — | IdP cert file (public) |
| `agent.auth.saml.spCertFile` | string | optional | — | — | SP cert file |
| `agent.auth.saml.groups` | list of string | optional | — | — | allowed groups |
| `agent.auth.saml.groupAttribute` | string | optional | — | — | group attribute |
| `agent.auth.saml.allowInsecureHttp` | bool | optional | — | — | allow http (dev only) |

### `targets`

| Field | Type | Required | Default | Env equivalent | Notes |
|---|---|---|---|---|---|
| `targets` | object/list | optional | — | — |  |
| `targets[].name` | string | optional | — | — |  |
| `targets[].addr` | string | optional | — | — |  |
| `targets[].type` | string | optional | — | — |  |
| `targets[].dbType` | string | optional | — | — |  |
| `targets[].listen` | string | optional | — | — |  |

### `tls`

| Field | Type | Required | Default | Env equivalent | Notes |
|---|---|---|---|---|---|
| `tls` | object/list | optional | — | — |  |
| `tls.caBundleFile` | string | optional | — | — |  |
| `tls.certFile` | string | optional | — | — |  |
| `tls.keyFile` | string | optional | — | — |  |
| `tls.insecureSkipVerify` | bool | optional | — | — |  |
| `tls.upstreamMode` | string | optional | — | `CURLIX_AGENT_UPSTREAM_TLS` |  |
| `tls.upstreamCaFile` | string | optional | — | `CURLIX_AGENT_UPSTREAM_TLS_CA_FILE` |  |
| `tls.upstreamServerName` | string | optional | — | `CURLIX_AGENT_UPSTREAM_TLS_SERVER_NAME` |  |

### `masking`

| Field | Type | Required | Default | Env equivalent | Notes |
|---|---|---|---|---|---|
| `masking` | object/list | optional | — | — |  |
| `masking.mode` | string | optional | strict | `CURLIX_AGENT_MASK_MODE` |  |
| `masking.analyzeUrl` | string | optional | — | `CURLIX_AGENT_MASK_ANALYZE_URL` |  |
| `masking.anonymizeUrl` | string | optional | — | `CURLIX_AGENT_MASK_ANONYMIZE_URL` |  |
| `masking.language` | string | optional | en | `CURLIX_AGENT_MASK_LANGUAGE` |  |
| `masking.entities` | list of string | optional | — | `CURLIX_AGENT_MASK_ENTITIES` |  |
| `masking.ignored` | list of string | optional | — | `CURLIX_AGENT_MASK_IGNORED_ENTITIES` | subtracted from entities/default set |
| `masking.ner.enabled` | bool | optional | — | `CURLIX_AGENT_MASK_NER_ENABLED` |  |
| `masking.ner.modelsDir` | string | optional | — | `CURLIX_AGENT_MASK_NER_MODELS_DIR` | missing model fails closed when enabled |
| `masking.ner.threads` | int | optional | — | `CURLIX_AGENT_MASK_NER_THREADS` | >= 1 |
| `masking.rules` | object/list | optional | — | — | same strategies as `mask.rules` |
| `masking.rules[].name` | string | optional | — | — |  |
| `masking.rules[].entity` | string | optional | — | — |  |
| `masking.rules[].entities` | list of string | optional | — | — |  |
| `masking.rules[].strategy` | string | optional | redact | — | redact | partial | hash | mask |
| `masking.rules[].keepLast` | int | optional | 4 | — | partial only, 0-64 |
| `masking.rules[].maskChar` | string | optional | * | — | partial/mask, single character |
| `masking.rules[].salt` | secret ref | optional | — | — | hash only, secret reference only |
| `masking.allowList` | list of string | optional | — | `CURLIX_AGENT_MASK_ALLOW_LIST` |  |
| `masking.overlayFile` | string | optional | — | — |  |
| `masking.recognizersFile` | string | optional | — | `CURLIX_AGENT_MASK_RECOGNIZERS_FILE` |  |
| `masking.llm.enabled` | bool | optional | — | — | opt-in; writing block enables unless false |
| `masking.llm.endpoint` | string | required* | — | `CURLIX_AGENT_LABELLER_LLM_ENDPOINT` | required when set; http(s), no credentials/fragment/metadata host |
| `masking.llm.model` | string | optional | — | — | model name |
| `masking.llm.categories` | list of string | required* | — | `CURLIX_AGENT_LABELLER_LLM_CATEGORIES` | required label taxonomy, e.g. [pii, secret, financial] |
| `masking.llm.apiKey` | secret ref | optional | — | `CURLIX_AGENT_LABELLER_LLM_API_KEY` | secret reference only |
| `masking.llm.minConfidence` | number | optional | 0.5 | `CURLIX_AGENT_LABELLER_LLM_MIN_CONFIDENCE` | default 0.5 |
| `masking.llm.timeout` | string | optional | — | — | duration |

### `observability`

| Field | Type | Required | Default | Env equivalent | Notes |
|---|---|---|---|---|---|
| `observability` | object/list | optional | — | — |  |
| `observability.logLevel` | string | optional | info | `CURLIX_AGENT_LOG_LEVEL` |  |
| `observability.sessionReplayEnabled` | bool | optional | — | — |  |
| `observability.sessionReplayMaxBytes` | int | optional | — | — |  |

### `env`

| Field | Type | Required | Default | Env equivalent | Notes |
|---|---|---|---|---|---|
| `env` | map | optional | — | — |  |

### `oidc`

| Field | Type | Required | Default | Env equivalent | Notes |
|---|---|---|---|---|---|
| `oidc.issuer` | string | optional | — | — | OIDC issuer |
| `oidc.audience` | string | optional | — | — | expected audience |
| `oidc.jwksUrl` | string | optional | — | — | JWKS URL |
| `oidc.groups` | list of string | optional | — | — | allowed groups |
| `oidc.groupClaim` | string | optional | — | — | group claim name |
| `oidc.allowInsecureHttp` | bool | optional | — | — | allow http issuer (dev only) |
## Naming

One name per surface; there are no aliases.

| Surface | Name |
|---|---|
| Binary | `curlix` |
| Roles | `sidecar` (default), `agent`, `gateway` |
| Env | `CURLIX_AGENT_*`, `CURLIX_GATEWAY_*`, `CURLIX_AGENT_KEY` |
| Config file | `curlix.yaml` |
| DSN | `curlix://…?agent_id=` |
| Image | `ghcr.io/curlix-io/curlix` |
| Helm chart | `deploy/helm/curlix-agent` |

Ports and hosts: [gateway-ports.md](gateway-ports.md).
