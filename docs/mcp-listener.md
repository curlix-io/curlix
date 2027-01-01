# Governed MCP listener

The Curlix Sidecar can run an MCP (Model Context Protocol)
listener: an MCP client calls tools through this listener instead of
reaching an upstream MCP server directly, and every `tools/call` is
judged against tool policy before anything runs. Run it with
`curlix sidecar --config curlix.yaml` — no Gateway or control plane.
(The same `agent.mcpListeners` config also runs under the Agent +
Gateway option; see [sidecar.md](sidecar.md).)

```
MCP client ──caller token──▶ Sidecar MCP listener ──▶ upstream MCP server
                               │ tool policy: allow / block / hold (default block)
                               │ held calls: exact-call approval, local, Slack, or Teams
                               │ response masking: entities + fields
                               └ audit: one JSON record per decision (stdout)
```

## Configuration

YAML, under `agent.mcpListeners`. Every secret is a `{env:}`/`{file:}`
reference, never an inline value. Full example:
`examples/mcp-listener/curlix.yaml`.

| Field | Meaning |
|---|---|
| `name` | Listener name (audit + `X-Curlix-Listener` header) |
| `listen` | `host:port` to bind, e.g. `127.0.0.1:18090` |
| `upstream` | Upstream MCP server URL, e.g. `https://tools.internal/mcp`. Credentials must not be embedded |
| `upstreamToken` | Secret ref; sent upstream as `Authorization: Bearer …`. The caller token is never forwarded |
| `callers[]` | `name`, `token` (secret ref, ≥16 chars), optional `requireGrant` (current approved access grant required; see `recording-and-grants.md`) |
| `tools[]` | `name` (exact, or prefix ending in `*`, e.g. `read_*`) and `action`: `allow` \| `block` \| `hold`. Most specific match wins; ties fail closed |
| `defaultAction` | Judges tools with no matching rule: `block` (default), `hold`, or `allow` |
| `analyzer.holdAt` / `analyzer.blockAt` | Risk-score thresholds (1–100) tightening tool policy: at/above `holdAt` an allowed call is held for exact-call approval; at/above `blockAt` it is blocked. Scoring always runs into held/audit records |
| `masking.entities` | Detector entities masked in response strings: `EMAIL_ADDRESS`, `PHONE_NUMBER`, `CREDIT_CARD`, `US_SSN`, `IP_ADDRESS`, `IBAN_CODE`, `CRYPTO`, `DATE_OF_BIRTH`, or `*` for the default set |
| `masking.fields` | JSON object keys masked at any depth (case-insensitive) |
| `masking.enabled` | Masking is on unless set to `false` explicitly |
| `approverToken` | Secret ref guarding `/_curlix/approvals/*` (local approvals) |
| `slack.botToken` | Secret ref; Slack bot token used to post approval requests |
| `slack.signingSecret` | Secret ref; verifies signed Slack button callbacks |
| `slack.channel` | Channel id approval requests are posted to |
| `slack.approverUserIds` | Required. Only these Slack user ids may approve or reject |
| `slack.apiBaseUrl` | Optional Slack Web API base override (https; http only on loopback) |
| `teams.appId` | Registered bot app id; also the required callback JWT audience |
| `teams.appPassword` | Secret ref; bot app password for the connector token |
| `teams.serviceUrl` | Connector service URL for the conversation (https; http only on loopback) |
| `teams.conversationId` | Conversation approval cards are posted to |
| `teams.approverIds` | Required. Only these Teams user ids (activity `from.id`) may approve or reject |
| `teams.tokenUrl` / `teams.issuer` / `teams.jwksUrl` | Optional Bot Framework endpoint overrides (sovereign clouds, tests; https, http only on loopback) |
| `approvalTtl` | Held-call lifetime, and the identical-retry window after approval (default `15m`) |
| `maxPending`, `maxRequestBytes`, `maxResponseBytes`, `upstreamTimeout` | Bounds (defaults 256, 1 MiB, 4 MiB, 30s) |
| `upstreamInsecureSkipVerify` | Development only |

The same listeners can be supplied as JSON via
`CURLIX_AGENT_MCP_LISTENERS`. The value contains caller tokens and Slack
secrets (Slack and Teams) and is redacted in `config print`.

## Behavior

- **Identity.** `Authorization: Bearer <caller token>` (or
  `X-Curlix-Caller-Token`) maps to the caller name. The upstream sees
  `X-Curlix-Agent-Identity: <caller>` and `X-Curlix-Listener: <name>`;
  the caller token is never forwarded. Unknown token → `401`.
- **Tool policy.** Each `tools/call` is judged `allow`, `block`, or
  `hold`. A tool with no matching rule gets `defaultAction`, which is
  `block` unless configured otherwise. Blocked tools are also hidden
  from `tools/list`. Only `initialize`, `ping`, `tools/list`,
  `tools/call`, and the `notifications/initialized` /
  `notifications/cancelled` notifications pass; every other JSON-RPC
  method is refused.
- **Risk score (inference advises, policy floor enforces).** Every
  `tools/call` is scored in-process by deterministic rules over the
  tool name, argument key names, and string argument values (values
  are inspected locally, never recorded or sent out). An optional
  inference scorer may raise the score — it receives labels only
  (tool name, argument key names, rules floor) and can never lower
  it; an unavailable scorer fails closed. `analyzer.holdAt` /
  `analyzer.blockAt` only tighten tool policy: a risky allow-listed
  call is held for a human, a blocked call stays blocked. Held
  results, the approver view, Slack messages, and audit records
  carry `risk_score`, `risk_level`, and `risk_rules` — never
  arguments.
- **Held calls and exact-call approval.** A `hold` call does not run.
  The caller gets an MCP tool result with `isError` set and
  `structuredContent` carrying `status: "pending_approval"` and an
  `approval_id`. Approval never executes the call: it authorizes
  exactly one retry of the identical call — same caller, same tool,
  same arguments (key order and whitespace do not matter; any value
  change is a different call, judged from scratch). The retry must
  arrive within `approvalTtl` of the decision, and one approval arms
  one retry only. A rejected call stays rejected for identical retries
  until it expires. Held and approved calls live in memory only and
  are lost on restart, in which case the call never runs.
- **Local approvals.**
  - `GET /_curlix/approvals/{id}` — status (caller or approver token)
  - `POST /_curlix/approvals/{id}/approve` — approver token; arms one
    identical retry
  - `POST /_curlix/approvals/{id}/reject` — approver token; the call
    never runs
  - `GET /_curlix/healthz` — unauthenticated liveness for container probes
- **Slack approvals.** With `slack` configured, each new held call is
  posted to the channel with **Approve exact call** / **Reject**
  buttons. The message shows listener, caller, tool, approval id, call
  fingerprint, and expiry — never tool arguments. If the Slack post
  fails, the hold fails closed instead of sitting pending unasked.
  Button callbacks go to `POST /_curlix/slack/callback` and are
  verified in order: Slack `v0` HMAC signature over the raw body with
  a five-minute timestamp window, payload shape, then the
  `approverUserIds` allowlist. A decision after expiry, or a second
  click, conflicts and changes nothing. Point the Slack app's
  interactivity request URL at this endpoint (terminate TLS in front
  of the listener, as below).
- **Teams approvals.** With `teams` configured, each new held call is
  posted to the configured conversation as an Adaptive Card with
  **Approve exact call** / **Reject** submit actions, showing the same
  payload-free fields as Slack. If the card post fails, the hold fails
  closed. Submit callbacks go to `POST /_curlix/teams/callback` as Bot
  Framework activities and are verified in order: callback JWT
  (issuer `https://api.botframework.com`, audience = `teams.appId`,
  keys from the Bot Framework JWKS), activity shape (`message` on the
  `msteams` channel), then the `approverIds` allowlist. Point the bot
  app's messaging endpoint at this callback (terminate TLS in front of
  the listener). Slack and Teams may both be configured; a held call
  is posted to both and either may decide it.
- **Grants and recording.** A caller with `requireGrant: true` needs a
  current approved access grant for (caller name, listener name)
  before any method runs; no grant is `403` before the upstream. When
  `agent.recording` is configured, every governed decision (allow,
  block, hold, approve, reject, deny reasons) is captured in the
  hash-chained session log (`mcp-<listener>-<caller>`), and an allowed
  call whose recording write fails is refused instead of executing
  unrecorded. See `recording-and-grants.md`.
- **Masking.** Responses (result and error envelopes) are masked:
  configured fields first, then entity patterns in every string. An
  upstream body that is not valid JSON-RPC (plain JSON or a Streamable
  HTTP `text/event-stream` body) is withheld with a generic error
  rather than passed through. Masking covers the response only;
  arguments are forwarded as sent, after policy and approval.
- **Audit.** One JSON record per decision on stdout: listener, caller,
  method, tool, decision (`allow`/`block`/`hold`/`approve`/`reject`/
  deny reasons), status, duration, masked-value count, approval id,
  call fingerprint, and who decided. No arguments, no payloads, no
  tokens, no Slack secrets.
- **Upstream safety.** Redirects are not followed, ambient proxy
  environment is ignored, request/response sizes and timeouts are
  bounded, and upstream errors return a generic error without the
  upstream body. `Mcp-Session-Id` is relayed in both directions.

## Scope and limits (this release)

- Approvals are local to the agent process (plus the Slack channel /
  Teams conversation as the decision surface). There is no shared or persisted approval
  store: a restart drops held and approved calls, which then never run.
- Tool policy is per listener, shared by its callers; run separate
  listeners for caller-specific policy. Policy judges the tool name;
  the analyzer additionally scores argument shape locally.
- The Slack message / Teams card does not update in place after a
  decision; the clicking approver gets a confirmation, and a second
  click is refused.
- Requests are POST-only JSON-RPC (no server-initiated SSE stream).
  Upstream SSE response bodies are decoded; responses are returned as
  JSON.
- Entity masking is the in-process pattern/checksum detector; it does
  not do NER (e.g. person names) unless a field is listed in
  `masking.fields`.
- One upstream per listener; run multiple listeners for multiple MCP
  servers.
- The listener serves plain HTTP; bind it to localhost / the sandbox
  network, or terminate TLS in front of it. Upstream TLS is verified
  by default (`upstreamInsecureSkipVerify` is development-only).

## Local proof harness

`bash e2e/proof/run.sh mcp` proves mask/hold/block plus the
risk-held exact-permit flow against a fixture
MCP upstream, `bash e2e/proof/run.sh slack` proves the Slack
approval flow against a mock Slack Web API with signed callbacks,
`bash e2e/proof/run.sh teams` proves the Teams approval flow against
a mock Bot Framework connector with callback JWTs, and
`bash e2e/proof/run.sh governance` proves recording and grants on
this listener and the gRPC listener. Fixture proof is not live
vendor proof: no real Slack workspace or Teams tenant is contacted.
Real-workspace steps are in `e2e/proof/README.md`.
