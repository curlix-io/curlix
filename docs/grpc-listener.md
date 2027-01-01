# Generic gRPC proxy

The Curlix Agent can run a generic gRPC proxy listener next to an
upstream gRPC service. It forwards any service/method without a
compiled service descriptor, and enforces caller identity, method
safety rules, local risk scoring with hold/block, and response masking
on every call.

```
caller ──caller token──▶ Agent gRPC listener ──▶ upstream gRPC service
                           │ safetyRules: read-only / write hold / write block
                           │ response masking: entities + field numbers
                           │ held writes: local approval before forwarding
                           └ audit: one JSON record per decision (stdout)
```

## Configuration

YAML, under `agent.grpcListeners` (tokens are `{env:}`/`{file:}`
secret refs, never inline). Full example: `examples/grpc-listener/`.

| Field | Meaning |
|---|---|
| `name` | Listener name (audit records) |
| `listen` | `host:port` to bind, e.g. `127.0.0.1:18082` |
| `upstream` | Upstream gRPC `host:port`, e.g. `api.internal:50051` |
| `upstreamToken` | Secret ref; sent upstream as `authorization: Bearer …`. The caller token is never forwarded |
| `callers[]` | `name`, `token` (secret ref, ≥16 chars), `safetyRules`, optional `requireGrant` (current approved access grant required; see `recording-and-grants.md`) |
| `callers[].safetyRules.readOnly` | Block every write/unknown-verb method |
| `callers[].safetyRules.writeAction` | `block` (default) \| `hold` \| `allow` |
| `callers[].safetyRules.allowedMethods` / `blockedMethods` | Method patterns: exact `/pkg.Service/Method` or `/*` prefix; blocked wins |
| `masking.entities` | Detector entities masked in response string fields: `EMAIL_ADDRESS`, `PHONE_NUMBER`, `CREDIT_CARD`, `US_SSN`, `IP_ADDRESS`, `IBAN_CODE`, `CRYPTO`, `DATE_OF_BIRTH`, or `*` for the default set |
| `masking.fields` | Protobuf field numbers redacted at any depth |
| `masking.strict` | Refuse a response with an opaque length-delimited field that is neither text nor a nested message, instead of forwarding it uninspected |
| `masking.enabled` | Set `false` to disable masking explicitly |
| `analyzer.holdAt` / `analyzer.blockAt` | Local risk-score thresholds (1–100, hold below block). Scoring always runs into the audit record; thresholds additionally hold/block. Unset = audit-only |
| `approverToken` / `approverListen` | Secret ref + `host:port` for the approval API. Required when any caller can hold a write or `analyzer.holdAt` is set |
| `approvalTtl` | Held-call lifetime (default `15m`) |
| `maxPending`, `maxMessageBytes` | Bounds (defaults 256, 4 MiB per message) |
| `upstreamTls`, `upstreamCaFile`, `upstreamServerName` | Dial the upstream with TLS (system roots unless a CA file is set) |
| `upstreamInsecureSkipVerify` | Development only: skip upstream certificate verification |
| `listenCertFile` / `listenKeyFile` | Terminate TLS on the listener |

The same listeners can be supplied as JSON via
`CURLIX_AGENT_GRPC_LISTENERS`. The value contains caller tokens and
is redacted in `config print`.

## Behavior

- **Identity.** `authorization: Bearer <caller token>` metadata (or
  `x-curlix-caller-token`) maps to the caller name. Unknown token →
  `Unauthenticated`; the upstream is never contacted. Caller
  credentials are stripped before forwarding; other metadata is
  copied, and `upstreamToken` is injected when configured.
- **Grants and recording.** A caller with `requireGrant: true` needs
  a current approved access grant for (caller name, listener name)
  before safety rules or the upstream; no grant is `PermissionDenied`.
  When `agent.recording` is configured, gate decisions (allow, block,
  hold, approved) are captured in the hash-chained session log
  (`statement-gate-grpc`, fail-closed on allow), and unauthenticated,
  safety rule, no-grant, and malformed denials are captured per
  caller+listener (`grpc-<listener>-<caller>`). See
  `recording-and-grants.md`.
- **SafetyRules.** Methods are classified by verb: `Get`/`List`/
  `Watch`/`Search`/… are reads; `Create`/`Update`/`Delete`/… are
  writes; an unrecognized verb is treated as a write (fail closed).
  Writes are blocked unless the caller sets `writeAction: hold` or
  `allow`, and `readOnly: true` blocks writes regardless. Blocked →
  `PermissionDenied`.
- **Hold.** A held call is not forwarded upstream in any form until
  an approver decides. The first request message is read locally so
  the approval binds to the exact call (audit carries its hash).
  Approver API on `approverListen` (approver token required):
  `GET /_curlix/statements` lists pending calls (method, caller,
  score/rules — never payload), and
  `POST /_curlix/statements/{id}/approve|reject` decides. Rejection,
  expiry, or a full pending queue fails closed; held calls are lost
  on agent restart (they then never run). Unlike the HTTP listener,
  the caller waits on the open RPC instead of receiving an
  approval id.
- **Risk analyzer.** Every call is scored locally by deterministic
  rules (method verb and service shape: deletes, writes, unknown
  verbs, admin/credential/export/sensitive services) into a 0–100
  `risk_score` with `risk_level` and fired `risk_rules` in the audit
  record — names and numbers only, never payload. With
  `analyzer.holdAt`/`analyzer.blockAt` set, a safety-rule-allowed call
  at/above `holdAt` waits for approval and at/above `blockAt` is
  refused. The analyzer only tightens.
- **Masking.** Responses are masked schema-free over the protobuf
  wire format: length-delimited fields holding printable UTF-8 are
  entity-masked as strings, other length-delimited fields that parse
  as nested messages are walked recursively, and configured field
  numbers are redacted at any depth. Unchanged fields keep their
  exact original bytes. Opaque bytes that are neither text nor a
  nested message pass through unless `masking.strict: true`, which
  refuses the response (`Internal`) instead. Upstream error messages
  are entity-masked when masking is configured. Request payloads are
  forwarded as sent (after safety rules/approval); masking covers
  responses only.
- **Streaming.** Unary, client-streaming, server-streaming, and
  bidirectional calls are proxied; each response message is masked.
  Upstream headers/trailers and status codes pass through.

## Limits

- No service descriptor is used, so field-name masking is not
  available; use `masking.fields` (field numbers) plus entities.
- Method classification is a verb heuristic. Pin sensitive services
  with `allowedMethods`/`blockedMethods` rather than relying on
  verbs alone.
- Approvals are local to the agent process; there is no control-plane
  approval integration for this listener yet.

## Local proof harness

`bash e2e/proof/run.sh grpc` proves mask/hold/block against a generic
local gRPC upstream. Fixture proof only; see `e2e/proof/README.md`.
