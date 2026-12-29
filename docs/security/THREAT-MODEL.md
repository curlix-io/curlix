# Threat model — Curlix (OSS)

Update this file in the same PR as any new listener, protocol, parser, identity flow, integration,
or data store. A threat model without a negative test is a hypothesis.

## Template (copy per feature)

| Field | Answer |
|---|---|
| Feature / change | |
| Assets (data, credentials, control) | |
| Trust boundaries crossed | |
| Attacker capabilities assumed | |
| Abuse cases (auth bypass, cross-tenant, injection, SSRF, XSS, CSRF, replay, DoS, supply chain) | |
| Mitigations in code (file/function) | |
| Negative test proving each mitigation | |
| Residual risk + owner | |
| Rollback / kill switch | |

## Standing boundaries
- Agent runs in the customer network and dials out; Gateway is the central role. Native protocol
  listeners, HTTP/MCP/gRPC listeners, and the approval API are untrusted-input surfaces.
- Masking and policy enforcement happen customer-side before responses leave; unknown lineage or
  unparseable statements fail closed in strict mode.
- Deny by default; verify identity, membership, and role server-side per request. Client-supplied
  tenant/org/role identifiers are untrusted selectors until verified.
- Fail closed on unparseable input, unknown lineage, missing secret/config, failed signature,
  expired approval, or unavailable policy check.
- Secrets never appear in logs, errors, metrics, fixtures, or audit payloads. Audit records carry
  actor, tenant, action, outcome, correlation ID only.
- Parsers of untrusted bytes are fuzzed (`make fuzz`); inputs are size/depth/time capped before
  expensive work.

## Multi native-DB listeners in one Sidecar

| Field | Answer |
|---|---|
| Feature / change | One Sidecar binds many native database listeners (`listeners:` entries: PostgreSQL/MySQL/MongoDB/SQL Server), sharing masking, Safety Rules, statement gate, and the local approver |
| Assets (data, credentials, control) | Upstream credentials and unmasked payloads on every governed listener; approver token |
| Trust boundaries crossed | Caller→each listener, Sidecar→each upstream; listeners share one process, so a parser panic in one connection must not drop the others |
| Attacker capabilities assumed | Malicious or prompt-injected caller on any listener; operator misconfiguration (duplicate/missing listen address) |
| Abuse cases | Silent partial surface (one listener never binds, database reached directly ungoverned); cross-listener confusion (wrong upstream); approver split across processes |
| Mitigations in code | `listenerSpecs` rejects missing/duplicate listen addresses and names; all engines built and all sockets bound before any accept loop serves (`RunListener`); per-connection panic recovery (`recoverConn`); one shared gate/approver built once |
| Negative test proving each mitigation | `TestListenerSpecs` (missing/duplicate listen, duplicate name), `TestRunListenerMultiBindFailureClosesFirst` (second bind failure closes the first listener), `TestSidecarMultiListenersValidate` (duplicate listen rejected at parse) |
| Residual risk + owner | Shared-process blast radius: a fatal runtime fault drops all listeners (fail closed, no passthrough). Owner: maintainer |
| Rollback / kill switch | Remove extra `listeners:` entries; single-listener config is unchanged |
## Slack approval for held statements (statement gate)

| Field | Answer |
|---|---|
| Feature / change | `policy.slack` / `agent.statementGate.slack`: held native-DB statements post Approve/Reject buttons to a Slack channel; signed callbacks decide on the approver listener (`POST /_curlix/slack/callback`) |
| Assets | Held statement execution, Slack bot token + signing secret, statement text (may contain private literals), approver identity |
| Trust boundaries crossed | Sidecar → Slack Web API (outbound HTTPS); Slack → approver listener callback (inbound, untrusted until signature-verified) |
| Attacker capabilities assumed | Can reach the callback URL, replay/forge callbacks, click buttons as a non-approver workspace member, observe the Slack channel |
| Abuse cases | Forged/replayed callback approving a held DELETE; non-allowlisted user deciding; statement literals leaking into Slack; SSRF via `apiBaseUrl`; callback body DoS; second click flipping a decision |
| Mitigations in code | `internal/statementgate/slack.go`: Slack `v0` HMAC signature + 5-minute timestamp window verified before payload parsing; approver user-id allowlist; message carries protocol/risk/rules/hash/expiry only, never statement text; `apiBaseUrl` https-only (http loopback only, no embedded credentials); 64 KiB callback/response caps, 10s outbound timeout; decision is single-shot (`decide` conflicts after first); failed Slack post rejects the hold (fail closed); secrets via `{env:}`/`{file:}` refs, never logged |
| Negative test proving each mitigation | `internal/statementgate/slack_test.go`: bad signature, stale/bad timestamp, non-allowlisted and empty user, unknown action/approval, oversized body, second click, post failure (API refuse/HTTP error/unreadable/transport/encode), message-leak assertion (statement, literal, secrets absent), config validation (short secrets, empty approvers, http/credentialed API base) |
| Residual risk + owner | Approver judges from risk/hash without seeing the statement in Slack (exact text stays on the local approver API); Slack workspace/channel compromise can expose approval metadata and let an allowlisted account decide — owner: operator (channel membership, allowlist hygiene). No real Slack workspace proof yet; mock-API proof only |
| Rollback / kill switch | Remove `policy.slack`; holds revert to approver-token-only (or fail closed if no token configured) |
