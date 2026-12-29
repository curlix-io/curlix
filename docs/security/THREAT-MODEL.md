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
