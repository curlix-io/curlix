# Managed-agent HTTP listener

The Curlix Sidecar can run an HTTP listener for managed
agents: a vendor sandbox whose only allowed host is this listener (in
the customer network) calls a REST API through it, and the listener
enforces identity, Safety Rules, and masking on every call. Run it with
`curlix sidecar --config curlix.yaml` — no Gateway or control plane.
(The same `agent.httpListeners` config also runs under the Agent +
Gateway option; see [sidecar.md](sidecar.md).)

```
managed agent ──caller token──▶ Sidecar HTTP listener ──▶ upstream REST API
                                  │ safetyRules: read-only / write hold / write block
                                  │ response masking: entities + fields
                                  │ held writes: approval_id, local approval
                                  └ audit: one JSON record per decision (stdout)
```

## Configuration

YAML, under `agent.httpListeners` (tokens are `{env:}`/`{file:}` secret
refs, never inline). Full example: `examples/http-listener/`.

| Field | Meaning |
|---|---|
| `name` | Listener name (audit + `X-Curlix-Listener` header) |
| `listen` | `host:port` to bind, e.g. `127.0.0.1:18080` |
| `upstream` | Upstream base URL, e.g. `https://api.internal:8443/v1`. Paths are appended; credentials must not be embedded |
| `upstreamToken` | Secret ref; sent upstream as `Authorization: Bearer …`. The caller token is never forwarded |
| `callers[]` | `name`, exactly one of `token` (secret ref, ≥16 chars) or `oidc`, `safetyRules` |
| `callers[].oidc` | `issuer`, `audience`, `groups` (any-of required), optional `jwksUrl`, `groupClaim` (default `groups`), `allowInsecureHttp` (dev only) |
| `callers[].safetyRules.readOnly` | Block every non-read method |
| `callers[].safetyRules.writeAction` | `block` (default) \| `hold` \| `allow` |
| `callers[].safetyRules.allowedPaths` / `blockedPaths` | Exact paths or `/*` prefixes; blocked wins |
| `callers[].safetyRules.allowedMethods` | Optional method allowlist |
| `callers[].safetyRules.denyWords` | Action names blocked before the upstream, matched normalized across spellings: `terminate-instances` also blocks `Action=TerminateInstances`, and `delete-cluster` / `delete-bucket` block `DELETE /clusters/c1` / `DELETE /my-bucket`. Checked first, reads included; read actions with different names (`DescribeInstances`, `GET /`) pass |
| `callers[].requireGrant` | Require a current approved access grant for (subject, listener); see [`recording-and-grants.md`](recording-and-grants.md) |
| `masking.entities` | Detector entities masked in JSON string values: `EMAIL_ADDRESS`, `PHONE_NUMBER`, `CREDIT_CARD`, `US_SSN`, `IP_ADDRESS`, `IBAN_CODE`, `CRYPTO`, `DATE_OF_BIRTH`, or `*` for the default set |
| `masking.fields` | JSON object keys masked at any depth (case-insensitive) |
| `masking.enabled` | Set `false` to disable masking explicitly |
| `analyzer.holdAt` / `analyzer.blockAt` | Local risk-score thresholds (1–100, hold below block). Scoring always runs into the audit record; thresholds additionally hold/block. Unset = audit-only |
| `approverToken` | Secret ref guarding `/_curlix/approvals/*` |
| `approverOidc` | Same shape as `callers[].oidc`; a verified subject in a configured group may approve/reject. No approver configured disables approval endpoints |
| `approvalTtl` | Held-write lifetime (default `15m`) |
| `maxPending`, `maxRequestBytes`, `maxResponseBytes`, `upstreamTimeout` | Bounds (defaults 256, 1 MiB, 4 MiB, 30s) |

The same listeners can be supplied as JSON via
`CURLIX_AGENT_HTTP_LISTENERS` .
The value contains caller tokens and is redacted in `config print`.

## Behavior

- **Identity.** `Authorization: Bearer <caller token>` (or
  `X-Curlix-Caller-Token`) maps to the caller name. A caller with
  `oidc` instead accepts an OIDC-issued JWT as the bearer credential:
  signature (RS256/384/512, ES256/384 via discovery + JWKS), issuer,
  audience, and expiry are verified in-process, and the subject must
  be in one of the configured `groups` to inherit that caller's
  safety rules (RBAC). The token subject lands in the audit record as
  `identity_subject`; the JWT is never forwarded or logged. The upstream sees
  `X-Curlix-Agent-Identity: <caller>` and `X-Curlix-Listener: <name>`;
  caller credentials and cookies are stripped. Unknown token → `401`.
- **SafetyRules.** `GET`/`HEAD`/`OPTIONS` are reads; everything else is a
  write. Default is fail-closed: writes are blocked unless the caller sets
  `writeAction: hold` or `allow`, and `readOnly: true` blocks writes
  regardless. Blocked → `403 {"error":"blocked_by_safety_rules"}`.
  `denyWords` blocks named actions first, reads included, matched across
  spellings — for an AWS API upstream:
  `denyWords: [delete-bucket, terminate-instances, delete-db-instance, delete-cluster, delete-stack]`
  blocks `Action=TerminateInstances`, `Action=DeleteDBInstance`,
  `Action=DeleteStack`, `DELETE /my-bucket`, and `DELETE /clusters/c1`
  before the upstream, while `Action=DescribeInstances` and `GET /` pass.
- **Masking.** When masking is configured, JSON responses are masked
  (fields first, then entity patterns in every string). A non-JSON or
  malformed upstream body is refused with `502 response_masking_failed`
  rather than passed through. Masking covers the response body only;
  request bodies are forwarded as sent (after safety rules/approval).
- **Risk analyzer.** Every request is scored locally by deterministic
  rules (method + path shape: deletes, writes, admin/credential/export/
  sensitive paths) into a 0–100 `risk_score` with `risk_level`
  (low/medium/high/critical) and fired `risk_rules`. The score is in
  every audit record, the `X-Curlix-Risk-Score`/`X-Curlix-Risk-Level`
  response headers, held-write responses, and approval status — rule
  names and numbers only, never payload text. With
  `analyzer.holdAt`/`analyzer.blockAt` set, a safety-rule-allowed request
  at/above `holdAt` waits for local approval and at/above `blockAt` is
  refused with `403 {"error":"blocked_by_analyzer"}`. The analyzer only
  tightens: safety rule blocks stay final and it never loosens a decision.
  The same rules package (`internal/analyzer`) scores SQL statements
  (destructive DDL, unbounded writes, privilege changes, bulk export,
  sensitive objects) for database paths.
- **Held writes.** `writeAction: hold` returns
  `202 {"status":"pending_approval","approval_id":"appr_…","expires_at":…}`
  and does not call the upstream. An approver approves or rejects:
  - `GET /_curlix/approvals/{id}` — status (caller or approver token)
  - `POST /_curlix/approvals/{id}/approve` — approver token; executes the
    write exactly once and returns the masked upstream response
  - `POST /_curlix/approvals/{id}/reject` — approver token; never executes
  - `GET /_curlix/healthz` — unauthenticated liveness for container probes
- **Audit.** One JSON record per decision on stdout: listener, caller,
  method, entity-masked path, decision (`allow`/`block`/`block_analyzer`/`hold`/`approve`/
  `reject`/deny reasons), status, duration, masked-value count, approval
  id, risk score/level/rules. No payloads, no query strings, no tokens.
- **Upstream safety.** Redirects are returned, not followed; ambient proxy
  environment is ignored; request/response sizes and timeouts are bounded;
  upstream errors return a generic `502` without the upstream body.

## Scope and limits (this release)

- **Approvals are local to the Agent process.** Held writes live in
  memory, expire after `approvalTtl`, and are lost on restart (the write
  then never runs). There is no Cloud Control Plane / Slack approval
  integration yet; the approver is whoever holds `approverToken` in the
  customer network.
- The risk analyzer is deterministic local rules, not a model: it scores
  request/statement shape only and does not inspect bodies or query
  strings. Treat thresholds as a tightening layer over safety rules, not
  a substitute for them.
- Entity masking is the in-process pattern/checksum detector (the same one
  used for database masking); it does not do NER (e.g. person names) unless
  a field is listed in `masking.fields`.
- One upstream per listener; run multiple listeners for multiple APIs.
- The listener serves plain HTTP; bind it to localhost / the sandbox
  network, or terminate TLS in front of it. Upstream TLS is verified by
  default (`upstreamInsecureSkipVerify` is development-only).
