# Curlix Agent Rules

- Treat all TLS verification bypasses as local-development-only. Production wire mTLS must set a dedicated server CA bundle and expected server name.
- Never weaken tenant binding, client-certificate validation, bearer-token handling, Kubernetes command policy, or secret redaction without a regression test and security review.
- Keep secrets out of logs, errors, metrics, fixtures, and pull-request descriptions.
- For unsupported masking paths, preserve passthrough only in default mode. Strict mode must reject unparseable or unsupported sensitive paths and include a negative test.
- Any new `CURLIX_*` setting must be documented in `docs/CONFIGURATION.md`, Helm values, and deployment examples.
- Run focused tests plus `make lint`, `make vet`, and `go test -race ./...` before merging security changes.

## Security is a release gate

Sites get hacked through ordinary changes — a new listener, parser, dependency, webhook, or log
line. Treat every change as attack surface.

### Threat model
- Any new listener, protocol, parser, identity flow, integration, or data store updates
  `docs/security/THREAT-MODEL.md` in the same PR: assets, trust boundaries, attacker capabilities,
  abuse cases, mitigations, residual risk, and the negative test proving each mitigation.
- Customer data stays in the customer network on governed paths. The control plane holds policy,
  approvals, and audit metadata — never raw result payloads. State plainly when a path is not
  governed; never imply coverage that was not verified.

### Identity, authorization, tenant isolation
- Deny by default. Verify agent identity, tenant binding, group membership, and role server-side
  on every request; signed claims alone do not prove current membership.
- Never trust client-supplied tenant, agent, role, or resource identifiers. Cross-tenant access
  fails without leaking existence.

### Fail closed
- Unparseable input, unknown data lineage, missing secret/config, failed signature, expired
  approval, or unavailable policy/masking check means reject. No passthrough fallback, no default
  secret, no silent downgrade to a broader identity or weaker masking.

### Injection, SSRF, XSS, CSRF
- Parameterized queries and structured command APIs only; never build shell/SQL strings from input.
- Outbound requests use allowlisted hosts; block private, loopback, and cloud-metadata ranges
  unless the operator explicitly configured that target. Set timeouts and response size caps.
- Browser-facing surfaces ship strict CSP and security headers; cookie-authenticated mutations
  require CSRF protection. Encode all output; never render raw input as HTML.
- Cap input size, nesting depth, and parse time before expensive parsing. Fuzz every parser that
  consumes untrusted bytes (`make fuzz`).

### Secrets, audit, redaction
- Secrets come from environment/file references or an approved secret store only.
- Audit security-relevant actions with actor, tenant, action, outcome, and correlation ID — never
  payloads, tokens, passwords, or raw sensitive values. Test logs/errors/audit for leakage.
- Rotate on suspected exposure. Deleting a leaked secret does not un-leak it.

### Supply chain
- Pin dependencies; review new ones (maintainer, license, transitive tree, install scripts).
- Run `make security` locally before merging: vet, vulnerability scan, SAST, secret scan. A
  skipped scanner is reported, never silently treated as passed.
- Releases ship checksums, an SBOM, and signing/provenance verification steps
  (`docs/security/SUPPLY-CHAIN.md`). Never publish unsigned artifacts as verified.

### Rate limits, proof, incident readiness
- Global plus per-identity/per-tenant limits on auth, approval, and expensive paths; backoff on
  credential guessing; idempotency and exact-call binding on sensitive writes and approvals.
- Security behavior needs negative tests, tenant-isolation tests, fuzzed parsers, and live-path
  proof where claimed. Never copy absolute claims ("never", "every", "compliant") without proof
  on the governed path. Merged is not deployed; deployed is not verified.
- Know `docs/security/INCIDENT-RESPONSE.md` before shipping. Backups are only real after a
  restore drill (`docs/security/BACKUP-RESTORE.md`). IAM follows least privilege
  (`docs/security/IAM-LEAST-PRIVILEGE.md`); audit alerts: `docs/security/AUDIT-ALERTS.md`.
