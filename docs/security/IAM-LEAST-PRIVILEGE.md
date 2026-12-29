# IAM least privilege — Curlix (OSS)

## Roles
- Agent identity: enroll, heartbeat, receive policy/approvals for its own tenant only.
- Gateway identity: route and audit for bound tenants only; no customer database credentials.
- Release identity: sign and publish artifacts only; no production data access.

## Audit checklist (run `make iam-audit`)
- No wildcard action (`*`, `service:*`) or wildcard resource on write paths without a dated,
  owned exception.
- Every role maps to one workload and one environment; no shared human/service roles.
- Human access is short-lived, MFA-backed, and reviewed on a schedule; break-glass use is alarmed.
- CI/deploy identities can only reach their own repo, registry, and environment; production apply
  is a separate, explicitly approved step.
- Secrets access is scoped per service and per environment; read access is audited.
- Remove unused roles/policies/keys; an unused credential is still an attack path.
