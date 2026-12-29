# Incident response — Curlix (OSS)

## First hour
1. Declare: one incident lead, one scribe, timestamped log. Severity by data exposure and blast
   radius, not by embarrassment.
2. Contain: disable the affected listener/path, revoke agent identities/tokens/keys, block abusive
   identities/IPs at the rate limiter. Prefer reversible containment; preserve evidence first where
   it does not prolong exposure.
3. Preserve: audit logs, correlation IDs, config/binary versions, dependency versions. Do not
   delete logs or rebuild over the only copy.
4. Rotate every secret that could have been exposed. Deleting a leaked secret does not un-leak it.
5. Scope: which tenants, records, credentials, and time window. Assume valid credentials were used
   until proven otherwise.
6. Notify affected customers as required; state what is known, unknown, and next update time. No
   absolute claims before scoping completes.
7. Eradicate + recover from known-good artifacts (verified checksums/signatures), then monitor for
   re-entry with the audit alerts in `AUDIT-ALERTS.md`.
8. Postmortem within 5 business days: timeline, root cause, why controls/tests missed it, dated
   corrective actions with owners. Add the attack as a regression/negative test.

## Contacts and access (fill before an incident)
| Role | Name | Contact | Backup |
|---|---|---|---|
| Incident lead | | | |
| Security | | | |
| Infrastructure | | | |
| Customer comms | | | |
