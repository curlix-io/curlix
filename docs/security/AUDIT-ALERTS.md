# Audit alerts

Alert on patterns, not single noise events. Every alert links to the audit query and the runbook
(`INCIDENT-RESPONSE.md`). Tune thresholds from observed baselines; record changes.

| Signal | Suggested trigger | First action |
|---|---|---|
| Auth failures | >20 failures / identity / 10 min, or success after failure burst | Lock/backoff identity, check credential stuffing |
| Cross-tenant denials | Any spike above baseline, or one identity probing many tenants | Treat as probing; review identity |
| Approval anomalies | Self-approval attempts, expired/replayed approvals, approval from new device/IP | Freeze approvals for identity, verify out of band |
| Policy/masking fail-closed | Sudden rise in blocked/unparseable/unknown-lineage events | Check for attack or bad deploy; do not loosen to clear |
| Admin actions | Role change, feature override, secret access, break-glass use | Verify actor + ticket; alarm break-glass immediately |
| Rate-limit saturation | Sustained 429s from one tenant/IP/identity | Identify abuse vs legitimate burst |
| Audit pipeline health | Audit write failures, gaps, clock skew | Page: missing audit is a security incident |
| Dependency/secret findings | New critical vulnerability or secret-scan hit | Rotate first if secret; patch or mitigate with dated exception |
