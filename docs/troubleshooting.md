# Troubleshooting

Start with the path the traffic actually took. Curlix policy, masking,
and audit apply on governed paths; a client still dialing the database
directly bypasses them. Confirm the client endpoint first, then work
down the table for your symptom. Redact secrets, tokens, and raw data
values from anything you share in an issue.

## First checks

```bash
./bin/curlix sidecar --config curlix.yaml --validate   # default role; use `agent` for the Agent+Gateway fallback
```

- Sidecar process running? (Fallback: Agent running and reading ONLINE in Curlix Cloud if enrolled?)
- Client dialing the Curlix listener/endpoint, not the upstream?
- Sidecar/Agent able to reach the upstream host/port from its own network?
- Clock in sync on agent and client hosts (token expiry is time-based)?

## Symptoms

| Symptom | Likely cause | Check / fix |
|---|---|---|
| Connection refused on the listener | Sidecar not running, or `listen` port taken | Start the Sidecar; pick a free `listen` address in `curlix.yaml`; confirm the client dials the listener |
| Sidecar cannot reach the database | `upstream` unreachable from the Sidecar network | Test DNS and egress from the Sidecar host to `upstream`; fix firewall/security-group rules |
| Agent shows offline in Curlix Cloud | Outbound path to the gateway blocked, or enrollment key wrong/rotated | Allow outbound TCP to the gateway endpoint in the key; re-enroll if the key was rotated; keep the key in a secret manager, not in git |
| Query fails closed | Strict masking with unknown lineage (for example unproven `SELECT *`), or statement at/above `block_at` | Name the columns explicitly; review gate thresholds with an admin — do not lower them just to pass one query |
| Statement waits, then fails | Held, then expired or rejected | Check pending statements; held statements do not run after expiry, rejection, or Sidecar restart. Submit again if still needed |
| Values not masked | Masking not configured for that entity/column, unsupported result shape, or client bypassing Curlix | Confirm `mask.mode` and entities, the governed path, and the result type; see [Connect a database](connect-database.md) |
| Browser sign-in does not open (MCP) | Stale `Authorization` header in client config | Remove the header, remove and re-add the server, then use Connect/Authenticate |
| Consent page shows wrong organization | Browser signed in to another organization | Deny, switch organization in Curlix, connect again |
| MCP tools missing | Execute/gateway capability off, per-tool policy, or non-admin caller | Check the Connect panel state; an admin enables execute with approval if required |
| Write stuck at `pending_approval` | Working as configured | A different authorized human approves or denies; then retry the identical call |
| TLS errors | Certificate name/expiry, or private CA not trusted by the client | Fix the certificate chain; distribute the CA through your normal trust store — keep verification enabled |
| Intermittent timeouts | Upstream latency, pool exhaustion, or network path | Compare a direct read in a test environment; check agent and database logs by timestamp and correlation ID |

## Collecting diagnostics safely

Include: Curlix version (`curlix --version` if available in your build),
role (Agent/Gateway), `dbType`, listener/upstream shape with hostnames
redacted if sensitive, timestamps with timezone, and the exact error
text with tokens and data values removed. Do not attach raw query
results, connection strings with passwords, or enrollment keys.

Security issue? Do not open a public issue — see [SECURITY.md](../SECURITY.md).
