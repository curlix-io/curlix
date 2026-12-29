# Migration: direct database access to a Curlix listener

Goal: clients stop dialing the database directly and dial the Curlix
Sidecar listener instead (the default; no Gateway or control plane). The client keeps its native driver and
credentials; only host and port change. Plan the rollback before the
cutover, and rehearse in a non-production environment first.

```text
Before:  client --------------------------> db.internal:5432
After:   client --> 127.0.0.1:15432 (Curlix Sidecar) --> db.internal:5432
                    masking - statement gate - audit (governed path)
```

## 1. Inventory

- List clients, connection strings, and network rules that reach the
  database today. Note which ones must move and which are exempt, with
  an owner for each exemption.
- Record current host/port per client so rollback is a config revert,
  not a reconstruction.
- Decide masking entities/columns and gate thresholds (`holdAt`,
  `blockAt`, approval TTL) with the data owner. Start in a test
  environment with synthetic data.

## 2. Stand up the Sidecar

Place the Curlix Sidecar where it can reach the upstream database and
clients can reach its listener. Example `curlix.yaml` (PostgreSQL;
other databases use the same shape — see
[Connect a database](connect-database.md)):

```yaml

agent:
  dbType: postgres
  listen: 127.0.0.1:15432
  upstream: db.internal:5432
  statementGate:
    holdAt: 50
    blockAt: 90
    approverToken: {env: CURLIX_APPROVER_TOKEN}
    approverListen: 127.0.0.1:18090
    approvalTtl: 15m

masking:
  mode: strict
  entities: [EMAIL_ADDRESS, US_SSN, CREDIT_CARD]

observability:
  logLevel: info
```

Secrets are references only (`{env: NAME}` or `{file: /path}`); inline
secret values are rejected. Database credentials stay in the client's
own connection string, as today. Bind `listen` and `approverListen` to
trusted interfaces only; put TLS and network policy in front of any
listener reachable beyond loopback.

```bash
curlix sidecar --config curlix.yaml --validate
curlix sidecar --config curlix.yaml
```

For the Agent + Gateway fallback (human identity/access requests,
replay/runbooks, RDP, generic TCP/web terminal, managed credentials,
central policy/approvals/audit), enroll the Agent with Curlix Cloud
instead (it dials out; no inbound port), add the database as a
resource, and connect through the admitted session Curlix provides.
Keep `CURLIX_AGENT_KEY` in a secret manager. See [sidecar.md](sidecar.md).

## 3. Pilot one client

```bash
# Before
psql "postgres://app_user:YOUR_PASSWORD@db.internal:5432/appdb"
# After: only host and port change
psql "postgres://app_user:YOUR_PASSWORD@127.0.0.1:15432/appdb"
```

Verify with synthetic or approved test data:

- [ ] Masked read returns masked values on the governed path; raw
      values are absent from the result.
- [ ] A risky statement is held or refused, and does not run on
      rejection or expiry.
- [ ] Approved statement runs only after the identical retry.
- [ ] Audit/Activity shows caller, statement outcome, and approver.
- [ ] Application error handling tolerates a held statement (timeout
      longer than the approval TTL is usually wrong — surface the hold).

## 4. Cut over in stages

1. Move one low-risk client; watch errors, latency, and hold volume.
2. Move remaining clients in small batches; keep the direct path open
   only as a time-boxed rollback route with an expiry date and owner.
3. Close direct network access to the database for migrated clients, so
   the governed path is the only path. This step is what turns the
   migration into a control; until then, bypass remains possible.
4. Rotate any database credential that was widely shared during the
   direct-access era, per your credential policy.

## 5. Rollback

Rollback is a client config revert to the recorded direct host/port,
plus reopening the network rule if it was already closed:

1. Point the client connection string back to `db.internal:5432`.
2. Restart/redeploy the client; confirm reads and writes succeed.
3. Keep the Agent running during investigation so logs and audit stay
   available; held statements do not execute on rollback.
4. Record why rollback happened and what must change before retrying.
   A rollback restores direct access — treat the bypass window as a
   tracked risk with an owner and a close date, not a steady state.

## Common pitfalls

- Migrating the DSN but leaving direct firewall access open indefinitely.
- Approver token committed to git or shared in chat. Use a secret store.
- Client timeout shorter than the approval wait, causing duplicate
  submissions. Deduplicate writes at the application layer.
- Assuming masking covers unconfigured entities or unsupported result
  shapes. Test the exact queries your clients run.
