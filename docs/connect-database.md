# Connect a database

Option 1: put the Curlix Sidecar next to the database. Your client
keeps its native driver and credentials; it changes only the host and
port it dials. No Gateway, Agent call-home, control plane, or key.

```text
psql / pgAdmin / app / AI agent          YOUR NETWORK
        │  postgres://…@127.0.0.1:15432/appdb
        ▼
┌──────────────────────────────┐   allowed    ┌────────────┐
│ Curlix Sidecar               ├─────────────►│ PostgreSQL │
│ 1 Check Safety Rules + risk  │◄ - - - - - - ┤ db.internal│
│ 2 Hold risky → human         │ private      └────────────┘
│ 3 Mask result · audit        │ result
└──────────────────────────────┘
        │  masked result returns to the client
        ▼
```

There are two ways to run this:

| Path | Use it when | Client connects to |
|---|---|---|
| **Option 1 — Sidecar** | Next to the database; local Safety Rules/masking/approvals | The Sidecar listener (`127.0.0.1:15432`) |
| **Option 2 — Agent + Gateway** | Human identity/access requests, replay/runbooks, RDP, generic TCP/web terminal, managed credentials, central policy/approvals/audit | The admitted session Curlix gives you; the Agent dials out, no inbound port |

Full comparison: [sidecar.md](sidecar.md).

## 1. Sidecar: PostgreSQL in three steps

### Step 1 — write `curlix.yaml`

One listener, one upstream. `listen` is where clients connect;
`upstream` is your real database.

```yaml
log_level: info

mask:
  mode: strict
  entities: [EMAIL_ADDRESS, US_SSN, CREDIT_CARD]

policy:
  hold_at: 50
  block_at: 90
  approver_token: {env: CURLIX_APPROVER_TOKEN}
  approver_listen: 127.0.0.1:18091
  approval_ttl: 15m

listeners:
  - name: localdb
    protocol: postgres
    listen: 127.0.0.1:15432
    upstream: db.internal:5432
```

Secrets are references only (`{env: NAME}` or `{file: /path}`); inline
secret values are rejected. Database credentials are not in this file —
the client presents them in its own connection string, as it does today.

### Step 2 — validate and run

Build from source first ([install.md](install.md)) and use
`./bin/curlix` so you run the binary you built, even if another
`curlix` is on your `PATH` (`command -v curlix` shows which one
that is). With an installed binary, the same commands work without
the `./bin/` prefix.

```bash
export CURLIX_APPROVER_TOKEN='<choose-a-long-random-token>'
./bin/curlix sidecar --config curlix.yaml --validate
./bin/curlix sidecar --config curlix.yaml
```

### Step 3 — point the client at the listener

Change only host and port. User, password, and database stay the same.

```bash
# Before: direct to the database
psql "postgres://app_user:YOUR_PASSWORD@db.internal:5432/appdb"

# After: through Curlix
psql "postgres://app_user:YOUR_PASSWORD@127.0.0.1:15432/appdb"
```

The same change works in pgAdmin (host `127.0.0.1`, port `15432`) and in
an application or agent connection string. No SDK, no driver change.

What the client sees on the governed path:

```sql
SELECT name, email AS contact FROM customers LIMIT 2;
--  name  |  contact
-- -------+----------
--  Ada   | [EMAIL]
--  Grace | [EMAIL]
```

Renamed and transformed classified columns stay masked on supported
governed paths; unknown lineage fails closed in strict mode. A statement
scoring at or above `hold_at` is not forwarded until an approver decides;
at or above `block_at` it is refused. Rejection and expiry never execute.

With `hold_at: 50`, a sensitive read such as
`SELECT full_name, email, ssn FROM customers LIMIT 3;` (score 25)
runs and returns masked — no approval step. A destructive statement
such as an unbounded `DELETE FROM customers;` (score 65) is held:
the client waits, nothing reaches the database, and an approver
decides it on the approver API ([Slack config](https://www.curlix.io/documentation/integrations/slack/)). List pending statements, take the
`approval_id`, then approve or reject that exact statement:

Approver API (trusted interface only, token required):

```bash
curl -H "Authorization: Bearer $CURLIX_APPROVER_TOKEN" \
  http://127.0.0.1:18091/_curlix/statements
curl -X POST -H "Authorization: Bearer $CURLIX_APPROVER_TOKEN" \
  http://127.0.0.1:18091/_curlix/statements/<approval_id>/approve
curl -X POST -H "Authorization: Bearer $CURLIX_APPROVER_TOKEN" \
  http://127.0.0.1:18091/_curlix/statements/<approval_id>/reject
```

### Slack approval (optional)

Held statements can be decided from Slack instead of (or as well as)
the approver API. Add `policy.slack` — secrets as `{env:}`/`{file:}`
refs only, never inline:

```yaml
policy:
  hold_at: 50
  block_at: 90
  approver_listen: 127.0.0.1:18091
  slack:
    bot_token: {env: CURLIX_SLACK_BOT_TOKEN}
    signing_secret: {env: CURLIX_SLACK_SIGNING_SECRET}
    channel: C0123                 # channel id approval requests post to
    approver_user_ids: [U0123]     # only these Slack users may decide
```

Setup: create a Slack app with a bot token (`chat:write`), invite the
bot to the channel, and point the app's interactivity request URL at
`https://<your-host>/_curlix/slack/callback` (TLS terminated in front
of `approver_listen`; expose only that callback path, keep
`/_curlix/statements` on a trusted interface). Each held statement
posts Approve/Reject buttons with protocol, risk, rules, statement
hash, and expiry — never the statement itself, which can contain
private literals. Callbacks are verified in order: Slack `v0` HMAC
signature with a fresh timestamp, payload shape, approver allowlist,
then the decision; a second click conflicts and changes nothing. If
the Slack post fails, the hold fails closed immediately. With Slack
configured, `approver_token` is optional; keep it if approvers also
need to see the exact statement on the local approver API.

## 2. Other databases

Same shape: set `protocol`, `listen`, and `upstream` in the listener,
then point the native client at the listener.

| Database | `protocol` | Default listener | Upstream example | Client |
|---|---|---|---|---|
| PostgreSQL | `postgres` | `127.0.0.1:15432` | `db.internal:5432` | `psql "postgres://app_user:YOUR_PASSWORD@127.0.0.1:15432/appdb"` |
| MySQL | `mysql` | `127.0.0.1:13306` | `db.internal:3306` | `mysql -h 127.0.0.1 -P 13306 -u app_user appdb` |
| MongoDB | `mongodb` | `127.0.0.1:27018` | `db.internal:27017` | `mongosh "mongodb://app_user:YOUR_PASSWORD@127.0.0.1:27018/appdb"` |
| SQL Server | `mssql` | `127.0.0.1:11433` | `db.internal:1433` | `sqlcmd -S 127.0.0.1,11433 -U app_user -P YOUR_PASSWORD -d appdb` |

Ready-to-copy files: [`examples/connect/`](../examples/connect/).
Scope and limits per protocol: [native-protocols.md](native-protocols.md).
ClickHouse, Oracle, and Spanner connect over their HTTP/REST statement
interfaces instead: [sql-listeners.md](sql-listeners.md).

MongoDB note: with a statement gate configured, write/delete commands
are held for approval before they reach the upstream; reads are scored
and audited. A gate without an approver token refuses writes outright.

## 3. Option 2 — Agent + Gateway / Curlix Cloud: private database, no inbound port

1. **Enroll the agent** in the network that can reach the database.
   Enrollment gives one key, `CURLIX_AGENT_KEY`; keep it in a secret
   manager or a mode-`600` file, never committed.

   ```bash
   read -r CURLIX_AGENT_KEY < ./curlix-agent.key
   export CURLIX_AGENT_KEY
   curlix agent --config examples/curlix/agent.yaml
   ```

2. **Add the database as a resource** in Curlix: type, private host and
   port the agent can reach (for example `db.internal:5432`), database
   name, and the credential reference. The database stays private; the
   agent dials out to the gateway and holds the connection.
3. **Connect through the admitted session** Curlix gives you (native
   client, CLI, or MCP). Policy, approvals, and permits are checked
   before governed work is sent; configured masking is enforced by the
   agent on supported governed paths; the call is audited.

Verify the agent reads **ONLINE** in Curlix before adding resources.
Network needs: outbound TCP to the gateway endpoint in the key (port
8010) and to the private resources it serves. No inbound ports.

## Checklist

- [ ] Sidecar runs where it can reach `upstream`; clients can reach `listen`.
- [ ] `./bin/curlix sidecar --config curlix.yaml --validate` passes.
- [ ] Client DSN host/port point at the listener; credentials unchanged.
- [ ] A masked read returns masked values; raw values are absent.
- [ ] A risky statement is held or refused, and never runs on reject/expiry.
- [ ] Direct network access to the database is closed to clients, so the
      governed path is the only path.

## Troubleshooting

| Symptom | Check |
|---|---|
| Connection refused on the listener | Sidecar running? `listen` address/port free? Client dialing the listener, not the upstream? |
| Sidecar cannot reach the database | `upstream` host/port from the Sidecar's network; DNS and firewall egress to the database. |
| Query fails closed | Strict masking with unknown lineage (for example unproven `SELECT *`), or a statement at/above `block_at`. Name the columns, or review the gate thresholds. |
| Statement waits, then fails | It was held and expired or was rejected. Check pending statements on the approver API; held statements never run after expiry or Sidecar restart. |
| Values not masked | Masking covers configured entities/columns on supported governed paths. Confirm `mask.mode`, entities, and that the client is really going through the listener. |
