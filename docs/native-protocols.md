# Native database protocols

The Curlix Agent terminates native client wire protocols next to the
database, masks supported result values in-process, and can hold risky
statements for local approval before they reach the upstream.

| `agent.dbType` | Client | Statement gate | Result masking |
|---|---|---|---|
| `postgres` | psql, pgAdmin, drivers | Simple Query + extended Parse statements | DataRow values (text + supported binary types), error/notice text |
| `mysql` | mysql CLI, drivers | `COM_QUERY` + `COM_STMT_PREPARE` text (`COM_STMT_EXECUTE` was gated at prepare) | Text and binary result rows, error packets |
| `mongodb` | mongosh, drivers | OP_MSG commands: write/delete held, reads scored | Supported OP_MSG cursor/document values |
| `mssql` | sqlcmd, drivers | SQLBatch text + RPC procedure/embedded text | `BIGVARCHAR`/`BIGCHAR`/`BIGNVARCHAR`/`BIGNCHAR` values in ROW/NBCROW tokens |

Default listen ports: postgres `:15432`, mysql `:13306`, mongodb
`:27018`, mssql `:11433` (override with `agent.listen`).

ClickHouse, Oracle, and Spanner are covered over their HTTP/REST
statement interfaces by SQL listeners (`agent.sqlListeners`), with
the same statement gate, write safety rules, response masking, and
payload-free audit; their native binary protocols are not
terminated. See [sql-listeners.md](sql-listeners.md).

## Statement hold (local approval)

```yaml
agent:
  dbType: postgres
  listen: 127.0.0.1:15432
  upstream: db.internal:5432
  statementGate:
    holdAt: 50            # analyzer score at/above which to hold
    blockAt: 90           # score at/above which to refuse outright
    approverToken: {env: CURLIX_APPROVER_TOKEN}
    approverListen: 127.0.0.1:18090
    approvalTtl: 15m
```

Every statement is scored by the local rules analyzer (destructive
DDL, unbounded writes, privilege changes, bulk export, sensitive
objects). Below `holdAt` it runs; at/above `blockAt` it is refused;
between them it is **held**: the statement is not forwarded upstream
until an approver decides. Rejection, expiry, or a full pending queue
fails closed (the session is closed; the statement never runs).

MongoDB commands are scored from their value-free shape (command,
collection, filter presence, multi/upsert, operator names — never
document values). With a statement gate configured, every
write/delete command (`insert`, `update`, `delete`, `bulkWrite`,
`findAndModify`, destructive and privilege commands, aggregations
with `$out`/`$merge`, and any unrecognized command) is **held** for
approval before it reaches the upstream, regardless of score; reads
(`find`, `aggregate`, …) are scored and audited, and a score at or
above `blockAt` refuses any command. A gate without an approver
token refuses MongoDB writes outright (fail closed). Malformed
OP_MSG commands and old opcodes are refused while the gate is on.
The approver sees a value-free summary such as
`mongodb delete app.users documents=1 multi=false unbounded=false`;
audit records carry the command hash, score, and rules only.

Approver API (bind to a trusted interface; approver token required):

- `GET /_curlix/statements` — pending statements/commands with score/rules
- `POST /_curlix/statements/{id}/approve` — release exactly once
- `POST /_curlix/statements/{id}/reject` — never execute

Audit records carry protocol, score, rules, decision, and a statement
hash — never statement text. The statement is kept in memory only so
the approver can read it, and dropped on decision/expiry. Held
statements are lost on agent restart (they then never run). The same
config can be supplied as JSON via `CURLIX_AGENT_STATEMENT_GATE`.

## MSSQL scope and limits

- Client PRELOGIN/LOGIN7 authentication is forwarded verbatim; the
  agent does not terminate TDS encryption. An encrypted session cannot
  be inspected: strict masking (`masking.mode: strict`) rejects
  unparseable response streams instead of passing them through.
- Masking covers character columns in tabular results. Other supported
  fixed/nullable types are length-skipped; unknown tokens/types pass
  through in best-effort mode and are rejected in strict mode.
  ERROR/INFO message text is not masked yet.
- RPC gating scores the procedure name and embedded UCS-2 text runs
  (including `sp_executesql`'s statement parameter); it is not a full
  RPC parameter decode.

## Local proof harness

`bash e2e/proof/run.sh native` runs real `psql` / `mysql` / `mongosh` /
`sqlcmd` clients against seeded local databases through the agent and
asserts masked reads plus held unbounded deletes. Local fixture proof
only; it does not prove a managed database or a GUI client. See
`e2e/proof/README.md`.
