# SQL listeners (ClickHouse, Oracle, Spanner)

The Curlix Agent can gate SQL statements for engines reached over
their HTTP/REST statement interfaces. Each listener authenticates the
client with an agent-issued token, extracts and classifies the
statement, applies safety rules and the local risk analyzer (with
optional hold-for-approval), forwards it with agent-held upstream
credentials, masks the result, and writes a payload-free audit record
(statement hash and risk score only).

| `dialect` | Client interface | Statement extraction | Result masking |
|---|---|---|---|
| `clickhouse` | HTTP interface (`GET`/`POST /`, `/ping`) | `query` parameter or request body (`INSERT` data body forwarded) | `JSON`, `JSONEachRow`, `JSONCompact`, `TabSeparated`, `TabSeparatedWithNames`, `CSV`, `CSVWithNames` |
| `oracle` | REST SQL endpoint (`POST /_/sql`) | `statementText` JSON field | `resultSet` items (column-keyed JSON) |
| `spanner` | REST `sessions/{id}:executeSql` / `:executeStreamingSql` | `sql` JSON field | `rows` arrays (column names from `metadata.rowType`), including streamed chunks |

The native binary protocols of these engines — ClickHouse native
TCP, Oracle TNS/TTC, Spanner gRPC — are **not** terminated. Clients
must use the HTTP/REST interfaces above. Session/transaction control
for Spanner (`sessions` create/delete, `:beginTransaction`,
`:commit`, `:rollback`) is forwarded without a statement; the DML
inside a transaction was gated at `executeSql` time. Other paths,
methods, and verbs are refused.

## Configuration

```yaml
agent:
  sqlListeners:
    - name: analytics
      dialect: clickhouse
      listen: 127.0.0.1:18123
      upstream: http://clickhouse.internal:8123
      clientToken: {env: CURLIX_ANALYTICS_CLIENT_TOKEN}
      upstreamUser: svc
      upstreamPassword: {env: CURLIX_ANALYTICS_UPSTREAM_PASSWORD}
      upstreamDatabase: analytics        # optional; pins the database
      writeAction: hold                  # block (default) | hold | allow
      masking:
        fields: [ssn]                    # whole-value column redaction
      statementGate:
        holdAt: 40
        blockAt: 90
        approverToken: {env: CURLIX_APPROVER_TOKEN}
        approverListen: 127.0.0.1:18090
    - name: hr
      dialect: oracle
      listen: 127.0.0.1:18080
      upstream: https://db.internal:8443/ords/hr   # schema base; clients POST /_/sql
      clientToken: {env: CURLIX_HR_CLIENT_TOKEN}
      upstreamUser: hr
      upstreamPassword: {env: CURLIX_HR_UPSTREAM_PASSWORD}
    - name: orders
      dialect: spanner
      listen: 127.0.0.1:18081
      upstream: https://spanner.googleapis.com
      clientToken: {env: CURLIX_ORDERS_CLIENT_TOKEN}
      upstreamToken: {file: /run/secrets/spanner-token}
```

Secrets are `{env:}`/`{file:}` references only; inline values are
refused. The same listeners can be supplied as JSON via
`CURLIX_AGENT_SQL_LISTENERS`. `curlix agent --validate` reports the
listener count, and `curlix agent --config curlix.yaml --validate` lists configured listeners.

Clients present the client token in the dialect's native auth field:
ClickHouse `X-ClickHouse-Key` header (or basic-auth password, or
`password` parameter), Oracle basic-auth password, Spanner
`Authorization: Bearer`. The presented credential is never forwarded;
the upstream credential above is injected instead. For Spanner the
agent does not mint or refresh the upstream bearer token — rotate it
through the secret reference.

## Safety Rules and fail-closed behavior

- **Writes are blocked by default** (`writeAction: block`).
  `writeAction: hold` holds every write for statement-gate approval
  (requires `statementGate` with an approver token/listen address); `writeAction: allow` runs writes,
  still subject to gate thresholds. Unknown or unprovable statement
  shapes count as writes. `SELECT ... INTO`, CTE-wrapped DML, and
  `EXPLAIN` of a write count as writes.
- **External-access constructs are always refused**, regardless of
  thresholds: ClickHouse external table functions (`url()`,
  `remote()`, `s3()`, `file()`, `mysql()`, `postgresql()`,
  `mongodb()`, `redis()`, `jdbc()`, `odbc()`, `executable()`,
  `cluster()`, …) and `INTO OUTFILE`; Oracle `DBMS_*`/`UTL_*`
  packages, database links, and `ALTER SYSTEM`.
- One statement per request (Oracle PL/SQL `BEGIN`/`DECLARE` blocks
  are exempt and classify as writes). Unparseable requests are
  refused and nothing is forwarded.
- Every statement is scored by the local rules analyzer; the score
  and rules land in the audit record. With `statementGate` set,
  statements at/above `holdAt` wait for an approver (same approver
  API as native protocols: `GET /_curlix/statements`,
  `POST /_curlix/statements/{id}/approve|reject`) and at/above
  `blockAt` are refused. Rejection, expiry, or a full pending queue
  fails closed.
- **Masking is on by default**: entity detection (email, SSN, card,
  phone, IP, IBAN, crypto; narrow with `masking.entities`) plus
  whole-value redaction of `masking.fields` columns. A ClickHouse
  read in a format that cannot be masked is refused before
  forwarding; an unparseable upstream result is withheld.
  `masking.enabled: false` is an explicit opt-out (results pass
  through, any format).
- Upstream error bodies are replaced with a generic error — they can
  embed data values. Request/response size limits and an upstream
  timeout bound every call (`maxRequestBytes`, `maxResponseBytes`,
  `upstreamTimeout`).

## Limits

- No native wire protocol termination (see above), no result
  streaming for ClickHouse/Oracle (responses are buffered up to
  `maxResponseBytes` so they can be masked), and no per-client
  identity beyond the shared client token per listener.
- Classification is keyword-based, not a full dialect parser:
  exotic read shapes may classify as writes (blocked/held, never
  silently allowed), and bind/parameter values are not scored or
  audited.
- Held statements live in memory only and are lost on agent restart
  (they then never run). Live proof against real ClickHouse, Oracle
  REST, and Spanner endpoints is still owed; behavior is covered by
  fake-upstream tests.
