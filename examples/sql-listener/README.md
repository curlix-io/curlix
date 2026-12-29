# SQL listener example

`curlix.yaml` runs one ClickHouse SQL listener (`127.0.0.1:18123`) in
front of a ClickHouse HTTP interface (`127.0.0.1:8123`), with
commented Oracle (REST SQL) and Spanner (REST `executeSql`) variants:
client-token auth, writes held for local approval, statement-gate
hold/block thresholds, and response masking. See
`docs/sql-listeners.md`.

```bash
DEMO_CLIENT_TOKEN=<redacted>
DEMO_UPSTREAM_PASSWORD=<redacted>
DEMO_APPROVER_TOKEN=<redacted>
curlix agent --config examples/sql-listener/curlix.yaml

curl -H "X-ClickHouse-Key: $DEMO_CLIENT_TOKEN" \
  "http://127.0.0.1:18123/?query=SELECT+email+FROM+users+FORMAT+JSON"
```

Held writes are approved via the approver API on `127.0.0.1:18090`
(`GET /_curlix/statements`, `POST /_curlix/statements/{id}/approve`).
