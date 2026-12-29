# Connect a database — templates

One copy-paste file per database. Set `upstream` to your real
database, validate, run the Curlix Sidecar (default; no Gateway or
control plane), then point the native
client at the listener. Only the host and port change; user,
password, and database stay exactly as they are today.
Full guide: [`docs/connect-database.md`](../../docs/connect-database.md).
No database handy? Run the seeded
[demo app](../demo-app/) first.

| File | Listener | Approver API | Client |
|---|---|---|---|
| [`postgres.yaml`](postgres.yaml) | `127.0.0.1:15432` | `127.0.0.1:18091` | `psql "postgres://app_user:YOUR_PASSWORD@127.0.0.1:15432/appdb"` |
| [`mysql.yaml`](mysql.yaml) | `127.0.0.1:13306` | `127.0.0.1:18092` | `mysql -h 127.0.0.1 -P 13306 -u app_user -p appdb` |
| [`mongodb.yaml`](mongodb.yaml) | `127.0.0.1:27018` | `127.0.0.1:18093` | `mongosh "mongodb://app_user:YOUR_PASSWORD@127.0.0.1:27018/appdb"` |
| [`mssql.yaml`](mssql.yaml) | `127.0.0.1:11433` | `127.0.0.1:18094` | `sqlcmd -S 127.0.0.1,11433 -U app_user -P YOUR_PASSWORD -d appdb` |

Approver ports differ per template so several Sidecars can run on one
host without colliding.

## Copy, validate, run

```bash
cp examples/connect/postgres.yaml curlix.yaml   # edit upstream
export CURLIX_APPROVER_TOKEN="$(openssl rand -hex 32)"
./bin/curlix sidecar --config curlix.yaml --validate
./bin/curlix sidecar --config curlix.yaml
```

Use `./bin/curlix` (built from source, see
[`docs/install.md`](../../docs/install.md)) so another `curlix` on
your `PATH` cannot shadow it; `command -v curlix` shows what the
bare name resolves to. At `hold_at: 50` a sensitive read (score 25)
runs masked with no approval step, while a destructive statement
such as an unbounded `DELETE` (score 65) is held for an approver:
list it with the approver API below, then
`POST /_curlix/statements/<approval_id>/approve` (or `/reject`)
with the approver token; the waiting client then completes or fails
without the statement ever running on reject/expiry.

Secrets are references only (`{env: NAME}` or `{file: /path}`);
inline secret values are rejected. Keep the approver token in a
secret manager or a mode-`600` file. [`.env.example`](.env.example)
shows the environment shape — copy it outside the repo, fill it in,
and never commit the filled copy.

## Point your app at the listener

No SDK and no driver change: swap the host and port in the
connection string you already use.

```bash
# Before: direct to the database
DATABASE_URL=postgres://app_user:YOUR_PASSWORD@db.internal:5432/appdb
# After: through Curlix
DATABASE_URL=postgres://app_user:YOUR_PASSWORD@127.0.0.1:15432/appdb
```

Same shape for the others: `mysql://app_user:YOUR_PASSWORD@127.0.0.1:13306/appdb`,
`mongodb://app_user:YOUR_PASSWORD@127.0.0.1:27018/appdb`,
`sqlserver://app_user:YOUR_PASSWORD@127.0.0.1:11433?database=appdb`.
GUI clients work the same way (pgAdmin, MySQL Workbench, Compass,
SSMS): host `127.0.0.1`, the listener port above, unchanged login.

## Verify before you rely on it

- [ ] `./bin/curlix sidecar --config curlix.yaml --validate` passes.
- [ ] A masked read returns masked values; raw values are absent.
      Name the columns — strict mode fails closed on unproven
      lineage such as `SELECT *` over classified columns.
- [ ] A risky statement is held or refused, and never runs on
      reject or expiry. Held statements:
      `curl -H "Authorization: Bearer $CURLIX_APPROVER_TOKEN" http://127.0.0.1:18091/_curlix/statements`
- [ ] Direct network access to the database is closed to clients,
      so the governed path is the only path.

Configured masking applies on supported governed paths; it is not
a blanket guarantee for every query or result shape. Scope and
limits per protocol: [`docs/native-protocols.md`](../../docs/native-protocols.md).
For central policy, approvals, and audit instead of the Sidecar,
use the Agent + Gateway fallback and enroll the Agent with Curlix
Cloud — see
[`docs/connect-database.md`](../../docs/connect-database.md).
