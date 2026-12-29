# Curlix demo app — one command

Seeded Postgres, Curlix Gateway, Curlix Agent (masking in-process), and
a sample app that proves the result. From the repo root:

```bash
docker compose -f examples/demo-app/docker-compose.yml up -d
# Podman instead: podman compose -f examples/demo-app/docker-compose.yml up -d
docker compose -f examples/demo-app/docker-compose.yml logs sample-app
```

Docker or Podman Compose works the same way. The sample app waits
for the stack, then prints (see it with the `logs sample-app`
command above; under Podman the PASS line is in the logs, not
streamed by `up`)
the same query twice — direct (raw dummy data, demo network only)
and through Curlix (masked) — and exits non-zero if any raw email
or SSN comes back through Curlix.

Expected output from the sample app (masking markers may render as
`[REDACTED:EMAIL_ADDRESS]` / `[REDACTED:US_SSN]`):

```text
== Direct to the database (demo network only) ==
    person    |        contact         |   tax_id    |  city
--------------+------------------------+-------------+---------
 Maya Patel   | maya.patel@example.com | 123-45-6789 | Austin
 Jordan Lee   | jordan.lee@example.com | 234-56-7890 | Denver
 Priya Nair   | priya.nair@example.com | 345-67-8901 | Seattle

== Same query through Curlix (masked) ==
    person    | contact | tax_id |  city
--------------+---------+--------+---------
 Maya Patel   | [REDACTED:EMAIL_ADDRESS] | [REDACTED:US_SSN] | Austin
 Jordan Lee   | [REDACTED:EMAIL_ADDRESS] | [REDACTED:US_SSN] | Denver
 Priya Nair   | [REDACTED:EMAIL_ADDRESS] | [REDACTED:US_SSN] | Seattle

sample-app: PASS - email and SSN masked through Curlix, name and city visible
```

The stack keeps running after the sample app exits. Query it
yourself through the loopback listener — same credentials as the
demo database, only the host and port change:

```bash
psql "postgres://demo:demo@127.0.0.1:25433/appdb"
```

```sql
SELECT full_name AS person, email AS contact, ssn AS tax_id, city
  FROM customers ORDER BY id LIMIT 3;
SELECT item, amount_usd FROM orders ORDER BY id;  -- unclassified, unchanged
```

Or run the host sample app (standard library only, shells out to
`psql`, asserts masking, non-zero exit on any raw value):

```bash
python3 examples/demo-app/app.py
```

Tear down and reset the seed:

```bash
docker compose -f examples/demo-app/docker-compose.yml down -v
# Podman instead: podman compose -f examples/demo-app/docker-compose.yml down -v
```

## What is in the stack

| Service | Role |
|---|---|
| `postgres` | Seeded demo database (`seed.sql`: dummy names, `example.com` addresses, `555-01xx` phones, never-issued-style SSNs) |
| `agent` | Curlix Agent: masking enforced here, next to the data |
| `gateway` | Curlix Gateway: publishes the client listener on `127.0.0.1:25433` only |
| `control-plane` | Local stub: resolves the demo target, acknowledges sessions. Policy, approvals, and audit storage belong to a real control plane |
| `cert-init` | Generates an ephemeral demo CA at startup; no private key is committed |
| `sample-app` | Asserted direct-vs-Curlix proof (`app/run.sh`) |

Every service except the gateway sits on an internal network with
no egress. Healthchecks gate startup order; the sample app also
retries the governed path and only accepts a masked result.

## Honest scope

- Local evaluation only: demo credentials (`demo` / `demo`), a
  shared local token, an ephemeral demo CA, and a stub
  control plane. Override with `CURLIX_DEMO_DB_PASSWORD` /
  `CURLIX_DEMO_TOKEN` if you like; never reuse any of it elsewhere.
- This pulls `ghcr.io/curlix-io/curlix`. Until that image is
  published publicly, you need pull access (`docker login ghcr.io`)
  or a locally built image tagged the same way.
- Configured masking applies on supported governed paths; it is
  not a blanket guarantee for every query or result shape. In a
  real deployment, close direct network access to the database so
  the governed path is the only path — the direct query above
  exists only inside this demo network, to show the difference.
- Next step for your own database:
  [`examples/connect/`](../connect/) templates and
  [`docs/connect-database.md`](../../docs/connect-database.md).
  For the hosted control plane, enroll the agent with Curlix Cloud.
