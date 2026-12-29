# Demo: masked query in one command

Start here — one command, no config, no database, no key:

```bash
curlix demo
```

Real in-process masking and risk scoring on dummy data: masked read,
held unbounded `DELETE`, audit record with no raw values. Then
`curlix init --upstream db.internal:5432` writes a simple
`curlix.yaml` for your own database.

The seeded stacks below go deeper. No Curlix key and no cloud
contact; evaluation on your own machine only.

## Demo app (seeded data + asserted proof)

```bash
docker compose -f examples/demo-app/docker-compose.yml up
```

Starts a seeded Postgres, the Curlix Gateway, the Curlix Agent, and
the masking services, then a sample app prints the same query
direct (raw dummy data) and through Curlix (masked) and fails if a
raw email or SSN comes back through Curlix. The listener stays up
on loopback for your own queries:

```bash
psql "postgres://demo:demo@127.0.0.1:25433/appdb"
SELECT full_name AS person, email AS contact, ssn AS tax_id, city
  FROM customers ORDER BY id LIMIT 3;
-- Maya Patel | [email] | [ssn] | Austin   (marker rendering may vary)
```

Full walkthrough, expected output, and teardown:
[`examples/demo-app/`](../examples/demo-app/).

## Hosted compose file (prepared)

`deploy/docker-compose.hosted.yml` is the same gateway/agent/demo
shape in one file. It is prepared for the first public release;
until the repo and image are public, use the demo compose above
from a clone.

## Scope, stated plainly

- Demo credentials, a shared local token, a plaintext
  gateway–agent link, and a stub control plane that only resolves
  the demo target. Published ports bind `127.0.0.1` only. Never
  reuse these defaults outside your own machine.
- Both demos pull `ghcr.io/curlix-io/curlix`; until that image is
  published publicly you need pull access (`docker login ghcr.io`)
  or a locally built image tagged the same way.
- Configured masking applies on supported governed paths; it is
  not a blanket guarantee for every query or result shape. Keep
  direct network access to real databases closed so the governed
  path is the only path.
- Your own database next: copy a template from
  [`examples/connect/`](../examples/connect/) and follow
  [connect-database.md](connect-database.md). For central policy,
  approvals, and audit, enroll the agent with Curlix Cloud.
