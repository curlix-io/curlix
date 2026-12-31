# Curlix

**Sidecar for private data. Masked. Approved. Audited.**

Curlix is the open-source Sidecar that sits between AI agents, engineers,
and private resources. Clients keep their native tools and credentials;
the Sidecar checks Safety Rules, masks configured sensitive values, holds
risky calls for a human, and writes an audit record — inline, in your
network, from one binary and one `curlix.yaml`. No Gateway, control
plane, or key required.

[Quick start](https://curlix.io/documentation/introduction/getting-started/) · [Configure](#configure) ·
[Resources](#resources) · [How it works](#how-it-works) ·
[Deployment modes](#deployment-modes) · [Watch](#watch) ·
[Docs](https://curlix.io/docs/)

## What your client sees

Point a client at the Sidecar listener instead of the database. Only the
host and port change:

```sql
SELECT name, email, ssn FROM customers LIMIT 2;
--  name       |  email                      |  ssn
-- ------------+-----------------------------+---------------------
--  Maya Patel |  [REDACTED:EMAIL_ADDRESS]   |  [REDACTED:US_SSN]

DELETE FROM customers;
-- held for human approval — nothing runs until an approver decides
```

The read returns masked. The unbounded `DELETE` waits. The audit record
carries no raw values.

## Quick start

### Install

| Path | Command |
|---|---|
| Homebrew (macOS/Linux) | `brew install curlix-io/tap/curlix` |
| Install script (checksum-verified) | `curl -fsSL https://raw.githubusercontent.com/curlix-io/curlix/v0.3.4/scripts/install.sh \| sh` |
| Container | `ghcr.io/curlix-io/curlix:0.3.4` — see [Docker](#docker) |
| Build from source | [Advanced](#advanced-build-from-source-and-customize) |

All paths, with status per path: [docs/install.md](docs/install.md).

### Try the demo

No config, no database, no key:

```bash
curlix demo
```

Real in-process masking and risk scoring on dummy data: a read comes
back masked, an unbounded `DELETE` is held, and the audit record carries
no raw values. Nothing leaves your machine. Seeded full stack:
[docs/demo.md](docs/demo.md).

### Sign in and connect by name (Curlix Cloud)

The same binary signs you in and connects you — one install:

```bash
brew install curlix-io/tap/curlix
curlix login
curlix access list
curlix connect my-postgres --duration 2h --open
```

`curlix login` opens your browser and stores the session in
`~/.curlix/config.json` (owner-only). `curlix connect <name>` resolves
the resource by name, waits for approval on just-in-time resources,
and mints short-lived access. Sidecar OR Agent + Gateway below needs
no cloud account.

### Sign in and connect by name (Curlix Cloud)

The same binary signs you in and connects you — one install:

```bash
brew install curlix-io/tap/curlix
curlix login
curlix access list
curlix connect my-postgres --duration 2h --open
curlix connect prod-cluster --open   # Kubernetes: writes kubeconfig
curlix connect my-mcp-tools          # MCP tools: OAuth endpoint
```

Connect covers the popular 8: PostgreSQL, MySQL, MongoDB, Kubernetes
(kubeconfig for kubectl), and MCP tools (OAuth endpoint). SQL Server,
SSH, and HTTP APIs run through a Sidecar OR Agent listener in your VPC
(cloud dispatch is Setup needed — `curlix connect` says so and prints
the listener config instead of minting a session nothing serves). AWS
databases connect by name above (RDS IAM); AWS CLI credential vending
is not available yet.

`curlix login` opens your browser and stores the session in
`~/.curlix/config.json` (owner-only). `curlix connect <name>` resolves
the resource by name, waits for approval on just-in-time resources,
and mints short-lived access. Sidecar OR Agent + Gateway below needs
no cloud account.

### Connect your database

```bash
curlix init --upstream db.internal:5432
export CURLIX_APPROVER_TOKEN="$(openssl rand -hex 32)"
curlix sidecar --config curlix.yaml --validate
curlix sidecar --config curlix.yaml
psql "postgres://app_user:YOUR_PASSWORD@127.0.0.1:15432/appdb"
```

`curlix init` also takes `--protocol mysql|mongodb|mssql`. Errors name
the fix: a missing file, a typo'd field, or an unset approver token each
print what to do next.

## Configure

One file holds masking, policy, and every listener. Add `listeners:`
entries to front more resources from the same Sidecar process:

```yaml
log_level: info

mask:
  mode: strict
  entities: [EMAIL_ADDRESS, US_SSN, CREDIT_CARD]

policy:
  hold_at: 50                  # score at/above: hold for approval
  block_at: 90                 # score at/above: refuse
  approver_token: {env: CURLIX_APPROVER_TOKEN}
  approver_listen: 127.0.0.1:18091
  approval_ttl: 15m

listeners:
  - name: orders
    protocol: postgres
    listen: 127.0.0.1:15432    # where clients connect
    upstream: db.internal:5432 # your real database
  - name: events
    protocol: mongodb
    listen: 127.0.0.1:27018
    upstream: mongo.internal:27017
```

At `hold_at: 50`, a sensitive read (score 25) runs masked and a
destructive statement (score 65) is held while the client waits. An
approver decides either way:

- **Approver API** — `GET /_curlix/statements`, then
  `POST /_curlix/statements/<id>/approve` or `/reject` with the
  approver token.
- **Slack** — Approve/Reject buttons with `policy.slack` configured;
  the statement itself is never posted. See
  [Slack config](https://curlix.io/documentation/integrations/slack/).

Secrets are `{env:}` / `{file:}` references only; inline secrets are
rejected. Full flow: [Connect a database](https://curlix.io/documentation/connections/databases/)
· Ready-to-copy files: [examples/connect/](examples/connect/) ·
Config reference: [docs/configuration.md](docs/configuration.md)

## Resources

One Sidecar binds every listener in the list — databases, HTTP APIs,
MCP tools, SSH, and Kubernetes side by side in one process, sharing
masking, Safety Rules, and the approver.

| Resource | Protocol | Guide |
|---|---|---|
| PostgreSQL | `postgres` | [Databases](https://curlix.io/documentation/connections/databases/) |
| MySQL | `mysql` | [Databases](https://curlix.io/documentation/connections/databases/) |
| MongoDB | `mongodb` | [Databases](https://curlix.io/documentation/connections/databases/) |
| SQL Server | `mssql` | [Databases](https://curlix.io/documentation/connections/databases/) |
| HTTP APIs | `http` | [HTTP APIs](https://curlix.io/documentation/connections/http/) |
| MCP tools | `mcp` | [MCP](https://curlix.io/documentation/connections/mcp/) |
| SSH | `ssh` | [SSH](https://curlix.io/documentation/connections/ssh/) |
| Kubernetes | `kubernetes` | [Kubernetes](https://curlix.io/documentation/connections/kubernetes/) |

**Notes**

- **HTTP APIs / MCP tools** — a caller token is required.
- **MCP tools** — unlisted tools are blocked by default.
- **SSH** — the upstream host key must be pinned.
- **Kubernetes** — a credential-exchange URL and client TLS are
  required; one Kubernetes listener per Sidecar.
- **Startup** — fails closed if a listener has a missing or duplicate
  address, a field that does not apply to its protocol, or missing
  caller credentials.
- **All-in-one example** —
  [examples/all-listeners/](examples/all-listeners/).

## How it works

<p align="center">
  <img src="docs/01-architecture.svg" alt="Curlix architecture: clients, Curlix Sidecar next to the resource, private resources; or Agent and Gateway" width="100%" />
</p>

1. Save listeners, masking, and policy in `curlix.yaml`; validate and
   run `curlix sidecar --config curlix.yaml`.
2. Clients connect to the Sidecar listener with their native driver and
   credentials — pgAdmin, `psql`, `mongosh`, `kubectl`, your app, or an
   MCP client.
3. The Sidecar checks, holds, masks, and audits inline, then forwards
   to the upstream resource.

| Control | What it does |
|---|---|
| **Masking** | Configured entities are masked on supported governed paths, including renamed and transformed classified columns. Unknown lineage fails closed in strict mode. |
| **Safety Rules** | Policy checks run before a call is forwarded; blocked calls never reach the resource. |
| **Approvals** | Risky calls hold for a human — local approver API or Slack buttons. Approve runs the held call once; reject blocks it. |
| **Audit** | Governed calls are recorded; Sidecar audit records go to stdout with no raw values. |
| **Fleet** (optional) | A `control_plane:` block enrolls the Sidecar for heartbeat and tighten-only central config. Standalone is the default. [docs/fleet.md](docs/fleet.md) |

Masking is a control on the governed path, not a claim about every
possible route to the data. Keep direct network access to private
resources closed so the Sidecar listener is the only path.

## Deployment modes

Choose one per resource / use case — either/or, not a fallback.
Option 1 is the Sidecar, next to the resource. Option 2 is
Agent + Gateway, for central identity, approvals, and replay.

| | Option 1 — Sidecar | Option 2 — Agent + Gateway |
|---|---|---|
| Command | `curlix sidecar --config curlix.yaml` | `curlix agent` + `curlix gateway` |
| Placement | Next to the resource | Agent in your network, Gateway central |
| Client connects to | Sidecar listener | Admitted session via Gateway |
| Gateway / control plane | Not required | Required — Paid Curlix Cloud or self-hosted |
| Approvals | Local approver or Slack | Central approvals |
| Human identity / access requests | No | Yes |
| Session replay / runbooks | No | Yes |
| RDP / generic TCP / web terminal | No | Yes |
| Managed credentials | No | Yes |
| Audit | Stdout, local | Central audit record |

The Agent dials out on one port (8010); nothing dials into your
network. Diagram + how to choose:
[Sidecar or Agent?](https://curlix.io/documentation/introduction/architecture/#sidecar-or-agent)
· Full comparison: [docs/sidecar.md](docs/sidecar.md).

### Docker

Run the Sidecar next to the resource. In the container config, set the
listener to `listen: 0.0.0.0:15432` and publish it on loopback:

```bash
docker run -d --name curlix-sidecar \
  --restart unless-stopped \
  -v "$PWD/curlix.yaml:/etc/curlix/curlix.yaml:ro" \
  -e CURLIX_APPROVER_TOKEN \
  -p 127.0.0.1:15432:15432 \
  ghcr.io/curlix-io/curlix:0.3.4 sidecar --config /etc/curlix/curlix.yaml
```

Podman works the same way. For the Agent option, enrollment generates
ready-to-run files with your exact endpoint and pinned image version —
prefer those. See [docs/install.md](docs/install.md).

### Kubernetes

Run `curlix sidecar --config curlix.yaml` beside the workload or
resource, with the config mounted from a ConfigMap and secrets from a
Secret. For the Agent option, use the Helm chart; the Agent only
dials out, so no Service or Ingress is needed:

```bash
helm install curlix-agent ./deploy/helm/curlix-agent \
  --namespace curlix --create-namespace \
  --set connection.agentKey="<key-from-curlix>"
kubectl -n curlix logs deploy/curlix-agent
```

Governed access and limits: [docs/kubernetes.md](docs/kubernetes.md) ·
Chart: [deploy/helm/curlix-agent](deploy/helm/curlix-agent) ·
Terraform: [deploy/terraform/](deploy/terraform/)

## Watch

- [Curlix overview](https://youtu.be/veCeywH5_v0)
- [Request, approve, query](https://youtu.be/aJZVxW9azjU)
- [Connect your database through Curlix in 6 steps](https://youtu.be/9_RPi-mAfIk)

## Documentation

Each docs page shows its plan as pills under the title: **OSS** works standalone with the Sidecar, **Paid** needs Curlix Paid, both pills means it works both ways — one docs site.

The public docs at [curlix.io/docs](https://curlix.io/docs) are the
source of truth for Curlix documentation. The `docs/` files in this repo are reference and examples that
ship with the code.

| Topic | Where |
|---|---|
| Getting started (Sidecar quick start) | [curlix.io/documentation/introduction/getting-started/](https://curlix.io/documentation/introduction/getting-started/) |
| Databases | [curlix.io/documentation/connections/databases/](https://curlix.io/documentation/connections/databases/) |
| HTTP APIs · SSH · Kubernetes · MCP | [HTTP](https://curlix.io/documentation/connections/http/) · [SSH](https://curlix.io/documentation/connections/ssh/) · [Kubernetes](https://curlix.io/documentation/connections/kubernetes/) · [MCP](https://curlix.io/documentation/connections/mcp/) |
| Slack approvals | [curlix.io/documentation/integrations/slack/](https://curlix.io/documentation/integrations/slack/) |
| Safety Rules · Masking | [Safety Rules](https://curlix.io/documentation/governance/safety-rules/) · [Masking](https://curlix.io/documentation/governance/masking/) |
| CLI reference | [curlix.io/documentation/cli/reference/](https://curlix.io/documentation/cli/reference/) |
| Install paths (reference) | [docs/install.md](docs/install.md) |
| Sidecar vs Agent + Gateway (reference) | [docs/sidecar.md](docs/sidecar.md) |
| Configuration reference | [docs/configuration.md](docs/configuration.md) |
| Fleet, demo stacks (reference) | [docs/fleet.md](docs/fleet.md) · [docs/demo.md](docs/demo.md) |
| Examples | [examples/](examples/) — connect templates, all-listeners, Claude/Cursor/MCP |
| Adoption, migration, troubleshooting (reference) | [docs/adoption.md](docs/adoption.md) · [docs/migration-direct-to-curlix.md](docs/migration-direct-to-curlix.md) · [docs/troubleshooting.md](docs/troubleshooting.md) |
| Help and community | [SUPPORT.md](SUPPORT.md) · [docs/community.md](docs/community.md) |

## Security and limits

- Sidecar listeners bind where you configure them; keep them on
  loopback or a trusted interface and close direct resource access.
- Sidecar fails closed: Gateway identity, tunnel mode, RDP listeners,
  session recording/replay, access grants, and SAML/SCIM config are
  rejected at startup and by `--validate`, naming the Agent option.
- The Agent is egress-only, with one key per Agent and
  single-use enrollment tokens.
- Honest limits: Sidecar has no human identity/access-request flow, no
  session replay or runbooks, no RDP, no generic TCP or web terminal,
  and no managed-credential injection. That is the Agent + Gateway option.
- Report vulnerabilities per [SECURITY.md](SECURITY.md). Release
  posture: [SECURITY_STATUS.md](SECURITY_STATUS.md).

## Open source vs Paid

| | Curlix OSS | Curlix Paid |
|---|---|---|
| Price | Free · Apache-2.0 | Paid |
| Deployment | Self-hosted | Managed cloud or on-prem/VPC |
| You run | Sidecar, or Agent + Gateway | Sidecar/Agent in your network; hosted or in-boundary console |
| Core | Masking, Safety Rules, approvals, audit — unlimited | Same core; no feature gating |
| Console | Config + API | UI, identity, approvals, audit, fleet |
| Updates and support | Self-upgrade, community | Managed/supported updates and support |

Names and logos: [TRADEMARKS.md](TRADEMARKS.md).

## Advanced: build from source and customize

Most users should use an [install path](docs/install.md). Build from
source to pin an exact commit, audit the code, carry a local patch, or
cross-compile. You need Git and the Go version named in `go.mod`:

```bash
git clone https://github.com/curlix-io/curlix.git
cd curlix
go build -o bin/curlix ./cmd/curlix
./bin/curlix --help
./bin/curlix sidecar --help
```

Use `./bin/curlix` so you run the binary you just built, even if another
`curlix` is on your `PATH`. Customize with standard Go controls, for
example `GOOS=linux GOARCH=arm64 go build -o bin/curlix-linux-arm64 ./cmd/curlix`
or `CGO_ENABLED=0` for a static build. Before running a modified build,
validate your config and run the targeted tests for the packages you
touched:

```bash
export CURLIX_APPROVER_TOKEN="$(openssl rand -hex 32)"
./bin/curlix sidecar --config examples/connect/postgres.yaml --validate
go test ./cmd/curlix/ ./internal/config/
```

Keep the Apache-2.0 license and notices with your build; updates and
support for a self-built binary are yours.

## Contributing

Start with the [contributing quickstart](docs/contributing-quickstart.md);
full rules in [CONTRIBUTING.md](CONTRIBUTING.md). Questions:
[SUPPORT.md](SUPPORT.md).

Layout: `cmd/curlix/` (one binary, Sidecar/Agent/Gateway roles) ·
`internal/` (runtime: dispatch, gateway, agent, masking) · `deploy/`
(local stacks) · [CONTRACT.md](CONTRACT.md) (wire and control-plane
contracts). Hand-written statement coverage is 100%, with generated
protobuf excluded and stated openly.

## License

Apache-2.0. See [LICENSE](LICENSE).
