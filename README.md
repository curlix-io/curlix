# Curlix

**Sidecar for private data. Masked. Approved. Audited.**

`curlix` is the open-source binary behind [Curlix](https://curlix.io).
One small Go binary. **Sidecar is the default:**

- **Curlix Sidecar** (`curlix sidecar --config curlix.yaml`) — one binary
  next to the resource. Listeners, masking, and Safety Rules live in one
  config; clients connect to the Sidecar listener. No Gateway, no Agent
  call-home, no control plane, and no key required.
- **Curlix Agent + Curlix Gateway** (`curlix agent` / `curlix gateway`) —
  the fallback: the Agent runs in your network and dials **out** to the
  central Gateway for human identity/access requests, session
  replay/runbooks, RDP, generic TCP/web terminal, managed credentials,
  and central policy/approvals/audit.

**Curlix Cloud** (the paid managed service) is the optional control
plane/console for the Agent+Gateway path and fleet management; Sidecar
does not require it. The code builds and tests locally with no Curlix key.
Architecture: [docs/sidecar.md](docs/sidecar.md).

[Watch](#watch) · [Quick start](#quick-start) · [Sidecar](docs/sidecar.md) · [Fleet](docs/fleet.md) · [Connect a database](#connect-your-database) ·
[Adopt](docs/adoption.md) · [Install](docs/install.md) · [Docker](#docker) · [Kubernetes](#kubernetes) ·
[Configuration](docs/configuration.md) · [Advanced](#advanced-build-from-source-and-customize) ·
[Security](SECURITY.md) · [Docs](https://curlix.io/docs) ·
[Curlix](https://curlix.io)

<p align="center">
  <img src="docs/01-architecture.svg" alt="Sidecar-default architecture: clients, Curlix Sidecar next to the resource, private resources; Agent and Gateway fallback" width="100%" />
</p>

## Watch

- [Curlix overview](https://youtu.be/veCeywH5_v0)
- [Request, approve, query](https://youtu.be/vcA2XyzdgTI)
- [Connect your database through Curlix in 5 steps](https://youtu.be/mwsgbeIVsDw)

## Why

AI agents and engineers need production data. Opening inbound ports to private
databases is the wrong way to give it to them.

- **Sidecar by default.** One binary next to the resource, listeners in
  one `curlix.yaml`, Safety Rules and masking inline. No Gateway or
  control plane to run.
- **Outbound only when you need the fallback.** The Agent dials out on
  one port (8010) and holds the connection. Nothing dials into your
  network.
- **Governed path.** Sidecar checks policy and holds risky calls for a
  local approver; Agent+Gateway checks policy, approvals, and permits
  centrally before governed work is sent or a native session is admitted.
- **Masking where the data is.** Configured masking is enforced in the
  Sidecar (or Agent) on supported governed paths, including renamed and
  transformed classified columns. Unknown lineage fails closed in strict
  mode.
- **Native tools keep working.** pgAdmin, `psql`, `mongosh`, and `kubectl`
  connect through admitted sessions — no new client to learn.
- **Audited.** Governed calls are recorded in the Curlix audit log.

Masking is a control on the governed path, not a claim about every possible
route to the data. Keep direct network access to private resources closed.

## How it works

Default — Sidecar next to the resource:

```text
 CLIENTS (unchanged)          YOUR NETWORK
 ┌──────────────────┐         ┌─────────────────────────────┐   ┌──────────────────┐
 │ pgAdmin · psql   │ native  │ Curlix Sidecar              │   │ PostgreSQL       │
 │ mongosh · kubectl├────────►│ 1 Check  Safety Rules+risk  ├──►│ MySQL · MongoDB  │
 │ app · MCP client │  call   │ 2 Hold   risky → human      │   │ SQL Server       │
 │                  │◄ - - - -│ 3 Mask   result on return   │◄ -┤ Kubernetes       │
 └──────────────────┘ masked  │ Audit · fail-closed         │   │ HTTP · SSH · MCP │
   only host+port change      └─────────────────────────────┘   └──────────────────┘
                                direct client access: closed
```

1. Save listeners, masking, and policy in one `curlix.yaml`; validate and
   run `curlix sidecar --config curlix.yaml`.
2. Clients connect to the Sidecar listener with their native driver and
   credentials; only host and port change.
3. Safety Rules, configured masking, and statement holds run inline;
   audit records go to stdout.

Fallback — Agent + Gateway, when you need human identity/access
requests, session replay/runbooks, RDP, generic TCP/web terminal,
managed credentials, or central policy/approvals/audit: the Agent dials
out to the Gateway (one port, 8010), Curlix Cloud or your control plane
checks policy before work is sent, and the Gateway relays governed work
or an admitted native session down the Agent connection. Full table:
[docs/sidecar.md](docs/sidecar.md).

## Masking that follows the data

Configured masking follows renamed and transformed classified columns on
supported governed paths. Unknown lineage fails closed in strict mode.

<p align="center">
  <img src="docs/02-masking-lineage.svg" alt="Alias and transform masking; unproven lineage fails closed" width="100%" />
</p>

<p align="center">
  <img src="docs/07-terminal.svg" alt="Terminal: local demo passes, governed query returns masked values, unproven lineage fails closed" width="100%" />
</p>

## Risky calls wait for a human

Exact-call holds keep risky work from forwarding until a human approves.
Approve runs the held call once; reject blocks it.

<p align="center">
  <img src="docs/03-hold-approval.svg" alt="Risky call held for human approval" width="100%" />
</p>

## Resources

<p align="center">
  <img src="docs/04-protocols-resources.svg" alt="Governed resources and protocols" width="100%" />
</p>

## Coverage and install

100% hand-written statement coverage, with generated protobuf excluded and
stated openly.

<p align="center">
  <img src="docs/05-coverage-install.svg" alt="100 percent hand-written coverage and install paths" width="100%" />
</p>

## Recording and audit

<p align="center">
  <img src="docs/06-recording-audit.svg" alt="Redacted hash-chained recording, replay, and audit" width="100%" />
</p>

## Quick start

### 1. Run the one-command demo

No config, no database, no key. With the `curlix` binary
([install paths](docs/install.md)):

```bash
curlix demo
```

Real in-process masking and risk scoring on dummy data: a read comes
back masked, an unbounded `DELETE` is held for a human, and the audit
record carries no raw values. Nothing leaves your machine.

Want the full seeded stack instead (Postgres + Gateway + Agent +
sample app, Docker or Podman)? See [docs/demo.md](docs/demo.md).
The sample-app log ends with `sample-app: PASS` when the masked
result is verified. Local evaluation only: demo credentials and a
stub control plane, ports bound to `127.0.0.1`. The demo pulls
`ghcr.io/curlix-io/curlix:0.3.2` from GHCR — public, no login needed.
All install paths, with honest status per path:
[docs/install.md](docs/install.md).

### 2. Connect your database

Get the `curlix` binary from an [install path](docs/install.md).
Advanced users who want to pin, audit, patch, or cross-compile the
binary can [build from source](#advanced-build-from-source-and-customize)
instead. The install script, Homebrew tap
(`brew tap curlix-io/tap && brew install curlix`), and public
container image are live with v0.3.2 — see
[docs/install.md](docs/install.md).

Write the simple config, validate, run, and point your client at the
listener port instead of the database:

```bash
curlix init --upstream db.internal:5432
export CURLIX_APPROVER_TOKEN="$(openssl rand -hex 32)"
curlix sidecar --config curlix.yaml --validate
curlix sidecar --config curlix.yaml
psql "postgres://app_user:YOUR_PASSWORD@127.0.0.1:15432/appdb"
```

`curlix init` also takes `--protocol mysql|mongodb|mssql`. The full
config shape is in [Connect your database](#connect-your-database).
Errors name the fix: a missing file, a typo'd field, or an unset
approver token each print what to do next.

That is the default Sidecar path: no Gateway, Agent, or control plane.
Run the complete local Agent+Gateway stack — gateway, agent, database,
masking chain, stub control plane — on one machine, with no contact to
Curlix Cloud: [standalone smoke test](deploy/TUNNEL_TESTING.md).

To connect an Agent to Curlix Cloud instead (the fallback), enroll it first. Enrollment gives you one
key, `CURLIX_AGENT_KEY`. Treat it as a secret: secret manager or a
mode-`600` file, never committed, never on the command line.

```bash
read -r CURLIX_AGENT_KEY < ./curlix-agent.key
export CURLIX_AGENT_KEY
curlix agent
```

## Connect your database

Put the Sidecar next to the database. Your client keeps its native driver
and credentials; it changes only the host and port it dials.

Save as `curlix.yaml` — one listener per resource, one upstream each; add more `listeners:` entries to front more databases, HTTP APIs, MCP tools, SSH, and Kubernetes from the same Sidecar (see [docs/sidecar.md](docs/sidecar.md)):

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
  - name: localdb
    protocol: postgres
    listen: 127.0.0.1:15432    # where clients connect
    upstream: db.internal:5432 # your real database
```

Validate, run, then point the client at the listener:

```bash
export CURLIX_APPROVER_TOKEN='<choose-a-long-random-token>'
./bin/curlix sidecar --config curlix.yaml --validate
./bin/curlix sidecar --config curlix.yaml

# Before: psql "postgres://app_user:YOUR_PASSWORD@db.internal:5432/appdb"
psql "postgres://app_user:YOUR_PASSWORD@127.0.0.1:15432/appdb"
```

```sql
SELECT name, email AS contact FROM customers LIMIT 2;
--  name  |  contact
-- -------+----------
--  Ada   | [email]
--  Grace | [email]
```

At `hold_at: 50` a sensitive read (score 25) runs masked, while a
destructive statement such as an unbounded `DELETE` (score 65) is
held: the client waits, and an approver lists and decides it on the
approver API (`GET /_curlix/statements`, then
`POST /_curlix/statements/<id>/approve` or `/reject` with the
approver token), or from Slack Approve/Reject buttons with
`policy.slack` configured
([Slack config](https://curlix.io/documentation/integrations/slack)). Full flow:
[docs/connect-database.md](docs/connect-database.md).

MySQL, MongoDB, and SQL Server work the same way — change `protocol`,
`listen`, and `upstream`. Full guide, per-database table, Curlix Cloud
path, checklist, and troubleshooting:
[docs/connect-database.md](docs/connect-database.md). Ready-to-copy
files: [examples/connect/](examples/connect/).

## Adopt Curlix

- One-command seeded demo and sample app: [docs/demo.md](docs/demo.md)
- Copy-paste database templates: [examples/connect/](examples/connect/)
- Claude, Cursor, and MCP examples: [examples/claude-cursor-mcp/](examples/claude-cursor-mcp/)
- Helm and Terraform: [deploy/helm/curlix-agent/](deploy/helm/curlix-agent/) · [deploy/terraform/](deploy/terraform/)
- Migration, troubleshooting, upgrades: [docs/migration-direct-to-curlix.md](docs/migration-direct-to-curlix.md) · [docs/troubleshooting.md](docs/troubleshooting.md) · [docs/releasing.md](docs/releasing.md)
- Help and community: [SUPPORT.md](SUPPORT.md) · [docs/community.md](docs/community.md)

Full map: [docs/adoption.md](docs/adoption.md).

## Docker

Sidecar in a container: mount `curlix.yaml` and run the `sidecar`
argument next to the resource. For the Agent+Gateway fallback, Curlix
generates ready-to-run files at enrollment with your exact endpoint and
pinned image version — prefer those. The public image is
`ghcr.io/curlix-io/curlix:0.3.2`. The shape:

```bash
docker run -d --name curlix-agent \
  --restart unless-stopped \
  --env-file ./curlix-agent.env \
  ghcr.io/curlix-io/curlix:0.3.2 agent
```

Podman works the same way. The `agent` argument is required. Verify:

```bash
docker logs curlix-agent | grep "registered session"
```

Then check the agent reads **ONLINE** in Curlix. Network needs: outbound
TCP to the gateway endpoint in your key (port 8010) and to the private
resources it serves. No inbound ports.

## Kubernetes

Sidecar: run `curlix sidecar --config curlix.yaml` beside the workload
or resource, with the config mounted from a ConfigMap/Secret. The
Agent+Gateway fallback: keep the key in a Secret; run the Agent as a
Deployment. No Service, no Ingress — it only dials out.

```bash
helm install curlix-agent ./deploy/helm/curlix-agent \
  --namespace curlix --create-namespace \
  --set connection.agentKey="<key-from-curlix>"
kubectl -n curlix logs deploy/curlix-agent
```

Governed access, masking, and interactive-session limits:
[docs/kubernetes.md](docs/kubernetes.md). Full install notes: [deploy/](deploy/), Helm
chart: [deploy/helm/curlix-agent](deploy/helm/curlix-agent) (production and demo values in `examples/`),
Terraform: [deploy/terraform/](deploy/terraform/),
production trust settings: [deploy/PRODUCTION_QUICKSTART.md](deploy/PRODUCTION_QUICKSTART.md).
If Curlix generated a chart at enrollment, use that instead of hand-writing one.

## Security

- Sidecar listeners bind where you configure them; keep them on
  loopback or a trusted interface and close direct resource access.
- Egress-only Agent (fallback); no inbound firewall rule, no public DB
  endpoint. One key per Agent; rotate or revoke from Curlix.
- Single-use enrollment tokens; short-lived client certificates with exact
  identity SANs.
- Report vulnerabilities per [SECURITY.md](SECURITY.md). Release posture:
  [SECURITY_STATUS.md](SECURITY_STATUS.md).

## Advanced: build from source and customize

Most users should use an [install path](docs/install.md). Build from
source when you want to pin an exact commit, audit the code before
running it, carry a local patch, cross-compile for another platform,
or ship Curlix inside your own image or mirror. The install script
Homebrew tap, and public container image are live with v0.3.2
for everyone else.

You need Git and the Go version named in `go.mod` (Go 1.26 today).
Use `./bin/curlix` so you run the binary you just built, even if
another `curlix` is already on your `PATH` (check with
`command -v curlix`):

```bash
git clone https://github.com/curlix-io/curlix.git
cd curlix
go build -o bin/curlix ./cmd/curlix
./bin/curlix --help
./bin/curlix sidecar --help
```

Customize the build with standard Go controls — for example, a
Linux/arm64 binary, or a static build with CGO disabled:

```bash
GOOS=linux GOARCH=arm64 go build -o bin/curlix-linux-arm64 ./cmd/curlix
CGO_ENABLED=0 go build -o bin/curlix-static ./cmd/curlix
```

Before running a modified build, validate your config and run the
targeted tests for the packages you touched:

```bash
export CURLIX_APPROVER_TOKEN="$(openssl rand -hex 32)"
./bin/curlix sidecar --config examples/connect/postgres.yaml --validate
go test ./cmd/curlix/ ./internal/config/
```

To change behavior, start from the layout in
[Contributing](#contributing): `cmd/curlix/` wires the
Sidecar/Agent/Gateway roles, `internal/` holds the runtime, and
[CONTRACT.md](CONTRACT.md) defines the wire and control-plane
contracts. Follow [CONTRIBUTING.md](CONTRIBUTING.md) and the
security rules in [AGENTS.md](AGENTS.md) for any patch you deploy,
keep the Apache-2.0 license and notices with your build, and treat
updates and support for a self-built binary as yours: rebuild,
re-test, and re-validate config on every upgrade. Status per
install path: [docs/install.md](docs/install.md).

## Contributing

Start with the [contributing quickstart](docs/contributing-quickstart.md);
full rules in [CONTRIBUTING.md](CONTRIBUTING.md). Questions: [SUPPORT.md](SUPPORT.md).

Layout: `cmd/curlix/` (one binary, Sidecar/Agent/Gateway roles) · `internal/dispatch/`
(agent gRPC, enroll/renew, SNI mux) · `internal/gateway/` ·
`internal/agent/` (customer agent) · `internal/mask/` (masking) ·
`deploy/` (local stacks) · `CONTRACT.md` (protocol contract).
Full ports and environment configuration: [docs/configuration.md](docs/configuration.md).

## Open-source boundary

The Sidecar, Agent, and Gateway runtime is **Apache-2.0**: run, modify,
integrate, and deploy it commercially, including for your own customers.
**Curlix Cloud** — enrollment, centralized policy, approvals, audit
storage, hosted operations — is a separate service, not required to run
Sidecar or to build/self-host the runtime.
Names and logos: [TRADEMARKS.md](TRADEMARKS.md).

## License

Apache-2.0. See [LICENSE](LICENSE).
