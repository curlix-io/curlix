# Adopt Curlix

Curlix is the open-source runtime. **Curlix Sidecar** is the default:
one binary next to the resource, listeners in one `curlix.yaml`, no
Gateway or control plane ([sidecar.md](sidecar.md)). **Curlix Agent +
Curlix Gateway** is the fallback for human identity/access requests,
session replay/runbooks, RDP, generic TCP/web terminal, managed
credentials, and central policy/approvals/audit. **Curlix Cloud** is the
paid managed service for that path and fleet management. Running
Sidecar does not require Curlix Cloud.

Pick the shortest path that matches where you are:

| Goal | Start here |
| --- | --- |
| See masking in one command | [Docker demo](demo.md) |
| Connect Postgres, MySQL, MongoDB, or SQL Server | [Connect a database](connect-database.md) and [copy-paste templates](../examples/connect/) |
| Run the seeded sample app | [Demo app](../examples/demo-app/) |
| Use Claude, Cursor, or another MCP client | [MCP examples](../examples/claude-cursor-mcp/) |
| Install on Kubernetes with Helm | [Helm chart](../deploy/helm/curlix-agent/) |
| Install on Kubernetes with Terraform | [Terraform modules and examples](../deploy/terraform/) |
| Govern Kubernetes API access | [Kubernetes access](kubernetes.md) |
| Move an app from direct database access | [Migration guide](migration-direct-to-curlix.md) |
| Fix a failed start, connection, or approval | [Troubleshooting](troubleshooting.md) |
| Upgrade or roll back | [Releasing and upgrades](releasing.md) |
| Ask for help or contribute | [Support](../SUPPORT.md), [Community](community.md), [Contributing quickstart](contributing-quickstart.md) |

## Honest status

Install paths are documented with their current status in
[Install](install.md). Until the first public release and image are
published, Docker, Helm, Terraform, Homebrew, and the install script
need pull or release access; the docs say so where it matters rather
than claiming a public one-command install early.

Masking and approvals apply on governed paths with configured rules.
Keep direct network access to private resources closed; traffic that
bypasses Curlix is outside its control.
