# Curlix on Kubernetes with Terraform

Cloud-agnostic Terraform for running Curlix workloads on any Kubernetes
cluster you already operate. Nothing here creates cloud accounts, VPCs, load
balancers in a specific cloud, or DNS records; your platform team owns the
cluster, ingress/egress, and secret manager.

| Path | What it is |
|---|---|
| [`modules/curlix-agent`](modules/curlix-agent) | Curlix Agent in your network, installed from the Helm chart in this repo (`deploy/helm/curlix-agent`). Dials out to the Curlix Gateway on TCP 8010; no inbound ports. |
| [`modules/gateway`](modules/gateway) | Self-hosted Curlix Gateway workload for operators running their own gateway. Most customers do not need this — Curlix Cloud operates the gateway. |
| [`examples/agent-production`](examples/agent-production) | Recommended agent starting point: pre-created Secret, NetworkPolicy, least-privilege RBAC. |
| [`examples/agent-demo`](examples/agent-demo) | Short-lived evaluation only. |
| [`examples/gateway-self-hosted`](examples/gateway-self-hosted) | Self-hosted gateway starting point. |

## Secrets

Never put an enrollment key, dispatch token, or TLS private key in
Terraform variables, `*.tfvars`, or state if you can avoid it. Create the
Kubernetes Secret through your secret manager (External Secrets, Sealed
Secrets, Vault, cloud secret sync) and pass only its **name** to these
modules. The agent module still accepts a sensitive `agent_key` variable for
demos; Terraform will store it in state, so treat that state as secret and
rotate the key afterwards.

## Before you apply

1. Enroll the agent in Curlix and note the exact gateway host in the key.
2. Create the Secret in the target namespace (production example shows the
   shape; use your secret manager, not a committed manifest).
3. Pin `image_tag` to the verified release paired with the chart. The image
   `ghcr.io/curlix-io/curlix` is private until Curlix publishes it; arrange
   registry pull access through your platform.
4. Run `terraform plan` and read it. These examples are starting points,
   not a substitute for your cluster policy review.

State: use your organization's remote, encrypted, locked backend. No backend
is configured in the examples on purpose.
