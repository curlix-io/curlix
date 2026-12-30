# Deploy the Curlix Agent

The Agent runs in your network, dials **out** to Curlix, and reaches your
private databases, Kubernetes, and tools. No inbound ports into your network.

## What you need from Curlix

Enroll an Agent in Curlix. Enrollment gives you **one key**,
`CURLIX_AGENT_KEY` (a `curlix://org:token@host?...` DSN carrying the
organization, gateway endpoint, agent id, and CA).
Treat it as a secret: store it in a secret manager, never commit it, one key
per agent, rotate/revoke from Curlix if it leaks. Curlix generates
ready-to-run install files at enrollment — prefer those, since they carry the
exact endpoint and pinned image version for your organization.

## Network egress

Allow outbound TCP from the agent to:

| Destination | Why |
|---|---|
| Gateway endpoint in your key, port **8010** | Agent endpoint. Agent, Query, and native-session connections, routed by TLS SNI (`enroll.*`, `gateway.*`) with no TLS termination in the mux. Unknown/absent SNI is closed. |
| Port **443** | AWS APIs / image pull (CloudFormation path), Curlix API. |
| Your private resources | The databases / Kubernetes API / tools the agent is meant to reach. |

Internal gateway listeners behind the mux are not published separately; you
do not open or allow-list them individually. The Helm chart and
CloudFormation template derive dispatch addresses from the key's host —
if your egress is allow-listed by port, allow **8010** (and 443) and use the
exact gateway host Curlix enrollment gave you; do not substitute a different
host.

## Install paths

### Docker / Podman (simplest)

```bash
docker run -d --name curlix-agent \
  --restart unless-stopped \
  -e CURLIX_AGENT_KEY="<key-from-curlix>" \
  ghcr.io/curlix-io/curlix agent
```

The role argument (`agent`) is required. Enrollment files pin the
exact image version — prefer those; the public image is prepared
but not live yet, so this needs pull access until then.

### Kubernetes (Helm)

Chart: [`helm/curlix-agent`](helm/curlix-agent) (chart `0.3.4`,
`appVersion` `0.3.4`, image tag pinned to `0.3.4` — never `latest`).

```bash
helm install curlix-agent ./deploy/helm/curlix-agent \
  --namespace curlix --create-namespace \
  --set connection.agentKey="<key-from-curlix>"
kubectl -n curlix logs deploy/curlix-agent
```

The key is stored in a Kubernetes Secret (`CURLIX_AGENT_KEY`); keep
`replicaCount: 1` — one key is one agent identity. See the chart
[`README.md`](helm/curlix-agent/README.md) and `values.yaml` for the
optional wire-proxy, Kubernetes broker, Query, and masking companion-container settings.
Configured masking applies on supported governed paths; it is not a blanket
guarantee for every query or result shape.

### AWS (CloudFormation)

Templates: [`cloudformation/`](cloudformation) — see its
[`README.md`](cloudformation/README.md) for the full runbook.

1. **Network (optional):** `curlix-agent-network.yaml` — VPC with NAT-egress
   private subnets. Skip if you already have a suitable VPC.
2. **Agent:** `curlix-agent.yaml` — ECS cluster/service, IAM roles,
   egress-only security group, secrets, and the task (`curlix-agent` +
   Presidio analyzer/anonymizer companion containers). `AgentImage` defaults to
   the pinned agent image from enrollment.

Start from [`cloudformation/parameters.example.json`](cloudformation/parameters.example.json)
(placeholders only), fill in your VPC/subnets and the connection key from
enrollment, and keep the filled parameters file out of version control — it
contains the key. There is no committed `parameters.json` in this repo.

```bash
aws cloudformation create-stack \
  --stack-name curlix-agent \
  --template-body file://deploy/cloudformation/curlix-agent.yaml \
  --capabilities CAPABILITY_NAMED_IAM \
  --parameters file://parameters.json   # your filled copy, not committed
```

## Verify

| Check | Where |
|---|---|
| Agent **Active** | Curlix → Administration → Agents |
| Query agent **Connected** (if Query dispatch enabled) | Administration → Agents |
| Pod/task running, logs show call-home connected | `kubectl logs` / ECS console |
| Stack `CREATE_COMPLETE` (CloudFormation) | AWS console |

## Versioning

One version across the release artifacts: git tag `vX.Y.Z`, image
`ghcr.io/curlix-io/curlix:X.Y.Z`, Helm chart `version`/`appVersion`,
`values.yaml` `image.tag`, and the CloudFormation `AgentImage` default.
`scripts/check-version.sh` fails CI/release if they disagree. Release
artifacts (proto tarball, Python stubs, Helm chart, CloudFormation templates,
checksums) are attached to the GitHub release on a `v*` tag.
