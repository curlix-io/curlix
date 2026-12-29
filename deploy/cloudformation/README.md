# Curlix Agent — CloudFormation deploy

Customer-facing install path for the **Curlix Agent** (`curlix agent`
binary) plus always-on PII masking, in your AWS account. PII field labelling is manual, via
Administration → PII → Path labels.

## Files

| File | Purpose |
|------|---------|
| [`curlix-agent-network.yaml`](curlix-agent-network.yaml) | **Optional.** VPC + private subnets (NAT egress) + public subnets. Skip if you already have a suitable VPC. |
| [`curlix-agent.yaml`](curlix-agent.yaml) | The agent stack: ECS cluster, IAM roles, SG, secrets, Fargate task (3 containers), service. Takes `VpcId`/`PrivateSubnetIds` as plain parameters — from your existing network or from the network stack's outputs. Shared by the Curlix team during onboarding — not a self-serve download today. |
| [`parameters.example.json`](parameters.example.json) | Parameter shape for `curlix-agent.yaml` — fill from Curlix Admin enrollment pack |

Two separate stacks, no cross-stack exports/imports — the network stack's outputs are just copy-pasted into the agent stack's parameters. Customers with an existing VPC skip the network stack entirely.

## Deploy

1. Get an **enrollment pack** from your Curlix admin (**Administration → Agents → Mint enrollment pack**).
2. Save `cloudformation_parameters_json` as `parameters.json`.
3. Save the `curlix-agent.yaml` template your Curlix contact shared with you in the same directory (not a self-serve download today).
4. **Network:** if you don't already have a VPC with NAT-egress private subnets, deploy `curlix-agent-network.yaml` first:

   ```bash
   aws cloudformation create-stack \
     --stack-name CurlixAgentNetwork \
     --template-body file://curlix-agent-network.yaml
   ```

   Then read `VpcId` and `PrivateSubnetIds` from its Outputs (`aws cloudformation describe-stacks --stack-name CurlixAgentNetwork`).
5. Set `VpcId`, `PrivateSubnetIds` (your existing network, or the outputs from step 4) in `parameters.json`, and paste the SaaS CA PEM into `CurlixCaBundlePem`.
6. **Before you deploy, check your private subnets actually have working NAT egress** — this is
   what most commonly fails, and it's cheap to check up front instead of discovering it from an
   ECS task failure after the stack rolls out:

   ```bash
   aws ec2 describe-route-tables \
     --filters "Name=association.subnet-id,Values=<private-subnet-id>" \
     --query "RouteTables[].Routes[?DestinationCidrBlock=='0.0.0.0/0']"
   ```

   You want a `0.0.0.0/0` route with a live `NatGatewayId` (check
   `aws ec2 describe-nat-gateways --nat-gateway-ids <id>` shows `State: available`, not a
   stale/deleted one). No route, or a route pointing at a deleted NAT gateway, means the task will
   fail at startup with `ResourceInitializationError ... unable to retrieve secret from asm ...
   context deadline exceeded` — it never even reaches the image pull.

   If that's the case, you don't have to stand up the whole `curlix-agent-network.yaml` stack. Set
   `CreateNatGateway=true`, `NatGatewaySubnetId` to a public subnet in the same VPC, and
   `PrivateRouteTableIdA` (+ `PrivateRouteTableIdB` if your two private subnets use different route
   tables) — `curlix-agent.yaml` will provision one NAT gateway + EIP and add the `0.0.0.0/0`
   route itself. Leave `CreateNatGateway` at its default `false` when your subnets already have
   working egress.

   **Locked-down VPC with no internet egress allowed at all?** Set `CreateVpcEndpoints=true`
   instead — this provisions interface VPC endpoints (PrivateLink) for Secrets Manager, ECR
   (api+dkr), CloudWatch Logs, and STS, so the task never needs NAT/internet egress for those AWS
   API calls. It does *not* cover the container image pull (`ghcr.io`) or the Curlix gateway
   call-home (`CurlixGatewayHost`/`NativeProxyGatewayAddr`) — those still need real internet egress
   via NAT, or your own equivalent path (e.g. an outbound proxy) if your account policy forbids NAT
   gateways entirely.
7. Run:

```bash
aws cloudformation create-stack \
  --stack-name curlix-agent \
  --template-body file://curlix-agent.yaml \
  --capabilities CAPABILITY_NAMED_IAM \
  --parameters file://parameters.json
```

## Parameters (from enrollment pack)

Set either `CurlixConnectionKey` alone (the single copy-pasteable value, like the reference product's
`single-string key`) or the four discrete parameters below it — every discrete parameter works as
an explicit override when non-empty. `CurlixConnectionKey` derives org id, host, enrollment
token, and agent id (when its own parameter is left as the default) via `Fn::Split`/`Fn::Select`
in the template; it does **not** derive `CurlixCaBundlePem` — CloudFormation has no base64-decode
intrinsic, so paste that one in explicitly whenever a CA is required.

| Parameter | Source |
|-----------|--------|
| `CurlixConnectionKey` | Admin handoff — single-string DSN, alternative to the four below |
| `CurlixGatewayHost` | Admin handoff |
| `CurlixTenantId` | Organization UUID |
| `CurlixAgentId` | Agent instance id |
| `CurlixEnrollmentToken` | One-time token |
| `CurlixCaBundlePem` | SaaS CA public cert — always explicit, never derived from CurlixConnectionKey |
| `EnableQueryDispatch` | Default `true` — enables Query dispatch (`db_query_*`). Databases resolve dynamically per call from the backend (see `docs/design/curlix-dynamic-connection-catalog.md`) — set `false` only for a genuinely agent-only install |
| `CurlixGatewayTargetsJson` | Fallback static target list — leave `[]`; databases resolve dynamically per call |
| `VpcId` / `PrivateSubnetIds` | Your network (private + NAT egress) |
| `CreateNatGateway` / `NatGatewaySubnetId` / `PrivateRouteTableIdA` / `PrivateRouteTableIdB` | Optional — only set if your private subnets don't already have working NAT egress |
| `CreateVpcEndpoints` | Optional — set `true` for a NAT-free path for Secrets Manager/ECR/Logs/STS calls only (see step 6 above); image pull and gateway call-home still need internet egress |
| `CreateContentDb` | Default `true` — provisions the Customer Curlix DB, a private (no public endpoint) RDS Postgres instance in `PrivateSubnetIds` holding this org's operational content (investigations, Query session history, Skill run history, k8s command audit trail, RAG embeddings). Set `false` for an agent-only install with no Curlix-managed content DB |
| `CreateContentS3Bucket` / `ContentS3BucketExternalId` / `CurlixPrincipalArn` | Default `false` — provisions a private S3 bucket + a scoped, ExternalId-guarded cross-account IAM role (same trust-policy shape as `curlix-connect.yaml`'s `CurlixAccessRole`) for Curlix content that has **no data-residency option today**: Query-history JSON logs and Query session transcript bodies. **Provisioning-only** — setting this to `true` does not by itself change where Curlix's SaaS backend writes; that routing (mirroring `resolve_content_db_route()` for the 14 Postgres tables — see `docs/architecture/db-tables-customer.md`) isn't wired yet. Getting `ContentS3BucketName`/`ContentS3BucketAccessRoleArn`/`ContentS3BucketExternalId` into Curlix is a separate manual step, same as `ContentDbEndpoint`'s DSN handoff above |

## Agent-hosted listeners (governed-access parity — no gateway.curlix.io hop)

Governed-access-parity path (`docs/design/kubernetes-access-broker.md` §11.1/§11.7):
native clients reach this agent directly via a dedicated **internal** Network Load
Balancer this stack creates, instead of relaying through the shared `gateway.curlix.io` gateway. Two
independent toggles — enable either, both, or neither:

| Parameter | Purpose |
|-----------|---------|
| `EnableNativeProxyListener` | Default `false`. Runs the wire proxy in agent-hosted "listener" mode (`RunListener`) instead of tunnel mode — mutually exclusive with `NativeProxyGatewayAddr`'s tunnel mode at the transport level (the agent runs one or the other, never both). Requires `NativeProxyListenerUpstreamAddr`. |
| `NativeProxyListenerDbType` | `postgres` \| `mysql` \| `mongo` — one db type per release; serving two engines agent-hosted means deploying this stack twice. |
| `NativeProxyListenerContainerPort` | Default `15432`. Also the internal NLB's listener port. |
| `NativeProxyListenerUpstreamAddr` | The real database's `host:port`. Required when `EnableNativeProxyListener=true`. |
| `EnableK8sApiListener` | Default `false`. Runs a standalone Kubernetes API listener (`RunK8sAPIListener`) — independent of the wire-proxy toggle above. |
| `K8sApiListenerContainerPort` | Default `8443`. Also the internal NLB's listener port. |
| `K8sApiListenerUpstreamAddr` | The target cluster's API server `host:port`. Required when `EnableK8sApiListener=true` — unlike the Helm chart's in-cluster shape, an ECS task outside any cluster has no default to fall back to. |

After deploying, register each enabled listener's NLB DNS name (stack Outputs
`NativeProxyListenerAddress`/`K8sApiListenerAddress`) + port in **Administration → Connectivity**
(driver = `NativeProxyListenerDbType` or `kubernetes`) so `curlix access mint --open`/`curlix k8s
proxy` resolve here. The agent also **self-reports its own TLS cert** to that same page on
first startup (no manual `kubectl get secret | base64 -d` step); an admin can override it
manually if needed.

Both listeners are TLS-terminated with a self-signed cert the agent generates once and persists to
Secrets Manager (`NativeProxyListenerTlsSecret`/`K8sApiListenerTlsSecret`, `DeletionPolicy: Retain`)
so a task redeploy doesn't invalidate a cert already registered/pinned — the same identity-secret
pattern this template already uses for `IdentitySecret`/`NativeProxyIdentitySecret`.

The NLB is always `Scheme: internal` in `PrivateSubnetIds` — never internet-facing — so
`AgentSecurityGroup`'s ingress rule for these ports can safely stay open within the VPC; nothing
outside it can reach the NLB to begin with.

## PII masking (always on — 3 containers, not opt-in)

`presidio-analyzer` + `presidio-anonymizer` companion containers are always in the same Fargate task
(3 containers total; there is no `EnablePiiMasking` toggle). This
mirrors the reference competitor's own documented Presidio Helm chart
defaults — the two components have different
resource profiles (analyzer holds a spaCy model and is CPU-bound; anonymizer is stateless string
substitution) and are kept as separate containers so each can be sized independently, not merged
into one — see
`integrations/curlix-agent/README.md#pii-masking-always-on--2-presidio-containers` for sizing
guidance and the `PresidioAnalyzerCpu`/`PresidioAnonymizerCpu` parameters.

## Remove

```bash
aws cloudformation delete-stack --stack-name curlix-agent
```

If you also deployed `curlix-agent-network.yaml` and nothing else uses that VPC, delete it after the agent stack is gone:

```bash
aws cloudformation delete-stack --stack-name CurlixAgentNetwork
```

See also: [production quickstart](../PRODUCTION_QUICKSTART.md) · [connect a database](../../docs/connect-database.md)
