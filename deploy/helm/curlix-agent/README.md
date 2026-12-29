# curlix-agent (Helm chart)

In-cluster deployment of the Curlix Agent — an alternative to the
[CloudFormation](../../cloudformation/) and Docker install paths minted by Curlix's
**Administration → Agents** enroll flow. Same agent image
(`ghcr.io/curlix-io/curlix`) and container shape (agent + presidio-analyzer + presidio-anonymizer)
as CloudFormation; this chart runs it as a plain Kubernetes `Deployment` instead of a Fargate
task — see "Identity" below.

See `docs/design/kubernetes-access-broker.md` §10 for the design background.

## Install

Copy the values Curlix's enroll flow gives you (`connection.agentKey`, plus any discrete
`connection.*` overrides) into a `my-values.yaml`, then:

```bash
helm install curlix-agent . -f my-values.yaml -n curlix --create-namespace
```

## Broker access to the cluster this runs in

Set `serviceAccount.create=true` and `rbac.create=true` to give the agent its own
`ServiceAccount`/`ClusterRole` scoped to the minimal read rules in `values.yaml` (`rbac.rules`).
Curlix's own `resource_roles`/command-policy layer is still the actual authZ boundary
(`docs/design/kubernetes-access-broker.md` §5) — this RBAC is a floor, not a substitute for it.

## Serving `kubectl` without a gateway.curlix.io hop (`k8sApi`)

Set `k8sApi.enabled=true` (needs `serviceAccount.create=true`/`rbac.create=true`, or an equivalent
externally-managed `ServiceAccount` via `serviceAccount.name` — the chart fails fast otherwise) to
have the agent serve `kubectl` directly off its own in-cluster `Service`, instead of tunneling
out to Curlix's shared, single-org-pinned `gateway.curlix.io` gateway and back in — see
`docs/design/kubernetes-access-broker.md` §11.1 for why that shared path doesn't scale past one org
and isn't the right default for a real deployment.

- **What it does:** binds a `CURLIX_AGENT_K8S_API_LISTEN_ADDR` listener (default `:8443`, exposed via
  the `{release}-curlix-agent-k8s-api` `Service`) that terminates `kubectl`'s TLS, exchanges the
  client-presented session token for a real cluster credential against Curlix's control plane
  (`CURLIX_AGENT_K8S_CREDENTIAL_EXCHANGE_URL`), then forwards to this cluster's own API server
  (`k8sApi.upstreamAddr`, defaults to `kubernetes.default.svc:443` — correct for the overwhelmingly
  common case of an agent granting access to the cluster it's running in).
- **TLS cert:** self-signed by default (`k8sApi.tls.certPem`/`keyPem` empty), generated once at
  install and persisted across upgrades via a `Secret` lookup.
- **Real pinning instead of `--insecure`:** fetch the generated cert
  (`kubectl get secret {release}-curlix-agent -o jsonpath='{.data.CURLIX_AGENT_K8S_CLIENT_TLS_CERT_PEM}' | base64 -d`)
  and register it via `PATCH /api/v1/settings/sign-in/enterprise-connectivity`
  (`wire_listener_ca_pem`) — `curlix k8s proxy` then verifies against it for real. Skip this and
  `curlix k8s proxy` falls back to `--insecure` on its upstream leg, with a warning — works, but
  not verified.
- **Network exposure:** `k8sApi.service.type` defaults to `ClusterIP` (cluster-internal reach only
  — a jump host/CI runner in the same cluster/VPC). Set to `LoadBalancer`/`NodePort` for external
  `kubectl` clients — that's a deliberate exposure decision for you, not a chart default.
- **Independent of `nativeProxy` below** — that section is for native DB access. Enable both if this
  agent needs to serve DB wire-proxy *and* in-cluster `kubectl`.

## Serving native DB wire access without a gateway.curlix.io hop (`nativeProxy.mode=listener`)

`nativeProxy.mode` picks between two mutually exclusive modes:

- **`tunnel`** — dials out to Curlix's shared wire gateway. Simple, but that
  gateway is pinned to exactly one org at a time (`docs/design/kubernetes-access-broker.md` §11.1)
  — fine for the platform's own dogfood/demo org, not a real multi-tenant path.
- **`listener`** — governed-access-parity, mirroring `k8sApi` above: the agent serves the
  native wire protocol directly off its own `{release}-wire-listener` `Service`, no gateway hop.
  Set `nativeProxy.listener.dbType` (`postgres`/`mysql`/`mongo`) and `.upstreamAddr` (the real
  database host:port). One db type per release — the agent binary's listener mode is
  single-target; deploy this chart again with a different `dbType` for a second database. TLS
  cert and pinning work exactly like `k8sApi`'s (self-signed + persisted by default, or register
  it the same way for real pinning — note native DB clients like `psql`/`mysql` already use
  `sslmode=require`/`--ssl-mode=REQUIRED`, which skip cert verification by design regardless, so
  pinning matters less here than for `kubectl`).

## Certificate Management Pattern (Production-Safe)

This chart uses a **three-tier fallback pattern** for all certificates (CA bundle, k8sApi TLS, nativeProxy TLS):

1. **Explicit cert** — if you provide `connection.caBundlePem` (or `k8sApi.tls.certPem`, etc.) in values, use it.
2. **Existing cert** — if a Secret with that cert already exists in the cluster, reuse it (survives helm upgrades & pod restarts).
3. **Generate cert** — if neither exists, auto-generate a self-signed cert valid for 10 years.

This approach is **production-safe** because:
- ✅ You can supply real certificates (Option 1)
- ✅ Identity persists across `helm upgrade` (Option 2) — no cert churn
- ✅ No manual cert steps required (Option 3) — zero-config for testing

**For production:**
```bash
# Bring your own CA certificate
helm install curlix-agent . \
  -f values.yaml \
  --set connection.caBundlePem="$(cat /path/to/ca.pem)"

# OR: Use an existing Secret (pre-created via cert-manager, Vault, etc.)
# The chart will reuse it automatically
```

**For development/testing:**
Just install without providing certs — the chart generates them automatically and stores them in the Secret, so they survive pod restarts.

## Identity: stateless

This chart is a plain `Deployment`.
`connection.agentKey` (`CURLIX_AGENT_KEY`, required) is the agent's whole identity:
a long-lived, reusable bearer credential, presented fresh on every boot instead of self-issuing and holding a client
cert, so there's nothing to lose (or persist) on restart. There is no cert-based enrollment
alternative — see `docs/design/kubernetes-access-broker.md` §12.1 in the main curlix repo.

- **Replica limit:** the chart fails fast if `replicaCount > 1` — a single static bearer
  credential shared across replicas causes gateway-side connection flapping. Keep `replicaCount` at 1.
- **Tradeoff:** a leaked `agentKey` is valid for full agent impersonation until rotated —
  treat it exactly like any other long-lived credential (Secret-only, least-privilege access to
  the namespace holding it).

## Customer Curlix DB (content residency)

Curlix can keep 12 tables of operational content (query transcripts, investigation findings,
skill output, k8s command output, RAG embeddings) in a Postgres database that lives in *your*
environment instead of Curlix's shared SaaS database — see
`docs/architecture/db-tables-customer.md`. On the CloudFormation install path this is the
`CreateContentDb` parameter, which provisions an RDS instance for you. **This chart does not
provision that database** — there is no `contentDb.*` value here, and none is planned, because the
agent itself never receives or stores that database's connection string. The SaaS backend
resolves it live, per connection, from a value an admin pastes into **Administration → Tenant
Onboarding** — the agent's only job is relaying the already-open tunnel to whatever address the
backend tells it to dial, the exact same generic wire-proxy path used for native `psql`/DBeaver
access.

To use this feature with a Helm-deployed agent:

1. **Provision Postgres yourself.** Anywhere reachable from this cluster's network — an existing
   managed instance (RDS, Cloud SQL, etc.) in the same VPC/peered network, or a Postgres you run
   in this cluster. The chart doesn't create one for you (it also doesn't lock down egress to one
   — if you want the same "only the agent can reach it" posture CloudFormation's
   `ContentDbSecurityGroup` gives you, add your own `NetworkPolicy` restricting egress from this
   chart's pods, scoped by `{{ include "curlix-agent.selectorLabels" . }}`).
2. **Enable the wire-proxy path**: `nativeProxy.enabled=true` with `nativeProxy.mode=tunnel` and
   `nativeProxy.gateway`/`nativeProxy.caBundlePem` set — the same values you'd set for native DB
   access, no content-DB-specific flag. Without this, there's no tunnel for the backend to relay
   through, content DB or not.
3. **Paste the DSN into Administration → Tenant Onboarding** in the Curlix UI, same manual step as
   the CloudFormation path (there, an admin retrieves it from the `ContentDbMasterSecretArn`
   Secrets Manager entry; here, from wherever you provisioned Postgres in step 1). This is a
   SaaS-side, KV-stored value — it never touches this chart's `values.yaml` or any Kubernetes
   `Secret`.

Until step 3 is done, an org enrolled through this chart stays on the shared SaaS database for
those 12 tables — same fallback behavior as `CreateContentDb=false` on CloudFormation.

## Production and demo example values

- [`examples/values-production.yaml`](examples/values-production.yaml) — the
  recommended starting point: enrollment key in an operator-managed Secret
  (`connection.existingSecret`, so the key never lands in values or the Helm
  release record), one replica, pinned image tag, non-root/read-only
  security contexts, no ServiceAccount token mounted, namespace-scoped
  read-only RBAC only if a Kubernetes-broker feature is enabled, and an
  egress-only `NetworkPolicy`.
- [`examples/values-demo.yaml`](examples/values-demo.yaml) — short-lived
  evaluation only; key supplied at install time, never committed.

Set exactly one of `connection.agentKey` / `connection.existingSecret.name`;
the chart fails closed otherwise. With `existingSecret`, the chart cannot
derive organization, gateway, or CA values from the key, so set the discrete
`connection.*` / `gateway.*` overrides in the production example.

## Network exposure: no Ingress for the dial-out agent

The default agent path dials **out** to the Curlix Gateway on TCP 8010 and
opens no inbound listener, so this chart renders no Ingress and needs no
inbound Service. Do not add one. The optional `k8sApi` and
`nativeProxy.mode=listener` Services default to `ClusterIP`; exposing them
beyond the cluster is a deliberate operator decision (LoadBalancer /
NodePort plus source restrictions), not an HTTP Ingress — these are native
wire protocols.

`networkPolicy.enabled=true` renders a default-deny policy for the agent
pods: no ingress, egress only to DNS, `networkPolicy.gatewayCidrs` on
8010, optional scoped `httpsCidrs` on 443, and the `extraEgress` rules you
declare for the private resources this agent is meant to reach. Enabling
it without `gatewayCidrs` is a template error. NetworkPolicy only works if
your CNI enforces it — verify enforcement in your cluster.

## Probes

Presidio companion containers have `/health` liveness/readiness probes. The
agent container has none by default because the dial-out agent exposes no
inbound health endpoint; the chart does not invent one. Set
`agent.startupProbe` / `agent.readinessProbe` / `agent.livenessProbe` only
to a probe you verified against an enabled listener (for example a
`tcpSocket` probe on the `k8sApi` or native-listener port).
