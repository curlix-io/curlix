# Curlix Gateway Terraform module

Self-hosted Curlix Gateway on any Kubernetes cluster, for operators running
their own gateway. Most customers use Curlix Cloud and only deploy the
agent; do not deploy a gateway because an example exists.

Scope and limits, stated plainly:

- This module creates the workload, Service, ServiceAccount (no token
  mounted, no RBAC), and a NetworkPolicy. It does **not** create DNS, TLS
  certificates, a control plane, or secret values.
- `existing_secret_name` is required. Create that Secret through your
  secret manager with the dispatch/control-plane credentials and TLS
  material your gateway topology needs (see `docs/CONFIGURATION.md` in this
  repo and `curlix gateway --help`).
- Only TCP 8010 (the SNI mux) is exposed by default. Native-client ports
  are opt-in through `native_ports`. Internal dispatch ports must never be
  exposed to untrusted networks.
- `service_type` defaults to `ClusterIP`. `LoadBalancer` requires
  `service_source_ranges`; an unrestricted public gateway is refused.
- Probes are TCP checks on 8010; no HTTP health endpoint is assumed.
- The NetworkPolicy allows ingress on declared ports from
  `allowed_ingress_cidrs` and egress to DNS only. Add control-plane egress
  (and any namespace/pod-selector ingress) as an additional NetworkPolicy
  in your root module, scoped to the exact destinations — the module fails
  closed rather than guessing them.
- Keep `replicas = 1` unless you have verified your gateway topology.
