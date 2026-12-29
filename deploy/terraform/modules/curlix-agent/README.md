# curlix-agent Terraform module

Installs the Curlix Agent from this repo's Helm chart
(`deploy/helm/curlix-agent`) on any Kubernetes cluster. The agent dials out
to the Curlix Gateway on TCP 8010 and opens no inbound ports; there is no
Ingress and no cloud-specific resource in this module.

Production shape: pre-create the enrollment-key Secret through your secret
manager, pass `existing_secret_name`, set `org_id` / `agent_gateway` /
`gateway_addr` from enrollment, and enable the NetworkPolicy with the exact
gateway CIDR plus `extra_egress` rules for only the private resources this
agent may reach. See `../../examples/agent-production`.

The Kubernetes broker (`enable_kubernetes_broker`) is off by default. Turning
it on mounts a ServiceAccount token and creates read-only RBAC
(namespace-scoped by default); widen rules deliberately through
`extra_values_yaml` only after review.

Providers are configured by the root module, not here. Pin `image_tag`;
floating tags are rejected.
