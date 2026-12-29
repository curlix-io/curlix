# Kubernetes access

Curlix governs Kubernetes API access from the customer side. The
default is the Curlix Sidecar (`curlix sidecar --config curlix.yaml`,
`agent.k8s.apiListenAddr` in the same config) next to the cluster API,
masking API responses inline with no Gateway or control plane — see
[sidecar.md](sidecar.md). The Agent + Gateway fallback runs in or next
to the cluster, dials out only, and adds human identity/access
requests, replay/runbooks, and central policy/approvals/audit; install
the Agent with the Helm chart — see [install.md](install.md) and
[deploy/helm/curlix-agent](../deploy/helm/curlix-agent/).

## Structured API calls

`get`, `describe`, `logs`, `apply`, `patch`, and similar structured
requests are proxied to the cluster API server over TLS. Responses
are masked before they reach the caller:

- Secret and ConfigMap `data`, sensitive keys, env values, and
  credential-shaped strings are redacted recursively, at any depth.
  A response for the `secrets` or `configmaps` resource is masked as
  that kind even if the body omits or spoofs `kind`.
- Pod logs are plain text by design: credential patterns are
  redacted and the rest of the log is preserved.
- A response that cannot be inspected (non-JSON on an API path,
  malformed, compressed) is withheld, never forwarded raw. Masking
  fails closed.

Safety rules on this path:

- Cluster-wide deletes of `namespaces`, `customresourcedefinitions`,
  and `nodes` are blocked.
- The `proxy` subresource is blocked: it tunnels arbitrary workload
  HTTP that cannot be masked as a structured API response.
- A session without a valid, unexpired credential is refused before
  anything reaches the API server.

## Interactive sessions (exec / attach / port-forward)

Interactive subresources upgrade the connection to a bidirectional
stream, so there is no structured response to mask. They are
**blocked by default** and relayed only when the session credential
explicitly allows interactive exec. A relayed session is a raw
stream: its contents are not masked. Keep interactive exec disabled
for any session where masking or a redacted transcript matters.

## Read-only kubectl commands

Governed kubectl commands dispatched to the Agent are allowlisted to
read-only verbs — `get`, `describe`, `logs`, `top`, `explain`,
`version`, `api-resources`, `api-versions`. Interactive verbs
(`exec`, `attach`, `cp`, `port-forward`), mutating verbs, and shell
metacharacters are rejected in the Agent even if a dispatched
command asks for them; the Agent never trusts a dispatched command
blindly.

## Limits

- No live-cluster proof is claimed here: behavior above is covered
  by unit and fake-upstream tests. Verify against your cluster
  before relying on it for production access.
- Upstream TLS verification uses the configured CA; insecure
  upstream TLS is permitted only in explicit local development.
