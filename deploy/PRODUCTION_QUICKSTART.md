# Production quickstart

This guide assumes a dedicated server CA and hostname are provisioned before the agent starts.

## Required trust settings

Set these agent values through your secret-injection system:

```text
CURLIX_AGENT_NATIVE_MTLS_SERVER_CA_BUNDLE_FILE=/run/secrets/gateway-server-ca.pem
CURLIX_AGENT_NATIVE_MTLS_SERVER_NAME=gateway.internal.example
```

The server certificate must chain to that CA and contain the configured hostname. Do not enable
`CURLIX_AGENT_NATIVE_MTLS_INSECURE` or Kubernetes insecure TLS in production.

## Helm

```sh
helm upgrade --install curlix-agent deploy/helm/curlix-agent \
  --namespace curlix --create-namespace \
  --set nativeProxy.enabled=true \
  --set nativeProxy.mode=tunnel \
  --set nativeProxy.serverName=gateway.internal.example \
  --set-file nativeProxy.serverCaBundlePem=/path/to/gateway-server-ca.pem
```

Review the rendered manifests and confirm no verification-bypass setting is enabled before rollout.

## Upgrades and rollback

- Pin images and chart versions to a release tag.
- Back up agent identity material before upgrades.
- Roll out one agent first and verify mTLS, tenant binding, masking, and health checks.
- Roll back by restoring the previous image and chart version if checks fail.
- Rotate server certificates by publishing the new CA bundle before changing the server certificate.
