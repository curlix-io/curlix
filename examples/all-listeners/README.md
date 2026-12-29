# All listeners, one Sidecar

`curlix.yaml` fronts PostgreSQL, MongoDB, an HTTP API, MCP tools,
SSH, and Kubernetes from one `curlix sidecar` process, sharing
masking, Safety Rules, and the approver. Set the referenced
environment variables, replace the example hostnames/host key, then:

```bash
curlix sidecar --config curlix.yaml --validate
curlix sidecar --config curlix.yaml
```

See [docs/sidecar.md](../../docs/sidecar.md).
