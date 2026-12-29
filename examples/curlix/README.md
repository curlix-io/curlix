# Curlix examples

| File | What it shows |
|---|---|
| [`agent.yaml`](agent.yaml) | Canonical Agent config (nested schema, secret by env ref) |
| [`gateway.yaml`](gateway.yaml) | Canonical Gateway (cloud) config + Cloud Control Plane |
| [`assert-demo.sh`](assert-demo.sh) | Asserted demo: validates/prints the examples (`make examples-check`) |

```bash
curlix agent --config examples/curlix/agent.yaml --validate
curlix config print --redacted --config examples/curlix/agent.yaml
CURLIX_AGENT_KEY=curlix://... curlix agent --config examples/curlix/agent.yaml
```

Full schema and precedence: [`docs/configuration.md`](../../docs/configuration.md).
Other examples in this repo (demo, mongo-typekind-demo, aiclassifier-demo) are
runnable demos; this directory is the canonical configuration reference.
