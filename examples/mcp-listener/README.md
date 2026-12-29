# Governed MCP listener example

`curlix.yaml` runs one `agent.mcpListeners` listener: `read_*` tools are
allowed with response masking, `export_*` tools are held for exact-call
approval, `delete_*` and unlisted tools are blocked. See
`docs/mcp-listener.md` for the full behavior, including Slack and Teams approvals.

```bash
DEMO_MCP_CALLER_TOKEN=<redacted>
DEMO_MCP_APPROVER_TOKEN=<redacted>
curlix sidecar --config examples/mcp-listener/curlix.yaml
```
