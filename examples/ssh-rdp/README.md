# SSH + RDP example

Governed SSH proxy (command safety rules, approval holds, session
recording), governed RDP proxy (connection-request policy, session
metadata), and a WASM safety rule/masking plugin. See
`docs/ssh-rdp-wasm.md` for the full reference and the honest RDP
scope.

```sh
# Build the example plugin first:
(cd ../wasm-plugin && GOOS=wasip1 GOARCH=wasm go build -o /etc/curlix/safetyRule.wasm main.go)

UPSTREAM_SSH_PASSWORD=... APPROVER_TOKEN=... \
  curlix agent --config examples/ssh-rdp/curlix.yaml --validate
```
