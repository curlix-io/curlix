# Example WASM plugin

Build (any WASI-capable language works; this one is Go):

```sh
GOOS=wasip1 GOARCH=wasm go build -o safetyRule.wasm main.go
```

Wire it in `curlix.yaml`:

```yaml
agent:
  plugins:
    - name: safety rule
      path: /etc/curlix/safetyRule.wasm
      hooks: [safety rule, mask]
      enforced: true
```

Contract: one JSON document on stdin, one JSON document on stdout,
no filesystem/network/environment access, fresh instance per call.
This example blocks `rm -rf` and `drop table`, holds `sudo`, and
masks email addresses — it applies to SSH commands and to database
statements on the native and SQL listener paths.
See `docs/ssh-rdp-wasm.md` for the full schema and sandbox limits.
