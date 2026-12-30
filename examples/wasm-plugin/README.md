# Example WASM plugin

Build (any WASI-capable language works; this one is Go):

```sh
GOOS=wasip1 GOARCH=wasm go build -o safetyRule.wasm main.go
```

Wire it in `curlix.yaml`:

```yaml
plugins:
  - name: safety-rule
    protocol: wasm
    module: /etc/curlix/safetyRule.wasm
    sha256: 0000000000000000000000000000000000000000000000000000000000000000  # replace: shasum -a 256 safetyRule.wasm
    hooks: [safety_rule, mask]
    on_error: deny
```

Contract: one JSON document on stdin, one JSON document on stdout,
no filesystem/network/environment access, fresh instance per call.
This example blocks `rm -rf` and `drop table`, holds `sudo`, and
masks email addresses — it applies to SSH commands and to database
statements on the native and SQL listener paths.
See `docs/ssh-rdp-wasm.md` for the full schema and sandbox limits.
