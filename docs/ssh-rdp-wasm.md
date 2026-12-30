# SSH / RDP listeners and plugins

The agent can govern three more surfaces from `curlix.yaml`:
SSH sessions (`agent.sshListeners`), RDP sessions
(`agent.rdpListeners`), and operator-supplied policy hooks
(top-level `plugins:`, or `agent.plugins:` — same entries, merged). All three audit to stdout as JSON and, when
`agent.recording` is enabled, write to the hash-chained session
recording. Audit and recording carry hashes, scores, and decisions —
never command text or payloads.

## SSH listener

The agent terminates the client SSH session, authenticates the
caller (public key or password), and dials the upstream SSH server
with agent-held credentials. The upstream host key is pinned with
`upstreamHostKey`; `upstreamInsecureSkipVerify` exists for local
development only.

```yaml
agent:
  sshListeners:
    - name: bastion
      listen: 127.0.0.1:12222
      upstream: host.internal:22
      upstreamUser: svc
      upstreamPassword: {env: UPSTREAM_SSH_PASSWORD}
      upstreamHostKey: "ssh-ed25519 AAAA..."
      hostKeyFile: /etc/curlix/ssh_host_ed25519_key
      callers:
        - name: alice
          authorizedKeys: ["ssh-ed25519 AAAA... alice"]
        - name: bob
          password: {env: BOB_SSH_PASSWORD}
      blockedPatterns: ['rm\s+-rf\s+/']
      holdPatterns: ['systemctl\s+(stop|restart)']
      analyzer: {holdAt: 30, blockAt: 70}
      approverToken: {env: APPROVER_TOKEN}
      approverListen: 127.0.0.1:18091
      allowedSubsystems: [sftp]
      # allowPortForward: true   # direct-tcpip, off by default
```

Policy, per `exec` command and per interactive shell line, in order:
blocked/hold regex patterns, the local rules analyzer score against
`holdAt`/`blockAt`, then WASM safety rule plugins. Each layer can only
tighten the decision. A hold parks the command in the shared
approver flow (`GET /_curlix/statements`,
`POST /_curlix/statements/{id}/approve|reject` with the approver
token); the command never reaches the upstream until approved, and
rejection or expiry blocks it. Blocked `exec` commands are refused
before any upstream channel opens.

Interactive shells: typed lines are evaluated when Enter is pressed.
A blocked line is interrupted (Ctrl-C) and the Enter is never
forwarded, but the characters were already echoed by the upstream
shell — treat shell safety rules as a safety net. `exec` and subsystem
policy are the hard boundary. Subsystems (for example `sftp`) are
denied unless listed in `allowedSubsystems`; port forwarding and
agent forwarding are denied unless `allowPortForward` is set (agent
forwarding is always denied).

Without `hostKeyFile` the agent generates an ephemeral host key and
logs a warning; clients will see the key change on restart. Set a
stable key file for real use. `maxSessions` caps concurrent client
sessions (default 64).

Recording events: session start/end, each command decision
(`allow`/`hold`/`approved`/`block`, with the command hash and risk
score), subsystem and forwarding decisions. If recording is enabled
and a write fails on an allow path, the command is blocked instead
of running unrecorded.

## RDP listener

Scope, plainly: this is a governed TCP proxy, not an RDP protocol
terminator. After connection setup RDP payloads are encrypted
(TLS/CredSSP), so keystrokes, screens, and clipboard contents cannot
be inspected by a proxy. What the listener governs is the
cleartext connection-request phase (TPKT + X.224 + RDP Negotiation
Request) plus session metadata:

- the routing-cookie user (`mstshash`) against `allowedUsers` /
  `blockedUsers` regex lists (blocked wins; a non-empty allow list
  also denies connections with no cookie);
- `requireNla: true` demands the CredSSP protocol bit in the
  negotiation request;
- malformed connection requests are refused in strict mode (the
  default) and never reach the upstream;
- audit/recording metadata per session: user, remote address,
  requested protocols, duration, bytes each direction;
- `idleTimeout` and `maxSessionDuration` session limits,
  `maxSessions` concurrency cap (default 64).

```yaml
agent:
  rdpListeners:
    - name: desktop
      listen: 127.0.0.1:13389
      upstream: desktop.internal:3389
      allowedUsers: ['^alice$', '^bob$']
      requireNla: true
      idleTimeout: 30m
      maxSessionDuration: 8h
```

Denied sessions are closed before any byte reaches the upstream.
Recording failure on an allow path refuses the session.

## Plugins

One list, three protocols. `wasm` plugins run sandboxed on the
agent host and may serve `safety_rule`, `mask`, and `judge` hooks.
`http`/`grpc` plugins are judge endpoints: they run off-host, so
they only ever receive redacted statement metadata (below) and
cannot serve `mask` — masking needs the raw value, which never
leaves the agent host. A `judge` hook runs in the same evaluation
path as `safety_rule` and can only tighten.

```yaml
plugins:
  - name: guard
    protocol: wasm            # default
    module: /etc/curlix/guard.wasm
    sha256: 0000000000000000000000000000000000000000000000000000000000000000  # required: shasum -a 256 guard.wasm
    hooks: [safety_rule, mask]
    on_error: deny            # deny | hold
    timeout: 1s
  - name: http-judge
    protocol: http
    url: https://judge.internal/judge
    hooks: [judge]
    on_error: hold
    token: {env: JUDGE_TOKEN}
  - name: grpc-judge
    protocol: grpc
    url: grpcs://judge.internal:443
    hooks: [judge]
    on_error: deny
```

Failure handling is fail closed. `on_error: deny` blocks and
`on_error: hold` holds for approval when a plugin errors, times
out, returns malformed output, or (wasm) fails its hash check at
load — a hash mismatch is a startup error, never a silent policy
change. Without `on_error`, `enforced: true` (the default) denies
and `enforced: false` is advisory: the error is audited and the
call proceeds on the remaining policy. Multiple safety rule/judge
plugins run in config order and the strictest decision wins; mask
plugins pipe the text through in config order. A mask failure
cannot be held, so `on_error: hold` on a mask plugin aborts the
call instead of forwarding unmasked data.

### WASM plugins

A plugin is a WASI (snapshot preview 1) WebAssembly module. The
agent writes one JSON document to its stdin and reads one JSON
document from its stdout, in a fresh sandbox instance per call: no
filesystem, no network, no environment, capped memory
(`memoryPages`, 64KiB pages, default 256 = 16MiB), capped output
(`maxOutputBytes`, default 64KiB), and a per-call deadline
(`timeout`, default 250ms, max 10s). The pinned `sha256` is
required and verified before compilation at agent startup; a
malformed or swapped module is a startup error. Treat the digest
pin as the supply-chain control: build the module from reviewed
source, pin its digest in config, and rotate both together.

Input (stdin):

```json
{"kind":"safety-rule","protocol":"ssh","actor":"alice","resource":"bastion","action":"exec","text":"ls -la"}
```

Output (stdout) for the safety rule/judge hook — `decision` is one
of `allow`, `hold`, `block`:

```json
{"decision":"hold","reason":"privilege escalation needs approval"}
```

For the mask hook (`kind:"mask"`), return the transformed value:

```json
{"text":"mail ***@*** now"}
```

### HTTP/gRPC judge plugins

The judge receives one JSON document — redacted metadata only.
Quoted strings, numbers, emails, SSNs, card numbers, UUIDs, long
tokens, and `key=value` secrets in the governed text are scrubbed
(`DELETE FROM users WHERE email='?' AND id=?`); result values are
never sent:

```json
{"kind":"judge","protocol":"postgres","actor":"alice","resource":"orders","action":"statement","statement_hash":"<hmac-sha256>","statement_length":57,"redacted_text":"DELETE FROM users WHERE email='?' AND id=?"}
```

`statement_hash` is HMAC-SHA256 of `redacted_text` under a
per-process key that never leaves the agent host: a correlation
value for the judge, not reproducible across restarts and not
usable to confirm candidate statement text.

Reply with exactly `{"decision":"allow|hold|deny","reason":"…"}`
(`block` is accepted for `deny`); unknown fields, oversized or
non-JSON replies, and non-200 statuses are errors and follow
`on_error`. HTTP judges are POSTed to the configured `url` with
`Authorization: Bearer <token>` when `token` is set. gRPC judges
implement method `/curlix.plugin.v1.Judge/Judge` with the same
JSON document as the message bytes (JSON codec, content-subtype
`json`; no generated stub ships — register the method with a JSON
codec server-side) and receive the token as `authorization`
metadata.

Egress is allowlisted to exactly the configured endpoint: no
redirects, no environment proxy, dials only to the configured
host:port. `https`/`grpcs` are required off-loopback; plaintext
`http`/`grpc` is loopback-only (local development/tests).
Cloud-metadata literal addresses are refused even when configured.
Calls are deadline-capped (`timeout`) and responses size-capped
(`maxOutputBytes`). A judge that is down fails each call per
`on_error` — it never silently allows.

Where the hooks run:

- **Safety Rule** plugins judge SSH commands (exec and shell lines)
  and every database statement on the governed database paths:
  native PostgreSQL / MySQL / MSSQL statements and MongoDB
  commands (`protocol` is the wire protocol, `action` is
  `statement`), plus ClickHouse / Oracle / Spanner SQL listener
  statements. SQL text is the plugin `text`; for MongoDB the text
  is the value-free command summary (command, target, shape) —
  document values are never sent to a plugin. On database paths
  plugins sit inside the statement gate, after the analyzer score
  and any forced hold/block, and can only tighten: `allow` never
  loosens a score block. A safety rule plugin creates the gate even
  when `agent.statementGate` is not configured, so it is never
  silently skipped; in that plugin-only mode `block` works and
  `hold` fails closed until an approver is configured
  (`agent.statementGate` with `approverToken`/`approverListen`,
  thresholds optional). Decisions land in the statement-gate audit
  and session recording as `plugin_decision` — hash and decision
  only, never statement text or plugin output.
- **Mask** plugins transform result values as the last masking
  layer, after entity detection and column policy, so a plugin
  only sees already-masked text. On native database paths they
  run per free-text result cell (`resource` is the column name);
  typed cells (numeric, date, boolean, binary) are never offered,
  so a plugin cannot corrupt a typed value. Mask plugins do not
  run on SQL listeners: their JSON masking has no per-cell column
  context, so a plugin would see metadata strings as well as
  values. An enforced mask failure aborts the session instead of
  forwarding the row. Each cell is one fresh
  sandbox invocation — measure that cost before enabling mask
  plugins on wide or high-volume result sets.

Not covered: HTTP, MCP, and gRPC listener calls are not judged by
plugins yet, and mask plugins do not run on paths that bypass the
masking chain.

Build the example plugin (`examples/wasm-plugin/`):

```sh
GOOS=wasip1 GOARCH=wasm go build -o safetyRule.wasm main.go
```

Any language that targets WASI preview 1 works. Note the default
250ms timeout is tight for runtimes with slow cold start (a Go
plugin typically wants `timeout: 1s`); the instance is fresh per
call, so measure your plugin's startup under the cap you set.

Dependency note: the sandbox uses
[Wazero](https://github.com/tetratelabs/wazero), a pure-Go
WebAssembly runtime (no cgo), so the single static binary property
is preserved. SSH uses `golang.org/x/crypto/ssh`, already in the
module graph.
