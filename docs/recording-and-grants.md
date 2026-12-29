# Session recording, replay, and access grants

The Agent can record governed calls to a local, hash-chained session
log with replay, and can require a time-bound, human-approved access
grant before a caller reaches a resource. Both are local to the
Agent: no cloud service is required, and both fail closed.

## Configuration

YAML, under `agent.recording` and `agent.accessGrants` in
`curlix.yaml`. Tokens are `{env:}`/`{file:}` secret refs, never
inline. Presence of a block enables the feature unless
`enabled: false` is explicit.

```yaml
agent:
  recording:
    dir: /var/lib/curlix/recordings   # required when enabled
    retention: 720h                   # default 720h (30 days)
    maxSummaryBytes: 1024             # default 1024, range 64..65536
  accessGrants:
    listen: "127.0.0.1:18091"         # admin API; trusted interface only
    dir: /var/lib/curlix/grants       # required when enabled
    approverToken: {env: CURLIX_GRANT_APPROVER_TOKEN}
    requesterToken: {env: CURLIX_GRANT_REQUESTER_TOKEN}
    # approverOidc:                   # alternative/additional approver
    #   issuer: https://issuer.example
    #   audience: curlix
    #   groups: [approvers]
    maxTtl: 8h                        # default 8h, cap 168h
    defaultTtl: 1h                    # default 1h
    requestTtl: 24h                   # pending-request lifetime, default 24h
    resources: [demo-api]             # allowlist, required when enabled
  httpListeners:
    - name: demo-api
      listen: "127.0.0.1:18080"
      upstream: http://127.0.0.1:18081
      callers:
        - name: reader-agent
          token: {env: READER_AGENT_TOKEN}
          requireGrant: true          # grant required for this caller
          safetyRules:
            readOnly: true
```

The same settings can be supplied as JSON via
`CURLIX_AGENT_RECORDING` and `CURLIX_AGENT_ACCESS_GRANTS`.
The access-grants value contains tokens and is redacted in
`config print`. `curlix agent --config curlix.yaml --validate`
check both blocks; malformed config is a startup error.

## Session recording and replay

Every governed HTTP-listener decision is captured: allow, safety rule
block, analyzer block, hold, approve, reject, unauthenticated,
request-too-large, no-grant, and hold-unavailable. MCP-listener
decisions (allow, block, hold, approve, reject, deny reasons) are
captured per caller+listener session (`mcp-<listener>-<caller>`);
gRPC-listener gate decisions are captured per protocol
(`statement-gate-grpc`), and gRPC unauthenticated, safety rule,
no-grant, and malformed denials per caller+listener session
(`grpc-<listener>-<caller>`). Native database statement decisions
are captured per protocol (`statement-gate-<protocol>`): with
`agent.statementGate` configured they are the gate decisions
(allow/block/hold/approved/rejected/expired); with recording alone
the Agent records each scored native statement/command as `allow`
(record-only: no hold, block, or stricter wire parsing is turned on
by recording, and a native message the engine cannot score is
recorded by hash as `allow_unscorable` and forwarded). SQL-listener (ClickHouse/Oracle/Spanner) statement decisions are
captured the same way. Native
messages that carry no statement (for example PostgreSQL
Bind/Execute, MySQL COM_STMT_EXECUTE, whose statement was recorded
at Parse/PREPARE time) are not separate recording events.

- **Redacted by construction.** Events carry actor, resource,
  protocol, action (method + masked path, or `statement`), decision,
  status, risk score, and a short summary. Payloads, query strings,
  statement text, and tokens are never recorded. Free-text fields
  are additionally masked for entity patterns (email, SSN, card,
  phone, IP, IBAN, crypto) and secret shapes (bearer tokens,
  `password=`/`token=` assignments, URL credentials, JWTs, cloud
  access keys, private keys) before anything is written.
- **Integrity.** One JSON-lines file per session
  (`<dir>/<session>.jsonl`, mode `0600`, directory `0700`). Each
  event carries the SHA-256 hash of its contents chained to the
  previous event's hash. Editing, reordering, or dropping an event
  is detected on replay/verify, and appending to a corrupt chain is
  refused.
- **Sessions.** The caller may set `X-Curlix-Session-Id` (stripped
  before the upstream); otherwise events group into one session per
  caller+listener. Statement-gate events group per protocol.
- **Fail closed.** When recording is configured, an allowed call
  whose recording write fails is refused with `503
  recording_unavailable` instead of executing unrecorded. Denied
  calls stay denied either way.
- **Retention.** On Agent startup, session files whose last event
  is older than `retention` are deleted. Corrupt files are kept
  and reported, never silently pruned. `curlix recording prune`
  runs the same pass on demand.

Replay from the CLI (filesystem access to the directory is the
trust boundary) or the admin API (approver token/OIDC):

```bash
curlix recording list --config curlix.yaml
curlix recording show <session> --config curlix.yaml   # hash-verified replay
curlix recording verify <session> --dir /var/lib/curlix/recordings
curlix recording prune --config curlix.yaml
```

```http
GET /_curlix/recordings            (approver)
GET /_curlix/recordings/{session}  (approver, hash-verified)
```

A minimal local web UI is served on the same approver-authenticated
listener (no external assets, redacted events only):

```http
GET /_curlix/recordings/ui                 session list
GET /_curlix/recordings/ui/{session}       redacted replay
GET /_curlix/recordings/ui/{session}/verify  hash-chain check
```

Open `http://127.0.0.1:18091/_curlix/recordings/ui` and enter the
approver token (kept in an HttpOnly, SameSite=Strict cookie scoped
to the UI path), or send the approver token/OIDC identity as a
bearer header. Bind `listen` to a trusted interface only.

## Persistent stores and restart

Approvals, grants, and recordings survive Agent restart:

- **Recordings** are the hash-chained files above; a restarted
  Agent replays, verifies, and continues each chain.
- **Grants** persist in `<dir>/grants.json` in a versioned
  envelope. A bare-array file loads as-is and is migrated
  to the envelope on the next write. Expiry and revoke state are
  preserved across restart; a corrupt or future-version file
  fails closed.
- **Statement approvals** persist when `agent.statementGate.storeDir`
  is set: approval records (id, protocol, statement hash, risk,
  status, expiry — never statement text) are kept in the embedded
  store (`<storeDir>/approvals.json`, `0600`, atomic rewrite). A
  pending approval recovered after restart stays decidable until
  its original expiry, but no execution resumes for it — the
  statement must be resubmitted, so a restart can never release a
  held call. Its approver-list entry reports
  `summary_available: false` because the summary is memory-only.
  Without `storeDir`, approvals are in-memory only.

## Access grants

An actor requests time-bound access to a resource; a separate
approver approves or rejects; enforcement checks fail closed when
no approved, unexpired, unrevoked grant exists.

- **Enforcement.** An HTTP-, MCP-, or gRPC-listener caller with
  `requireGrant: true` needs a current grant for (subject, listener
  name), where subject is the caller name for token callers or the
  OIDC `sub` for HTTP OIDC callers. No grant, a
  pending/rejected/revoked/expired grant, or a grant-store error all
  refuse the call before safety rules or the upstream (`403
  no_access_grant` on HTTP/MCP, `PermissionDenied` on gRPC). The
  Agent refuses to start a `requireGrant` listener when
  `agent.accessGrants` is not configured. List the listener names in
  `resources`.
- **Lifecycle.** `pending` → `approved` (expiry = approval time +
  requested TTL) or `rejected`; `approved`/`pending` → `revoked`
  (immediate); pending requests expire after `requestTtl`, approved
  grants at their expiry. Duplicate pending/active grants for the
  same actor+resource conflict. Self-approval is refused.
- **Bounds.** Requested TTL must be within `maxTtl`; resources must
  be in the `resources` allowlist (`"*"` allows any resource and is
  an explicit opt-in). The request reason is required and is
  redacted before storage.
- **Store and audit.** Grants persist in `<dir>/grants.json`
  (`0600`, atomic rewrite, reloaded on every operation so CLI
  decisions take effect without restarting the Agent). A corrupt
  store fails every operation closed. Each transition writes a
  JSON audit record (actor, resource, status, decider; never the
  reason) to stdout.

Admin API (bind `listen` to a trusted interface only):

```http
POST /_curlix/grants                  request (requester or approver token)
GET  /_curlix/grants?status=pending   list (approver)
GET  /_curlix/grants/{id}             get (approver)
POST /_curlix/grants/{id}/approve     (approver)
POST /_curlix/grants/{id}/reject      (approver)
POST /_curlix/grants/{id}/revoke      (approver)
```

Request body: `{"actor":"reader-agent","resource":"demo-api",
"reason":"debug ticket 123","ttl":"2h"}`. Tokens are sent as
`Authorization: Bearer …` (or `X-Curlix-Requester-Token` /
`X-Curlix-Approver-Token`). Approvers may instead present an OIDC
JWT when `approverOidc` is configured; the verified subject is the
decider identity.

Local CLI (same store; filesystem access is the trust boundary):

```bash
curlix grants request --config curlix.yaml --actor reader-agent \
  --resource demo-api --reason "debug ticket 123" --ttl 2h
curlix grants list --config curlix.yaml --status pending
curlix grants approve <id> --config curlix.yaml --by alice
curlix grants reject <id> --config curlix.yaml --by alice
curlix grants revoke <id> --config curlix.yaml --by alice
curlix grants show <id> --dir /var/lib/curlix/grants
```

## Limits

- Grant enforcement covers HTTP-, MCP-, and gRPC-listener callers
  (`requireGrant`). Native database sessions have no per-actor
  identity in the Agent today, so grants do not gate them yet: in
  verbatim-auth mode the database user name is client-claimed and
  authentication happens upstream, and in credential-injection mode
  the token exchange returns an upstream credential, not a verified
  actor. Native recording events therefore carry actor
  `statement-gate`, grouped per protocol, not per person.
- Recording covers HTTP-, MCP-, and gRPC-listener decisions and
  native statement decisions (record-only when no statement gate is
  configured). It does not record result rows, tool arguments, or
  response bodies.
- The grant store, approval store, and recording directory are
  single-node local files; run one Agent per directory.
