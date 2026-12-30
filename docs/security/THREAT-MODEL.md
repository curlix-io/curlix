# Threat model — Curlix (OSS)

Update this file in the same PR as any new listener, protocol, parser, identity flow, integration,
or data store. A threat model without a negative test is a hypothesis.

## Template (copy per feature)

| Field | Answer |
|---|---|
| Feature / change | |
| Assets (data, credentials, control) | |
| Trust boundaries crossed | |
| Attacker capabilities assumed | |
| Abuse cases (auth bypass, cross-tenant, injection, SSRF, XSS, CSRF, replay, DoS, supply chain) | |
| Mitigations in code (file/function) | |
| Negative test proving each mitigation | |
| Residual risk + owner | |
| Rollback / kill switch | |

## Standing boundaries
- Agent runs in the customer network and dials out; Gateway is the central role. Native protocol
  listeners, HTTP/MCP/gRPC listeners, and the approval API are untrusted-input surfaces.
- Masking and policy enforcement happen customer-side before responses leave; unknown lineage or
  unparseable statements fail closed in strict mode.
- Deny by default; verify identity, membership, and role server-side per request. Client-supplied
  tenant/org/role identifiers are untrusted selectors until verified.
- Fail closed on unparseable input, unknown lineage, missing secret/config, failed signature,
  expired approval, or unavailable policy check.
- Secrets never appear in logs, errors, metrics, fixtures, or audit payloads. Audit records carry
  actor, tenant, action, outcome, correlation ID only.
- Parsers of untrusted bytes are fuzzed (`make fuzz`); inputs are size/depth/time capped before
  expensive work.

## Multi native-DB listeners in one Sidecar

| Field | Answer |
|---|---|
| Feature / change | One Sidecar binds many native database listeners (`listeners:` entries: PostgreSQL/MySQL/MongoDB/SQL Server), sharing masking, Safety Rules, statement gate, and the local approver |
| Assets (data, credentials, control) | Upstream credentials and unmasked payloads on every governed listener; approver token |
| Trust boundaries crossed | Caller→each listener, Sidecar→each upstream; listeners share one process, so a parser panic in one connection must not drop the others |
| Attacker capabilities assumed | Malicious or prompt-injected caller on any listener; operator misconfiguration (duplicate/missing listen address) |
| Abuse cases | Silent partial surface (one listener never binds, database reached directly ungoverned); cross-listener confusion (wrong upstream); approver split across processes |
| Mitigations in code | `listenerSpecs` rejects missing/duplicate listen addresses and names; all engines built and all sockets bound before any accept loop serves (`RunListener`); per-connection panic recovery (`recoverConn`); one shared gate/approver built once |
| Negative test proving each mitigation | `TestListenerSpecs` (missing/duplicate listen, duplicate name), `TestRunListenerMultiBindFailureClosesFirst` (second bind failure closes the first listener), `TestSidecarMultiListenersValidate` (duplicate listen rejected at parse) |
| Residual risk + owner | Shared-process blast radius: a fatal runtime fault drops all listeners (fail closed, no passthrough). Owner: maintainer |
| Rollback / kill switch | Remove extra `listeners:` entries; single-listener config is unchanged |
## Slack approval for held statements (statement gate)

| Field | Answer |
|---|---|
| Feature / change | `policy.slack` / `agent.statementGate.slack`: held native-DB statements post Approve/Reject buttons to a Slack channel; signed callbacks decide on the approver listener (`POST /_curlix/slack/callback`) |
| Assets | Held statement execution, Slack bot token + signing secret, statement text (may contain private literals), approver identity |
| Trust boundaries crossed | Sidecar → Slack Web API (outbound HTTPS); Slack → approver listener callback (inbound, untrusted until signature-verified) |
| Attacker capabilities assumed | Can reach the callback URL, replay/forge callbacks, click buttons as a non-approver workspace member, observe the Slack channel |
| Abuse cases | Forged/replayed callback approving a held DELETE; non-allowlisted user deciding; statement literals leaking into Slack; SSRF via `apiBaseUrl`; callback body DoS; second click flipping a decision |
| Mitigations in code | `internal/statementgate/slack.go`: Slack `v0` HMAC signature + 5-minute timestamp window verified before payload parsing; approver user-id allowlist; message carries protocol/risk/rules/hash/expiry only, never statement text; `apiBaseUrl` https-only (http loopback only, no embedded credentials); 64 KiB callback/response caps, 10s outbound timeout; decision is single-shot (`decide` conflicts after first); failed Slack post rejects the hold (fail closed); secrets via `{env:}`/`{file:}` refs, never logged |
| Negative test proving each mitigation | `internal/statementgate/slack_test.go`: bad signature, stale/bad timestamp, non-allowlisted and empty user, unknown action/approval, oversized body, second click, post failure (API refuse/HTTP error/unreadable/transport/encode), message-leak assertion (statement, literal, secrets absent), config validation (short secrets, empty approvers, http/credentialed API base) |
| Residual risk + owner | Approver judges from risk/hash without seeing the statement in Slack (exact text stays on the local approver API); Slack workspace/channel compromise can expose approval metadata and let an allowlisted account decide — owner: operator (channel membership, allowlist hygiene). No real Slack workspace proof yet; mock-API proof only |
| Rollback / kill switch | Remove `policy.slack`; holds revert to approver-token-only (or fail closed if no token configured) |

## Fleet enrollment / heartbeat / central config pull (Sidecar, opt-in)

| Field | Answer |
|---|---|
| Feature / change | `control_plane:` block: outbound enroll + heartbeat + config pull (`internal/fleet`, `docs/fleet.md`) |
| Assets (data, credentials, control) | Enrollment token, in-memory fleet token, local policy floor (mask entities, hold/block thresholds, deny words) |
| Trust boundaries crossed | Sidecar dials out to an operator-configured control plane over TLS; pulled config crosses into the data plane |
| Attacker capabilities assumed | Compromised or impersonated control plane, network attacker, stolen enrollment token |
| Abuse cases | Loosening masking/policy via pulled config, token leakage via logs/audit, SSRF to private/metadata hosts, DoS via heartbeat loop, payload exfiltration in heartbeat |
| Mitigations in code | https required except loopback http, URL credentials/fragment rejected (`internal/config/fleet_config.go`); enrollment token only via {env:}/{file:} ref; fleet token memory-only, never logged; tighten-only merge (union/min) bounds pulled config (`internal/fleet.MergeTightenOnly`); invalid pulled config keeps last good; response size capped, client timeout set; payloads carry name/protocol/version/config_version only; link loss keeps last good and never stops listeners; central endpoint/secret fields rejected whole (customer endpoints/secrets are YAML-only, `internal/fleet/effective.go`); `--print-effective-config` is offline/read-only, never resolves or prints secret values (refs only, URL credentials stripped) |
| Negative test proving each mitigation | `internal/fleet/fleet_test.go` (merge never loosens, invalid config rejected, payload has no secrets beyond enroll token, link loss keeps last good), `internal/config/fleet_config_test.go` (inline token, non-https non-loopback, bad heartbeat rejected), `internal/fleet/effective_test.go` (endpoint/secret central fields rejected, value never echoed), `internal/config/effective_test.go` + `cmd/curlix/effective_config_test.go` (merge precedence, secret redaction in print, validate warning) |
| Residual risk + owner | Pulled config is not signed: TLS + bearer token authenticate the channel; a compromised control plane can tighten/deny (availability impact) but not loosen. Owner: operator choosing the control-plane URL. |
| Rollback / kill switch | Remove the `control_plane:` block and restart: fully standalone, local floor only. |

## All popular listeners in one Sidecar (unified listeners:)

| Field | Answer |
|---|---|
| Feature / change | Simple `listeners:` entries for http/mcp/ssh/kubernetes join the native database listeners in one Sidecar process (`internal/config/simple_listeners.go`), sharing `mask:`/`policy:`/approver |
| Assets | Caller tokens, upstream tokens/passwords, SSH host/caller credentials, Kubernetes session exchange, unmasked payloads on every governed listener |
| Trust boundaries crossed | Caller→each listener, Sidecar→each upstream; all listeners share one process and one approver token |
| Attacker capabilities assumed | Malicious or prompt-injected caller on any listener; operator misconfiguration (missing caller credential, duplicate listen/approver address, field on the wrong protocol, simple+advanced form mixed) |
| Abuse cases | Anonymous listener by omission; silent partial surface (one listener dead, others serving); cross-protocol field confusion silently ignored; unverified SSH upstream (MITM); unauthenticated Kubernetes API access |
| Mitigations in code | Caller credential required for http/mcp/ssh; pinned `upstream_host_key` required for ssh (no insecure option in the simple form); `credential_exchange_url` + client TLS required for kubernetes, one per Sidecar; duplicate name/listen/approver addresses and foreign fields rejected at parse; simple+advanced mixing rejected; secrets only via `{env:}`/`{file:}` refs; any listener failure stops the process (`cmd/curlix/agent.go`) instead of serving a partial surface |
| Negative test proving each mitigation | `TestSimpleListenersErrors` (missing caller/host-key/exchange/TLS, duplicate listen/name/approver, foreign fields, mixed forms, second kubernetes, unset secret refs), `TestSimpleListenersAllInOne` (shared mask/policy/approver reach every listener) |
| Residual risk + owner | Shared-process blast radius and shared approver token across protocols; Kubernetes path still needs the operator's credential-exchange service and live-cluster verification. Owner: maintainer/operator |
| Rollback / kill switch | Remove the extra `listeners:` entries; database-only and advanced-form configs are unchanged |

## LLM labelling config (`masking.llm`, opt-in)

| Field | Answer |
|---|---|
| Feature / change | First-class `masking.llm` YAML (endpoint/model/categories/apiKey ref/minConfidence/timeout) wiring the existing labeller env path |
| Assets | Sampled field values sent for classification, LLM API key, label proposals |
| Trust boundaries crossed | Sidecar/labeller → operator-configured model endpoint (outbound); model response → label proposals only |
| Attacker capabilities assumed | Malicious/compromised model endpoint, prompt injection via sampled values, operator misconfiguration pointing at an unintended host |
| Abuse cases | SSRF to cloud-metadata/internal services via endpoint; API key leakage in YAML/logs; model proposing labels that redact or loosen masking; slow endpoint stalling scans; raw samples leaving the customer network |
| Mitigations in code | Opt-in only (absent = no behavior change); apiKey `{env:}`/`{file:}` ref only, inline rejected, never logged; endpoint http(s) host required, URL credentials/fragment and cloud-metadata hosts rejected, private/customer endpoint is the operator's explicit choice (same posture as Presidio `analyzeUrl`); timeout capped at 5m, response size capped in the classifier; proposals are `SourceProposed` only — never redact alone, deterministic masking/policy floor unchanged, steward confirms |
| Negative test proving each mitigation | `internal/config/llm_yaml_test.go`: inline key, metadata host, embedded credentials, bad scheme/confidence/timeout, missing endpoint/categories rejected; absent/disabled wires nothing |
| Residual risk + owner | Samples go to the endpoint the operator configures; a public model API means samples leave the network — owner: operator (keep the endpoint internal for residency). Model quality affects proposal quality only, not enforcement |
| Rollback / kill switch | Remove `masking.llm` (or `enabled: false`) and restart: labeller LLM wiring gone, masking unchanged |

## Model risk analyzer config (`analyzer:`, opt-in)

| Field | Answer |
|---|---|
| Feature / change | First-class `analyzer:` YAML (provider/model/endpoint/api_key ref/timeout/max_calls/rate_limit/cache/fail_open/actions/trigger, per-listener `analyzer_trigger`) resolved to `CURLIX_AGENT_ANALYZER`; decision/budget primitives in `internal/analyzer` |
| Assets | Statement/call metadata sent for scoring, analyzer API key, hold/block decisions |
| Trust boundaries crossed | Sidecar/Agent → operator-configured model endpoint (outbound, once listener invocation lands); model response → risk advice only |
| Attacker capabilities assumed | Malicious/compromised model endpoint, prompt injection via statement text, operator misconfiguration pointing at an unintended host, cost exhaustion via call volume |
| Abuse cases | SSRF to cloud-metadata/internal services via endpoint; API key leakage in YAML/logs; model advice loosening a deterministic hold/block; slow/unavailable model silently allowing calls; unbounded model spend |
| Mitigations in code | Opt-in only (absent = no behavior change); no hosted default — provider/model/explicit endpoint required; api_key `{env:}`/`{file:}` ref only, inline rejected, never inside the resolved JSON or logged; URL credentials/fragment and cloud-metadata hosts rejected; `Actions.Decide` takes the stricter of floor and model action (never lowers); `fail_open` defaults false so model errors block; timeout capped at 5m, `max_calls`/`rate_limit`/`cache` bound cost via `analyzer.Limiter`; trigger `exclude` wins; listener trigger without an enabled block is a startup error |
| Negative test proving each mitigation | `internal/config/analyzer_yaml_test.go` (inline key, metadata host, embedded credentials, missing provider/model/endpoint, bad action/rate/cache/glob, inverted actions, trigger without block rejected; absent/disabled wires nothing) and `internal/analyzer/actions_test.go` (floor never lowered, fail-closed default, exclude wins, budget/cache caps) |
| Residual risk + owner | Listener invocation of the model call is staged, not yet enabled: no statement leaves the process because of this block. When wired, statements go to the endpoint the operator configures — owner: operator (keep it customer-side for residency). Model quality affects advice only, never the floor |
| Rollback / kill switch | Remove `analyzer:` (or `enabled: false`) and restart: resolved block gone, deterministic floor unchanged |
## Typed Safety Rules and observe mode (`policy.mode` / `policy.rules`)

| Field | Answer |
|---|---|
| Feature / change | Named Safety Rules of type table, http_resource, http_status, http_header, pii, metadata with action deny/hold, under policy mode enforce/observe (`internal/safetyrules`), wired into the statement gate and HTTP listener; simple `policy:` and advanced `statementGate`/`rulePolicy` YAML forms |
| Assets | Governed statements/requests/responses, held response bodies, approver token, audit integrity (would-deny evidence in observe mode) |
| Trust boundaries crossed | Caller→statement gate / HTTP listener→upstream; operator config→rule engine; upstream response→caller (status/header rules judge before release) |
| Attacker capabilities assumed | Malicious or prompt-injected caller crafting statements/requests to dodge table, resource, header, or entity matching; operator misconfiguration (wrong-type field, hold with no approver, observe left on) |
| Abuse cases | Table-name obfuscation (literals/comments/CTEs/quoting) slipping a write past a table rule; PII values leaking into audit/errors; observe mode mistaken for enforcement; held response released without approval or retained after expiry; invalid rule silently ignored |
| Mitigations in code | One validator shared by YAML/JSON/runtime (`internal/safetyrules.Policy.Validate`): unknown type/action/mode, foreign fields, bad patterns/statuses/entities, duplicate names, and hold-without-approver are startup errors; rules only tighten (deny over hold, never loosen thresholds/caller rules); observe audits `would_deny`/`would_hold` with rule name/type/detail and forwards, thresholds still enforce; SQL table scan blanks literals/comments, excludes CTEs/functions, unknown verbs count read+write; pii scan excludes credential headers and audits entity type only, detector failure fails closed; response hold stores the masked body in memory only, releases to the approver exactly once on approve, drops body on reject/expiry; audit/record carry rule name/type/action/detail, never payload, header values, entity text, or the operator message |
| Negative test proving each mitigation | `internal/safetyrules/safetyrules_test.go` (validation matrix, per-type positive/negative match, table extraction obfuscation cases), `internal/statementgate/rules_test.go` (deny/hold/observe, thresholds still enforce in observe, invalid config), `internal/httplistener/rules_test.go` (resource/header/pii/metadata deny+hold, status/response-header deny+held-response release, observe forwards with would-deny audit), `internal/config/policy_rules_test.go` (YAML forms, invalid rule and hold-without-approver rejected at parse) |
| Residual risk + owner | Lexical SQL table extraction is not a full parser and pii rules do not scan MongoDB/gRPC/SSH/MCP payloads; a determined caller may find a shape the scan misses, so table/pii rules are a tightening layer over thresholds and network isolation, not the only control. Observe mode forwards matching traffic by design. Owner: operator (mode choice, rule coverage) / maintainer (parser depth) |
| Rollback / kill switch | Remove `policy.rules` (or set `mode: observe` to stop enforcing while keeping audit); thresholds and caller safety rules are unchanged |
## Local admin surface and audit sink (`admin:` / `audit:`, opt-in)

| Field | Answer |
|---|---|
| Feature / change | `admin:` read-only health/stats/config/events/metrics surface and `audit:` file/redact/truncate/queue/fail-open knobs (`internal/adminaudit`, `internal/config/admin_audit.go`) |
| Assets | Admin token, resolved configuration (may name secret-bearing settings), audit records and statement text, process availability |
| Trust boundaries crossed | Local/operator network → admin HTTP listener (new inbound surface); governed listeners → audit file/stdout and in-memory event ring |
| Attacker capabilities assumed | Can reach the admin listen address, guess/replay bearer tokens, flood requests, read any config/events response, fill or break the audit destination |
| Abuse cases | Unauthenticated config/event disclosure; secret leakage via `/config` or `/events`; statement literals persisted in the audit file; audit failure silently running unaudited; request flooding; non-loopback exposure by misconfiguration |
| Mitigations in code | Absent block = no listener; present block defaults to loopback `127.0.0.1:18092`; non-loopback listen without a secret-ref token (min 16 chars) is a startup error; bearer token compared in constant time on every endpoint except minimal `/healthz`; GET only, per-IP rate limit (120/min), header/read/write timeouts, `no-store`/CSP/nosniff headers; `/config` serves only redacted resolved fields and is scrubbed again (secret-named keys, name/value rows, credentialed URLs, the admin token itself) — raw config is never served; audit statements redacted to hash by default, secret-shaped fields always stripped, truncation cap when redaction is off; audit file 0600 append; `fail_open` defaults false — a write/queue failure fires the stop callback so serving halts instead of running unaudited, and `/healthz` reports `audit_error`; explicit `fail_open: true` / `redact_statements: false` warn at config load and startup. Tenant isolation: not applicable — OSS Sidecar/Agent is single-tenant local; no tenant identifier is accepted or trusted on this surface, and the token is the only credential |
| Negative test proving each mitigation | `internal/adminaudit/adminaudit_test.go`: non-loopback/wildcard/hostname listen without token and short token rejected; missing/wrong/non-Bearer token 401 on stats/config/events/metrics; `/config` leak test (DSN, password fragment, admin token absent, non-secret kept); `/events` statement/secret absent; audit file 0600 + redacted, truncation at cap with redaction off; `fail_open: false` write failure returned and stop callback fired, `true` drops with counter; rate limit 429; async queue + ring cap. `internal/config/admin_audit_yaml_test.go`: loopback/redact/fail-closed defaults, inline token and unknown fields rejected, unsafe knobs warn |
| Residual risk + owner | A loopback admin surface without a token trusts every local process/user; a stolen token reads redacted config, stats, and redacted events until rotated; audit file contents still carry decision metadata — owner: operator (bind loopback or set a token, protect the audit file, rotate on exposure). No TLS on the admin listener: keep non-loopback binds behind a trusted network or proxy |
| Rollback / kill switch | Remove `admin:` (listener gone) and/or `audit:` (stdout audit, prior behavior) and restart |
## Per-listener limits, downstream TLS, unix sockets, identity header

| Field | Answer |
|---|---|
| Feature / change | Shared per-listener knobs on every popular-resource listener (`internal/listeneropts`): `max_conns` (default 200, -1 unlimited), `idle_timeout`, `network: tcp|unix` (0600 socket), `downstream_tls` (cert/key secret-ref or file, TLS 1.2 floor), `caller_token: {header, secret}`, `identity_header` + `passthrough_users` (http/mcp) |
| Assets | Listener availability (connection slots), downstream TLS private key, caller token, audit attribution integrity |
| Trust boundaries crossed | Caller→listener socket (tcp or unix filesystem permissions), identity header from a trusted downstream hop |
| Attacker capabilities assumed | Can open many/silent connections, probe plaintext against a TLS listener, pre-create a socket path, spoof the identity header if they hold the caller token or reach the listener directly |
| Abuse cases | Connection exhaustion starving legitimate clients; silent-connection pinning; TLS downgrade/plaintext fallback; socket hijack via pre-existing path or loose permissions; identity spoofing for audit evasion or passthrough allowlist bypass; caller-token/identity header leaking upstream |
| Mitigations in code | `listeneropts.Options.Validate` fails closed on cap/timeout/network/TLS-pair/header errors at parse and startup; cap rejects new connections only (`limitedListener`); idle deadlines reset on activity (`idleConn`); unix path must be absolute, existing path never unlinked, chmod 0600 verified, removed on Close; TLS pair loaded at startup, `MinVersion` TLS 1.2, database/Kubernetes engines terminate in-band, SSH rejects `downstream_tls`; identity is attribution only — caller token still required, missing/unlisted identity refused, identity + caller-token headers stripped upstream; options env treated as secret/redacted |
| Negative test proving each mitigation | `internal/listeneropts/listeneropts_test.go` (validation table, over-cap rejection with existing connection intact, unix 0600/existing-path/cleanup, TLS 1.2 floor + plaintext refused, idle close, identity allowlist/strip), `internal/config/listener_options_test.go` (YAML translation + error table), `internal/httplistener/listener_options_test.go` (identity without token = 401, unlisted/missing = 403, custom token header only) |
| Residual risk + owner | Identity header is only as trustworthy as the downstream hop and caller-token custody — operator must ensure only the trusted proxy can reach the listener / set the header. Default cap 200 may refuse legitimate bursts above it; raise per listener. Owner: operator |
| Rollback / kill switch | Remove the knobs (defaults: cap 200, tcp, no downstream TLS, default token headers); `max_conns: -1` restores unlimited |
