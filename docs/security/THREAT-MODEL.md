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

## Fleet enrollment / heartbeat / central config pull (Sidecar and Agent, opt-in)

| Field | Answer |
|---|---|
| Feature / change | `control_plane:` block: outbound enroll + heartbeat + config pull (`internal/fleet`, `docs/fleet.md`) |
| Assets (data, credentials, control) | Enrollment token, in-memory fleet token, local policy floor (masking, hold/block thresholds, deny words), customer-side secret-store values referenced by path |
| Trust boundaries crossed | Sidecar/Agent dials out to an operator-configured control plane over TLS (role reported at enroll/heartbeat); pulled full masking config crosses into the data plane; secret_refs paths cross centrally, values resolve only customer-side |
| Attacker capabilities assumed | Compromised or impersonated control plane, network attacker, stolen enrollment token |
| Abuse cases | Loosening masking/policy via pulled config (ignored/allow-list suppressing local floor, best-effort over local strict, weaker strategy), endpoint/secret-value injection at any depth, secret_refs pointing at unintended store paths, regex DoS via recognizers, token leakage via logs/audit, SSRF to private/metadata hosts, DoS via heartbeat loop, payload exfiltration in heartbeat |
| Mitigations in code | https required except loopback http, URL credentials/fragment rejected (`internal/config/fleet_config.go`); enrollment token only via {env:}/{file:} ref; fleet token memory-only, never logged; tighten-only enforcement bounds pulled config (`internal/fleet` compile + `internal/mask/fleet.go`: entities/rules union, strongest strategy in-process, strict wins and turns masking on over local off, central ignored/allow-list suppress central-added only, threshold min, language only over local default); full validation fail-closed (enums, thresholds, regex compile with size caps, unknown recognizer/bundle refs) and invalid config keeps last good; endpoint/secret-value fields rejected recursively with data-name-map exceptions for column names being masked (`internal/fleet/effective.go`); secret_refs strict reference grammar only, resolved customer-side (`internal/secretref`), unresolvable ref rejects whole config, values memory-only and logs carry count only; response size capped, client timeout set; payloads carry name/role/protocol/version/config_version only; link loss keeps last good and never stops listeners; `--print-effective-config` is offline/read-only, never resolves or prints secret values or paths (purposes only) |
| Negative test proving each mitigation | `internal/fleet/fleet_test.go` + `central_test.go` (merge never loosens, int version, nested endpoint/secret rejection incl. data-name exceptions, invalid strategy/match-by/mask-mode/regex/threshold/secret-value rejected, unresolvable secret ref keeps last good, role in enroll/heartbeat), `internal/mask/fleet_full_test.go` (strategy strongest, mandatory columns, recognizer spans, ignored/allow-list central-only, strict fail-closed over best-effort/off, best-effort never loosens local strict), `internal/config/fleet_config_test.go`, `internal/config/effective_test.go` + `cmd/curlix/effective_config_test.go` |
| Residual risk + owner | Pulled config is not signed: TLS + bearer token authenticate the channel; a compromised control plane can tighten/deny (availability impact) and point secret_refs at store paths this process's identity can read (values stay customer-side, but a resolved value may be used for its stated purpose) but cannot loosen masking or inject endpoints/values. Owner: operator choosing the control-plane URL. |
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

## Column classification + derived-statement guard (`mask.columns`, strict mode)

| Field | Answer |
|---|---|
| Feature / change | Customer-declared sensitive columns (`mask.columns`/`masking.columns`, unlimited glob/regex match, any entity label, `derived: block|allow`) shared by whole-cell masking and a generalized strict-mode guard that rejects statements deriving unmaskable output from a classified column (Postgres/MySQL/MSSQL). Defaults classify known-entity and secret-like names; PII-overlay columns count as declared |
| Assets | Sensitive column values in customer databases; classification config |
| Trust boundaries crossed | Client statement → Sidecar/Agent (inspected, never rewritten); result cells → client (masked customer-side) |
| Attacker capabilities assumed | Authenticated DB client probing with transformations (`substr`, CASE, casts, JSON extraction, tainted aggregates, EXISTS probes, window partitions) to exfiltrate values content detection cannot redact |
| Abuse cases | Derived-value exfiltration; alias/CTE/view laundering; undeclared innocuously-named sensitive columns; config typo silently unmasking; `derived: allow` misuse |
| Mitigations in code | Expression-shaped guard (any function/CASE/cast/operator/aggregate/probe over a classified column), not enumerated cases; customer rules override defaults; invalid YAML rules fail startup, invalid env JSON fails closed (all columns sensitive); rejection before upstream with audit denial record, no payload logged |
| Negative test proving each mitigation | `TestDerivedSensitiveGeneralized` (nested/concat/cast/JSON/probe/window/join/customer column blocked; direct/upper/concat/plain predicate allowed), `TestClassifierCustomerRules`, `TestMaskColumnsYAML` (conflict/bad derived/bad entity rejected, invalid env fail-closed) |
| Residual risk + owner | Token-level lineage, not a SQL parser: alias/CTE/view laundering and undeclared columns are not followed; MongoDB derived expressions not yet guarded. Owner: maintainer (parser lineage) / operator (declare columns) |
| Rollback / kill switch | `mask.mode: best-effort` disables the guard (whole-cell masking stays); remove `mask.columns` to return to defaults only |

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

## Model risk analyzer runtime + approver routing (`analyzer:` / `approvers:`, opt-in)

| Field | Answer |
|---|---|
| Feature / change | Wired model invocation on the statement gate (native DB + SQL listeners) and MCP listener: provider/model/endpoint from `analyzer:`, prompt template + resource-check label fields, tuning knobs, trigger + high/medium/low actions; approver groups/routes by risk/resource with AI-advisory groups and MCP approval-status lookup |
| Assets | Label metadata sent for scoring (kind/name/resource/operation/tables/argument key names/floor), analyzer API key, hold/block decisions, approver identity |
| Trust boundaries crossed | Sidecar/Agent → operator-configured customer-side model endpoint (outbound HTTP); model response → risk advice only; approver → local approver APIs with `X-Curlix-Approver-Id` |
| Attacker capabilities assumed | Malicious/compromised model endpoint (bad scores, redirects, slow/huge replies), prompt injection via label fields, operator misconfiguration pointing at an unintended host, cost exhaustion via call volume, non-routed approver-token holder or AI identity trying to decide |
| Abuse cases | SSRF to cloud-metadata/internal services via endpoint or redirect; statement/argument payload leaking to the endpoint; API key leakage in YAML/logs/errors; model advice loosening a deterministic hold/block; slow/unavailable model silently allowing calls; unbounded model spend; AI approver approving alone; unrouted human deciding a routed hold |
| Mitigations in code | Opt-in only; no hosted default — provider/model/explicit endpoint required, re-validated at runtime from env; api_key `{env:}`/`{file:}` ref only, header-only, never in resolved JSON/logs/errors; URL credentials/fragment and cloud-metadata hosts rejected; redirects refused (`ErrUseLastResponse`); labels only — resource-check allowlist, prompt placeholders render labels, payload fields are startup errors; combined score is max(floor, model) and actions take the stricter decision (never lowers); `fail_open` defaults false so model errors/timeouts/invalid scores block; timeout ≤5m, `max_calls`/`rate_limit`/`cache` bound cost, retries ≤5 on 429/5xx/transport only and count against budget, 256 KiB response cap, TLS 1.2 floor; tuning range-validated; approver routing: AI groups have no candidates, every route/default needs a human group, `CanDecide` matches only routed human ids, unrouted holds decide nobody, status lookup requires caller/approver token and shows no arguments |
| Negative test proving each mitigation | `internal/analyzer/runtime_test.go` (mock endpoint only: provider shapes/headers/tuning, labels-only prompt + resource-check narrowing, trigger/exclude/override, floor never lowered, outage fail-closed vs fail_open, cap/rate/cache/retry/timeout/redirect, invalid score/endpoint/tuning/placeholder/field rejected, key absent from errors), `internal/approver/routing_test.go` (AI-only route/default rejected, AI id cannot decide, unrouted fail-closed), `internal/statementgate/model_routing_test.go` + `internal/mcplistener/model_routing_test.go` (model hold, literal/argument value never reaches endpoint, only routed human decides, status lookup), `internal/config/approvers_yaml_test.go` (YAML wiring + invalid tuning/prompt/resource-check/AI-only rejected) |
| Residual risk + owner | Labels go to the endpoint the operator configures; a public model API means call metadata leaves the network — owner: operator (keep it customer-side). Model quality affects advice only, never the floor. `X-Curlix-Approver-Id` is an asserted id behind the approver token, not a separate credential — token custody still matters; Slack/Teams keep their user-id allowlists. HTTP/gRPC/SSH listeners do not invoke the analyzer yet. No live vendor proof; mock-endpoint proof only |
| Rollback / kill switch | Remove `analyzer:` / `approvers:` (or `enabled: false`) and restart: no model calls, no routing, deterministic floor and token-only approvals unchanged |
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
## Config hot reload, JSON config, trust roots, telemetry OTLP (opt-in)

| Field | Answer |
|---|---|
| Feature / change | Poll-based hot reload of `curlix.yaml`/`curlix.json` (same strict schema, `x-` extension keys ignored), `trust.ca_file`/`ca_dir` upstream TLS roots, and an opt-in OTLP/HTTP JSON metrics/traces exporter (`internal/config/configfile.go`, `reload.go`, `internal/telemetry`, `internal/listeneropts/upstreamca.go`) |
| Assets (data, credentials, control) | Running policy/masking/listener configuration, upstream TLS trust, telemetry header secrets, process availability; statement text/PII must never reach the collector |
| Trust boundaries crossed | Operator-writable config file → running process (reload); Sidecar/Agent → operator-configured OTLP collector (new outbound); CA files → upstream TLS verification on DB/HTTP/MCP/SQL/gRPC hops |
| Attacker capabilities assumed | Can write/replace the config file or CA files (config-management compromise, partial editor writes), point telemetry at an attacker/metadata endpoint, observe collector traffic, flood reloads |
| Abuse cases | Partial apply weakening masking/policy mid-flight; bad edit silently dropping listeners; duplicate/unknown keys smuggling a second value; private key or expired/non-CA cert as trust root; trust + insecureSkipVerify downgrade; telemetry exfiltrating statements/PII or header secrets into logs; SSRF to cloud metadata; reload event spam / buffer growth DoS |
| Mitigations in code | Validate-then-swap atomic reload: whole file parsed+validated (strict unknown fields, duplicate keys, secret refs, CA PEM, endpoint rules) before any swap; rejection keeps last-good; only `log_level` + `telemetry.sample_ratio` apply live, any restart-required change swaps nothing and is audit-evented with key names only (never values); content-hash poll, same bad content reported once, 4 MiB file cap, nesting cap. Trust: every PEM block must be a currently-valid CA certificate, private keys/trailing data/empty dir/subdir rejected, conflicts with `tls.upstreamCaFile`/per-listener CA/insecureSkipVerify are errors, no system-root fallback on a bad bundle. Telemetry: off by default; https only (http loopback), no URL credentials/query/fragment, metadata hosts rejected, header values secret-ref only and never logged/in errors, record API carries fixed operation/protocol/outcome labels only (unsafe label values become `other`), bounded buffer with drop counter, 10s timeout, response cap, export failure never blocks governed paths |
| Negative test proving each mitigation | `internal/config/configfile_test.go` (unknown fields simple/advanced/listener, JSON unknown/duplicate/trailing, `x-` ignored but `x-` header kept, trust missing/garbage/private-key/non-CA/expired/empty-dir/subdir/trailing/conflict, telemetry endpoint/header/ratio rules + secret-not-in-error), `internal/config/reload_test.go` (bad/unknown/restart-required/mixed edits keep last-good whole, delete keeps last-good, no duplicate events), `internal/telemetry/otlp_test.go` (payload contains no statement/PII/secret, sampling, buffer cap + dropped metric, collector 500), `internal/httplistener` `TestUpstreamTrustCAVerifiesTLS` (private-CA upstream verifies with trust, rejected without), `cmd/curlix/reload_telemetry_test.go` (live log-level reload audited+exported, restart-required changes nothing, secret absent from logs/audit) |
| Residual risk + owner | Anyone who can write the config file can already restart the process with arbitrary config; reload does not widen that, but a restart-required edit sitting unapplied can surprise operators — the audit event names the keys (owner: operator, alert on `restart_required`). Telemetry endpoint is operator-chosen egress: a misconfigured collector receives reload/outcome metadata (no payloads) and header secrets (owner: operator). Trust bundle replaces system roots on governed hops: omitting a needed root fails verification closed (owner: operator) |
| Rollback / kill switch | `reload.enabled: false` + restart stops polling; remove `telemetry:` (exporter off) and `trust:` (system roots) and restart |

## Credential pools, Google identity, per-listener overrides, context labels, MCP/SSH/Kubernetes rules

| Field | Answer |
|---|---|
| Feature / change | Per-listener `credential_pool` (round-robin/least-used upstream credentials, health-skip cooldown; http/mcp/ssh), `google_identity` caller auth (Google ID token, audience + allowed domains; http/mcp), tighten-only `policy_override`/`mask_override`, `labels` context map to audit/metadata rules, and Safety Rule types `mcp_tool`/`ssh_command`/`kubernetes` evaluated deny/hold/observe in the MCP/SSH/Kubernetes paths and the statement gate |
| Assets | Upstream credentials (pool secrets), caller identity integrity, global policy/mask floor, audit integrity, governed tool calls/commands/cluster requests |
| Trust boundaries crossed | Caller→http/mcp listener (Google ID token), listener→upstream (pooled credential), operator config→per-listener override, caller metadata headers→rule engine, kubectl→Kubernetes engine→API server |
| Attacker capabilities assumed | Forged/expired/wrong-audience Google tokens, tokens from unallowed domains, JWKS redirection to an attacker host (SSRF/key substitution), caller-supplied metadata spoofing operator labels, override config attempting to loosen global policy/mask, credential probing to exhaust/rotate pool entries, command/tool/verb obfuscation |
| Abuse cases | Authentication bypass via attacker JWKS; role selection via token claims; pooled credential leakage into audit/logs; known-bad credential reuse; per-listener override silently weakening the global floor (observe override, redefined rule, dropped mask entity, mask disabled); label spoofing into metadata rules; SSH command text leaking into audit via rule detail |
| Mitigations in code | Google issuer/JWKS pinned to allowlisted Google https hosts (`www.googleapis.com`, `accounts.google.com`), configured `jwks_url` validated against the allowlist, redirects off-allowlist refused, audience required, verified email + allowed-domain (`hd`/email domain) enforced, subject mapped to the one operator-bound caller entry (claims never pick a role); pool secrets are secret refs only, audit carries credential name only, failure cooldown health-skips and all-cooling-down fails closed (503/dial refusal), pool rejected on database/Kubernetes listeners where upstream identity is per-session; overrides merge tighten-only (`safetyrules.MergeTighten`: additive rules, observe never loosens enforced global, global rule redefinition rejected; mask override unions entities/fields, dropping a global entity and `enabled: false` are config errors); labels are operator config with reserved keys rejected and overwrite caller metadata headers; new rule types judge before upstream with audit detail free of command/tool-argument payload, hold requires an approver at startup, observe audits would-deny/would-hold |
| Negative test proving each mitigation | `internal/identity/google_test.go` (local JWKS + generated keys: wrong audience/domain/hd, unverified email, expired, wrong issuer, off-allowlist `jwks_url`, redirect guard), `internal/listeneropts/extensions_test.go` (pool rotation/least-used/health-skip/all-down fail-closed, label validation, override merge), `internal/safetyrules/context_test.go` (new-type match/validation, MergeTighten loosening/redefine rejected), `internal/statementgate/context_test.go` (gate deny/observe/clone, command not in audit), `internal/httplistener/extensions_test.go` + `internal/mcplistener/extensions_test.go` (Google auth, label spoof refused, pool rotation/health-skip, secret absent from audit), `internal/sshproxy/extensions_test.go` (command deny/observe, hold-without-approver rejected, pool dial), `internal/wire/k8sapi/policy_rules_test.go` (verb/resource/namespace classify, deny/observe/hold-without-gate), `internal/config/listener_extensions_test.go` (YAML forms, pool-on-database/google-on-ssh/inline-secret/reserved-label rejected) |
| Residual risk + owner | Live Google JWKS, a real cluster, and vendor upstreams are not exercised in CI (local JWKS/httptest/fake upstreams only) — operator verifies first deployment. Pool health is inferred from response status/dial failure, so a credential revoked upstream is only skipped after its first failure. Kubernetes verb mapping is method+path based; subresource semantics beyond exec/attach/port-forward/proxy blocking are unchanged. Owner: operator (audience/domains, pool custody, label truth) / maintainer (verb mapping depth) |
| Rollback / kill switch | Remove `credential_pool`/`google_identity`/`policy_override`/`mask_override`/`labels` per listener (global policy/mask and single-credential/caller-token auth resume); remove `mcp_tool`/`ssh_command`/`kubernetes` rules or set `mode: observe` to stop enforcing while keeping audit |
## Plugins (`plugins:` wasm / http / grpc judges, opt-in)

| Field | Answer |
|---|---|
| Feature / change | Top-level `plugins:` (merged with `agent.plugins:`): wasm safety_rule/mask/judge hooks with pinned `sha256`, plus http/grpc judge endpoints receiving redacted statement metadata only; `on_error: deny\|hold` fail-closed mapping (`internal/wasmplugin`, `internal/config/ssh_rdp_plugins.go`) |
| Assets | Governed statements/commands and result values, judge bearer token, policy integrity (a swapped module or judge must not silently change decisions), agent-host egress |
| Trust boundaries crossed | Operator config → plugin loader; agent host → off-host judge endpoint (new egress); wasm sandbox → host (stdin/stdout only) |
| Attacker capabilities assumed | Can swap/corrupt a `.wasm` file on disk, run or compromise a judge endpoint, return malformed/oversized/slow/redirecting judge replies, craft statements whose literals probe the redactor, point a judge URL at internal/metadata addresses |
| Abuse cases | Supply-chain module swap silently loosening policy; raw sensitive literals exfiltrated to a judge; judge failure/timeout silently allowing; SSRF via judge URL, redirect, or environment proxy; judge response schema smuggling (unknown fields, huge reason) into audit; mask hook on a remote plugin pulling raw values off-host; plaintext judge traffic off-loopback |
| Mitigations in code | Wasm `sha256` required in YAML/env config and verified before compilation (mismatch = startup error); sandbox unchanged (fresh WASI instance, no fs/network/env, memory/output/timeout caps); remote judges get hash+length+literal-scrubbed text only, mask hook rejected for http/grpc at validation; egress allowlisted to the exact configured host:port, redirects refused, environment proxy disabled, metadata literals refused, https/grpcs required off-loopback (plaintext loopback-only); judge replies strictly schema-validated (unknown fields/trailing data/text field/long reason rejected), size- and deadline-capped; every error/timeout follows `on_error` deny/hold (default enforced deny), never silent allow; judge token is a secret ref and the resolved env value is secret/redacted; audit carries decision/hash only, never plugin output or statement text |
| Negative test proving each mitigation | `internal/wasmplugin/remote_test.go`: config validation matrix (protocol/hook/on_error/URL shape, plaintext remote, metadata, userinfo, mask-on-judge), sha256 required/mismatch/oversized-bytes, redactor leak checks (email/SSN/card/UUID/token/password/numbers), httptest judge allow/hold/deny + payload-has-no-raw-value + bearer, failure matrix (500/redirect/bad JSON/unknown field/trailing/text/long reason/content-type/oversized/slow/unreachable) × on_error deny/hold, hold-then-block strictest-wins, mask on_error hold aborts, off-allowlist dial refused, real gRPC JSON-codec judge + bad reply/unreachable on_error. `internal/config/plugins_yaml_test.go`: top-level+agent merge, wasm-without-sha256, duplicates, disagreeing spellings, plaintext judges, missing token secret, unknown fields all rejected at parse |
| Residual risk + owner | The redactor is lexical: a literal shape it does not know (free-text secret in an unquoted identifier) can reach a judge — judges are operator-chosen endpoints and must be trusted with statement structure; wasm digest pinning proves the module is the pinned one, not that it is benign (sandbox limits blast radius, decisions can still be wrong); gRPC judge uses a JSON codec with no generated stub, so server implementations must match the documented method/payload. Owner: operator (module provenance, judge trust) / maintainer (redactor shapes) |
| Rollback / kill switch | Remove `plugins:`/`agent.plugins:` and restart: no plugin runs, deterministic policy/masking unchanged |

## Cloud sign-in and connect-by-name (`curlix login` / `curlix connect`)

- Assets: cloud bearer token, minted native credentials, proxy-session tokens.
- Trust boundary: the binary is a client of the cloud API; authorization,
  tenant binding, JIT approval, and masking stay server/agent-side. A
  client-supplied name/id/org selector grants nothing by itself.
- Login is RFC 8252 loopback: ephemeral 127.0.0.1 listener, random state
  checked on callback (mismatch aborts), one-time code exchanged over
  HTTPS, token never in the redirect URL, session file 0600 in a 0700 dir.
- API URL: https required except loopback http; credentials in URL rejected;
  response size capped, client timeout set. Unknown or ambiguous resource
  names fail closed; JIT denial/expiry fails closed.
- Negative tests: state mismatch saves no session; unknown/ambiguous name
  mints nothing; connect after logout fails (`cmd/curlix/cloud_test.go`).
- Residual: minted credentials print to the terminal (same as the Python
  CLI); treat terminal output as secret. Advanced Python-CLI-only commands
  (query/k8s/sessions/mTLS) are not in this binary yet.
