// Package config loads Curlix configuration. The same binary
// (curlix) runs as the Agent (customer network) or the Gateway
// (cloud) depending on role. Configuration precedence is CLI flags >
// CURLIX_AGENT_*/CURLIX_GATEWAY_* env > YAML config file > defaults;
// see unified.go.
package config

import (
	"encoding/json"
	"log"
	"os"
	"strconv"
	"strings"

	"github.com/curlix-io/curlix/internal/gateway"
	"github.com/curlix-io/curlix/internal/listeneropts"
	"github.com/curlix-io/curlix/internal/mask"
	"github.com/curlix-io/curlix/internal/tunnel"
	"gopkg.in/yaml.v3"
)

// Mode selects how the agent exposes databases.
const (
	ModeListener = "listener" // agent itself listens for native clients (clients reach the agent)
	ModeTunnel   = "tunnel"   // agent dials the relay gateway and serves streams over an egress tunnel
)

// Masking failure-handling modes (CURLIX_AGENT_MASK_MODE). See Agent.MaskMode.
const (
	ModeBestEffort = "best-effort"
	ModeStrict     = "strict"
	// ModeOff is the explicit operator opt-out from content detection.
	// Column/mandatory overlay rules still apply.
	ModeOff = "off"
)

// NativeProxy is the resolved configuration for the agent's native protocol proxy.
type NativeProxy struct {
	Mode     string // listener | tunnel
	LogLevel string // CURLIX_AGENT_LOG_LEVEL: debug | info (default) | warn | error

	// Listener-mode (single target).
	DBType       string // postgres | mysql | mongodb | mssql
	ListenAddr   string // local listen address for native clients, e.g. ":15432"
	UpstreamAddr string // upstream database address host:port (dialed by the agent)

	// Tunnel-mode (egress to the gateway, many targets).
	GatewayAddr string // gateway agent endpoint host:port (the agent dials OUT to this)
	AgentID     string // stable agent identity (an org key may be shared by many agents)
	OrgID       string // tenant this agent belongs to; the gateway routes client connections to this
	// agent by org id (one agent process serves one org's databases).
	Token string // shared registration token

	// AgentKey (CURLIX_AGENT_KEY) is the same long-lived, reusable bearer credential as
	// Agent.AgentKey (see its doc comment) — set once, re-read fresh on every restart, no
	// persistence needed. When set, RunTunnel skips the wire-mTLS enrollment/certstore path
	// entirely and presents this as a bearer credential on the tunnel-registration Control message
	// instead (see ReusableAgentKeyConfigured and internal/gateway/gateway.go's ServeAgent).
	AgentKey string
	// CABundle (CURLIX_AGENT_CA_BUNDLE_PEM / _FILE) mirrors Agent.CABundle — trusted for the gateway's
	// TLS cert in bearer mode (ReusableAgentKeyConfigured), same as the wire-mTLS enrollment
	// call's server verification. Without it, a gateway cert issued by a private CA (e.g. the one
	// embedded in a CURLIX_AGENT_KEY's ca= param, which Agent mode already trusts) fails every dial
	// with "x509: certificate signed by unknown authority" — bearer mode never had a way to trust
	// anything but the system roots.
	CABundle []byte

	// Targets is the static {name,addr,db_type,listen} list used by LISTENER mode only (CURLIX_AGENT_TARGETS).
	// Each target with a listen address binds its own native listener in this process, so one
	// Sidecar fronts many databases; masking and the statement gate are shared across them.
	// Tunnel mode does not consult this: the gateway resolves addr/db_type live per connection via
	// a TargetResolver and pushes it on the stream-open payload (see
	// docs/design/curlix-go-wire-proxy.md §4.2).
	Targets []tunnel.Target

	// ListenerOptions holds per-listener knobs (max_conns, idle_timeout,
	// network, downstream_tls) for native database and Kubernetes
	// listeners, keyed by listener name (CURLIX_AGENT_LISTENER_OPTIONS).
	// ListenerOptionsErr is a parse/validation failure: listener startup
	// must refuse rather than run without the configured knobs.
	ListenerOptions    map[string]listeneropts.Options
	ListenerOptionsErr error

	// Masking (shared by both modes).
	MaskAnalyzeURL   string // empty disables the default remote masker
	MaskAnonymizeURL string
	MaskLanguage     string
	// MaskEntities restricts /analyze to these Presidio entity types (CURLIX_AGENT_MASK_ENTITIES,
	// comma-separated, e.g. "EMAIL_ADDRESS,US_SSN,CREDIT_CARD"). Empty means the masker falls back
	// to a low-cost regex/rule-based default set rather than Presidio's all-45-recognizers default —
	// NER-backed types (PERSON, LOCATION, ORGANIZATION, NRP) require full spaCy inference per value
	// and are prone to false positives on ordinary business data (see Presidio's own docs for its
	// NER entity cost tiers). Opt into those explicitly.
	MaskEntities []string
	// MaskIgnored entity types are subtracted from MaskEntities (or
	// the default set) on both local and remote paths
	// (CURLIX_AGENT_MASK_IGNORED_ENTITIES; mask.ignored /
	// masking.ignored). Naming a type in both lists is a YAML
	// validation error.
	MaskIgnored []string
	// MaskNER* is mask.ner / masking.ner: Enabled nil = unset
	// (embedded detector iff PERSON/LOCATION/ORGANIZATION enabled),
	// true = bundled NER on (adding those entities unless ignored),
	// false = NER off. ModelsDir set + enabled requires a model
	// directory with a registered model backend or a valid
	// gazetteer.json, else masking fails
	// closed. Threads 0 = unset; explicit YAML threads must be >= 1.
	MaskNEREnabled   *bool
	MaskNERModelsDir string
	MaskNERThreads   int
	// MaskAnonymizers is Presidio's /anonymize "anonymizers" object verbatim (CURLIX_AGENT_MASK_ANONYMIZERS,
	// JSON), letting each entity type get its own strategy (e.g. partial-mask SSNs, hash emails)
	// instead of the default typed placeholders ("[REDACTED:EMAIL_ADDRESS]" etc., DEFAULT "[REDACTED]").
	MaskAnonymizers map[string]any
	// MaskMode controls what happens when the configured remote masker itself fails (for example,
	// Presidio is unreachable or returns an invalid response) — CURLIX_AGENT_MASK_MODE,
	// "best-effort" (default) or "strict".
	// best-effort forwards the affected value unmasked so a masker outage does not block queries.
	// strict fails the affected row/connection on masker errors. Neither mode prevents detection
	// misses or covers protocol messages the wire parser cannot interpret; only masker errors are
	// affected.
	MaskMode string
	// MaskColumns are customer column-classification rules
	// (mask.columns / masking.columns; CURLIX_AGENT_MASK_COLUMNS
	// JSON): any column/path declared sensitive with any entity
	// label, shared by whole-cell masking and the strict derived
	// guard. See mask.ColumnRule.
	MaskColumns []mask.ColumnRule
	// MaskBounds are the admin-set aggregate/inference bounds
	// (masking.aggregateCountPolicy + masking.bounds in curlix.yaml,
	// or the CURLIX_AGENT_MASK_AGGREGATE_*/SMALL_GROUP_K/SHADOW_ENABLED
	// env equivalents). Invalid values fail closed via Bounds.Validate
	// at YAML load; env parsing normalizes the policy to mask.
	MaskBounds mask.Bounds
	// MaskAdHocRecognizers is Presidio's /analyze "ad_hoc_recognizers" array verbatim (see
	// mask.RemoteConfig.AdHocRecognizers), resolved from either CURLIX_AGENT_MASK_RECOGNIZERS_YAML or
	// CURLIX_AGENT_MASK_RECOGNIZERS_FILE via LoadRecognizers (internal/config/recognizers.go). Nil
	// disables custom recognizers (Presidio's built-in set only).
	MaskAdHocRecognizers []any
	// MaskAllowList is Presidio's /analyze "allow_list" (CURLIX_AGENT_MASK_ALLOW_LIST, comma-separated,
	// case preserved since entries are literal values or patterns, not entity type names) — lets an
	// operator suppress a known-safe recurring false positive (e.g. a support line's own phone
	// number) without disabling an entire entity type or writing a custom recognizer. Static only:
	// unlike MaskEntities/MaskAdHocRecognizers, there is no control-plane dynamic-source equivalent
	// for this yet. Empty disables allow-listing (Presidio's own default of none).
	MaskAllowList []string
	// MaskAllowListMatch is Presidio's /analyze "allow_list_match" (CURLIX_AGENT_MASK_ALLOW_LIST_MATCH):
	// "exact" (default) or "regex". Meaningless when MaskAllowList is empty.
	MaskAllowListMatch string
	// MaskRegexFlags is Presidio's /analyze "regex_flags" (CURLIX_AGENT_MASK_REGEX_FLAGS), a
	// non-negative Python re flag bitmask. It is sent only with a non-empty regex allow-list.
	// Unset preserves Presidio's default; zero is a valid explicit value.
	MaskRegexFlags *int
	// ConnectionRole tags this agent's masking-outcome metrics and connection-scoped recognizer
	// lookups (CURLIX_AGENT_CONNECTION_ROLE, e.g. "primary", "readonly-replica") — combined with DBType
	// into metrics.ConnectionKey. Empty is a valid role (matches an org-wide/unscoped rule set).
	ConnectionRole string

	// Masking-outcome metrics (Data Classification dashboard). Off by default — MaskingMetricsURL
	// empty disables the recorder entirely (mask/metrics.Recorder.Enabled() reports false, every
	// Record* call is a no-op).
	MaskingMetricsURL         string // CURLIX_AGENT_MASKING_METRICS_URL (POST endpoint)
	MaskingMetricsToken       string // CURLIX_AGENT_MASKING_METRICS_TOKEN (defaults to CURLIX_AGENT_TOKEN)
	MaskingMetricsPushSeconds int    // CURLIX_AGENT_MASKING_METRICS_PUSH_SECONDS (0 -> metrics.minPushSeconds floor)

	// Dynamic custom-recognizers source (optional, control-plane "api_push" delivery mode). When
	// PIIRecognizersURL is set the agent fetches its org+driver+connection_role recognizer set at
	// startup and re-fetches on an interval, hot-swapping mask.Remote's ad-hoc recognizers. Falls
	// back to the static MaskAdHocRecognizers (SSM/file) when unset or on a failed fetch.
	PIIRecognizersURL         string // GET endpoint, e.g. https://app/api/v1/query/native-access/pii-recognizers
	PIIRecognizersToken       string // bearer token (defaults to CURLIX_AGENT_TOKEN)
	PIIRecognizersPollSeconds int    // refresh interval in seconds (0 -> default; <0 -> fetch once)

	// Path-scoped PII label store (internal/pathlabel/remotestore), backing mask.PathOverlay. Unset
	// (PathLabelURL empty) leaves PathOverlay out of the masking chain entirely (see
	// buildMaskerWithOverlay's doc comment) — the "nothing configured -> mask.Noop" contract.
	PathLabelURL         string // pull/push base URL for confirmed + proposed labels
	PathLabelToken       string // bearer token (defaults to CURLIX_AGENT_TOKEN)
	PathLabelPollSeconds int    // confirmed-label pull interval in seconds (floored at remotestore.minPollSeconds)
	PathLabelPushSeconds int    // proposed-label push interval in seconds (floored at remotestore.minPushSeconds)

	// Postgres table-identity resolution for PathOverlay (see REDACTION.md's "Postgres table-identity
	// resolution" design notes). RowDescription only carries a numeric tableOID, never a name, so
	// resolving it to a schema/table requires a pg_class/pg_namespace lookup the agent runs itself —
	// on a *separate* connection it opens and owns, never the client's own session (which would
	// corrupt that session's transaction/cursor state). PostgresCatalogDSN is a standard libpq
	// connection string/URL for a dedicated, read-only credential used only for that lookup — distinct
	// from the client's own login (which may be a per-session credential-injection secret, or simply a
	// credential this feature shouldn't need to depend on the client presenting). Empty disables this
	// resolution entirely: PathOverlay then behaves exactly as it does today for Postgres (empty
	// ObjectID, safe no-op, falls through to layer 3).
	PostgresCatalogDSN string // CURLIX_AGENT_POSTGRES_CATALOG_DSN

	// Traffic-fed AI path-label classifier (internal/pathlabel/trafficsampler). Unlike
	// internal/labeller's DSN-based scan job, this samples free-text values straight out of live
	// wire-proxy/dbquery traffic already flowing through this agent — no second, dedicated read-only
	// credential (see docs/AI_PATH_LABELLING_DESIGN.md §5.2). Enabled only when both
	// TrafficSamplerLLMEndpoint and PathLabelURL are set: the classifier needs somewhere to propose
	// labels to, and this reuses the same remotestore.Store PathOverlay already syncs against rather
	// than opening a second one.
	TrafficSamplerLLMEndpoint         string   // CURLIX_AGENT_TRAFFIC_SAMPLER_LLM_ENDPOINT ("" disables the traffic-fed classifier)
	TrafficSamplerLLMAPIKey           string   // CURLIX_AGENT_TRAFFIC_SAMPLER_LLM_API_KEY
	TrafficSamplerLLMCategories       []string // CURLIX_AGENT_TRAFFIC_SAMPLER_LLM_CATEGORIES (comma-separated taxonomy)
	TrafficSamplerLLMMinConfidence    float64  // CURLIX_AGENT_TRAFFIC_SAMPLER_LLM_MIN_CONFIDENCE
	TrafficSamplerMaxFields           int      // CURLIX_AGENT_TRAFFIC_SAMPLER_MAX_FIELDS (0 -> trafficsampler.Buffer's own default)
	TrafficSamplerMaxSamplesPerField  int      // CURLIX_AGENT_TRAFFIC_SAMPLER_MAX_SAMPLES_PER_FIELD (0 -> default)
	TrafficSamplerScanIntervalSeconds int      // CURLIX_AGENT_TRAFFIC_SAMPLER_SCAN_INTERVAL_SECONDS (0 -> default)
	// PIIOverlay is the column->rule overlay you define (off by default): from CURLIX_AGENT_PII_OVERLAY
	// (inline JSON, full-value replacement tokens only — see parseOverlay) or CURLIX_AGENT_PII_OVERLAY_FILE
	// (a path to a YAML or JSON file — easier to author, diff, and commit than one-line JSON in an env
	// var; also the only form that accepts a partial-mask rule, e.g. {"credit_card": {"partial_mask":
	// true}} — see loadPIIOverlay). The file takes priority when both are set; an unreadable/invalid
	// file falls back to the inline env var rather than failing startup.
	PIIOverlay map[string]mask.OverlayRule

	// Dynamic overlay source (optional). When PIIOverlayURL is set the agent fetches the org's
	// projected column->token overlay from the control plane at startup and re-fetches on an
	// interval, hot-swapping the overlay rules — so native-client masking follows Administration →
	// PII edits without a redeploy. Falls back to the static PIIOverlay env when the fetch fails.
	PIIOverlayURL         string // GET endpoint, e.g. https://app/api/v1/query/native-access/pii-overlay
	PIIOverlayToken       string // bearer token for the fetch (defaults to CURLIX_AGENT_TOKEN)
	PIIOverlayPollSeconds int    // refresh interval in seconds (0 → default 60; <0 → fetch once)
	// PIIOverlayOrgHeader overrides the request header carrying the org id on the dynamic overlay
	// fetch (CURLIX_AGENT_PII_OVERLAY_ORG_HEADER). Empty uses nativeproxy.DefaultOrgHeader.
	PIIOverlayOrgHeader string

	// Credential handoff / injection. When enabled the agent terminates the native client's login
	// locally (the client presents an opaque session token as its password instead of a database
	// credential), exchanges that token with the control plane for a freshly-minted upstream
	// credential, and originates its own upstream auth. The client therefore never holds a credential
	// the database would accept directly. Disabled by default: the agent forwards the client's auth
	// verbatim.
	InjectCredentials       bool   // CURLIX_AGENT_INJECT_CREDENTIALS
	CredentialExchangeURL   string // CURLIX_AGENT_CREDENTIAL_EXCHANGE_URL (POST endpoint on the control plane)
	CredentialExchangeToken string // bearer for the exchange call (defaults to CURLIX_AGENT_TOKEN)
	// CredentialExchangePerMin caps exchange attempts per native-client IP per minute (0 =
	// unlimited). Without this, a client could open many connections and try many guessed session
	// tokens as the password with nothing in this codebase slowing repeated failures down.
	CredentialExchangePerMin int

	// Kubernetes API proxy credential exchange (docs/design/kubernetes-access-broker.md). Separate
	// URL from CredentialExchangeURL above: the K8s exchange resolves a bearer token per HTTP
	// request (no persistent login step), while the DB exchange resolves once per connection login —
	// different request/response shapes, so a distinct endpoint rather than overloading one.
	K8sCredentialExchangeURL string // CURLIX_AGENT_K8S_CREDENTIAL_EXCHANGE_URL (defaults to unset — Kubernetes targets are unservable without it)
	// Client-side TLS termination for the Kubernetes API proxy target — always required (kubectl only
	// speaks HTTPS to a cluster API server; there is no plaintext client mode like Postgres/MySQL).
	K8sClientTLSCertPEM []byte // CURLIX_AGENT_K8S_CLIENT_TLS_CERT_PEM / _FILE
	K8sClientTLSKeyPEM  []byte // CURLIX_AGENT_K8S_CLIENT_TLS_KEY_PEM / _FILE

	// Standalone in-cluster K8s API proxy listener — the governed-access-parity path
	// (docs/design/kubernetes-access-broker.md §11.1): when the agent runs *inside* the cluster it
	// is granting access to (the Helm in-cluster deployment shape), it can serve kubectl directly
	// off this listener instead of tunneling out to a shared gateway and back in. Distinct from
	// ModeTunnel/ModeListener above, which are for the native DB wire proxy only — this is
	// Kubernetes-specific and independent of NativeProxy.Mode; set K8sAPIListenAddr to enable it, in
	// addition to (not instead of) the NativeProxy tunnel/listener modes if both are needed.
	K8sAPIListenAddr string // CURLIX_AGENT_K8S_API_LISTEN_ADDR, e.g. ":8443" — empty disables this listener
	K8sListenerName  string // CURLIX_AGENT_K8S_LISTENER_NAME: listeners: name keying ListenerOptions
	// K8sAPIUpstreamAddr is the real cluster API server this listener forwards to after credential
	// exchange. Defaults to the standard in-cluster Kubernetes API server address, correct for the
	// overwhelmingly common case (agent granting access to its own cluster); override only for an
	// unusual topology (e.g. testing against a cluster this agent isn't running inside).
	K8sAPIUpstreamAddr string // CURLIX_AGENT_K8S_API_UPSTREAM_ADDR (default "kubernetes.default.svc:443")
	// K8sClientTLSSelfSigned/K8sClientTLSSecretARN cover the CloudFormation/ECS deployment shape,
	// which has no Helm-style install-time templating to generate+persist a self-signed cert into a
	// Secret before the container starts (docs/design/kubernetes-access-broker.md §11.7). When no
	// K8sClientTLSCertPEM/_KeyPEM is provided and K8sClientTLSSelfSigned is set, the agent itself
	// generates one at startup; K8sClientTLSSecretARN (when also set) persists it via the certstore
	// package (Secrets Manager, layered over local disk) so a replaced ECS task recovers the same
	// cert an admin may have already pinned via wire_listener_ca_pem, instead of minting a new one
	// (and silently invalidating pinning) on every redeploy.
	K8sClientTLSSelfSigned bool   // CURLIX_AGENT_K8S_CLIENT_TLS_SELF_SIGNED
	K8sClientTLSSecretARN  string // CURLIX_AGENT_K8S_CLIENT_TLS_SECRET_ARN
	// ClientTLSSecretARN is the same persistence for the DB wire-listener's self-signed cert
	// (ClientTLSSelfSigned above) — same rationale, different identity (this is the client-facing
	// listener cert, not WireMtlsIdentitySecretARN's tunnel-enrollment identity).
	ClientTLSSecretARN string // CURLIX_AGENT_CLIENT_TLS_SECRET_ARN

	// ListenerCertReportURL, when set, makes the agent report its own client-facing listener cert
	// (wire DB listener or K8s API listener, whichever is active) back to the control plane once at
	// startup (docs/design/kubernetes-access-broker.md §11.5/§11.7), so an admin does not have to manually copy
	// the PEM out of a Secret and paste it into the Connectivity panel. Best-effort: a failed report
	// only logs a warning and never blocks serving traffic — an admin can still paste the cert
	// manually as a fallback.
	ListenerCertReportURL string // CURLIX_AGENT_LISTENER_CERT_REPORT_URL

	// SessionTranscriptReportURL is the listener-mode (RunListener, RunK8sAPIListener) counterpart to
	// the tunnel-mode transcript flush (flushTranscript, over the gateway control channel): those two
	// modes have no gateway-assigned control-plane session id or open tunnel.Session to flush over
	// (see SessionReplayEnabled's doc above), so a listener-mode connection instead mints its own
	// local session id and flushes its transcript via one authenticated HTTP POST to this URL — same
	// bearer (CredentialExchangeToken) and org attribution (OrgID) as ListenerCertReportURL.
	SessionTranscriptReportURL string // CURLIX_AGENT_SESSION_TRANSCRIPT_REPORT_URL

	// Client-side TLS termination (Postgres). When a cert+key is provided (or a self-signed cert is
	// requested) the agent accepts the native client's SSLRequest and completes a TLS handshake, so
	// the startup handshake and the injected-credential session token travel encrypted instead of in
	// the client's cleartext password. Off by default: SSL is declined and the client link is plaintext.
	ClientTLSCertPEM    []byte // CURLIX_AGENT_CLIENT_TLS_CERT_PEM / _FILE
	ClientTLSKeyPEM     []byte // CURLIX_AGENT_CLIENT_TLS_KEY_PEM / _FILE
	ClientTLSSelfSigned bool   // CURLIX_AGENT_CLIENT_TLS_SELF_SIGNED (dev: generate an ephemeral cert at startup)

	// Upstream (agent → database) TLS (Postgres). When the mode is a TLS mode the agent negotiates
	// SSL with the upstream after dialing (SSLRequest → 'S' → handshake), so the agent→DB hop is
	// encrypted. Required for rds_iam injection (the IAM token is only accepted over TLS). Modes
	// mirror libpq sslmode: disable (default) | prefer | require | verify-ca | verify-full.
	UpstreamTLSMode       string // CURLIX_AGENT_UPSTREAM_TLS
	UpstreamTLSCAPEM      []byte // CURLIX_AGENT_UPSTREAM_TLS_CA_PEM / _FILE (trust roots for verify-* modes)
	UpstreamTLSServerName string // CURLIX_AGENT_UPSTREAM_TLS_SERVER_NAME (override the verified hostname/SNI)

	// Wire-agent mTLS to the gateway tunnel (Phase 2, docs/design/identity-aware-network-access.md).
	// When WireMtlsEnrollURL (or a cached cert under WireMtlsTLSDir) is available, RunTunnel dials
	// the gateway over TLS presenting this agent's client cert instead of the plaintext
	// CURLIX_AGENT_TOKEN shared secret. Falls back to bearer-token tunnel mode when unset.
	WireMtlsEnrollURL         string // CURLIX_AGENT_NATIVE_MTLS_ENROLL_URL (control-plane origin, e.g. https://app.example.com)
	WireMtlsEnrollToken       string // CURLIX_AGENT_NATIVE_MTLS_ENROLLMENT_TOKEN (one-time token to bootstrap the first cert)
	WireMtlsTLSDir            string // CURLIX_AGENT_NATIVE_MTLS_TLS_DIR (persists ca.pem/client.crt/client.key)
	WireMtlsCABundlePEM       []byte // CURLIX_AGENT_NATIVE_MTLS_CA_BUNDLE_PEM / _FILE (pins the enroll call's server TLS)
	WireMtlsServerCABundlePEM []byte // CURLIX_AGENT_NATIVE_MTLS_SERVER_CA_BUNDLE_PEM / _FILE
	WireMtlsServerName        string // CURLIX_AGENT_NATIVE_MTLS_SERVER_NAME
	// WireMtlsTrustDomain is cosmetic (placed in the CSR SAN; the gateway's CA sets the
	// authoritative identity on signing) — sourced from the single CURLIX_AGENT_TRUST_DOMAIN env var
	// shared with Agent.TrustDomain/QueryTrustDomain below. Empty falls back to this identity's own
	// default (wiremtls.DefaultTrustDomain) rather than one shared literal, so the three identities
	// stay distinguishable when nobody sets CURLIX_AGENT_TRUST_DOMAIN at all.
	WireMtlsTrustDomain string
	// WireMtlsIdentitySecretARN mirrors the issued cert to this AWS Secrets Manager secret (see
	// certstore package) so a replaced task recovers its identity without a fresh enroll token.
	// WireMtlsIamAuthEnabled below is a stronger alternative for this same problem — no static
	// secret at all — and takes priority when both are set.
	WireMtlsIdentitySecretARN string // CURLIX_AGENT_NATIVE_MTLS_IDENTITY_SECRET_ARN

	// Pre-issued client cert/key (e.g. injected from Secrets Manager), skipping the one-time-token
	// enroll call entirely. Takes priority over WireMtlsEnrollToken/WireMtlsTLSDir — useful on
	// ephemeral compute (Fargate) where there is no persistent disk to cache an enrolled cert
	// across task restarts, and a fresh single-use enroll token can't be minted on every restart.
	WireMtlsClientCertPEM []byte // CURLIX_AGENT_NATIVE_MTLS_CLIENT_CERT_PEM / _FILE
	WireMtlsClientKeyPEM  []byte // CURLIX_AGENT_NATIVE_MTLS_CLIENT_KEY_PEM / _FILE

	// AWS-IAM-authenticated enrollment (Vault AWS-auth / aws-iam-authenticator pattern): the agent
	// presigns its own sts:GetCallerIdentity with ambient credentials (e.g. an ECS task role) and
	// exchanges that for an enroll token — no static secret, no human minting a token, safe to call
	// on every renewal/restart. Takes priority over WireMtlsClientCertPEM/WireMtlsEnrollToken when set.
	WireMtlsIamAuthEnabled bool // CURLIX_AGENT_NATIVE_MTLS_IAM_AUTH (truthy)

	// SPIFFE/SPIRE JWT-SVID enrollment: when SpireSocketPath is set and the file exists, the agent
	// reads a fresh JWT-SVID from that path and uses it as a bearer credential for mTLS tunnel
	// registration (or as a bearer token directly if no mTLS config is present). Falls back to the
	// existing enrollment flow (WireMtlsEnrollToken, WireMtlsIamAuthEnabled, etc.) if the SVID file
	// is unavailable or unreadable. Empty disables SPIRE support entirely (default).
	// See docs/design/kubernetes-access-broker.md §12 (SPIFFE-based identity).
	SpireSocketPath string // CURLIX_AGENT_SPIRE_SOCKET_PATH (e.g., /run/spiffe/agent.jwt)

	// Session activity metadata (see the session recording contract). When enabled AND the gateway
	// put a SessionID on OpenMeta, the agent records only direction and byte counts; it never
	// retains or sends query text, request bodies, result values, credentials, or protocol payloads.
	// Off by default. Tunnel mode only (listener mode has no control-plane session id).
	// StatementGateJSON is the statement-gate config JSON
	// (CURLIX_AGENT_STATEMENT_GATE / agent.statementGate); empty disables.
	StatementGateJSON string

	// AnalyzerJSON is the resolved analyzer: block
	// (CURLIX_AGENT_ANALYZER); empty disables model risk scoring.
	// AnalyzerAPIKey is its secret-ref key, never inside the JSON.
	AnalyzerJSON   string
	AnalyzerAPIKey string

	// ApproversJSON is the resolved approvers: routing block
	// (CURLIX_AGENT_APPROVERS); empty disables approver routing.
	ApproversJSON string

	// RecordingJSON is the session-recording config JSON
	// (CURLIX_AGENT_RECORDING / agent.recording); empty disables.
	RecordingJSON string

	SessionReplayEnabled  bool // CURLIX_AGENT_SESSION_REPLAY_ENABLED
	SessionReplayMaxBytes int  // CURLIX_AGENT_SESSION_REPLAY_MAX_BYTES (0 → default 5 MiB)
}

// MaskStrict reports whether a masker failure should abort the row/connection (CURLIX_AGENT_MASK_MODE=strict)
// rather than forward the value unmasked. Any value other than "strict" is treated as best-effort.
func (a NativeProxy) MaskStrict() bool {
	return strings.ToLower(strings.TrimSpace(a.MaskMode)) == ModeStrict
}

// MaskOff reports the explicit content-detection opt-out (CURLIX_AGENT_MASK_MODE=off).
func (a NativeProxy) MaskOff() bool {
	return strings.ToLower(strings.TrimSpace(a.MaskMode)) == ModeOff
}

// ClientTLSConfigured reports whether client-side TLS termination should be enabled.
func (a NativeProxy) ClientTLSConfigured() bool {
	return (len(a.ClientTLSCertPEM) > 0 && len(a.ClientTLSKeyPEM) > 0) || a.ClientTLSSelfSigned
}

// UpstreamTLSEnabled reports whether the agent should negotiate TLS to the upstream database.
func (a NativeProxy) UpstreamTLSEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(a.UpstreamTLSMode)) {
	case "", "disable", "disabled", "off", "false":
		return false
	default:
		return true
	}
}

// LoadNativeProxy reads the native-proxy config from the environment, applying defaults.
func LoadNativeProxy() NativeProxy {
	// Derived tokens (PII overlay, metrics, recognizers, path labels, credential exchange)
	// default to the shared token: CURLIX_AGENT_TOKEN, or the enrollment token embedded in
	// CURLIX_AGENT_KEY — so the one-key install needs no duplicate token env vars.
	key, _ := parseAgentKey(env("CURLIX_AGENT_KEY", ""))
	sharedToken := env("CURLIX_AGENT_TOKEN", env("CURLIX_AGENT_ENROLLMENT_TOKEN", key.EnrollmentToken))
	dbType := strings.ToLower(env("CURLIX_AGENT_DB_TYPE", "postgres"))
	a := NativeProxy{
		Mode:               strings.ToLower(env("CURLIX_AGENT_MODE", ModeListener)),
		LogLevel:           env("CURLIX_AGENT_LOG_LEVEL", ""),
		DBType:             dbType,
		ListenAddr:         env("CURLIX_AGENT_LISTEN", defaultListen(dbType)),
		UpstreamAddr:       env("CURLIX_AGENT_UPSTREAM", ""),
		GatewayAddr:        env("CURLIX_AGENT_NATIVE_GATEWAY", ""),
		AgentID:            env("CURLIX_AGENT_AGENT_ID", ""),
		OrgID:              env("CURLIX_AGENT_ORG_ID", ""),
		Token:              bareBearerToken(env("CURLIX_AGENT_TOKEN", "")),
		AgentKey:           bareBearerToken(env("CURLIX_AGENT_KEY", "")),
		CABundle:           pemFromEnv("CURLIX_AGENT_CA_BUNDLE_PEM", "CURLIX_AGENT_CA_BUNDLE_FILE"),
		Targets:            parseTargets(env("CURLIX_AGENT_TARGETS", "")),
		MaskAnalyzeURL:     env("CURLIX_AGENT_MASK_ANALYZE_URL", ""),
		MaskAnonymizeURL:   env("CURLIX_AGENT_MASK_ANONYMIZE_URL", ""),
		MaskLanguage:       env("CURLIX_AGENT_MASK_LANGUAGE", "en"),
		MaskEntities:       parseEntities(env("CURLIX_AGENT_MASK_ENTITIES", "")),
		MaskIgnored:        parseEntities(env("CURLIX_AGENT_MASK_IGNORED_ENTITIES", "")),
		MaskNEREnabled:     parseOptionalBool(env("CURLIX_AGENT_MASK_NER_ENABLED", "")),
		MaskNERModelsDir:   env("CURLIX_AGENT_MASK_NER_MODELS_DIR", ""),
		MaskNERThreads:     parseNERThreads(env("CURLIX_AGENT_MASK_NER_THREADS", "")),
		MaskAnonymizers:    parseAnonymizers(env("CURLIX_AGENT_MASK_ANONYMIZERS", "")),
		MaskColumns:        parseMaskColumns(env("CURLIX_AGENT_MASK_COLUMNS", "")),
		MaskAllowList:      parseAllowList(env("CURLIX_AGENT_MASK_ALLOW_LIST", "")),
		MaskAllowListMatch: env("CURLIX_AGENT_MASK_ALLOW_LIST_MATCH", "exact"),
		MaskRegexFlags:     parseOptionalNonNegativeInt(env("CURLIX_AGENT_MASK_REGEX_FLAGS", "")),
		MaskMode:           strings.ToLower(env("CURLIX_AGENT_MASK_MODE", ModeStrict)),
		MaskBounds: mask.Bounds{
			AggregatePolicy: string(mask.NormalizeAggregatePolicy(env("CURLIX_AGENT_MASK_AGGREGATE_POLICY", ""))),
			SmallGroupK:     atoiDefault(env("CURLIX_AGENT_MASK_SMALL_GROUP_K", ""), 0),
			AggregateBudget: atoiDefault(env("CURLIX_AGENT_MASK_AGGREGATE_BUDGET", ""), 0),
			ShadowEnabled:   env("CURLIX_AGENT_MASK_SHADOW_ENABLED", "") == "true",
		},
		PIIOverlay:            loadPIIOverlay(),
		PIIOverlayURL:         env("CURLIX_AGENT_PII_OVERLAY_URL", ""),
		PIIOverlayToken:       bareBearerToken(env("CURLIX_AGENT_PII_OVERLAY_TOKEN", sharedToken)),
		PIIOverlayPollSeconds: atoiDefault(env("CURLIX_AGENT_PII_OVERLAY_POLL_SECONDS", ""), 60),
		PIIOverlayOrgHeader:   env("CURLIX_AGENT_PII_OVERLAY_ORG_HEADER", ""),
		ConnectionRole:        env("CURLIX_AGENT_CONNECTION_ROLE", ""),

		MaskingMetricsURL:         env("CURLIX_AGENT_MASKING_METRICS_URL", ""),
		MaskingMetricsToken:       bareBearerToken(env("CURLIX_AGENT_MASKING_METRICS_TOKEN", sharedToken)),
		MaskingMetricsPushSeconds: atoiDefault(env("CURLIX_AGENT_MASKING_METRICS_PUSH_SECONDS", ""), 60),

		PIIRecognizersURL:         env("CURLIX_AGENT_PII_RECOGNIZERS_URL", ""),
		PIIRecognizersToken:       bareBearerToken(env("CURLIX_AGENT_PII_RECOGNIZERS_TOKEN", sharedToken)),
		PIIRecognizersPollSeconds: atoiDefault(env("CURLIX_AGENT_PII_RECOGNIZERS_POLL_SECONDS", ""), 60),

		PathLabelURL:         env("CURLIX_AGENT_PATH_LABEL_URL", ""),
		PathLabelToken:       bareBearerToken(env("CURLIX_AGENT_PATH_LABEL_TOKEN", sharedToken)),
		PathLabelPollSeconds: atoiDefault(env("CURLIX_AGENT_PATH_LABEL_POLL_SECONDS", ""), 60),
		PathLabelPushSeconds: atoiDefault(env("CURLIX_AGENT_PATH_LABEL_PUSH_SECONDS", ""), 15),
		PostgresCatalogDSN:   env("CURLIX_AGENT_POSTGRES_CATALOG_DSN", ""),

		TrafficSamplerLLMEndpoint:         env("CURLIX_AGENT_TRAFFIC_SAMPLER_LLM_ENDPOINT", ""),
		TrafficSamplerLLMAPIKey:           env("CURLIX_AGENT_TRAFFIC_SAMPLER_LLM_API_KEY", ""),
		TrafficSamplerLLMCategories:       splitCSV(env("CURLIX_AGENT_TRAFFIC_SAMPLER_LLM_CATEGORIES", "")),
		TrafficSamplerLLMMinConfidence:    atofDefault(env("CURLIX_AGENT_TRAFFIC_SAMPLER_LLM_MIN_CONFIDENCE", ""), 0.5),
		TrafficSamplerMaxFields:           atoiDefault(env("CURLIX_AGENT_TRAFFIC_SAMPLER_MAX_FIELDS", ""), 0),
		TrafficSamplerMaxSamplesPerField:  atoiDefault(env("CURLIX_AGENT_TRAFFIC_SAMPLER_MAX_SAMPLES_PER_FIELD", ""), 0),
		TrafficSamplerScanIntervalSeconds: atoiDefault(env("CURLIX_AGENT_TRAFFIC_SAMPLER_SCAN_INTERVAL_SECONDS", ""), 0),

		InjectCredentials:        truthy(env("CURLIX_AGENT_INJECT_CREDENTIALS", "")),
		CredentialExchangeURL:    env("CURLIX_AGENT_CREDENTIAL_EXCHANGE_URL", ""),
		CredentialExchangeToken:  bareBearerToken(env("CURLIX_AGENT_CREDENTIAL_EXCHANGE_TOKEN", sharedToken)),
		CredentialExchangePerMin: atoiDefault(env("CURLIX_AGENT_CREDENTIAL_EXCHANGE_PER_MIN", ""), 0),

		K8sCredentialExchangeURL: env("CURLIX_AGENT_K8S_CREDENTIAL_EXCHANGE_URL", ""),
		K8sClientTLSCertPEM:      pemFromEnv("CURLIX_AGENT_K8S_CLIENT_TLS_CERT_PEM", "CURLIX_AGENT_K8S_CLIENT_TLS_CERT_FILE"),
		K8sClientTLSKeyPEM:       pemFromEnv("CURLIX_AGENT_K8S_CLIENT_TLS_KEY_PEM", "CURLIX_AGENT_K8S_CLIENT_TLS_KEY_FILE"),
		K8sAPIListenAddr:         env("CURLIX_AGENT_K8S_API_LISTEN_ADDR", ""),
		K8sListenerName:          env("CURLIX_AGENT_K8S_LISTENER_NAME", ""),
		K8sAPIUpstreamAddr:       env("CURLIX_AGENT_K8S_API_UPSTREAM_ADDR", "kubernetes.default.svc:443"),
		K8sClientTLSSelfSigned:   truthy(env("CURLIX_AGENT_K8S_CLIENT_TLS_SELF_SIGNED", "")),
		K8sClientTLSSecretARN:    env("CURLIX_AGENT_K8S_CLIENT_TLS_SECRET_ARN", ""),

		ClientTLSCertPEM:    pemFromEnv("CURLIX_AGENT_CLIENT_TLS_CERT_PEM", "CURLIX_AGENT_CLIENT_TLS_CERT_FILE"),
		ClientTLSKeyPEM:     pemFromEnv("CURLIX_AGENT_CLIENT_TLS_KEY_PEM", "CURLIX_AGENT_CLIENT_TLS_KEY_FILE"),
		ClientTLSSelfSigned: truthy(env("CURLIX_AGENT_CLIENT_TLS_SELF_SIGNED", "")),
		ClientTLSSecretARN:  env("CURLIX_AGENT_CLIENT_TLS_SECRET_ARN", ""),

		ListenerCertReportURL:      env("CURLIX_AGENT_LISTENER_CERT_REPORT_URL", ""),
		SessionTranscriptReportURL: env("CURLIX_AGENT_SESSION_TRANSCRIPT_REPORT_URL", ""),

		UpstreamTLSMode:       strings.ToLower(env("CURLIX_AGENT_UPSTREAM_TLS", "")),
		UpstreamTLSCAPEM:      pemFromEnv("CURLIX_AGENT_UPSTREAM_TLS_CA_PEM", "CURLIX_AGENT_UPSTREAM_TLS_CA_FILE"),
		UpstreamTLSServerName: env("CURLIX_AGENT_UPSTREAM_TLS_SERVER_NAME", ""),

		WireMtlsEnrollURL:         env("CURLIX_AGENT_NATIVE_MTLS_ENROLL_URL", ""),
		WireMtlsEnrollToken:       env("CURLIX_AGENT_NATIVE_MTLS_ENROLLMENT_TOKEN", ""),
		WireMtlsTLSDir:            env("CURLIX_AGENT_NATIVE_MTLS_TLS_DIR", ""),
		WireMtlsCABundlePEM:       pemFromEnv("CURLIX_AGENT_NATIVE_MTLS_CA_BUNDLE_PEM", "CURLIX_AGENT_NATIVE_MTLS_CA_BUNDLE_FILE"),
		WireMtlsServerCABundlePEM: pemFromEnv("CURLIX_AGENT_NATIVE_MTLS_SERVER_CA_BUNDLE_PEM", "CURLIX_AGENT_NATIVE_MTLS_SERVER_CA_BUNDLE_FILE"),
		WireMtlsServerName:        env("CURLIX_AGENT_NATIVE_MTLS_SERVER_NAME", ""),
		WireMtlsTrustDomain:       env("CURLIX_AGENT_TRUST_DOMAIN", ""),
		WireMtlsIdentitySecretARN: env("CURLIX_AGENT_NATIVE_MTLS_IDENTITY_SECRET_ARN", ""),

		WireMtlsClientCertPEM: pemFromEnv("CURLIX_AGENT_NATIVE_MTLS_CLIENT_CERT_PEM", "CURLIX_AGENT_NATIVE_MTLS_CLIENT_CERT_FILE"),
		WireMtlsClientKeyPEM:  pemFromEnv("CURLIX_AGENT_NATIVE_MTLS_CLIENT_KEY_PEM", "CURLIX_AGENT_NATIVE_MTLS_CLIENT_KEY_FILE"),

		WireMtlsIamAuthEnabled: truthy(env("CURLIX_AGENT_NATIVE_MTLS_IAM_AUTH", "")),

		SpireSocketPath: env("CURLIX_AGENT_SPIRE_SOCKET_PATH", ""),

		StatementGateJSON:     env("CURLIX_AGENT_STATEMENT_GATE", ""),
		AnalyzerJSON:          env("CURLIX_AGENT_ANALYZER", ""),
		AnalyzerAPIKey:        env("CURLIX_AGENT_ANALYZER_API_KEY", ""),
		ApproversJSON:         env("CURLIX_AGENT_APPROVERS", ""),
		RecordingJSON:         env("CURLIX_AGENT_RECORDING", ""),
		SessionReplayEnabled:  truthy(env("CURLIX_AGENT_SESSION_REPLAY_ENABLED", "")),
		SessionReplayMaxBytes: atoiDefault(env("CURLIX_AGENT_SESSION_REPLAY_MAX_BYTES", ""), 5<<20),
	}
	if a.Mode == ModeTunnel && a.GatewayAddr == "" {
		a.GatewayAddr = muxAddr(key.GatewayHost, "enroll") // native tunnel shares the enroll host (ALPN curlix-native-tunnel)
	}
	a.ListenerOptions, a.ListenerOptionsErr = parseListenerOptions(env(ListenerOptionsEnvKey, ""))
	if recognizers, err := LoadRecognizers(
		env("CURLIX_AGENT_MASK_RECOGNIZERS_YAML", ""),
		env("CURLIX_AGENT_MASK_RECOGNIZERS_FILE", ""),
	); err != nil {
		log.Printf("curlix: CURLIX_AGENT_MASK_RECOGNIZERS_YAML/_FILE: %v (custom recognizers disabled)", err)
	} else {
		a.MaskAdHocRecognizers = recognizers
	}
	return a
}

// ReusableAgentKeyConfigured mirrors Agent.ReusableAgentKeyConfigured: reports whether
// CURLIX_AGENT_KEY was set, forcing the wire-proxy tunnel registration to skip mTLS
// entirely (regardless of any WireMtls* config also present) and present this as a bearer
// credential instead. See RunTunnel and internal/gateway/gateway.go's ServeAgent.
func (a NativeProxy) ReusableAgentKeyConfigured() bool {
	return strings.TrimSpace(a.AgentKey) != ""
}

// WireMtlsConfigured reports whether the agent should attempt mTLS for the gateway tunnel instead
// of (or on top of) the bearer token — via IAM auth, a pre-issued cert, or the enroll flow.
func (a NativeProxy) WireMtlsConfigured() bool {
	if a.WireMtlsIamAuthEnabled {
		return true
	}
	if len(a.WireMtlsClientCertPEM) > 0 && len(a.WireMtlsClientKeyPEM) > 0 {
		return true
	}
	return strings.TrimSpace(a.WireMtlsEnrollURL) != ""
}

func atoiDefault(raw string, def int) int {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return def
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return def
	}
	return n
}

// TargetByName returns the configured target with the given name.
func (a NativeProxy) TargetByName(name string) (tunnel.Target, bool) {
	for _, t := range a.Targets {
		if t.Name == name {
			return t, true
		}
	}
	return tunnel.Target{}, false
}

// Agent is the resolved configuration for the agent binary. The agent runs the egress-only
// call-home transport (dialing OUT to the SaaS Agent Gateway) and, when DB targets are also
// configured, the co-located wire proxy — one process, one identity, for everything that must run
// inside the customer environment.
type Agent struct {
	LogLevel string // CURLIX_AGENT_LOG_LEVEL: debug | info (default) | warn | error

	// Call-home transport (always on when GatewayAddr is set).
	GatewayAddr string // Agent Gateway endpoint host:port (dialed OUT)
	TenantID    string // organization id this agent serves
	AgentID     string // stable agent instance id
	Token       string // bearer token (when not using mTLS)
	Insecure    bool   // plaintext channel (dev only)

	// AgentKey (CURLIX_AGENT_KEY) is a long-lived, reusable bearer credential — unlike
	// EnrollToken below (one-time, consumed by the first successful mTLS enrollment), this value is
	// presented fresh on every boot and is never exchanged for anything or written to disk. Setting
	// it forces pure bearer-over-TLS mode (see ReusableAgentKeyConfigured) even when CABundle/
	// TLSDir are also set, so an operator doesn't have to carefully avoid mTLS config to get a
	// stateless identity — it's an explicit, named mode rather than an accidental side effect of
	// what's left unset. This is what lets the agent run as a plain Kubernetes Deployment (no PVC):
	// nothing is persisted, so a restarted pod just presents the same key again. Overrides Token
	// when set (both the agent-gateway and Query transports read the shared Token field).
	// See docs/design/kubernetes-access-broker.md §12.1 in the curlix monorepo for the design
	// rationale for the single-string key.
	AgentKey string

	// mTLS (hardened call-home). When CABundle is set the agent uses mTLS (enrolling if needed);
	// otherwise it falls back to bearer-token-over-TLS using Token. Ignored entirely when
	// AgentKey is set (see above).
	CABundle     []byte // CA bundle trusted for the gateway (enables mTLS)
	TLSDir       string // directory holding/persisting ca.pem, client.crt, client.key
	EnrollTarget string // Enroll endpoint host:port (defaults to GatewayAddr)
	EnrollToken  string // one-time enrollment token
	// TrustDomain is cosmetic (placed in the CSR SAN only; the gateway's CA sets the authoritative
	// identity on signing) — sourced from the single CURLIX_AGENT_TRUST_DOMAIN env var, shared with
	// QueryTrustDomain/NativeProxy.WireMtlsTrustDomain below. Empty falls back to this identity's own
	// default (transport.DefaultTrustDomain) rather than one shared literal.
	TrustDomain string
	// IdentitySecretARN, when set, mirrors the issued cert to this AWS Secrets Manager secret so a
	// replaced ECS task recovers its identity instead of re-enrolling with an already-used one-time
	// token. See CURLIX_AGENT_IDENTITY_SECRET_ARN. IamAuthEnabled below is a stronger alternative for
	// this same problem — no static secret at all — and takes priority when both are set.
	IdentitySecretARN string

	// AWS-IAM-authenticated enrollment (mirrors WireMtlsIamAuthEnabled): the agent presigns its own
	// sts:GetCallerIdentity with ambient AWS credentials (an ECS task role, in production) and
	// exchanges that for a fresh enroll token via IamEnrollURL, instead of relying on a static,
	// single-use EnrollToken/QueryEnrollmentToken. Safe to call on every restart — including a
	// redeployed task whose disk (and cached IdentitySecretARN cert, if that mint also fails) is
	// gone — so it closes the "single-use token already consumed by the task I'm replacing"
	// deploy failure documented in README.md's "Keeping mTLS identity alive across redeploys".
	// Shared by both the agent and Query enrollment surfaces (internal/agent/transport,
	// internal/agent/querytransport) — they hit the same control-plane endpoint, distinguished by
	// tenant_id/agent_id in the request body.
	IamAuthEnabled bool   // CURLIX_AGENT_IAM_AUTH (truthy)
	IamEnrollURL   string // CURLIX_AGENT_IAM_ENROLL_URL (control-plane origin, e.g. https://app.example.com)

	// Governed kubectl access (executed locally in the agent — see internal/agent/k8sexec).
	K8sKubeconfig string
	K8sContext    string
	K8sBinary     string

	// Query execution agent (Query dispatch, gateway.* SNI on :8010 mux).
	QueryGateway         string // CURLIX_AGENT_GATEWAY_ADDR host:port
	QueryEnrollGateway   string // CURLIX_AGENT_GATEWAY_ENROLL_ADDR (defaults to QueryGateway)
	QueryEnrollmentToken string
	QueryAgentID         string
	QueryMaxSessions     int
	QueryTargetsJSON     string
	QueryDBUser          string
	QueryDBPassword      string
	QueryTLSDir          string
	// QueryTrustDomain is cosmetic (see TrustDomain above) — also sourced from CURLIX_AGENT_TRUST_DOMAIN.
	// Empty falls back to querytransport's own default rather than one shared literal.
	QueryTrustDomain string
	// QueryIdentitySecretARN mirrors QueryTLSDir's cert to Secrets Manager. See
	// CURLIX_AGENT_GATEWAY_IDENTITY_SECRET_ARN.
	QueryIdentitySecretARN string

	// Optional co-located wire proxy. When non-empty the agent also runs the DB proxy (see Agent).
	NativeProxy NativeProxy
}

// LoadAgent reads the agent config from the environment. When CURLIX_AGENT_KEY is set (a
// single curlix://org:token@host DSN, see dsn.go), its decoded fields seed the defaults below —
// any discrete CURLIX_AGENT_* var still takes priority over the key; the
// CloudFormation/mTLS-enroll paths do not use a key at all.
func LoadAgent() Agent {
	key, err := parseAgentKey(env("CURLIX_AGENT_KEY", ""))
	if err != nil {
		log.Printf("curlix agent: %v — ignoring identity key", err)
		key = AgentKeyDSN{}
	}
	caBundle := pemFromEnv("CURLIX_AGENT_CA_BUNDLE_PEM", "CURLIX_AGENT_CA_BUNDLE_FILE")
	if len(caBundle) == 0 {
		caBundle = key.CABundlePEM
	}
	// Explicit CURLIX_AGENT_GATEWAY (agent call-home) wins; otherwise the
	// host embedded in the CURLIX_AGENT_KEY DSN. The wire proxy's target is the
	// separate CURLIX_AGENT_NATIVE_GATEWAY var (LoadNativeProxy), never consulted here.
	gatewayAddr := env("CURLIX_AGENT_GATEWAY", muxAddr(key.GatewayHost, "enroll"))
	if strings.EqualFold(strings.TrimSpace(gatewayAddr), "off") {
		gatewayAddr = ""
	}
	queryGateway := env("CURLIX_AGENT_GATEWAY_ADDR", muxAddr(key.GatewayHost, "gateway"))
	if strings.EqualFold(strings.TrimSpace(queryGateway), "off") {
		queryGateway = ""
	}
	// bareBearerToken: agentKey may be the same curlix://org:token@host?... DSN documented
	// for CURLIX_AGENT_KEY (org/agent-id/CA derivation convenience — see curlix_agents.py's
	// _curlix_agent_key), but every consumer of AgentKey/token presents it verbatim as an
	// opaque bearer credential to a backend that hashes and compares just the token — extract it
	// once here rather than presenting the whole DSN as the bearer.
	agentKey := bareBearerToken(env("CURLIX_AGENT_KEY", ""))
	token := bareBearerToken(env("CURLIX_AGENT_TOKEN", key.EnrollmentToken))
	if agentKey != "" {
		// Reusable bearer credential wins over whatever CURLIX_AGENT_TOKEN/CURLIX_AGENT_KEY resolved to —
		// it's the one value both the agent-gateway and Query transports present, and the
		// only one that's safe to treat as non-single-use.
		token = agentKey
	}
	return Agent{
		LogLevel:               env("CURLIX_AGENT_LOG_LEVEL", ""),
		GatewayAddr:            gatewayAddr,
		TenantID:               env("CURLIX_AGENT_ORG_ID", key.OrgID),
		AgentID:                env("CURLIX_AGENT_ID", env("CURLIX_AGENT_AGENT_ID", key.AgentID)),
		AgentKey:               agentKey,
		Token:                  token,
		Insecure:               truthy(env("CURLIX_AGENT_INSECURE", "")),
		CABundle:               caBundle,
		TLSDir:                 env("CURLIX_AGENT_TLS_DIR", ""),
		EnrollTarget:           env("CURLIX_AGENT_ENROLL_GATEWAY", muxAddr(key.GatewayHost, "enroll")),
		EnrollToken:            env("CURLIX_AGENT_ENROLLMENT_TOKEN", key.EnrollmentToken),
		TrustDomain:            env("CURLIX_AGENT_TRUST_DOMAIN", ""),
		IdentitySecretARN:      env("CURLIX_AGENT_IDENTITY_SECRET_ARN", ""),
		IamAuthEnabled:         truthy(env("CURLIX_AGENT_IAM_AUTH", "")),
		IamEnrollURL:           env("CURLIX_AGENT_IAM_ENROLL_URL", ""),
		K8sKubeconfig:          env("CURLIX_AGENT_K8S_KUBECONFIG", ""),
		K8sContext:             env("CURLIX_AGENT_K8S_CONTEXT", ""),
		K8sBinary:              env("CURLIX_AGENT_K8S_BINARY", ""),
		QueryGateway:           queryGateway,
		QueryEnrollGateway:     env("CURLIX_AGENT_GATEWAY_ENROLL_ADDR", muxAddr(key.GatewayHost, "gateway")),
		QueryEnrollmentToken:   env("CURLIX_AGENT_GATEWAY_ENROLLMENT_TOKEN", ""),
		QueryAgentID:           env("CURLIX_AGENT_GATEWAY_AGENT_ID", env("CURLIX_AGENT_ID", "")),
		QueryMaxSessions:       atoiDefault(env("CURLIX_AGENT_GATEWAY_MAX_SESSIONS", "8"), 8),
		QueryTargetsJSON:       env("CURLIX_AGENT_GATEWAY_TARGETS", ""),
		QueryDBUser:            env("CURLIX_AGENT_GATEWAY_DB_USER", ""),
		QueryDBPassword:        env("CURLIX_AGENT_GATEWAY_DB_PASSWORD", ""),
		QueryTLSDir:            env("CURLIX_AGENT_GATEWAY_TLS_DIR", ""),
		QueryTrustDomain:       env("CURLIX_AGENT_TRUST_DOMAIN", ""),
		QueryIdentitySecretARN: env("CURLIX_AGENT_GATEWAY_IDENTITY_SECRET_ARN", ""),
		NativeProxy:            LoadNativeProxy(),
	}
}

// QueryEnabled reports whether the agent should dial the Query Gateway (gateway.* :8010).
func (e Agent) QueryEnabled() bool {
	return strings.TrimSpace(e.QueryGateway) != ""
}

// ReusableAgentKeyConfigured reports whether CURLIX_AGENT_KEY was set, forcing pure
// bearer-over-TLS mode on both the agent-gateway and Query transports regardless of any
// mTLS config (CABundle/TLSDir) also present — see AgentKey's doc comment.
func (e Agent) ReusableAgentKeyConfigured() bool {
	return strings.TrimSpace(e.AgentKey) != ""
}

// NativeProxyEnabled reports whether the agent should also run the co-located DB wire proxy. Tunnel
// mode does not require a static target list — the gateway resolves targets live per connection.
func (e Agent) NativeProxyEnabled() bool {
	switch e.NativeProxy.Mode {
	case ModeTunnel:
		return e.NativeProxy.GatewayAddr != ""
	default:
		if e.NativeProxy.UpstreamAddr != "" {
			return true
		}
		// Multi-listener Sidecar: targets carry their own listen
		// addresses, so no single upstream needs to be seeded.
		for _, t := range e.NativeProxy.Targets {
			if t.Listen != "" && t.Addr != "" {
				return true
			}
		}
		return false
	}
}

// Gateway is the resolved configuration for the relay-side gateway.
type Gateway struct {
	LogLevel string // CURLIX_AGENT_LOG_LEVEL: debug | info (default) | warn | error

	AgentListen string           // address agents dial into (egress endpoint), e.g. ":8010"
	Clients     []ClientListener // native-client listeners, each bound to a target

	// Session recording -> control plane (optional). When ControlPlaneURL is set the gateway reports
	// native-session lifecycle to the configured path; otherwise sessions are not recorded.
	ControlPlaneURL     string
	ControlPlaneToken   string
	SessionPath         string // base path for session lifecycle reports (default gateway.DefaultSessionPath)
	NativeAdmitPath     string // base path for wire client IP admission (default gateway.DefaultNativeAdmitPath)
	NativeTargetPath    string // base path for live target resolution (default gateway.DefaultNativeTargetPath)
	AgentAuthVerifyPath string // base path for agent bearer-token verification (default gateway.DefaultAgentAuthVerifyPath)
	RequireOrgID        bool   // reject agent registration / client relay without organization_id
	ClientConnPerMin    int    // max new native client connections per client IP per minute (0 = unlimited)
	OrgConnPerMin       int    // max new native client connections per organization_id per minute (0 = unlimited)
	// OrgMaxConcurrentClients caps how many client connections one organization_id can have
	// relayed *simultaneously* through this gateway (0 = unlimited). ClientConnPerMin/OrgConnPerMin
	// above only throttle the *rate* of new connections — nothing stops one org from opening that
	// many connections and simply never closing them, holding goroutines/fds/tunnel-stream slots
	// indefinitely at every other org's expense. This bounds the standing total instead.
	OrgMaxConcurrentClients int
	// AgentConnPerMin caps agent *registration* attempts per client IP per minute (0 = unlimited).
	// Distinct from ClientConnPerMin/OrgConnPerMin above (which gate native-client connections):
	// without this, the agent listener's mTLS handshake can be probed at whatever rate TCP
	// connections allow.
	AgentConnPerMin int

	// ClientProxyProtocol: when true, every native-client listener expects a PROXY protocol v1/v2
	// header on each accepted connection (as sent by an AWS NLB target group with proxy_protocol_v2
	// enabled) and recovers the real client IP from it instead of trusting RemoteAddr() directly —
	// otherwise, behind an NLB, RemoteAddr() is always the NLB's own VPC-internal address, and the
	// per-org native-admit IP allowlist check can never match a real client. Only enable this when the
	// NLB target group in front of these listeners actually sends PROXY protocol; a bare TCP client
	// connecting directly (no NLB) will fail the handshake and be dropped.
	ClientProxyProtocol bool

	// Wire-agent mTLS server side (docs/design/identity-aware-network-access.md). The agent listener
	// verifies any agent client cert presented against this CA bundle (wiremtls.ServerConfig's
	// ClientAuth is VerifyClientCertIfGiven, not required) — an agent presenting no cert at all
	// instead falls back to bearer-token verification via AgentAuthVerifier
	// (CURLIX_AGENT_KEY, see gateway.ServeAgent).
	WireMtlsCABundlePEM []byte // CURLIX_GATEWAY_MTLS_CA_BUNDLE_PEM / _FILE (required)
	WireMtlsServerCert  []byte // CURLIX_GATEWAY_MTLS_SERVER_CERT_PEM / _FILE (self-signed generated if empty)
	WireMtlsServerKey   []byte // CURLIX_GATEWAY_MTLS_SERVER_KEY_PEM / _FILE

	// SNIOrgResolution enables per-connection org resolution from the client's TLS ClientHello SNI
	// hostname's leading DNS label (docs/design/kubernetes-access-broker.md §11.5) — lets one shared
	// listener serve every org that connects with its own `<org-id>.<host>` SNI, instead of exactly
	// one org statically pinned via each ClientListener's OrgID. Off by default: existing
	// deployments relying on the static org_id are unaffected unless this is explicitly turned on.
	SNIOrgResolution bool   // CURLIX_GATEWAY_SNI_ORG_RESOLUTION (truthy)
	SNIOrgSuffix     string // CURLIX_GATEWAY_SNI_ORG_SUFFIX (default gateway.curlix.io)
}

// WireMtlsConfigured reports whether the gateway's mTLS CA bundle is set — the agent listener
// refuses to start without it (see cmd/gateway/gateway.go).
func (g Gateway) WireMtlsConfigured() bool {
	return len(g.WireMtlsCABundlePEM) > 0
}

// ClientListener binds a local listen address to an org's wire database protocol. OrgID selects
// which org's agent tunnel serves this listener (one agent process per org); Target is the
// listener's fixed db_type (postgres | mysql | mongodb | snowflake — matches the listener's own
// port) and is resolved live per connection via the gateway's TargetResolver.
type ClientListener struct {
	Addr   string `json:"addr"`
	OrgID  string `json:"org_id"`
	Target string `json:"target"`
}

// LoadGateway reads the gateway config from the environment.
func LoadGateway() Gateway {
	cpURL := strings.TrimSpace(env("CURLIX_GATEWAY_CONTROL_PLANE_URL", ""))
	requireOrgID := truthy(env("CURLIX_GATEWAY_REQUIRE_ORG_ID", ""))
	if strings.TrimSpace(env("CURLIX_GATEWAY_REQUIRE_ORG_ID", "")) == "" && cpURL != "" {
		requireOrgID = true
	}
	clientConnPerMin := atoiDefault(env("CURLIX_GATEWAY_CLIENT_CONN_PER_MIN", ""), 0)
	orgConnPerMin := atoiDefault(env("CURLIX_GATEWAY_ORG_CONN_PER_MIN", ""), 0)
	orgMaxConcurrentClients := atoiDefault(env("CURLIX_GATEWAY_ORG_MAX_CONCURRENT_CLIENTS", ""), 0)
	if env("CURLIX_GATEWAY_CLIENT_CONN_PER_MIN", "") == "" && cpURL != "" {
		clientConnPerMin = 60
	}
	// Same auto-default posture as ClientConnPerMin above: a stock deployment with a control plane
	// configured gets a sane, generous ceiling (well above any legitimate single org's real
	// concurrent-connection count) rather than staying fully unlimited; a bare/self-hosted gateway
	// with no control plane stays unlimited unless the operator opts in explicitly.
	if env("CURLIX_GATEWAY_ORG_MAX_CONCURRENT_CLIENTS", "") == "" && cpURL != "" {
		orgMaxConcurrentClients = 1000
	}
	return Gateway{
		LogLevel:                env("CURLIX_AGENT_LOG_LEVEL", ""),
		AgentListen:             env("CURLIX_GATEWAY_AGENT_LISTEN", ":8010"),
		Clients:                 parseClients(env("CURLIX_GATEWAY_CLIENTS", "")),
		ControlPlaneURL:         cpURL,
		ControlPlaneToken:       env("CURLIX_GATEWAY_CONTROL_PLANE_TOKEN", ""),
		SessionPath:             env("CURLIX_GATEWAY_SESSION_PATH", gateway.DefaultSessionPath),
		NativeAdmitPath:         env("CURLIX_GATEWAY_NATIVE_ADMIT_PATH", gateway.DefaultNativeAdmitPath),
		NativeTargetPath:        env("CURLIX_GATEWAY_NATIVE_TARGET_PATH", gateway.DefaultNativeTargetPath),
		AgentAuthVerifyPath:     env("CURLIX_GATEWAY_AGENT_AUTH_VERIFY_PATH", gateway.DefaultAgentAuthVerifyPath),
		RequireOrgID:            requireOrgID,
		ClientConnPerMin:        clientConnPerMin,
		OrgConnPerMin:           orgConnPerMin,
		OrgMaxConcurrentClients: orgMaxConcurrentClients,
		AgentConnPerMin:         atoiDefault(env("CURLIX_GATEWAY_AGENT_CONN_PER_MIN", ""), 0),
		ClientProxyProtocol:     truthy(env("CURLIX_GATEWAY_CLIENT_PROXY_PROTOCOL", "")),
		WireMtlsCABundlePEM:     pemFromEnv("CURLIX_GATEWAY_MTLS_CA_BUNDLE_PEM", "CURLIX_GATEWAY_MTLS_CA_BUNDLE_FILE"),
		WireMtlsServerCert:      pemFromEnv("CURLIX_GATEWAY_MTLS_SERVER_CERT_PEM", "CURLIX_GATEWAY_MTLS_SERVER_CERT_FILE"),
		WireMtlsServerKey:       pemFromEnv("CURLIX_GATEWAY_MTLS_SERVER_KEY_PEM", "CURLIX_GATEWAY_MTLS_SERVER_KEY_FILE"),
		SNIOrgResolution:        truthy(env("CURLIX_GATEWAY_SNI_ORG_RESOLUTION", "")),
		SNIOrgSuffix:            env("CURLIX_GATEWAY_SNI_ORG_SUFFIX", "gateway.curlix.io"),
	}
}

// Labeller is the resolved configuration for curlix-agent-labeller, the periodic AI-based path-label
// scan job (internal/pathlabel/aiclassifier) — see docs/AI_PATH_LABELLING_DESIGN.md. Distinct from
// Agent/Gateway because it's a separate process with no wire-proxy or client-listener concerns of
// its own; it only samples a database on a schedule and proposes labels to the control plane.
type Labeller struct {
	LogLevel string // CURLIX_AGENT_LOG_LEVEL: debug | info (default) | warn | error

	OrgID string // tenant this scan job proposes labels for; required
	Token string // bearer token (defaults to CURLIX_AGENT_TOKEN)

	// DBType/DSN identify the one database this run samples — CURLIX_AGENT_LABELLER_DB_TYPE (postgres |
	// mysql | snowflake | mongo) and CURLIX_AGENT_LABELLER_DSN (a read-only credential's connection
	// string — a database/sql DSN for postgres/mysql/snowflake, a mongodb:// URI for mongo —
	// analogous to CURLIX_AGENT_POSTGRES_CATALOG_DSN's "dedicated, read-only, independent of any client
	// session" posture; this DSN is never the same credential a native client's session uses).
	DBType string
	DSN    string
	// Database is the logical database name embedded in the resulting ObjectID
	// ("{org}:{driver}:{database}:{table}", matching internal/agent/dbquery's objectID convention),
	// since a DSN's own embedded database name isn't reliably recoverable from every driver's DSN
	// syntax.
	Database string
	// Tables is the set of tables (or, for DBType=mongo, collections) to scan every run
	// (CURLIX_AGENT_LABELLER_TABLES, comma-separated). Optional — when empty, Run discovers every
	// table/collection in Database itself (sqlsampler.ListTables' information_schema.tables query,
	// or mongosampler.ListTables' ListCollectionNames), so this job doesn't need an
	// operator-maintained list to notice a newly-created table. An explicit list still takes
	// priority when set, e.g. to scope this job to a known-sensitive subset. For Mongo, which has no
	// fixed schema at all for field discovery (only for the collection list itself),
	// internal/pathlabel/mongosampler.ListColumns discovers each named collection's observed fields
	// per scan rather than reading a catalog.
	Tables []string
	// MaxSamplesPerField bounds how many non-null values are read per table column per scan —
	// CURLIX_AGENT_LABELLER_MAX_SAMPLES (default aiclassifier.defaultMaxSamples via 0).
	MaxSamplesPerField int
	// MaxObjectsPerScan bounds how many tables/collections one scan cycle actually samples —
	// CURLIX_AGENT_LABELLER_MAX_OBJECTS_PER_SCAN (default 50; <= 0 means unlimited). Without this, a
	// schema with tens of thousands of tables would fan out into a proportional number of LLM
	// Classify calls every single cycle — see docs/AI_PATH_LABELLING_DESIGN.md §5.5's "bound sample
	// count and scan frequency" note, extended here to bound scan *breadth* the same way. Combined
	// with RescanIntervalSeconds, internal/labeller's scheduler round-robins: each cycle picks the
	// least-recently-scanned eligible tables first, so a large schema is covered incrementally
	// across many cycles rather than needing one cycle to cover it all.
	MaxObjectsPerScan int
	// RescanIntervalSeconds skips a table/collection this cycle if it was already scanned within
	// this many seconds — CURLIX_AGENT_LABELLER_RESCAN_INTERVAL_SECONDS (default 86400; <= 0 disables
	// skipping, rescanning every eligible object every cycle). A
	// table's column shape and PII classification rarely change hour to hour, so there's little
	// value in re-running a full LLM classification pass on it every ScanIntervalSeconds once it's
	// been covered recently — this frees MaxObjectsPerScan's budget for tables not yet seen.
	RescanIntervalSeconds int
	// ScanIntervalSeconds is how often the full table list is rescanned — CURLIX_AGENT_LABELLER_SCAN_INTERVAL_SECONDS
	// (floored, see labellerMinScanIntervalSeconds — this is a periodic background job, not a
	// once-per-second poll).
	ScanIntervalSeconds int

	// LLM classifier backend (internal/pathlabel/aiclassifier.LLM) — see
	// docs/AI_PATH_LABELLING_DESIGN.md §5.1a/§8 item 1. Endpoint is required for this binary to do
	// anything; unset, LoadLabeller still returns a value (so -help works) but main.go refuses to
	// start the scan loop.
	LLMEndpoint      string   // CURLIX_AGENT_LABELLER_LLM_ENDPOINT (or masking.llm.endpoint in curlix.yaml)
	LLMModel         string   // CURLIX_AGENT_LABELLER_LLM_MODEL (or masking.llm.model; optional, sent as "model" when set)
	LLMAPIKey        string   // CURLIX_AGENT_LABELLER_LLM_API_KEY (or masking.llm.apiKey secret ref)
	LLMCategories    []string // CURLIX_AGENT_LABELLER_LLM_CATEGORIES, comma-separated taxonomy — required alongside Endpoint
	LLMMinConfidence float64  // CURLIX_AGENT_LABELLER_LLM_MIN_CONFIDENCE (default 0.5; 0 accepts any response)
	LLMTimeout       string   // CURLIX_AGENT_LABELLER_LLM_TIMEOUT (or masking.llm.timeout; duration, empty = classifier default)

	// Path-label propose endpoint (internal/pathlabel/remotestore) — same control-plane contract
	// mask.PathOverlay's confirmed-label pull already uses; this job only ever pushes proposals
	// through it, per SourceProposed's "never redacts on its own" contract.
	PathLabelURL         string
	PathLabelToken       string
	PathLabelPollSeconds int
	PathLabelPushSeconds int
}

// labellerMinScanIntervalSeconds floors CURLIX_AGENT_LABELLER_SCAN_INTERVAL_SECONDS — this job samples
// live rows from the target database on every run; a floor keeps a misconfigured low value from
// turning the "periodic, off the query hot path" job (docs/AI_PATH_LABELLING_DESIGN.md §5.2) into
// something that competes with real traffic for the read-only credential.
const labellerMinScanIntervalSeconds = 300

// LoadLabeller reads curlix-agent-labeller's config from the environment.
func LoadLabeller() Labeller {
	return Labeller{
		LogLevel:              env("CURLIX_AGENT_LOG_LEVEL", ""),
		OrgID:                 env("CURLIX_AGENT_ORG_ID", ""),
		Token:                 bareBearerToken(env("CURLIX_AGENT_TOKEN", "")),
		DBType:                strings.ToLower(env("CURLIX_AGENT_LABELLER_DB_TYPE", "postgres")),
		DSN:                   env("CURLIX_AGENT_LABELLER_DSN", ""),
		Database:              env("CURLIX_AGENT_LABELLER_DATABASE", ""),
		Tables:                splitCSV(env("CURLIX_AGENT_LABELLER_TABLES", "")),
		MaxSamplesPerField:    atoiDefault(env("CURLIX_AGENT_LABELLER_MAX_SAMPLES", ""), 0),
		MaxObjectsPerScan:     atoiDefault(env("CURLIX_AGENT_LABELLER_MAX_OBJECTS_PER_SCAN", ""), 50),
		RescanIntervalSeconds: atoiDefault(env("CURLIX_AGENT_LABELLER_RESCAN_INTERVAL_SECONDS", ""), 86400),
		ScanIntervalSeconds:   max(atoiDefault(env("CURLIX_AGENT_LABELLER_SCAN_INTERVAL_SECONDS", ""), 3600), labellerMinScanIntervalSeconds),

		LLMEndpoint:      env("CURLIX_AGENT_LABELLER_LLM_ENDPOINT", ""),
		LLMModel:         env("CURLIX_AGENT_LABELLER_LLM_MODEL", ""),
		LLMAPIKey:        env("CURLIX_AGENT_LABELLER_LLM_API_KEY", ""),
		LLMCategories:    splitCSV(env("CURLIX_AGENT_LABELLER_LLM_CATEGORIES", "")),
		LLMMinConfidence: atofDefault(env("CURLIX_AGENT_LABELLER_LLM_MIN_CONFIDENCE", ""), 0.5),
		LLMTimeout:       env("CURLIX_AGENT_LABELLER_LLM_TIMEOUT", ""),

		PathLabelURL:         env("CURLIX_AGENT_PATH_LABEL_URL", ""),
		PathLabelToken:       bareBearerToken(env("CURLIX_AGENT_PATH_LABEL_TOKEN", env("CURLIX_AGENT_TOKEN", ""))),
		PathLabelPollSeconds: atoiDefault(env("CURLIX_AGENT_PATH_LABEL_POLL_SECONDS", ""), 60),
		PathLabelPushSeconds: atoiDefault(env("CURLIX_AGENT_PATH_LABEL_PUSH_SECONDS", ""), 15),
	}
}

func splitCSV(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func atofDefault(raw string, def float64) float64 {
	if raw == "" {
		return def
	}
	f, err := strconv.ParseFloat(raw, 64)
	if err != nil {
		return def
	}
	return f
}

func parseClients(raw string) []ClientListener {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	var cs []ClientListener
	if err := json.Unmarshal([]byte(raw), &cs); err != nil {
		return nil
	}
	return cs
}

func parseTargets(raw string) []tunnel.Target {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	var ts []tunnel.Target
	if err := json.Unmarshal([]byte(raw), &ts); err != nil {
		return nil
	}
	for i := range ts {
		ts[i].DBType = strings.ToLower(ts[i].DBType)
	}
	return ts
}

func defaultListen(dbType string) string {
	switch dbType {
	case "mysql":
		return ":13306"
	case "mongodb", "mongo":
		return ":27018"
	case "mssql":
		return ":11433"
	default:
		return ":15432"
	}
}

func parseOptionalBool(raw string) *bool {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	v, err := strconv.ParseBool(raw)
	if err != nil {
		log.Printf("curlix: invalid CURLIX_AGENT_MASK_NER_ENABLED (treating as unset): %q", raw)
		return nil
	}
	return &v
}

// parseNERThreads returns 0 for unset. An explicit invalid or <1
// value returns -1 so wiring fails closed instead of silently
// running with a thread count the operator did not ask for.
func parseNERThreads(raw string) int {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 {
		log.Printf("curlix: invalid CURLIX_AGENT_MASK_NER_THREADS (must be >= 1): %q", raw)
		return -1
	}
	return n
}

func parseEntities(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	var out []string
	for _, part := range strings.Split(raw, ",") {
		part = strings.ToUpper(strings.TrimSpace(part))
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

// parseOptionalNonNegativeInt returns nil for an unset or invalid value. A pointer preserves
// the distinction between an unset field and an explicit zero, which is meaningful for regex flags.
func parseOptionalNonNegativeInt(raw string) *int {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		log.Printf("curlix: invalid CURLIX_AGENT_MASK_REGEX_FLAGS (ignoring): %q", raw)
		return nil
	}
	return &n
}

// parseAllowList splits CURLIX_AGENT_MASK_ALLOW_LIST on commas, trimming whitespace around each entry
// but preserving case — unlike parseEntities, entries here are literal values or regex patterns
// (an email address, a phone number), not entity type names, so case is meaningful.
func parseAllowList(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	var out []string
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func parseAnonymizers(raw string) map[string]any {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		log.Printf("curlix: invalid CURLIX_AGENT_MASK_ANONYMIZERS (ignoring): %v", err)
		return nil
	}
	return m
}

// parseMaskColumns parses CURLIX_AGENT_MASK_COLUMNS (JSON array of
// mask.ColumnRule). Invalid config fails closed: every column is
// classified sensitive rather than silently unmasking.
func parseMaskColumns(raw string) []mask.ColumnRule {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var cols []mask.ColumnRule
	if err := json.Unmarshal([]byte(raw), &cols); err != nil || mask.ValidateColumnRules(cols) != nil {
		log.Printf("curlix: CURLIX_AGENT_MASK_COLUMNS invalid (failing closed: all columns classified sensitive)")
		return []mask.ColumnRule{{Match: "*", Entity: "CUSTOM"}}
	}
	return cols
}

// parseOverlay parses the inline CURLIX_AGENT_PII_OVERLAY env var — string values (full-value
// replacement tokens) only, matching its shape from before OverlayRule existed. Only
// CURLIX_AGENT_PII_OVERLAY_FILE (see loadPIIOverlay) accepts the richer partial-mask rule shape; a
// value in the inline JSON that isn't a plain string is skipped with a warning rather than
// silently coerced or failing the whole overlay.
func parseOverlay(raw string) map[string]mask.OverlayRule {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	var m map[string]string
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		log.Printf("curlix: invalid CURLIX_AGENT_PII_OVERLAY (ignoring): %v", err)
		return nil
	}
	out := make(map[string]mask.OverlayRule, len(m))
	for k, v := range m {
		out[k] = mask.OverlayRule{Token: v}
	}
	return out
}

// overlayRuleFromAny accepts a full-value string or a partial-mask mapping. The
// partial_mask: true form uses the default parameters; the mapping form can set keep_chars,
// mask_char, and keep_from ("start" or "end"). Invalid parameter shapes reject only this rule.
func overlayRuleFromAny(v any) (mask.OverlayRule, bool) {
	switch val := v.(type) {
	case string:
		return mask.OverlayRule{Token: val}, true
	case map[string]any:
		partial, exists := val["partial_mask"]
		if !exists {
			return mask.OverlayRule{}, false
		}
		if enabled, ok := partial.(bool); ok {
			return mask.OverlayRule{Partial: enabled}, enabled
		}
		params, ok := partial.(map[string]any)
		if !ok {
			return mask.OverlayRule{}, false
		}
		rule := mask.OverlayRule{Partial: true, PartialKeepFrom: "end"}
		for key, raw := range params {
			switch key {
			case "keep_chars":
				n, ok := raw.(int)
				if !ok || n < 1 || n > 128 {
					return mask.OverlayRule{}, false
				}
				rule.PartialKeepChars = n
			case "mask_char":
				v, ok := raw.(string)
				if !ok || len(v) != 1 || v[0] < 0x21 || v[0] > 0x7e {
					return mask.OverlayRule{}, false
				}
				rule.PartialMaskChar = v
			case "keep_from":
				v, ok := raw.(string)
				if !ok || (v != "start" && v != "end") {
					return mask.OverlayRule{}, false
				}
				rule.PartialKeepFrom = v
			default:
				return mask.OverlayRule{}, false
			}
		}
		return rule, true
	}
	return mask.OverlayRule{}, false
}

// loadPIIOverlay resolves the column->rule overlay from CURLIX_AGENT_PII_OVERLAY_FILE (a YAML or JSON
// file — friendlier to author/review/commit than one-line JSON in an env var, and the only form
// that accepts a partial-mask rule — see overlayRuleFromAny) when set, otherwise from the inline
// CURLIX_AGENT_PII_OVERLAY env var (see parseOverlay). The file path wins if both are set.
func loadPIIOverlay() map[string]mask.OverlayRule {
	path := env("CURLIX_AGENT_PII_OVERLAY_FILE", "")
	if path == "" {
		return parseOverlay(env("CURLIX_AGENT_PII_OVERLAY", ""))
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		log.Printf("curlix: CURLIX_AGENT_PII_OVERLAY_FILE %q: %v (ignoring)", path, err)
		return parseOverlay(env("CURLIX_AGENT_PII_OVERLAY", ""))
	}
	var m map[string]any
	if err := yaml.Unmarshal(raw, &m); err != nil {
		log.Printf("curlix: CURLIX_AGENT_PII_OVERLAY_FILE %q: invalid YAML/JSON: %v (ignoring)", path, err)
		return parseOverlay(env("CURLIX_AGENT_PII_OVERLAY", ""))
	}
	out := make(map[string]mask.OverlayRule, len(m))
	for k, v := range m {
		rule, ok := overlayRuleFromAny(v)
		if !ok {
			log.Printf("curlix: CURLIX_AGENT_PII_OVERLAY_FILE %q: column %q has an unrecognized rule shape (skipping)", path, k)
			continue
		}
		out[k] = rule
	}
	return out
}

// env resolves a env key through CLI > env
// env > YAML config file, falling back to def. See agent.go.
func env(key, def string) string {
	if v, _, ok := resolveEnv(key); ok {
		return v
	}
	return def
}

// pemFromEnv returns PEM bytes from an inline env var, or from a file path env var, or nil.
func pemFromEnv(inlineKey, fileKey string) []byte {
	if inline, _, ok := resolveEnv(inlineKey); ok {
		return []byte(inline)
	}
	if path, _, ok := resolveEnv(fileKey); ok {
		if b, err := os.ReadFile(path); err == nil {
			return b
		}
	}
	return nil
}

func truthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}
