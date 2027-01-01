// Package agent runs the egress-side Curlix Gateway data plane in either deployment mode:
//
//   - listener: the agent listens locally for native clients (psql/mysql/mongosh) and proxies to the
//     upstream DB, applying configured masking to supported, successfully parsed result values.
//   - tunnel:   the agent dials OUT to the relay gateway (egress-only), registers the targets it can
//     reach, and serves logical streams by running the same wire engines and configured maskers
//     against the upstream DB. Client request bytes and unsupported or unparseable best-effort
//     paths may be relayed unchanged; the tunnel is not a blanket raw-data containment boundary.
//
// Both modes share engine selection and masking behavior for the same supported protocol paths.
package nativeproxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"runtime/debug"
	"time"

	"strings"
	"sync"
	"sync/atomic"

	"github.com/curlix-io/curlix/internal/analyzer"
	"github.com/curlix-io/curlix/internal/approver"
	"github.com/curlix-io/curlix/internal/config"
	"github.com/curlix-io/curlix/internal/listeneropts"
	"github.com/curlix-io/curlix/internal/mask"
	"github.com/curlix-io/curlix/internal/mask/metrics"
	"github.com/curlix-io/curlix/internal/ner"
	"github.com/curlix-io/curlix/internal/pathlabel/aiclassifier"
	"github.com/curlix-io/curlix/internal/pathlabel/remotestore"
	"github.com/curlix-io/curlix/internal/pathlabel/trafficsampler"
	"github.com/curlix-io/curlix/internal/recording"
	"github.com/curlix-io/curlix/internal/statementgate"
	"github.com/curlix-io/curlix/internal/tunnel"
	"github.com/curlix-io/curlix/internal/wasmplugin"
	"github.com/curlix-io/curlix/internal/wire"
	"github.com/curlix-io/curlix/internal/wiremtls"
)

const dialTimeout = 10 * time.Second

var heartbeatInterval = 15 * time.Second

const (

	// RunTunnel's reconnect/retry backoff: starts at reconnectBaseBackoff, doubles on every
	// consecutive failure (wire-mTLS enroll, gateway dial), resets once a gateway connection is
	// actually established. Capped at reconnectMaxBackoff so a sustained outage settles into a
	// steady retry cadence instead of escalating forever.
	reconnectMaxBackoff = 30 * time.Second
)

var reconnectBaseBackoff = 1 * time.Second

// Seams for listener/enrollment paths tests cannot drive through config alone.
var (
	listenTCP            = net.Listen
	ensureMaterial       = wiremtls.EnsureMaterial
	ensureMaterialViaIAM = wiremtls.EnsureMaterialViaIAM
)

// tunnelRegisterTimeout bounds the tunnel registration handshake (register frame + gateway ack).
// The session read loop's idle deadline alone allows a peer that accepts TCP/TLS but never acks
// (stale NLB endpoint, wrong service behind the hostname) to hold this goroutine -- and with it
// the whole native-agent registration -- for the full idle window on every attempt, and a
// blocked handshake write had no bound at all. Observed live 2026-12-25: agent task green,
// gateway reporting "no agent registered for target", no reconnect log lines.
var tunnelRegisterTimeout = 15 * time.Second

// jitteredBackoff returns a random duration in [d/2, d) — full-ish jitter so many agents hitting the
// same dead gateway/enroll endpoint at once don't all retry in lockstep (thundering herd).
// caCertPool builds an x509.CertPool from a PEM-encoded CA bundle. Returns (nil, false) for an
// empty or unparseable bundle so callers can fall back to system roots explicitly.
func caCertPool(caBundlePEM []byte) (*x509.CertPool, bool) {
	if len(caBundlePEM) == 0 {
		return nil, false
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caBundlePEM) {
		return nil, false
	}
	return pool, true
}

// wireBearerCABundle picks the CA bundle used to verify the wire gateway's TLS cert in bearer
// mode (ReusableAgentKeyConfigured). The wire gateway's cert is typically issued by a CA
// distinct from the agent-gateway/enroll CA (cfg.CABundle, CURLIX_AGENT_CA_BUNDLE_PEM/_FILE) —
// prefer the dedicated wire-mTLS CA (cfg.WireMtlsCABundlePEM, CURLIX_AGENT_NATIVE_MTLS_CA_BUNDLE_PEM/
// _FILE; the same var the mTLS enrollment path already uses to pin the gateway's server TLS),
// falling back to cfg.CABundle for deployments that reuse one CA for both gateways and only set
// the generic var. Returns the chosen bundle and the env var name, for logging.
func wireBearerCABundle(cfg config.NativeProxy) ([]byte, string) {
	if len(cfg.WireMtlsCABundlePEM) > 0 {
		return cfg.WireMtlsCABundlePEM, "CURLIX_AGENT_NATIVE_MTLS_CA_BUNDLE_PEM/_FILE"
	}
	return cfg.CABundle, "CURLIX_AGENT_CA_BUNDLE_PEM/_FILE"
}

func jitteredBackoff(d time.Duration) time.Duration {
	if d <= 0 {
		return 0
	}
	half := d / 2
	return half + time.Duration(rand.Int64N(int64(half+1)))
}

// nextBackoff doubles d, capped at reconnectMaxBackoff.
func nextBackoff(d time.Duration) time.Duration {
	d *= 2
	if d > reconnectMaxBackoff {
		return reconnectMaxBackoff
	}
	return d
}

// Deps are injectable collaborators (overridable in tests); zero values fall back to real defaults.
type Deps struct {
	Dial        func(ctx context.Context, network, addr string) (net.Conn, error)
	Engine      func(dbType string) (wire.Engine, error)
	Masker      mask.Masker
	Resolver    wire.CredentialResolver // non-nil enables credential injection (handoff)
	UpstreamTLS *upstreamTLSPolicy      // non-nil enables agent→database TLS (Postgres)
	// Plugins, when set, judges every native database statement /
	// MongoDB command through the statement gate (safety rule hook,
	// tighten-only) and transforms free-text result cells as the
	// last masking layer (mask hook). A safety rule plugin with no
	// statementGate config still gates: block works, hold fails
	// closed without an approver.
	Plugins *wasmplugin.Set
	// Gate is the shared statement gate (tunnel mode).
	Gate *statementgate.Gate
	// K8sGate is Gate prepared once for Kubernetes streams
	// (per-listener override/labels applied, approver served
	// once), so every stream shares one pending queue.
	K8sGate *statementgate.Gate
}

func (d Deps) withDefaults(cfg config.NativeProxy) Deps {
	if d.Dial == nil {
		dialer := &net.Dialer{Timeout: dialTimeout}
		d.Dial = dialer.DialContext
	}
	if d.Engine == nil {
		d.Engine = EngineFor
	}
	if d.Masker == nil {
		d.Masker = BuildMasker(cfg)
	}
	if d.Resolver == nil {
		// nil when injection is not configured → the verbatim Proxy path is used.
		d.Resolver = NewHTTPCredentialResolver(cfg)
	}
	return d
}

// proxyConn runs the right proxy path for one session: the credential-injection path when a resolver
// is configured and the engine supports it, otherwise the verbatim passthrough that forwards the
// client's own auth to the upstream.
func proxyConn(ctx context.Context, engine wire.Engine, client, upstream net.Conn, masker mask.Masker, resolver wire.CredentialResolver, recorder wire.Recorder) error {
	if resolver != nil {
		if ie, ok := engine.(wire.InjectingEngine); ok {
			return ie.ProxyInject(ctx, client, upstream, masker, resolver, recorder)
		}
	}
	return engine.Proxy(ctx, client, upstream, masker, recorder)
}

// EngineFor selects a wire engine by database type (no client-TLS termination). The agent uses the
// TLS-aware engineFactory at runtime; this stays for callers/tests that want the plaintext default.
func EngineFor(dbType string) (wire.Engine, error) {
	return engineFactory(nil, "", nil, nil, false)(dbType)
}

// BuildMasker assembles the masking chain (remote masker + your column overlay) from config. It
// does not start the dynamic overlay/path-label sync loops (no ctx/logger available here) — use
// BuildMaskerWithPathLabelSync when you have a lifecycle context to run those against.
func BuildMasker(cfg config.NativeProxy) mask.Masker {
	m, _, _, _, _ := buildMaskerWithOverlay(cfg)
	return m
}

// BuildMaskerWithPathLabelSync assembles the masking chain and starts its dynamic sources (the
// flat column overlay poller and, when cfg.PathLabelURL is set, the pathlabel remotestore's
// pull/push loops) against ctx. Use this instead of BuildMasker wherever a lifecycle ctx is
// available — currently RunListener/RunTunnel (below) and cmd/gateway/agent.go's shared
// query/dbexec masker, since dbquery's detector hook (internal/agent/dbquery/mask.go) needs the
// store's push loop actually running for its Put calls to ever reach the control plane.
//
// The returned detector/store are for wiring dbquery.Options.Detector/ProposeStore (the "propose"
// half of the pathlabel workflow) at the same call sites that already receive masker — they ride
// on the same Remote analyze call and the same synced Store, rather than a second detection pass.
// Either return value is nil when its respective prerequisite isn't configured (no
// MaskAnalyzeURL/MaskAnonymizeURL, or no PathLabelURL).
func BuildMaskerWithPathLabelSync(ctx context.Context, cfg config.NativeProxy, logger *slog.Logger) (masker mask.Masker, detector mask.Detector, store *remotestore.Store) {
	m, overlay, remote, st, metricsRecorder := buildMaskerWithOverlay(cfg)
	startOverlaySync(ctx, cfg, overlay, logger)
	startRecognizersSync(ctx, cfg, remote, logger)
	if st != nil {
		st.Start(ctx)
	}
	if metricsRecorder != nil {
		metricsRecorder.Start(ctx)
	}
	if remote == nil || !remote.Enabled() {
		return m, nil, st
	}
	return m, remote, st
}

// buildMaskerWithOverlay assembles the masking chain and returns the overlay/path-label-store
// handles so a caller can hot-swap/sync them against a lifecycle context (see
// BuildMaskerWithPathLabelSync). The overlay layer is included when a static overlay is configured
// OR a dynamic source URL is set (so later refreshes take effect even if the seed is empty); the
// handle is nil when no overlay layer is active. The path-label store is non-nil only when
// cfg.PathLabelURL is set — otherwise PathOverlay is wired with a nil Store, which is a permanent
// no-op per its own doc comment, preserving the "nothing configured -> mask.Noop" contract callers
// rely on.
func buildMaskerWithOverlay(cfg config.NativeProxy) (mask.Masker, *mask.RoleOverlay, mask.Detector, *remotestore.Store, *metrics.Recorder) {
	metricsRecorder := metrics.New(metrics.Config{
		URL:          cfg.MaskingMetricsURL,
		Token:        cfg.MaskingMetricsToken,
		OrgID:        cfg.OrgID,
		PushInterval: time.Duration(cfg.MaskingMetricsPushSeconds) * time.Second,
	}, nil)
	connectionKey := metrics.ConnectionKey(cfg.DBType, cfg.ConnectionRole)

	// mask.ner/masking.ner + mask.ignored/masking.ignored wiring.
	// NER enabled adds PERSON/LOCATION/ORGANIZATION (unless ignored);
	// enabled with a missing/unusable model directory yields a
	// fail-closed detector, never silent no-detection.
	entities := cfg.MaskEntities
	nerDetector, nerOff, nerErr := nerFromConfig(cfg)
	if cfg.MaskNEREnabled != nil && *cfg.MaskNEREnabled {
		entities = append(append([]string(nil), entities...), mask.NEREntities...)
		if len(cfg.MaskEntities) == 0 {
			// Explicit set now: default pattern set + NER types.
			entities = append(mask.SubtractIgnored(nil, nil), mask.NEREntities...)
		}
	}
	var maskers []mask.Masker
	var remote mask.Detector
	if cfg.MaskOff() {
		// Local off is the floor; central policy tightens over it.
		// The gate passthroughs until a central config is applied,
		// then central-only masking (entities/rules/recognizers/
		// mandatory columns/strict) turns on.
		remote = nil
		maskers = append(maskers, mask.NewFleetGateMasker(mask.NewLocal(mask.LocalConfig{
			NoDefaultEntities: true, Ignored: cfg.MaskIgnored, Anonymizers: cfg.MaskAnonymizers,
			Metrics: metricsRecorder, ConnectionKey: connectionKey,
		})))
	} else if cfg.MaskAnalyzeURL != "" && cfg.MaskAnonymizeURL != "" {
		remote = mask.NewRemote(mask.RemoteConfig{
			AnalyzeURL:       cfg.MaskAnalyzeURL,
			AnonymizeURL:     cfg.MaskAnonymizeURL,
			Language:         cfg.MaskLanguage,
			Entities:         entities,
			Ignored:          cfg.MaskIgnored,
			Anonymizers:      cfg.MaskAnonymizers,
			AdHocRecognizers: cfg.MaskAdHocRecognizers,
			AllowList:        cfg.MaskAllowList,
			AllowListMatch:   mask.AllowListMatch(cfg.MaskAllowListMatch),
			RegexFlags:       cfg.MaskRegexFlags,
			Strict:           cfg.MaskStrict(),
			Metrics:          metricsRecorder,
			ConnectionKey:    connectionKey,
		})
	} else {
		// Default: in-process detection, masking on with no external service.
		remote = mask.NewLocal(mask.LocalConfig{
			Entities: entities, Ignored: cfg.MaskIgnored, Anonymizers: cfg.MaskAnonymizers, Columns: cfg.MaskColumns,
			NERDetector: nerDetector, NEROff: nerOff, NERFailClosed: nerErr != nil,
			AdHocRecognizers: cfg.MaskAdHocRecognizers, AllowList: cfg.MaskAllowList,
			AllowListMatch: mask.AllowListMatch(cfg.MaskAllowListMatch),
			Metrics:        metricsRecorder, ConnectionKey: connectionKey,
		})
	}
	// Organization-mandatory rules and confirmed path decisions are resolved together before
	// Remote. This lets explicit do_not_mask preserve the original bytes and prevents later
	// detector/role layers from changing a confirmed field decision. Fields with no confirmed
	// decision go through the Remote -> role/default overlay layers.
	var overlay *mask.RoleOverlay
	if len(cfg.PIIOverlay) > 0 || cfg.PIIOverlayURL != "" {
		overlay = mask.NewRoleOverlayWithRules(cfg.PIIOverlay)
	}
	var store *remotestore.Store
	var paths *mask.PathOverlay
	if strings.TrimSpace(cfg.PathLabelURL) != "" {
		store = remotestore.New(cfg, nil)
		paths = mask.NewPathOverlayWithMetrics(store, metricsRecorder, connectionKey)
	}
	if overlay != nil || paths != nil {
		var mandatory *mask.Overlay
		if overlay != nil {
			mandatory = overlay.MandatoryOverlay()
		}
		maskers = append(maskers, mask.NewPolicyResolver(mandatory, paths))
	}
	if remote != nil {
		maskers = append(maskers, remote)
	}
	if overlay != nil {
		maskers = append(maskers, overlay)
	}
	// maskers is never empty: MaskOff installs the fleet gate, every
	// other path installs the remote/local detector.
	return mask.NewChain(maskers...), overlay, remote, store, metricsRecorder
}

// nerFromConfig resolves mask.ner/masking.ner. On error it returns
// a detector that always errors, so Local with NERFailClosed blocks
// eligible values instead of forwarding them unmasked.
func nerFromConfig(cfg config.NativeProxy) (ner.Detector, bool, error) {
	var threads *int
	if cfg.MaskNERThreads != 0 {
		t := cfg.MaskNERThreads
		threads = &t
	}
	detector, off, err := ner.NewFromOperatorConfig(ner.OperatorConfig{
		Enabled: cfg.MaskNEREnabled, ModelsDir: cfg.MaskNERModelsDir, Threads: threads,
	})
	if err != nil {
		return errNERDetector{err: err}, false, err
	}
	return detector, off, nil
}

type errNERDetector struct{ err error }

func (d errNERDetector) Detect(string) ([]ner.Span, error) { return nil, d.err }

// buildTrafficSampler returns an internal/pathlabel/trafficsampler.Buffer ready to be wired into
// this agent's wire engines via engineFactory's collector parameter, or nil when the traffic-fed AI
// classifier is disabled — either no LLM endpoint configured, or no PathLabelURL (store) to propose
// labels to, since the classifier reuses the same remotestore.Store PathOverlay already syncs
// against rather than opening a second one (see docs/AI_PATH_LABELLING_DESIGN.md §5.2). Unlike
// internal/labeller's DSN-based scan job, this needs no second, dedicated read-only credential —
// samples come from live traffic the wire engines already observe.
// collectorOrNil converts a possibly-nil *trafficsampler.Buffer to the sampleCollector
// interface without the typed-nil trap: passing a nil *Buffer directly would produce a
// non-nil interface, so every wire engine's `collector != nil` check would pass and the
// first Observe call would panic on the nil receiver (this closed authenticated Mongo
// find sessions while ping/count, which carry no result strings, worked).
func collectorOrNil(buf *trafficsampler.Buffer) sampleCollector {
	if buf == nil {
		return nil
	}
	return buf
}

func buildTrafficSampler(cfg config.NativeProxy, store *remotestore.Store) *trafficsampler.Buffer {
	if cfg.TrafficSamplerLLMEndpoint == "" || store == nil {
		return nil
	}
	return trafficsampler.New(cfg.TrafficSamplerMaxFields, cfg.TrafficSamplerMaxSamplesPerField)
}

// startTrafficSampler starts buf's periodic classify-and-propose loop (internal/pathlabel/
// trafficsampler.Run) against ctx, using store as both the confirmed-label source PathOverlay
// already reads and the Put sink for this classifier's SourceProposed labels. No-op when buf or
// store is nil (buildTrafficSampler already returns nil together for both, but this stays
// defensive rather than assuming that invariant at every call site).
func startTrafficSampler(ctx context.Context, cfg config.NativeProxy, buf *trafficsampler.Buffer, store *remotestore.Store, logger *slog.Logger) {
	if buf == nil || store == nil {
		return
	}
	classifier := aiclassifier.NewLLM(aiclassifier.LLMConfig{
		Endpoint:      cfg.TrafficSamplerLLMEndpoint,
		APIKey:        cfg.TrafficSamplerLLMAPIKey,
		Categories:    cfg.TrafficSamplerLLMCategories,
		MinConfidence: cfg.TrafficSamplerLLMMinConfidence,
	})
	scanner := aiclassifier.NewScanner(aiclassifier.ScannerConfig{
		Classifier: classifier,
		Sampler:    buf,
		Store:      store,
	})
	go trafficsampler.Run(ctx, trafficsampler.RunnerConfig{
		Buffer:              buf,
		Scanner:             scanner,
		ScanIntervalSeconds: cfg.TrafficSamplerScanIntervalSeconds,
	}, logger)
}

// logMaskingSafetyRules emits startup warnings when the configured masking posture is weaker than an
// operator likely intends. By default (CURLIX_AGENT_MASK_MODE=best-effort) the wire proxy is fail-open
// — a masker miss or outage forwards the value unchanged — so a missing layer silently lets data
// through; these logs make that explicit at boot. CURLIX_AGENT_MASK_MODE=strict instead aborts the
// row/connection on a masker failure rather than ever forwarding it unmasked.
func logMaskingSafetyRules(cfg config.NativeProxy, logger *slog.Logger) {
	if logger == nil {
		logger = slog.Default()
	}
	presidioOn := cfg.MaskAnalyzeURL != "" && cfg.MaskAnonymizeURL != ""

	// Half-configured Presidio: one URL without the other disables the remote masker entirely.
	if (cfg.MaskAnalyzeURL != "") != (cfg.MaskAnonymizeURL != "") {
		logger.Warn("Presidio masking is half-configured " +
			"(set BOTH CURLIX_AGENT_MASK_ANALYZE_URL and CURLIX_AGENT_MASK_ANONYMIZE_URL); the remote masker is DISABLED")
	}

	switch {
	case cfg.MaskOff():
		logger.Warn("content-detection masking is OFF (CURLIX_AGENT_MASK_MODE=off, explicit opt-out); " +
			"only column-name overlay rules are masked.")
	case !presidioOn:
		logger.Info("content masking: in-process detector on by default (no external service).")
	}

	if presidioOn && cfg.MaskStrict() {
		logger.Info("CURLIX_AGENT_MASK_MODE=strict — a Presidio outage or error aborts rows that reach " +
			"the masker with eligible free-text; this does not close protocol-parser gaps or prevent detection misses.")
	}
}

// MaskingMode returns a short label describing the active masking layers.
func MaskingMode(cfg config.NativeProxy) string {
	mode := ""
	switch {
	case cfg.MaskOff():
		mode = "off"
	case cfg.MaskAnalyzeURL != "" && cfg.MaskAnonymizeURL != "":
		mode = "remote"
		if cfg.MaskStrict() {
			mode += "(strict)"
		}
	default:
		mode = "local"
		if cfg.MaskStrict() {
			mode += "(strict)"
		}
	}
	if len(cfg.PIIOverlay) > 0 || cfg.PIIOverlayURL != "" {
		overlayLabel := "overlay"
		if cfg.PIIOverlayURL != "" {
			overlayLabel = "overlay(dynamic)"
		}
		mode += "+" + overlayLabel
	}
	return mode
}

// newStatementGate is a seam for fault-injection tests: ParseConfig
// already validates, so statementgate.New cannot fail on its output
// today; the error branch is defensive against future validation.
var newStatementGate = statementgate.New

// buildStatementGate parses agent.statementGate config and, when an
// approver is configured, starts the local approver API. Nil gate =
// disabled. Safety Rule plugins force a gate into existence even with
// no statementGate config, so a configured plugin is never silently
// skipped on the database path. Recording alone forces a record-only
// gate, so native statement decisions are recorded without turning
// on holds, blocks, or stricter wire parsing. A malformed config is
// a startup error (fail closed).
func buildStatementGate(ctx context.Context, cfg config.NativeProxy, logger *slog.Logger, plugins *wasmplugin.Set) (*statementgate.Gate, error) {
	parsed, err := statementgate.ParseConfig(cfg.StatementGateJSON)
	if err != nil {
		// An approver-only block (no thresholds or global rules)
		// is the base for per-listener policy_override gates and
		// for http/mcp/ssh holds; it is not a database gate by
		// itself, so it must not fail listener startup.
		base, baseErr := globalGateConfig(cfg)
		if baseErr != nil || base.HoldAt > 0 || base.BlockAt > 0 || len(base.Rules) > 0 ||
			(len(base.ApproverToken) < 16 && base.Slack == nil) {
			return nil, err
		}
		parsed = nil
	}
	// Analyzer (analyzer:) and approver routing (approvers:) are
	// startup-validated here: a configured block that cannot run
	// fails startup instead of silently not scoring/routing.
	model, err := analyzer.ParseRuntimeConfig(cfg.AnalyzerJSON, cfg.AnalyzerAPIKey)
	if err != nil {
		return nil, err
	}
	routing, err := approver.ParseConfig(cfg.ApproversJSON)
	if err != nil {
		return nil, err
	}
	recordingCfg, err := recording.ParseConfig(cfg.RecordingJSON)
	if err != nil {
		return nil, err
	}
	if parsed == nil {
		fleetSettings, fleetErr := config.FleetSettings()
		if fleetErr != nil {
			return nil, fleetErr
		}
		switch {
		case model != nil:
			// The analyzer alone must still enforce (warn/hold/
			// block); a hold with no approver fails closed in
			// CheckRequest.
			parsed = &statementgate.Config{AllowForceOnly: true, ForceOnlyNoApprover: true}
		case fleetSettings != nil:
			// Fleet central config tightens thresholds/deny words
			// live through the gate overlay; the gate must exist
			// even with no local policy. A central hold with no
			// local approver fails closed in CheckRequest.
			parsed = &statementgate.Config{AllowForceOnly: true, ForceOnlyNoApprover: true}
		case plugins.HasSafetyRule():
			parsed = &statementgate.Config{AllowForceOnly: true, ForceOnlyNoApprover: true}
		case recordingCfg != nil:
			parsed = &statementgate.Config{AllowForceOnly: true, ForceOnlyNoApprover: true, RecordOnly: true}
		default:
			return nil, nil
		}
	}
	gate, err := newStatementGate(*parsed, logger, nil)
	if err != nil {
		return nil, err
	}
	if plugins.HasSafetyRule() {
		gate.SetPlugins(plugins)
	}
	if model != nil {
		gate.SetModel(model)
		logger.Info("model risk analyzer ENABLED: triggered statements are scored at the configured customer-side endpoint (labels only)")
	}
	if routing != nil {
		gate.SetApproverRouting(routing)
		logger.Info("approver routing ENABLED: held statements route to approver groups by risk and resource")
	}
	if recordingCfg != nil {
		store, err := recording.NewStore(*recordingCfg, nil)
		if err != nil {
			return nil, err
		}
		gate.SetRecorder(store)
		logger.Info("session recording ENABLED for statement gate decisions", "dir", recordingCfg.Dir)
	}
	if gate.HasApprover() {
		go func() {
			if err := gate.ServeApprover(ctx); err != nil && ctx.Err() == nil {
				logger.Error("statement gate approver API failed", "error", err)
			}
		}()
		logger.Info("statement gate ENABLED: risky SQL statements are held for approval",
			"holdAt", parsed.HoldAt, "blockAt", parsed.BlockAt, "approverListen", parsed.ApproverListen,
			"slackApprovals", parsed.Slack != nil,
			"safetyRulePlugins", plugins.HasSafetyRule())
	} else {
		logger.Info("statement gate ENABLED (block-only)", "blockAt", parsed.BlockAt,
			"safetyRulePlugins", plugins.HasSafetyRule())
	}
	return gate, nil
}

// nativeListenerSpec is one native database listener bound by this
// process: clients connect to listen, the Sidecar dials upstream with
// the dbType wire engine. One Sidecar binds many specs (Postgres +
// MySQL + MongoDB + SQL Server from one curlix.yaml); masking, Safety
// Rules, the statement gate, and the local approver are shared.
type nativeListenerSpec struct {
	name     string
	dbType   string
	listen   string
	upstream string
	opts     listeneropts.Options
	// tlsConfig is opts' downstream TLS pair, loaded once during
	// RunListener validation (nil when downstream_tls is unset).
	tlsConfig *tls.Config
}

// bindListener binds one native/Kubernetes listener honoring its
// options. TCP goes through the listenTCP seam; unix sockets go
// through listeneropts (0600, fail-closed on an existing path,
// removed on Close). Downstream TLS is terminated in-band by the
// wire engine, never wrapped here.
func bindListener(opts listeneropts.Options, addr string) (net.Listener, error) {
	if err := opts.Validate(addr); err != nil {
		return nil, err
	}
	if opts.NetworkOrDefault() == "unix" {
		return opts.ListenPlain(addr)
	}
	ln, err := listenTCP("tcp", addr)
	if err != nil {
		return nil, err
	}
	return opts.Wrap(ln), nil
}

// listenerSpecs resolves the native listeners to bind. Configured
// targets (listeners: / targets: in curlix.yaml, or
// CURLIX_AGENT_TARGETS) win when there is more than one, or when the
// single target carries its own listen address; otherwise the legacy
// single-target settings (CURLIX_AGENT_LISTEN/UPSTREAM/DB_TYPE) apply.
// A target beyond the first without a listen address is a startup
// error, never silently ignored: an unbound listener would leave that
// database reachable only directly, outside masking and approvals.
func listenerSpecs(cfg config.NativeProxy) ([]nativeListenerSpec, error) {
	if len(cfg.Targets) > 1 || (len(cfg.Targets) == 1 && cfg.Targets[0].Listen != "") {
		specs := make([]nativeListenerSpec, 0, len(cfg.Targets))
		seenListen := map[string]string{}
		seenName := map[string]bool{}
		for i, target := range cfg.Targets {
			name := target.Name
			if name == "" {
				name = target.DBType
			}
			listen := target.Listen
			if listen == "" && i == 0 {
				listen = cfg.ListenAddr
			}
			switch {
			case target.Addr == "" || target.DBType == "":
				return nil, fmt.Errorf("listener %q needs addr and db_type", name)
			case listen == "":
				return nil, fmt.Errorf("listener %q needs a listen address; each database listener in one sidecar binds its own port", name)
			case seenListen[listen] != "":
				return nil, fmt.Errorf("listeners %q and %q share listen address %q; each listener needs its own listen address", seenListen[listen], name, listen)
			case seenName[name]:
				return nil, fmt.Errorf("duplicate listener name %q; give each listener a unique name", name)
			}
			seenListen[listen] = name
			seenName[name] = true
			specs = append(specs, nativeListenerSpec{name: name, dbType: target.DBType, listen: listen, upstream: target.Addr, opts: cfg.ListenerOptions[name]})
		}
		return specs, nil
	}
	if cfg.UpstreamAddr == "" {
		return nil, fmt.Errorf("set CURLIX_AGENT_UPSTREAM to the database address (host:port)")
	}
	return []nativeListenerSpec{{name: cfg.DBType, dbType: cfg.DBType, listen: cfg.ListenAddr, upstream: cfg.UpstreamAddr, opts: cfg.ListenerOptions[cfg.DBType]}}, nil
}

// RunListener serves native clients directly (listener mode): every
// configured native database listener in this one process, sharing
// masking, the statement gate, and the local approver. The optional
// plugin set wires WASM safety rule/mask hooks into the statement
// gate and masking chain (see Deps.Plugins).
func RunListener(ctx context.Context, cfg config.NativeProxy, logger *slog.Logger, plugins ...*wasmplugin.Set) error {
	var pluginSet *wasmplugin.Set
	if len(plugins) > 0 {
		pluginSet = plugins[0]
	}
	if logger == nil {
		logger = slog.Default()
	}
	if cfg.ListenerOptionsErr != nil {
		return cfg.ListenerOptionsErr
	}
	specs, err := listenerSpecs(cfg)
	if err != nil {
		return err
	}
	knownOpts := map[string]bool{}
	for i := range specs {
		spec := &specs[i]
		knownOpts[spec.name] = true
		if err := rejectHTTPOnlyOpts(spec.name, spec.opts); err != nil {
			return err
		}
		tlsCfg, err := spec.opts.ValidateAndTLS(spec.listen)
		if err != nil {
			return fmt.Errorf("listener %q: %w", spec.name, err)
		}
		spec.tlsConfig = tlsCfg
	}
	if cfg.K8sListenerName != "" {
		knownOpts[cfg.K8sListenerName] = true
	}
	for name := range cfg.ListenerOptions {
		if !knownOpts[name] {
			return fmt.Errorf("listener options for %q match no listener; fix the name or remove them", name)
		}
	}
	clientTLS, err := listenerClientTLSConfig(ctx, cfg, logger)
	if err != nil {
		return err
	}
	pgCatalog, err := buildPostgresCatalogResolver(cfg)
	if err != nil {
		return err
	}
	masker, overlay, remote, pathLabelStore, metricsRecorder := buildMaskerWithOverlay(cfg)
	startOverlaySync(ctx, cfg, overlay, logger)
	startRecognizersSync(ctx, cfg, remote, logger)
	if pathLabelStore != nil {
		pathLabelStore.Start(ctx)
	}
	if metricsRecorder != nil {
		metricsRecorder.Start(ctx)
	}
	trafficSampler := buildTrafficSampler(cfg, pathLabelStore)
	startTrafficSampler(ctx, cfg, trafficSampler, pathLabelStore, logger)
	logMaskingSafetyRules(cfg, logger)
	gate, err := buildStatementGate(ctx, cfg, logger, pluginSet)
	if err != nil {
		return err
	}
	resolver := NewHTTPCredentialResolver(cfg)
	upTLS, err := buildUpstreamTLSPolicy(cfg)
	if err != nil {
		return err
	}
	// Build every engine before binding any socket: an unsupported
	// protocol in listeners[2] must fail startup, not leave the first
	// listeners serving while the rest silently never start.
	type boundListener struct {
		spec   nativeListenerSpec
		engine wire.Engine
		masker mask.Masker
		ln     net.Listener
	}
	bound := make([]boundListener, 0, len(specs))
	coverageLogged := map[string]bool{}
	for _, spec := range specs {
		specTLS := clientTLS
		if spec.opts.DownstreamTLS != nil {
			// Per-listener downstream_tls wins over the shared
			// client-TLS config for this listener only. The pair
			// was loaded once during validation above.
			specTLS = spec.tlsConfig
		}
		specGate, built, err := listenerGate(ctx, gate, cfg, spec.opts, logger)
		if err != nil {
			return fmt.Errorf("listener %q: %w", spec.name, err)
		}
		if built {
			serveBuiltApprover(ctx, specGate, logger)
		}
		engine, err := engineFactoryWithGate(specTLS, cfg.OrgID, pgCatalog, collectorOrNil(trafficSampler), cfg.MaskStrict(), specGate, columnClassifier(cfg))(spec.dbType)
		if err != nil {
			return err
		}
		// MySQL negotiates upstream TLS inside its handshake, so it is configured on the engine here;
		// Postgres/Mongo are wrapped at the connection level in the accept loop below.
		engine = upTLS.configureEngine(engine, spec.dbType, spec.upstream)
		logClientTLSMode(cfg, specTLS, engine, logger)
		logCredentialMode(cfg, engine, resolver, logger)
		if !coverageLogged[spec.dbType] {
			coverageLogged[spec.dbType] = true
			logProtocolCoverage(logger, spec.dbType)
		}
		bound = append(bound, boundListener{spec: spec, engine: engine, masker: wrapPluginMasker(masker, pluginSet, spec.dbType)})
	}
	dbTypes := make([]string, 0, len(specs))
	for _, spec := range specs {
		dbTypes = append(dbTypes, spec.dbType)
	}
	logUpstreamTLSMode(upTLS, dbTypes, logger)
	logPostgresCatalogMode(cfg, pgCatalog, logger)

	// Bind all listeners before serving any: one bad listen address
	// fails the whole startup closed instead of a partial surface.
	for i := range bound {
		ln, err := bindListener(bound[i].spec.opts, bound[i].spec.listen)
		if err != nil {
			for _, b := range bound[:i] {
				_ = b.ln.Close()
			}
			return fmt.Errorf("listen %s (%s): %w", bound[i].spec.listen, bound[i].spec.name, err)
		}
		bound[i].ln = ln
		defer ln.Close()
	}
	go func() {
		<-ctx.Done()
		for _, b := range bound {
			_ = b.ln.Close()
		}
	}()
	if len(bound) > 1 {
		logger.Info(fmt.Sprintf("[listener] %d native database listeners in one sidecar (masking: %s, shared approver)", len(bound), MaskingMode(cfg)))
	}
	var wg sync.WaitGroup
	for _, b := range bound {
		logger.Info(fmt.Sprintf("[listener] %s proxy %s -> %s (masking: %s)", b.engine.Name(), b.spec.listen, b.spec.upstream, MaskingMode(cfg)))
		wg.Add(1)
		go func(b boundListener) {
			defer wg.Done()
			serveNativeListener(ctx, cfg, b.spec, b.engine, b.masker, resolver, upTLS, b.ln, logger)
		}(b)
	}
	wg.Wait()
	return nil
}

// serveNativeListener is one listener's accept loop. A panic in one
// connection drops only that connection, never the process or the
// other listeners sharing it.
func serveNativeListener(ctx context.Context, cfg config.NativeProxy, spec nativeListenerSpec, engine wire.Engine, masker mask.Masker, resolver wire.CredentialResolver, upTLS *upstreamTLSPolicy, ln net.Listener, logger *slog.Logger) {
	dialer := &net.Dialer{Timeout: dialTimeout}
	for {
		client, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			logger.Error(fmt.Sprintf("accept: %v", err))
			continue
		}
		logger.Debug(fmt.Sprintf("accepted client connection from %s", client.RemoteAddr()))
		go func() {
			defer recoverConn(logger, client.RemoteAddr())
			defer client.Close()
			rawUpstream, err := dialer.DialContext(ctx, "tcp", spec.upstream)
			if err != nil {
				logger.Error(fmt.Sprintf("dial upstream %s: %v", spec.upstream, err))
				return
			}
			upstream := rawUpstream
			if upTLS.enabled() {
				upstream, err = upTLS.startUpstreamTLS(spec.dbType, rawUpstream, spec.upstream)
				if err != nil {
					_ = rawUpstream.Close()
					logger.Error(fmt.Sprintf("upstream TLS to %s: %v", spec.upstream, err))
					return
				}
			}
			defer upstream.Close()
			sessCtx := ContextWithWireClientIP(ctx, client.RemoteAddr().String())
			// Listener mode has no gateway-assigned control-plane session id (it never goes through
			// the gateway's SessionStarted call) — httpTranscriptRecorder mints its own local session
			// id and flushes via HTTP instead of a tunnel control message (see httptranscript.go,
			// docs/design/kubernetes-access-broker.md §11.7). NoopRecorder when CURLIX_AGENT_SESSION_
			// REPLAY_ENABLED/CURLIX_AGENT_SESSION_TRANSCRIPT_REPORT_URL aren't both set, same opt-in
			// posture as tunnel mode.
			recorder := newHTTPReplayRecorder(cfg, spec.dbType)
			defer flushHTTPTranscript(ctx, recorder, logger)
			if err := proxyConn(sessCtx, engine, client, upstream, wrapMaskerForReplay(recorder, masker), resolver, recorder); err != nil {
				logger.Debug(fmt.Sprintf("session ended: %v", err))
			}
		}()
	}
}

// logCredentialMode warns when injection is requested but cannot run, and notes when it is active.
func logCredentialMode(cfg config.NativeProxy, engine wire.Engine, resolver wire.CredentialResolver, logger *slog.Logger) {
	if logger == nil {
		logger = slog.Default()
	}
	if !cfg.InjectCredentials {
		return
	}
	if resolver == nil {
		logger.Warn("CURLIX_AGENT_INJECT_CREDENTIALS is set but no " +
			"CURLIX_AGENT_CREDENTIAL_EXCHANGE_URL is configured; falling back to verbatim auth passthrough.")
		return
	}
	if _, ok := engine.(wire.InjectingEngine); !ok {
		logger.Warn(fmt.Sprintf("credential injection is enabled but the %q engine "+
			"does not support it yet; falling back to verbatim auth passthrough.", engine.Name()))
		return
	}
	logger.Info("credential injection ENABLED (clients present an opaque session token; the agent originates upstream auth).")
	if !cfg.ClientTLSConfigured() {
		logger.Warn("client TLS is OFF, so the session token rides in the " +
			"client's CLEARTEXT password. Run the listener on a trusted/in-network hop, or set " +
			"CURLIX_AGENT_CLIENT_TLS_CERT_FILE/_KEY_FILE (or CURLIX_AGENT_CLIENT_TLS_SELF_SIGNED for dev).")
	}
}

// logClientTLSMode notes whether the client link is TLS-terminated, and warns when TLS was requested
// for a db type that does not terminate it yet.
func logClientTLSMode(cfg config.NativeProxy, clientTLS *tls.Config, engine wire.Engine, logger *slog.Logger) {
	if logger == nil {
		logger = slog.Default()
	}
	if !cfg.ClientTLSConfigured() {
		// A fully plaintext deployment is the default; say so explicitly.
		// This is a legitimate, common posture on a trusted in-network hop, so this isn't an alarm,
		// but it must not stay invisible either.
		logger.Warn("client TLS is OFF (no CURLIX_AGENT_CLIENT_TLS_CERT_FILE/_KEY_FILE or " +
			"CURLIX_AGENT_CLIENT_TLS_SELF_SIGNED configured) — the client<->agent hop is plaintext. Fine " +
			"on a trusted in-network hop; configure client TLS if clients reach this agent over " +
			"anything less trusted, or if CURLIX_AGENT_INJECT_CREDENTIALS is enabled.")
		return
	}
	if clientTLS == nil {
		return // builder already logged the reason
	}
	switch engine.Name() {
	case "postgres":
		logger.Info("client TLS termination ENABLED (clients connect with sslmode=require/verify-*).")
	case "mysql":
		logger.Info("client TLS termination ENABLED for MySQL (connect with TLS; for credential " +
			"injection the client must also enable the mysql_clear_password plugin).")
	case "mongodb":
		logger.Info("client TLS termination ENABLED for MongoDB (Mongo has no in-band STARTTLS, " +
			"so clients must speak TLS immediately on connect — e.g. mongosh --tls).")
	default:
		logger.Warn(fmt.Sprintf("client TLS is configured but the %q engine does not "+
			"terminate client TLS yet; the client link stays plaintext.", engine.Name()))
	}
}

// RunTunnel dials the gateway and serves its streams (tunnel mode), reconnecting on failure.
func RunTunnel(ctx context.Context, cfg config.NativeProxy, deps Deps, logger *slog.Logger) error {
	if logger == nil {
		logger = slog.Default()
	}
	if cfg.GatewayAddr == "" {
		return fmt.Errorf("set CURLIX_AGENT_NATIVE_GATEWAY to the gateway address (host:port)")
	}
	// Build the masker here (rather than letting withDefaults do it) so we can capture the overlay
	// handle and keep it refreshed from the control plane. Respect a test-injected masker.
	var trafficSampler *trafficsampler.Buffer
	if deps.Masker == nil {
		masker, overlay, remote, pathLabelStore, metricsRecorder := buildMaskerWithOverlay(cfg)
		deps.Masker = masker
		startOverlaySync(ctx, cfg, overlay, logger)
		startRecognizersSync(ctx, cfg, remote, logger)
		if pathLabelStore != nil {
			pathLabelStore.Start(ctx)
		}
		if metricsRecorder != nil {
			metricsRecorder.Start(ctx)
		}
		trafficSampler = buildTrafficSampler(cfg, pathLabelStore)
		startTrafficSampler(ctx, cfg, trafficSampler, pathLabelStore, logger)
		logMaskingSafetyRules(cfg, logger)
	}
	// Build the engine factory with client-TLS termination (Postgres) unless a test injected one.
	if deps.Engine == nil {
		clientTLS, err := buildClientTLSConfig(cfg, logger)
		if err != nil {
			return err
		}
		pgCatalog, err := buildPostgresCatalogResolver(cfg)
		if err != nil {
			return err
		}
		gate, err := buildStatementGate(ctx, cfg, logger, deps.Plugins)
		if err != nil {
			return err
		}
		deps.Gate = gate
		deps.Engine = engineFactoryWithGate(clientTLS, cfg.OrgID, pgCatalog, collectorOrNil(trafficSampler), cfg.MaskStrict(), gate, columnClassifier(cfg))
		if clientTLS != nil {
			logger.Info("[tunnel] client TLS termination ENABLED for Postgres targets.")
		}
		logPostgresCatalogMode(cfg, pgCatalog, logger)
	}
	if deps.K8sGate == nil {
		k8sGate, _, err := prepareK8sGate(ctx, cfg, deps.Gate, deps.Plugins, logger)
		if err != nil {
			return err
		}
		deps.K8sGate = k8sGate
	}
	if deps.UpstreamTLS == nil {
		upTLS, err := buildUpstreamTLSPolicy(cfg)
		if err != nil {
			return err
		}
		deps.UpstreamTLS = upTLS
		// Tunnel-mode targets are resolved live by the gateway per connection, so there is no
		// static db-type list to enumerate here (unlike listener mode's single cfg.DBType).
		logUpstreamTLSMode(upTLS, nil, logger)
	}
	deps = deps.withDefaults(cfg)
	deps.Masker = wrapPluginMasker(deps.Masker, deps.Plugins, "native")
	logProtocolCoverage(logger, "all")
	if cfg.InjectCredentials {
		if deps.Resolver != nil {
			logger.Info("[tunnel] credential injection ENABLED for Postgres targets (clients present an opaque session token).")
			if !cfg.ClientTLSConfigured() {
				logger.Warn("[tunnel] client TLS is OFF; the session token rides in the client's CLEARTEXT password. Set CURLIX_AGENT_CLIENT_TLS_* or keep the client link on a trusted hop.")
			}
		} else {
			logger.Warn("[tunnel] CURLIX_AGENT_INJECT_CREDENTIALS set but no CURLIX_AGENT_CREDENTIAL_EXCHANGE_URL; using verbatim auth passthrough.")
		}
	}
	// The gateway's agent listener requires either a verified mTLS client certificate or (when
	// CURLIX_AGENT_KEY is set) the reusable bearer credential — see
	// internal/gateway/gateway.go's ServeAgent. Fail fast here instead of dialing in a loop that
	// can never succeed.
	if !cfg.WireMtlsConfigured() && !cfg.ReusableAgentKeyConfigured() {
		return fmt.Errorf(
			"tunnel mode requires wire mTLS or CURLIX_AGENT_KEY: set CURLIX_AGENT_NATIVE_MTLS_ENROLL_URL (+ CURLIX_AGENT_NATIVE_MTLS_ENROLLMENT_TOKEN), " +
				"CURLIX_AGENT_NATIVE_MTLS_CLIENT_CERT_PEM/_KEY_PEM, CURLIX_AGENT_NATIVE_MTLS_IAM_AUTH, or CURLIX_AGENT_KEY",
		)
	}
	dialer := &net.Dialer{Timeout: dialTimeout}
	var wireTLS *tls.Config
	hasProfileCert := len(cfg.WireMtlsClientCertPEM) > 0 && len(cfg.WireMtlsClientKeyPEM) > 0
	switch {
	case cfg.ReusableAgentKeyConfigured():
		// Stateless bearer mode: plain TLS to the gateway (system roots, no client cert) — the
		// reusable key is presented fresh as Control.Token on every registration instead. Skips
		// mTLS/certstore entirely, same as Agent/Query's ForceBearer (transport/material.go).
		logger.Info("[tunnel] CURLIX_AGENT_KEY configured — presenting a reusable bearer credential, no mTLS client cert.")
	case cfg.WireMtlsIamAuthEnabled:
		logger.Info(fmt.Sprintf("[tunnel] wire mTLS via AWS IAM auth configured (%s) — will present a client cert once enrolled.", cfg.WireMtlsEnrollURL))
	case hasProfileCert:
		logger.Info("[tunnel] wire mTLS configured with a pre-issued client cert — will present it.")
	default:
		logger.Info(fmt.Sprintf("[tunnel] wire mTLS enrollment configured (%s) — will present a client cert once enrolled.", cfg.WireMtlsEnrollURL))
	}
	if cfg.ReusableAgentKeyConfigured() {
		// tls.Client (unlike tls.Dial/DialWithDialer) never infers ServerName from the dialed
		// address, so an empty Config here fails every handshake with "tls: either ServerName or
		// InsecureSkipVerify must be specified" before a single byte is exchanged.
		serverName := cfg.GatewayAddr
		if host, _, err := net.SplitHostPort(cfg.GatewayAddr); err == nil {
			serverName = host
		}
		wireTLS = &tls.Config{ServerName: serverName, NextProtos: []string{"curlix-native-tunnel"}} // system roots verify the gateway; no client cert presented
		// Bearer mode never presents a client cert, but the wire gateway's own cert is typically
		// issued by a private CA distinct from the agent-gateway/enroll CA — trust the
		// dedicated wire-mTLS CA instead of leaving the default system roots, which fail every
		// dial with "x509: certificate signed by unknown authority". See
		// wireBearerCABundle's doc comment for the selection order.
		caBundle, caBundleVarName := wireBearerCABundle(cfg)
		if pool, ok := caCertPool(caBundle); ok {
			wireTLS.RootCAs = pool
		} else if len(caBundle) > 0 {
			logger.Warn(fmt.Sprintf("%s did not contain a valid PEM certificate; falling back to system roots", caBundleVarName))
		}
	}

	wireMtlsEnrollHintLogged := false
	backoff := reconnectBaseBackoff
	// retryAfterFailure sleeps a jittered backoff (escalating on each consecutive failure) and
	// reports whether ctx is still alive. Every failure branch below (wire-mTLS enroll, gateway
	// dial) routes through this instead of a fixed sleep, so a sustained outage settles into a
	// bounded retry cadence rather than hammering the endpoint every few seconds forever.
	retryAfterFailure := func() bool {
		ok := sleep(ctx, jitteredBackoff(backoff))
		backoff = nextBackoff(backoff)
		return ok
	}
	for ctx.Err() == nil {
		if cfg.ReusableAgentKeyConfigured() {
			// wireTLS is set once, before the loop — nothing to enroll/refresh per iteration.
		} else if cfg.WireMtlsIamAuthEnabled {
			material, merr := ensureMaterialViaIAM(ctx,
				wiremtls.IamEnrollConfig{BaseURL: cfg.WireMtlsEnrollURL, TenantID: cfg.OrgID, AgentID: cfg.AgentID},
				wiremtls.EnrollConfig{
					BaseURL:           cfg.WireMtlsEnrollURL,
					TenantID:          cfg.OrgID,
					AgentID:           cfg.AgentID,
					TrustDomain:       cfg.WireMtlsTrustDomain,
					TLSDir:            cfg.WireMtlsTLSDir,
					CABundlePEM:       cfg.WireMtlsCABundlePEM,
					IdentitySecretARN: cfg.WireMtlsIdentitySecretARN,
				},
			)
			if merr != nil {
				logger.Warn(fmt.Sprintf("wire mTLS IAM enroll: %v (retrying)", merr))
				if !retryAfterFailure() {
					return nil
				}
				continue
			}
			if material != nil {
				material.ServerCABundlePEM = cfg.WireMtlsServerCABundlePEM
				material.ServerName = cfg.WireMtlsServerName
				tlsCfg, terr := material.ClientTLSConfig()
				if terr != nil {
					logger.Warn(fmt.Sprintf("wire mTLS material invalid: %v (retrying)", terr))
					if !retryAfterFailure() {
						return nil
					}
					continue
				}
				tlsCfg.NextProtos = []string{"curlix-native-tunnel"}
				wireTLS = tlsCfg
			}
		} else if hasProfileCert {
			material := &wiremtls.Material{
				CABundlePEM:       cfg.WireMtlsCABundlePEM,
				ServerCABundlePEM: cfg.WireMtlsServerCABundlePEM,
				ServerName:        cfg.WireMtlsServerName,
				ClientCertPEM:     cfg.WireMtlsClientCertPEM,
				ClientKeyPEM:      cfg.WireMtlsClientKeyPEM,
			}
			tlsCfg, terr := material.ClientTLSConfig()
			if terr != nil {
				logger.Warn(fmt.Sprintf("wire mTLS profile cert invalid: %v (retrying)", terr))
				if !retryAfterFailure() {
					return nil
				}
				continue
			}
			wireTLS = tlsCfg
		} else if cfg.WireMtlsConfigured() {
			material, merr := ensureMaterial(ctx, wiremtls.EnrollConfig{
				BaseURL:           cfg.WireMtlsEnrollURL,
				TenantID:          cfg.OrgID,
				AgentID:           cfg.AgentID,
				EnrollToken:       cfg.WireMtlsEnrollToken,
				TrustDomain:       cfg.WireMtlsTrustDomain,
				TLSDir:            cfg.WireMtlsTLSDir,
				CABundlePEM:       cfg.WireMtlsCABundlePEM,
				IdentitySecretARN: cfg.WireMtlsIdentitySecretARN,
			})
			if merr != nil {
				if !wireMtlsEnrollHintLogged && cfg.WireMtlsIdentitySecretARN == "" {
					wireMtlsEnrollHintLogged = true
					logger.Warn("wire mTLS enroll: CURLIX_AGENT_NATIVE_MTLS_IDENTITY_SECRET_ARN is not set — if " +
						"this task just replaced a previous one, the enrollment token was likely already " +
						"consumed by that earlier task and (with no identity secret to persist the issued " +
						"cert) this one has no way to reuse it; see " +
						"README.md#keeping-mtls-identity-alive-across-redeploys")
				}
				logger.Warn(fmt.Sprintf("wire mTLS enroll: %v (retrying)", merr))
				if !retryAfterFailure() {
					return nil
				}
				continue
			}
			if material != nil {
				material.ServerCABundlePEM = cfg.WireMtlsServerCABundlePEM
				material.ServerName = cfg.WireMtlsServerName
				tlsCfg, terr := material.ClientTLSConfig()
				if terr != nil {
					logger.Warn(fmt.Sprintf("wire mTLS material invalid: %v (retrying)", terr))
					if !retryAfterFailure() {
						return nil
					}
					continue
				}
				tlsCfg.NextProtos = []string{"curlix-native-tunnel"}
				wireTLS = tlsCfg
			}
		}

		conn, err := dialer.DialContext(ctx, "tcp", cfg.GatewayAddr)
		if err != nil {
			logger.Warn(fmt.Sprintf("dial gateway %s: %v (retrying)", cfg.GatewayAddr, err))
			if !retryAfterFailure() {
				return nil
			}
			continue
		}
		// A successful dial means the gateway is reachable again — reset the backoff clock so the
		// next *actual* failure starts escalating from the base again, rather than staying stuck at
		// whatever it climbed to during the outage that just ended.
		backoff = reconnectBaseBackoff
		mode := "no client cert yet (registration will be rejected)"
		if cfg.ReusableAgentKeyConfigured() {
			conn = tls.Client(conn, wireTLS)
			mode = "bearer"
		} else if wireTLS != nil {
			conn = tls.Client(conn, wireTLS)
			mode = "mTLS"
		}
		logger.Info(fmt.Sprintf("[tunnel] connected to gateway %s as %q (%s, masking: %s)", cfg.GatewayAddr, cfg.AgentID, mode, MaskingMode(cfg)))
		if err := ServeTunnelConn(ctx, conn, cfg, deps, logger); err != nil && ctx.Err() == nil {
			logger.Warn(fmt.Sprintf("tunnel session ended: %v (reconnecting)", err))
		}
		if !sleep(ctx, jitteredBackoff(reconnectBaseBackoff)) {
			return nil
		}
	}
	return nil
}

// ServeTunnelConn registers over an established gateway connection and serves inbound streams. It is
// separated from RunTunnel so tests can drive it over an in-memory pipe.
func ServeTunnelConn(ctx context.Context, conn net.Conn, cfg config.NativeProxy, deps Deps, logger *slog.Logger) error {
	if logger == nil {
		logger = slog.Default()
	}
	deps = deps.withDefaults(cfg)
	sess := tunnel.Client(conn)
	defer sess.Close()

	// Bound the handshake: cancel/timeout closes the session, unblocking SendControl and
	// NextControl (neither takes a context). The watcher exits once registration completes;
	// the steady-state ctx watcher below takes over from there.
	handshakeDone := make(chan struct{})
	var handshakeTimedOut atomic.Bool
	go func() {
		select {
		case <-ctx.Done():
			sess.Close()
		case <-time.After(tunnelRegisterTimeout):
			handshakeTimedOut.Store(true)
			sess.Close()
		case <-handshakeDone:
		}
	}()
	handshakeErr := func(err error) error {
		if handshakeTimedOut.Load() {
			return fmt.Errorf("gateway did not ack tunnel registration within %s: %w", tunnelRegisterTimeout, err)
		}
		return err
	}
	_ = conn.SetWriteDeadline(time.Now().Add(tunnelRegisterTimeout))
	if err := sess.SendControl(tunnel.Control{
		Kind:    tunnel.KindRegister,
		AgentID: cfg.AgentID,
		OrgID:   cfg.OrgID,
		Token:   cfg.AgentKey,
	}); err != nil {
		close(handshakeDone)
		return handshakeErr(err)
	}
	ack, err := sess.NextControl()
	close(handshakeDone)
	if err != nil {
		return handshakeErr(err)
	}
	if ack.Kind != tunnel.KindRegisterAck || !ack.OK {
		return fmt.Errorf("gateway rejected registration: %s", ack.Error)
	}
	_ = conn.SetWriteDeadline(time.Time{})
	logger.Info(fmt.Sprintf("[tunnel] registered with gateway as %q (org=%q)", cfg.AgentID, cfg.OrgID))

	go heartbeatLoop(ctx, sess)
	go func() {
		select {
		case <-ctx.Done():
			sess.Close()
		case <-sess.Closed():
		}
	}()

	for {
		st, err := sess.Accept()
		if err != nil {
			return err
		}
		go serveStream(ctx, st, sess, cfg, deps, logger)
	}
}

func serveStream(ctx context.Context, st *tunnel.Stream, sess *tunnel.Session, cfg config.NativeProxy, deps Deps, logger *slog.Logger) {
	// See RunListener's per-connection goroutine for why this matters: one stream's panic must
	// never take down the whole agent process, which would drop every other org/session tunneled
	// through this same gateway connection.
	defer recoverConn(logger, nil)
	defer st.Close()
	meta, err := tunnel.DecodeOpenMeta(st.Meta())
	if err != nil {
		logger.Error(fmt.Sprintf("stream open: bad meta: %v", err))
		return
	}
	if meta.Addr == "" || meta.DBType == "" {
		logger.Error(fmt.Sprintf("stream open: gateway sent no addr/db_type for target %q "+
			"(upgrade the gateway or check its CURLIX_GATEWAY_CONTROL_PLANE_URL)", meta.Target))
		return
	}
	logger.Debug(fmt.Sprintf("stream open: target %q db_type %q addr %q", meta.Target, meta.DBType, meta.Addr))
	if meta.DBType == "kubernetes" {
		serveK8sStreamGate(ctx, st, sess, meta, cfg, deps.K8sGate, logger)
		return
	}
	engine, err := deps.Engine(meta.DBType)
	if err != nil {
		logger.Error(fmt.Sprintf("stream open: %v", err))
		return
	}
	engine = deps.UpstreamTLS.configureEngine(engine, meta.DBType, meta.Addr)
	rawUpstream, err := deps.Dial(ctx, "tcp", meta.Addr)
	if err != nil {
		logger.Error(fmt.Sprintf("dial upstream %s: %v", meta.Addr, err))
		return
	}
	upstream := rawUpstream
	if deps.UpstreamTLS.enabled() {
		upstream, err = deps.UpstreamTLS.startUpstreamTLS(meta.DBType, rawUpstream, meta.Addr)
		if err != nil {
			_ = rawUpstream.Close()
			logger.Error(fmt.Sprintf("upstream TLS to %s: %v", meta.Addr, err))
			return
		}
	}
	defer upstream.Close()
	// Session activity metadata: the gateway already opened a control-plane session and
	// put its id on OpenMeta (see gateway.go's ServeClient) — build a recorder tagged with it so
	// direction/byte-count metadata is captured, then flushed once the session ends.
	// SessionReplayEnabled gates this independently of lifecycle recording itself.
	recorder := newReplayRecorder(meta, cfg)
	defer flushTranscript(recorder, sess, logger)
	defer flushReplayEvents(recorder, sess, logger)
	// meta.ResourceRoleID is already resolved server-side (native-targets, per gateway.go) and decoded
	// above — attaching it to ctx lets a mask.RoleOverlay in the chain select this connection's own
	// PII scope override (resource_roles.default_pii_scope) without proxyConn/the wire engines
	// needing any change (MaskRow already threads ctx through every layer).
	maskCtx := mask.WithResourceRoleID(ctx, meta.ResourceRoleID)
	if err := proxyConn(maskCtx, engine, st, upstream, wrapMaskerForReplay(recorder, deps.Masker), deps.Resolver, recorder); err != nil {
		logger.Debug(fmt.Sprintf("target %q session ended: %v", meta.Target, err))
	}
}

func heartbeatLoop(ctx context.Context, sess *tunnel.Session) {
	t := time.NewTicker(heartbeatInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-sess.Closed():
			return
		case <-t.C:
			if err := sess.SendControl(tunnel.Control{Kind: tunnel.KindHeartbeat}); err != nil {
				return
			}
		}
	}
}

// recoverConn stops a panic from propagating out of a per-connection goroutine, logging it instead
// of crashing the process. remote is the client's address for the log line when known (nil when not
// applicable, e.g. serveStream); both call sites defer this before any other per-connection defer,
// so it runs last during unwind — after client/upstream Close() has already happened.
func recoverConn(logger *slog.Logger, remote net.Addr) {
	r := recover()
	if r == nil {
		return
	}
	if logger == nil {
		logger = slog.Default()
	}
	if remote != nil {
		logger.Error(fmt.Sprintf("recovered from panic in connection from %s: %v\n%s", remote, r, debug.Stack()))
	} else {
		logger.Error(fmt.Sprintf("recovered from panic in connection handler: %v\n%s", r, debug.Stack()))
	}
}

// recoverBackground is recoverConn's counterpart for the periodic pull/push sync loops
// (startOverlaySync, startRecognizersSync, and internal/pathlabel/remotestore.Store.Start's own
// local equivalent) — none of these are per-connection, but the same reasoning applies: an
// unhandled parsing corner case on a malformed/adversarial control-plane response must only stop
// this one sync loop, not crash the whole agent process and every live database session sharing
// it. name identifies which loop panicked in the log line (e.g. "pii-overlay sync").
func recoverBackground(logger *slog.Logger, name string) {
	r := recover()
	if r == nil {
		return
	}
	if logger == nil {
		logger = slog.Default()
	}
	logger.Error(fmt.Sprintf("recovered from panic in %s: %v\n%s", name, r, debug.Stack()))
}

func sleep(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}

// columnClassifier builds the shared column classifier: customer
// mask.columns rules plus every PII-overlay column (a column the
// customer already declared for whole-cell masking is equally
// sensitive when derived from). Defaults cover the rest.
func columnClassifier(cfg config.NativeProxy) *mask.Classifier {
	rules := append([]mask.ColumnRule(nil), cfg.MaskColumns...)
	for col := range cfg.PIIOverlay {
		rules = append(rules, mask.ColumnRule{Match: col, Entity: "CUSTOM"})
	}
	clf, err := mask.NewClassifier(rules)
	if err != nil {
		clf, _ = mask.NewClassifier([]mask.ColumnRule{{Match: "*", Entity: "CUSTOM"}})
	}
	return clf
}
