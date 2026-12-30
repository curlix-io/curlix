// Package httplistener is the Curlix Agent HTTP listener for managed
// agents: a vendor sandbox whose only allowed host is this agent listener (in the
// customer network) calls a REST API through it, and the listener enforces
// caller identity, safety rules, and response masking before anything reaches
// the agent or the upstream.
//
// Flow per request:
//
//	caller token -> agent identity -> safety rules (read-only / write hold /
//	write block / path allow+block) -> local risk analyzer (score in audit;
//	optional hold/block thresholds that only tighten) -> upstream API ->
//	JSON response masking
//	(entities + fields) -> caller, with an audit record per decision.
//
// Fail-closed defaults: no caller token match = 401; writes are blocked
// unless the caller explicitly configures writeAction hold|allow; when
// masking is configured, a non-JSON (or unparseable) upstream body is
// refused instead of passed through; upstream errors never leak bodies.
//
// Approvals are local to this process in this release: a held write returns
// 202 with an approval_id, and an approver (separate token) approves or
// rejects it via /_curlix/approvals/{id}. There is no Cloud Control Plane
// approval integration yet — see docs/http-listener.md. Held requests live
// in memory only, expire after the configured TTL, and are lost on restart
// (the write then never runs).
//
// Audit records go to the configured logger (stdout in the agent) and never
// contain request/response payloads, query strings, or tokens. Paths are
// entity-masked before logging.
package httplistener

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/curlix-io/curlix/internal/accessgrant"
	"github.com/curlix-io/curlix/internal/analyzer"
	"github.com/curlix-io/curlix/internal/identity"
	"github.com/curlix-io/curlix/internal/listeneropts"
	"github.com/curlix-io/curlix/internal/mask"
	"github.com/curlix-io/curlix/internal/recording"
	"github.com/curlix-io/curlix/internal/safetyrules"
)

// Write actions for a caller.
const (
	WriteBlock = "block" // default: writes never reach the upstream
	WriteHold  = "hold"  // writes wait for local approval, caller gets an approval_id
	WriteAllow = "allow" // writes run immediately (explicit opt-in)
)

const (
	defaultMaxRequestBytes  = 1 << 20
	defaultMaxResponseBytes = 4 << 20
	defaultApprovalTTL      = 15 * time.Minute
	defaultMaxPending       = 256
	defaultUpstreamTimeout  = 30 * time.Second
)

// Safety Rules bound what one caller identity may do. The zero value is
// read-only with writes blocked.
type SafetyRules struct {
	// ReadOnly, when true, blocks every non-read method regardless of
	// WriteAction. When false, WriteAction decides.
	ReadOnly bool `json:"readOnly,omitempty"`
	// WriteAction: block (default) | hold | allow.
	WriteAction string `json:"writeAction,omitempty"`
	// AllowedPaths, when non-empty, restricts to matching path patterns
	// (exact, or prefix with a trailing /*). BlockedPaths always wins.
	AllowedPaths []string `json:"allowedPaths,omitempty"`
	BlockedPaths []string `json:"blockedPaths,omitempty"`
	// AllowedMethods, when non-empty, restricts to these methods
	// (case-insensitive). Applied before the read/write decision.
	AllowedMethods []string `json:"allowedMethods,omitempty"`
	// DenyWords are action names blocked before anything reaches the
	// upstream, matched normalized across spellings: one word covers the
	// CLI verb (terminate-instances), the Query/JSON API action
	// (Action=TerminateInstances), and the REST shape (DELETE
	// /clusters/c1, DELETE /my-bucket). Checked first, reads included,
	// so a destructive action sent as GET/POST still blocks; read
	// actions with different names (DescribeInstances, GET /) pass.
	DenyWords []string `json:"denyWords,omitempty"`
}

// Caller is one managed-agent identity, authenticated either by a
// bearer token or by an OIDC-issued JWT (exactly one). With OIDC, any
// verified subject in one of the configured groups maps to this
// caller's safety rules (RBAC); the subject lands in the audit record.
type Caller struct {
	Name  string           `json:"name"`
	Token string           `json:"token,omitempty"`
	OIDC  *identity.Config `json:"oidc,omitempty"`
	// RequireGrant additionally requires a current approved access
	// grant for (subject, listener name); see internal/accessgrant.
	// The agent refuses to start such a listener without the grant
	// service configured (fail closed).
	RequireGrant bool        `json:"requireGrant,omitempty"`
	SafetyRules  SafetyRules `json:"safetyRules,omitempty"`
}

// Analyzer configures local rules-based risk scoring for every request.
// Scoring always runs and lands in the audit record (risk_score,
// risk_level, risk_rules; never payload text). HoldAt/BlockAt are score
// thresholds (1..100) that additionally hold a request for local approval
// or block it outright; zero disables that action, so with neither set
// the analyzer is audit-only. Safety Rules stay the floor: a safety rule
// block always wins, and the analyzer can only tighten an allowed or
// held request, never loosen one.
type Analyzer struct {
	HoldAt  int `json:"holdAt,omitempty"`
	BlockAt int `json:"blockAt,omitempty"`
}

func (a Analyzer) thresholds() analyzer.Thresholds {
	return analyzer.Thresholds{HoldAt: a.HoldAt, BlockAt: a.BlockAt}
}

// Masking configures JSON response masking. Entities are detector entity
// types (EMAIL_ADDRESS, US_SSN, CREDIT_CARD, PHONE_NUMBER, IP_ADDRESS,
// IBAN_CODE, CRYPTO); empty means the detector default set. Fields are JSON
// object keys masked at any depth (case-insensitive). Masking is active
// when Enabled is nil/true and at least one of Entities/Fields is set, or
// when Entities is explicitly ["*"] for the full default set.
type Masking struct {
	Enabled     *bool          `json:"enabled,omitempty"`
	Entities    []string       `json:"entities,omitempty"`
	Fields      []string       `json:"fields,omitempty"`
	Anonymizers map[string]any `json:"anonymizers,omitempty"`
}

func (m Masking) active() bool {
	if m.Enabled != nil && !*m.Enabled {
		return false
	}
	return len(m.Entities) > 0 || len(m.Fields) > 0 || len(m.Anonymizers) > 0
}

// Config is one HTTP listener. It is authored as agent.httpListeners[] in
// the nested YAML config (tokens as {env:}/{file:} secret refs) and carried
// to the agent as JSON; see internal/config.
type Config struct {
	listeneropts.Options
	Name     string `json:"name"`
	Listen   string `json:"listen"`
	Upstream string `json:"upstream"` // base URL, e.g. https://api.internal:8443/v1
	// UpstreamToken, when set, is sent to the upstream as a bearer token.
	// The caller's token is never forwarded.
	UpstreamToken string   `json:"upstreamToken,omitempty"`
	Callers       []Caller `json:"callers"`
	Masking       Masking  `json:"masking,omitempty"`
	Analyzer      Analyzer `json:"analyzer,omitempty"`
	// RulePolicy is the typed Safety Rule policy (policy.mode /
	// policy.rules in the simple YAML, rulePolicy in the advanced
	// form). http_resource, http_header, pii, and metadata rules
	// judge the request before the upstream; http_status and
	// response-phase http_header rules judge the upstream response
	// before the caller. Observe mode audits would-deny/would-hold
	// and forwards; caller safety rules and analyzer thresholds
	// keep enforcing in both modes.
	RulePolicy safetyrules.Policy `json:"rulePolicy,omitempty"`
	// ApproverToken guards /_curlix/approvals/*. Empty disables the
	// approval endpoints (held writes then only expire — fail closed).
	ApproverToken string `json:"approverToken,omitempty"`
	// ApproverOIDC, when set, also lets a verified OIDC subject in a
	// configured group approve/reject held writes.
	ApproverOIDC     *identity.Config `json:"approverOidc,omitempty"`
	ApprovalTTL      string           `json:"approvalTtl,omitempty"` // Go duration, default 15m
	MaxPending       int              `json:"maxPending,omitempty"`
	MaxRequestBytes  int64            `json:"maxRequestBytes,omitempty"`
	MaxResponseBytes int64            `json:"maxResponseBytes,omitempty"`
	UpstreamTimeout  string           `json:"upstreamTimeout,omitempty"` // Go duration, default 30s
	// UpstreamInsecureSkipVerify is development-only.
	UpstreamInsecureSkipVerify bool `json:"upstreamInsecureSkipVerify,omitempty"`
	// UpstreamCAPEM is the trust.ca_file/ca_dir root bundle for
	// upstream TLS verification (injected by the config layer).
	UpstreamCAPEM string `json:"upstreamCaPem,omitempty"`
}

// ParseConfigs decodes and validates the listener list JSON.
func ParseConfigs(raw string) ([]Config, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	var cfgs []Config
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfgs); err != nil {
		return nil, fmt.Errorf("http listeners config: %w", err)
	}
	seen := map[string]bool{}
	for i := range cfgs {
		if err := cfgs[i].Validate(); err != nil {
			return nil, fmt.Errorf("httpListeners[%d]: %w", i, err)
		}
		if seen[cfgs[i].Name] {
			return nil, fmt.Errorf("httpListeners[%d]: duplicate listener name %q", i, cfgs[i].Name)
		}
		seen[cfgs[i].Name] = true
	}
	return cfgs, nil
}

// Validate checks one listener config; every problem is a startup error
// (fail closed rather than running a half-configured listener).
func (c *Config) Validate() error {
	if strings.TrimSpace(c.Name) == "" {
		return errors.New("name is required")
	}
	if err := c.Options.Validate(c.Listen); err != nil {
		return err
	}
	u, err := url.Parse(c.Upstream)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("upstream %q must be an http(s) base URL", c.Upstream)
	}
	if u.User != nil {
		return errors.New("upstream URL must not embed credentials; use upstreamToken")
	}
	if err := listeneropts.ValidateUpstreamCA(c.UpstreamCAPEM, c.UpstreamInsecureSkipVerify); err != nil {
		return err
	}
	if len(c.Callers) == 0 {
		return errors.New("at least one caller is required (no anonymous access)")
	}
	names := map[string]bool{}
	for i, caller := range c.Callers {
		if strings.TrimSpace(caller.Name) == "" {
			return fmt.Errorf("callers[%d]: name is required", i)
		}
		if names[caller.Name] {
			return fmt.Errorf("callers[%d]: duplicate caller name %q", i, caller.Name)
		}
		names[caller.Name] = true
		googleCaller := c.GoogleIdentity != nil && caller.Name == c.GoogleIdentity.CallerName()
		if caller.Token == "" && caller.OIDC == nil && !googleCaller {
			return fmt.Errorf("callers[%d] %q: set exactly one of token or oidc", i, caller.Name)
		}
		if caller.Token != "" && caller.OIDC != nil {
			return fmt.Errorf("callers[%d] %q: set exactly one of token or oidc", i, caller.Name)
		}
		if caller.Token != "" && len(caller.Token) < 16 {
			return fmt.Errorf("callers[%d] %q: token must be at least 16 characters (use a secret ref)", i, caller.Name)
		}
		if caller.OIDC != nil {
			if err := caller.OIDC.Validate(); err != nil {
				return fmt.Errorf("callers[%d] %q: %w", i, caller.Name, err)
			}
		}
		switch strings.ToLower(caller.SafetyRules.WriteAction) {
		case "", WriteBlock, WriteHold, WriteAllow:
		default:
			return fmt.Errorf("callers[%d] %q: writeAction %q (want block, hold, or allow)", i, caller.Name, caller.SafetyRules.WriteAction)
		}
		for _, p := range append(append([]string{}, caller.SafetyRules.AllowedPaths...), caller.SafetyRules.BlockedPaths...) {
			if !strings.HasPrefix(p, "/") {
				return fmt.Errorf("callers[%d] %q: path pattern %q must start with /", i, caller.Name, p)
			}
		}
		for _, w := range caller.SafetyRules.DenyWords {
			if normalizeAction(w) == "" {
				return fmt.Errorf("callers[%d] %q: denyWords entry %q has no action name", i, caller.Name, w)
			}
		}
	}
	if c.ApproverToken != "" && len(c.ApproverToken) < 16 {
		return errors.New("approverToken must be at least 16 characters (use a secret ref)")
	}
	if c.ApproverOIDC != nil {
		if err := c.ApproverOIDC.Validate(); err != nil {
			return fmt.Errorf("approverOidc: %w", err)
		}
	}
	if c.ApprovalTTL != "" {
		if _, err := time.ParseDuration(c.ApprovalTTL); err != nil {
			return fmt.Errorf("approvalTtl: %w", err)
		}
	}
	if c.UpstreamTimeout != "" {
		if _, err := time.ParseDuration(c.UpstreamTimeout); err != nil {
			return fmt.Errorf("upstreamTimeout: %w", err)
		}
	}
	if !c.Analyzer.thresholds().Validate() {
		return errors.New("analyzer holdAt/blockAt must be 1..100 with holdAt below blockAt")
	}
	for _, e := range c.Masking.Entities {
		if !knownEntity(e) {
			return fmt.Errorf("masking entity %q is not a detector entity (want one of %s, or *)", e, strings.Join(KnownEntities(), ", "))
		}
	}
	if err := mask.ValidateAnonymizers(c.Masking.Anonymizers); err != nil {
		return err
	}
	if c.GoogleIdentity != nil && !names[c.GoogleIdentity.CallerName()] {
		return fmt.Errorf("google_identity caller %q matches no configured caller; add a callers entry with that name (its safety rules apply to verified Google subjects)", c.GoogleIdentity.CallerName())
	}
	if c.CredentialPool != nil && c.UpstreamToken != "" {
		return errors.New("set only one of upstreamToken or credentialPool (one upstream credential source)")
	}
	if c.MaskOverride != nil {
		for _, e := range c.MaskOverride.Entities {
			if !knownEntity(e) {
				return fmt.Errorf("mask_override entity %q is not a detector entity (want one of %s, or *)", e, strings.Join(KnownEntities(), ", "))
			}
		}
	}
	effective, err := c.Options.EffectivePolicy(c.RulePolicy)
	if err != nil {
		return err
	}
	if effective.HasHoldFor(safetyrules.TypeHTTPResource, safetyrules.TypeHTTPStatus,
		safetyrules.TypeHTTPHeader, safetyrules.TypePII, safetyrules.TypeMetadata) &&
		c.ApproverToken == "" && c.ApproverOIDC == nil {
		return errors.New("a hold Safety Rule needs approverToken or approverOidc so a human can decide")
	}
	return nil
}

// EffectivePolicy is the global rule policy merged with this
// listener's tighten-only override.
func (c Config) EffectivePolicy() safetyrules.Policy {
	effective, _ := c.Options.EffectivePolicy(c.RulePolicy) // validated
	return effective
}

// KnownEntities lists detector entity types usable in masking.entities.
func KnownEntities() []string {
	return mask.LocalEntities()
}

func knownEntity(e string) bool {
	if e == "*" {
		return true
	}
	for _, k := range KnownEntities() {
		if strings.EqualFold(e, k) {
			return true
		}
	}
	return false
}

func (c Config) approvalTTL() time.Duration {
	if d, err := time.ParseDuration(c.ApprovalTTL); err == nil && d > 0 {
		return d
	}
	return defaultApprovalTTL
}

func (c Config) upstreamTimeout() time.Duration {
	if d, err := time.ParseDuration(c.UpstreamTimeout); err == nil && d > 0 {
		return d
	}
	return defaultUpstreamTimeout
}

type pending struct {
	id        string
	caller    string
	subject   string
	method    string
	path      string
	rawQuery  string
	headers   http.Header
	body      []byte
	createdAt time.Time
	expiresAt time.Time
	status    string // pending | approved | rejected | expired | executed | failed
	risk      analyzer.Result
	// kind request holds the call before the upstream; kind
	// response holds an already-fetched (masked) upstream response
	// matched by an http_status / response http_header hold rule.
	// Approving a response hold releases the stored response to
	// the approver, mirroring request-hold execution; the caller
	// polls status. Stored bodies are dropped on decision/expiry.
	kind        string
	respStatus  int
	respHeaders http.Header
	respBody    []byte
}

// Server is one running listener. Construct with New, serve with Run or
// mount Handler() in tests.
type Server struct {
	cfg        Config
	audit      *slog.Logger
	client     *http.Client
	masker     *mask.Local // response entity masking (nil when inactive)
	pathMasker *mask.Local // audit path masking, always on
	fields     map[string]bool
	verifiers  map[string]*identity.Verifier // caller name -> OIDC verifier
	approverV  *identity.Verifier
	google     GoogleVerifier
	pool       *listeneropts.Pool
	policy     safetyrules.Policy // effective: global + tighten-only override
	recorder   *recording.Store
	grants     *accessgrant.Service

	mu      sync.Mutex
	pending map[string]*pending
	now     func() time.Time
}

// Options customizes a Server (tests inject a client / clock).
type Options struct {
	Audit    *slog.Logger
	Client   *http.Client
	Now      func() time.Time
	Recorder *recording.Store
	Grants   *accessgrant.Service
	// GoogleVerifier overrides the Google ID-token verifier
	// (tests inject a local-JWKS verifier).
	GoogleVerifier GoogleVerifier
}

// GoogleVerifier verifies one Google ID token.
type GoogleVerifier interface {
	Verify(ctx context.Context, token string) (identity.Identity, error)
}

// New validates cfg and builds a Server. Audit defaults to stdout JSON.
func New(cfg Config, opts Options) (*Server, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	audit := opts.Audit
	if audit == nil {
		audit = slog.New(slog.NewJSONHandler(stdout{}, nil))
	}
	client := opts.Client
	if client == nil {
		client = defaultClient(cfg)
	}
	for _, caller := range cfg.Callers {
		if caller.RequireGrant && opts.Grants == nil {
			return nil, fmt.Errorf("caller %q requires an access grant but agent.accessGrants is not configured", caller.Name)
		}
	}
	cfg.RulePolicy = cfg.RulePolicy.Normalized()
	cfg.Masking.Entities, cfg.Masking.Fields = cfg.Options.MergeMaskOverride(cfg.Masking.Entities, cfg.Masking.Fields)
	s := &Server{
		cfg: cfg, audit: audit, client: client, verifiers: map[string]*identity.Verifier{},
		pathMasker: mask.NewLocal(mask.LocalConfig{Anonymizers: cfg.Masking.Anonymizers, ConnectionKey: cfg.Name}),
		pending:    map[string]*pending{},
		now:        opts.Now,
		recorder:   opts.Recorder,
		grants:     opts.Grants,
		policy:     cfg.EffectivePolicy(),
	}
	if cfg.CredentialPool != nil {
		// Validate() above already accepted the pool config.
		s.pool, _ = listeneropts.NewPool(*cfg.CredentialPool, opts.Now)
	}
	if cfg.GoogleIdentity != nil {
		if opts.GoogleVerifier != nil {
			s.google = opts.GoogleVerifier
		} else {
			// Validate() above already accepted the google config;
			// issuer/JWKS are pinned constants.
			s.google, _ = identity.NewGoogleVerifier(*cfg.GoogleIdentity, nil, opts.Now)
		}
	}
	if s.now == nil {
		s.now = time.Now
	}
	for _, caller := range cfg.Callers {
		if caller.OIDC == nil {
			continue
		}
		v, err := newIdentityVerifier(*caller.OIDC, nil, s.now)
		if err != nil {
			return nil, fmt.Errorf("caller %q: %w", caller.Name, err)
		}
		s.verifiers[caller.Name] = v
	}
	if cfg.ApproverOIDC != nil {
		v, err := newIdentityVerifier(*cfg.ApproverOIDC, nil, s.now)
		if err != nil {
			return nil, fmt.Errorf("approverOidc: %w", err)
		}
		s.approverV = v
	}
	if cfg.Masking.active() {
		entities := cfg.Masking.Entities
		if len(entities) == 1 && entities[0] == "*" {
			entities = nil // detector default set
		}
		upper := make([]string, 0, len(entities))
		for _, e := range entities {
			upper = append(upper, strings.ToUpper(e))
		}
		s.masker = mask.NewLocal(mask.LocalConfig{Entities: upper, Anonymizers: cfg.Masking.Anonymizers, ConnectionKey: cfg.Name})
		s.fields = map[string]bool{}
		for _, f := range cfg.Masking.Fields {
			s.fields[strings.ToLower(strings.TrimSpace(f))] = true
		}
	}
	return s, nil
}

type stdout struct{}

func (stdout) Write(p []byte) (int, error) { return fmt.Print(string(p)) }

// Seams for fault-injection tests of Run's shutdown paths. The
// verifier seam covers New's defensive error branches: cfg.Validate
// already validates both OIDC configs, so identity.NewVerifier
// cannot fail on them today.
var (
	listenAndServe      = func(srv *http.Server, ln net.Listener) error { return srv.Serve(ln) }
	shutdownTimeout     = 5 * time.Second
	newIdentityVerifier = identity.NewVerifier
)

// Run serves until ctx is cancelled.
func (s *Server) Run(ctx context.Context) error {
	ln, err := s.cfg.Options.Listen(s.cfg.Listen)
	if err != nil {
		return fmt.Errorf("http listener %q listen: %w", s.cfg.Name, err)
	}
	idle := s.cfg.Options.Idle()
	if idle <= 0 {
		idle = 2 * time.Minute
	}
	srv := &http.Server{
		Addr:              s.cfg.Listen,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       idle,
	}
	errCh := make(chan error, 1)
	go func() { errCh <- listenAndServe(srv, ln) }()
	s.audit.Info("http listener started",
		"event", "listener_start", "listener", s.cfg.Name,
		"listen", s.cfg.Listen, "upstream_host", upstreamHost(s.cfg.Upstream),
		"callers", callerNames(s.cfg.Callers), "masking", s.masker != nil,
		"approvals", s.cfg.ApproverToken != "" || s.cfg.ApproverOIDC != nil)
	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			return err
		}
		// Drain the serve goroutine so its result is not lost; a clean
		// shutdown reports ErrServerClosed, anything else is real.
		if err := <-errCh; !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	case err := <-errCh:
		// Nothing else closes srv, so this is a real serve failure
		// (ErrServerClosed only follows the Shutdown path above).
		return err
	}
}

// RunAll starts every listener and blocks until ctx ends or one fails.
func RunAll(ctx context.Context, cfgs []Config, audit *slog.Logger) error {
	return RunAllOpts(ctx, cfgs, Options{Audit: audit})
}

// RunAllOpts is RunAll with shared recording / access-grant services.
func RunAllOpts(ctx context.Context, cfgs []Config, opts Options) error {
	if len(cfgs) == 0 {
		<-ctx.Done()
		return nil
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	errCh := make(chan error, len(cfgs))
	for _, cfg := range cfgs {
		srv, err := New(cfg, opts)
		if err != nil {
			return err
		}
		go func() { errCh <- srv.Run(ctx) }()
	}
	select {
	case <-ctx.Done():
		return nil
	case err := <-errCh:
		return err
	}
}

func callerNames(callers []Caller) []string {
	names := make([]string, 0, len(callers))
	for _, c := range callers {
		names = append(names, c.Name)
	}
	sort.Strings(names)
	return names
}

func upstreamHost(raw string) string {
	if u, err := url.Parse(raw); err == nil {
		return u.Host
	}
	return ""
}

// Handler is the listener's HTTP handler.
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(s.serve)
}

// record captures one governed-call decision in the session log
// when recording is configured. The session comes from the caller's
// X-Curlix-Session-Id header, else one session per caller+listener.
// Summary carries the decision reason only, never payloads.
func (s *Server) record(r *http.Request, caller, subject, decision string, status int, risk analyzer.Result, summary string) error {
	if s.recorder == nil {
		return nil
	}
	session := r.Header.Get("X-Curlix-Session-Id")
	if session == "" {
		session = "http-" + s.cfg.Name + "-" + caller
	}
	actor := subject
	if actor == "" {
		actor = caller
	}
	if actor == "" {
		actor = "unauthenticated"
	}
	_, err := s.recorder.Record(recording.Input{
		SessionID: session,
		Actor:     actor,
		Resource:  s.cfg.Name,
		Protocol:  "http",
		Action:    r.Method + " " + s.maskedPath(r.URL.Path),
		Decision:  decision,
		Status:    status,
		RiskScore: risk.Score,
		Summary:   summary,
	})
	return err
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	start := s.now()
	if r.URL.Path == "/_curlix/healthz" && r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "listener": s.cfg.Name})
		return
	}
	if strings.HasPrefix(r.URL.Path, "/_curlix/approvals/") {
		s.serveApproval(w, r, start)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/_curlix/") {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "not_found"})
		return
	}

	caller, subject, ok := s.authenticate(r)
	if !ok {
		_ = s.record(r, "", "", "deny_unauthenticated", http.StatusUnauthorized, analyzer.Result{}, "")
		s.auditEvent(start, "", r.Method, r.URL.Path, "deny_unauthenticated", http.StatusUnauthorized, nil)
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized", "detail": "caller token or OIDC JWT required"})
		return
	}
	if identity, configured, ierr := s.cfg.Options.Identity(r); configured {
		if ierr != nil {
			_ = s.record(r, caller.Name, "", "deny_identity", http.StatusForbidden, analyzer.Result{}, ierr.Error())
			s.auditEvent(start, caller.Name, r.Method, r.URL.Path, "deny_identity", http.StatusForbidden, nil)
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "identity_refused", "detail": ierr.Error()})
			return
		}
		subject = identity
	}
	if caller.RequireGrant {
		granted, gerr := s.grants.Check(subject, s.cfg.Name)
		if gerr != nil || !granted {
			_ = s.record(r, caller.Name, subject, "deny_no_grant", http.StatusForbidden, analyzer.Result{}, "no current approved access grant")
			s.auditEvent(start, caller.Name, r.Method, r.URL.Path, "deny_no_grant", http.StatusForbidden, nil)
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "no_access_grant", "detail": "a current approved access grant is required for this caller"})
			return
		}
	}
	maxReq := s.cfg.MaxRequestBytes
	if maxReq <= 0 {
		maxReq = defaultMaxRequestBytes
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxReq+1))
	if err != nil || int64(len(body)) > maxReq {
		_ = s.record(r, caller.Name, subject, "deny_request_too_large", http.StatusRequestEntityTooLarge, analyzer.Result{}, "")
		s.auditEvent(start, caller.Name, r.Method, r.URL.Path, "deny_request_too_large", http.StatusRequestEntityTooLarge, nil)
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": "request_too_large"})
		return
	}

	risk := analyzer.AnalyzeHTTP(r.Method, r.URL.Path)
	decision, reason := decideRequest(caller.SafetyRules, r.Method, r.URL.Path, r.URL.RawQuery, r.Header.Get("X-Amz-Target"), body)
	if decision == decisionAllow {
		// The analyzer only tightens: safety rule blocks stay final.
		switch s.cfg.Analyzer.thresholds().Decide(risk.Score) {
		case analyzer.ActionBlock:
			extra := riskExtra(risk)
			extra["reason"] = "risk score at or above analyzer blockAt"
			_ = s.record(r, caller.Name, subject, "block_analyzer", http.StatusForbidden, risk, "risk score at or above analyzer blockAt")
			s.auditEvent(start, caller.Name, r.Method, r.URL.Path, "block_analyzer", http.StatusForbidden, extra)
			writeRiskHeaders(w, risk)
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "blocked_by_analyzer", "risk_score": risk.Score, "risk_level": risk.Level, "risk_rules": risk.Rules()})
			return
		case analyzer.ActionHold:
			decision, reason = decisionHold, "risk score at or above analyzer holdAt"
		}
	}
	// Typed Safety Rules tighten the decision above: deny wins
	// over a hold, hold turns an allow into a hold, observe audits
	// would-deny/would-hold and forwards with the decision above
	// unchanged (caller rules and thresholds still enforce).
	var ruleMatch *safetyrules.Match
	if !s.policy.Empty() {
		m, merr := s.policy.MatchHTTPRequest(r.Method, r.URL.Path, r.URL.RawQuery, r.Header, body, s.httpMetadata(caller.Name, subject, r))
		if merr != nil {
			_ = s.record(r, caller.Name, subject, "deny_safety_rule_unavailable", http.StatusServiceUnavailable, risk, "safety rule scan unavailable")
			s.auditEvent(start, caller.Name, r.Method, r.URL.Path, "deny_safety_rule_unavailable", http.StatusServiceUnavailable, riskExtra(risk))
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "safety_rule_unavailable", "detail": "a Safety Rule could not be evaluated; call refused"})
			return
		}
		ruleMatch = m
		if ruleMatch != nil && s.policy.Observe() {
			would := "would_deny"
			if ruleMatch.Rule.Action == safetyrules.ActionHold {
				would = "would_hold"
			}
			extra := riskExtra(risk)
			for k, v := range ruleExtra(ruleMatch) {
				extra[k] = v
			}
			_ = s.record(r, caller.Name, subject, would, 0, risk, "safety_rule="+ruleMatch.Rule.Name+" "+ruleMatch.Detail)
			s.auditEvent(start, caller.Name, r.Method, r.URL.Path, would, 0, extra)
			ruleMatch = nil
		} else if ruleMatch != nil && ruleMatch.Rule.Action == safetyrules.ActionDeny {
			extra := riskExtra(risk)
			for k, v := range ruleExtra(ruleMatch) {
				extra[k] = v
			}
			extra["reason"] = ruleMatch.Message()
			_ = s.record(r, caller.Name, subject, "block", http.StatusForbidden, risk, "safety_rule="+ruleMatch.Rule.Name+" "+ruleMatch.Detail)
			s.auditEvent(start, caller.Name, r.Method, r.URL.Path, "block", http.StatusForbidden, extra)
			writeRiskHeaders(w, risk)
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "blocked_by_safety_rules", "detail": ruleMatch.Message(), "safety_rule": ruleMatch.Rule.Name})
			return
		} else if ruleMatch != nil && decision == decisionAllow {
			decision, reason = decisionHold, ruleMatch.Message()
		}
	}
	switch decision {
	case decisionBlock:
		extra := riskExtra(risk)
		for k, v := range ruleExtra(ruleMatch) {
			extra[k] = v
		}
		extra["reason"] = reason
		_ = s.record(r, caller.Name, subject, "block", http.StatusForbidden, risk, reason)
		s.auditEvent(start, caller.Name, r.Method, r.URL.Path, "block", http.StatusForbidden, extra)
		writeRiskHeaders(w, risk)
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "blocked_by_safety_rules", "detail": reason})
		return
	case decisionHold:
		p, err := s.hold(caller.Name, subject, r, body, risk)
		if err != nil {
			extra := riskExtra(risk)
			extra["reason"] = err.Error()
			_ = s.record(r, caller.Name, subject, "deny_hold_unavailable", http.StatusServiceUnavailable, risk, err.Error())
			s.auditEvent(start, caller.Name, r.Method, r.URL.Path, "deny_hold_unavailable", http.StatusServiceUnavailable, extra)
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "approval_unavailable", "detail": err.Error()})
			return
		}
		extra := riskExtra(risk)
		for k, v := range ruleExtra(ruleMatch) {
			extra[k] = v
		}
		extra["approval_id"] = p.id
		if reason != "" {
			extra["reason"] = reason
		}
		_ = s.record(r, caller.Name, subject, "hold", http.StatusAccepted, risk, "approval_id="+p.id+" "+reason)
		s.auditEvent(start, caller.Name, r.Method, r.URL.Path, "hold", http.StatusAccepted, extra)
		writeRiskHeaders(w, risk)
		writeJSON(w, http.StatusAccepted, map[string]any{
			"status": "pending_approval", "approval_id": p.id,
			"listener": s.cfg.Name, "caller": caller.Name,
			"method": r.Method, "path": s.maskedPath(r.URL.Path),
			"risk_score": risk.Score, "risk_level": risk.Level, "risk_rules": risk.Rules(),
			"expires_at": p.expiresAt.UTC().Format(time.RFC3339),
		})
		return
	}
	if err := s.record(r, caller.Name, subject, "allow", 0, risk, ""); err != nil {
		s.auditEvent(start, caller.Name, r.Method, r.URL.Path, "deny_recording_unavailable", http.StatusServiceUnavailable, riskExtra(risk))
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "recording_unavailable", "detail": "session recording is configured but unavailable; call refused"})
		return
	}
	s.proxy(w, r, caller.Name, subject, r.Method, r.URL.Path, r.URL.RawQuery, r.Header, body, start, "", risk)
}

// httpMetadata feeds metadata Safety Rules: caller, listener,
// method, subject, plus X-Curlix-Metadata-<key> request headers
// (key lowercased, '-' becomes '_'). Values are judged by glob
// pattern only and never audited.
func (s *Server) httpMetadata(caller, subject string, r *http.Request) map[string]string {
	md := map[string]string{
		"caller": caller, "listener": s.cfg.Name,
		"method": strings.ToLower(r.Method), "protocol": "http",
	}
	if subject != "" {
		md["subject"] = subject
	}
	for k, vs := range r.Header {
		if strings.HasPrefix(http.CanonicalHeaderKey(k), "X-Curlix-Metadata-") && len(vs) > 0 {
			key := strings.ToLower(strings.TrimPrefix(http.CanonicalHeaderKey(k), "X-Curlix-Metadata-"))
			md[strings.ReplaceAll(key, "-", "_")] = vs[0]
		}
	}
	// Operator labels overwrite caller-supplied metadata: a caller
	// cannot spoof env=prod into a metadata rule. Reserved keys
	// (caller/listener/method/protocol/subject) stay authoritative.
	reserved := map[string]string{}
	for _, k := range []string{"caller", "listener", "method", "protocol", "subject"} {
		if v, ok := md[k]; ok {
			reserved[k] = v
		}
	}
	for k, v := range s.cfg.Labels {
		md[k] = v
	}
	for k, v := range reserved {
		md[k] = v
	}
	return md
}

// ruleExtra is the audit shape for a typed Safety Rule match: rule
// name/type/action/detail only, never payload or the operator
// message.
func ruleExtra(m *safetyrules.Match) map[string]any {
	if m == nil {
		return nil
	}
	return map[string]any{
		"safety_rule": m.Rule.Name, "safety_rule_type": m.Rule.Type,
		"safety_rule_action": m.Rule.Action, "safety_rule_detail": m.Detail,
	}
}

type decision int

const (
	decisionAllow decision = iota
	decisionBlock
	decisionHold
)

func isReadMethod(m string) bool {
	switch strings.ToUpper(m) {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	}
	return false
}

// normalizeAction lowercases and strips non-alphanumerics, so
// terminate-instances and TerminateInstances both become
// terminateinstances.
func normalizeAction(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func singularToken(t string) string {
	if len(t) > 1 && strings.HasSuffix(t, "s") {
		return t[:len(t)-1]
	}
	return t
}

// actionCandidates returns the normalized action names a request could be
// invoking: every token, concatenations of up to three consecutive tokens
// (CLI terminate instances, delete db instance), singularized forms (REST
// clusters -> cluster), and method+token pairs (DELETE /my-bucket ->
// deletebucket, DELETE /clusters/c1 -> deletecluster). Query/JSON actions
// arrive as single tokens (Action=TerminateInstances).
func actionCandidates(text string) map[string]bool {
	tokens := strings.FieldsFunc(strings.ToLower(text), func(r rune) bool {
		return !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'))
	})
	candidates := map[string]bool{}
	for i := range tokens {
		joined := ""
		for j := i; j < len(tokens) && j < i+3; j++ {
			joined += tokens[j]
			candidates[joined] = true
			candidates[joined[:len(joined)-len(tokens[j])]+singularToken(tokens[j])] = true
		}
	}
	if len(tokens) > 0 {
		switch tokens[0] {
		case "get", "head", "options", "post", "put", "patch", "delete":
			for _, token := range tokens[1:] {
				candidates[tokens[0]+token] = true
				candidates[tokens[0]+singularToken(token)] = true
			}
		}
	}
	return candidates
}

// denyWordMatch returns the first configured deny word the request invokes,
// or "". The word is config, never payload, so it is safe in audit records.
func denyWordMatch(words []string, method, path, rawQuery, target string, body []byte) string {
	if len(words) == 0 {
		return ""
	}
	text := method + " " + path + " " + rawQuery + " " + target + " " + string(body)
	candidates := actionCandidates(text)
	for _, w := range words {
		if n := normalizeAction(w); n != "" && candidates[n] {
			return w
		}
	}
	return ""
}

// decideRequest checks denyWords first (reads included), then decide.
func decideRequest(g SafetyRules, method, path, rawQuery, target string, body []byte) (decision, string) {
	if w := denyWordMatch(g.DenyWords, method, path, rawQuery, target, body); w != "" {
		return decisionBlock, "action is denied for this caller: " + w
	}
	return decide(g, method, path)
}

// decide applies safetyRules. Order: blocked paths, allowed paths, allowed
// methods, then read/write. Anything unrecognized is a write.
func decide(g SafetyRules, method, path string) (decision, string) {
	for _, p := range g.BlockedPaths {
		if pathMatch(p, path) {
			return decisionBlock, "path is blocked for this caller"
		}
	}
	if len(g.AllowedPaths) > 0 {
		matched := false
		for _, p := range g.AllowedPaths {
			if pathMatch(p, path) {
				matched = true
				break
			}
		}
		if !matched {
			return decisionBlock, "path is not in this caller's allowed paths"
		}
	}
	if len(g.AllowedMethods) > 0 {
		matched := false
		for _, m := range g.AllowedMethods {
			if strings.EqualFold(m, method) {
				matched = true
				break
			}
		}
		if !matched {
			return decisionBlock, "method is not allowed for this caller"
		}
	}
	if isReadMethod(method) {
		return decisionAllow, ""
	}
	if g.ReadOnly {
		return decisionBlock, "caller is read-only"
	}
	switch strings.ToLower(g.WriteAction) {
	case WriteAllow:
		return decisionAllow, ""
	case WriteHold:
		return decisionHold, ""
	default: // "", block, anything else: fail closed
		return decisionBlock, "writes are blocked for this caller"
	}
}

// pathMatch: exact match, or prefix match when the pattern ends in /*.
func pathMatch(pattern, path string) bool {
	if strings.HasSuffix(pattern, "/*") {
		prefix := strings.TrimSuffix(pattern, "*") // keeps trailing /
		return path == strings.TrimSuffix(prefix, "/") || strings.HasPrefix(path, prefix)
	}
	return pattern == path
}

// authenticate resolves the caller identity: a static bearer token,
// or an OIDC JWT verified against the caller's issuer/groups. It
// returns the caller and the audit subject (caller name for token
// callers, token sub for OIDC callers).
func (s *Server) authenticate(r *http.Request) (Caller, string, bool) {
	token := s.cfg.Options.CallerToken(r)
	if token == "" {
		return Caller{}, "", false
	}
	for _, caller := range s.cfg.Callers {
		if caller.Token != "" && tokenEqual(token, caller.Token) {
			return caller, caller.Name, true
		}
	}
	for _, caller := range s.cfg.Callers {
		v := s.verifiers[caller.Name]
		if v == nil {
			continue
		}
		if id, err := v.Verify(r.Context(), token); err == nil {
			return caller, id.Subject, true
		}
	}
	if s.google != nil {
		// Google ID tokens arrive as Authorization: Bearer, even
		// when caller tokens use a custom header. A verified
		// subject maps to the one operator-bound caller entry;
		// token claims never pick a role.
		if gt := bearerToken(r); gt != "" {
			if id, err := s.google.Verify(r.Context(), gt); err == nil {
				for _, caller := range s.cfg.Callers {
					if caller.Name == s.cfg.GoogleIdentity.CallerName() {
						subject := id.Email
						if subject == "" {
							subject = id.Subject
						}
						return caller, subject, true
					}
				}
			}
		}
	}
	return Caller{}, "", false
}

func bearerToken(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if len(h) > 7 && strings.EqualFold(h[:7], "Bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

func tokenEqual(a, b string) bool {
	ha := sha256.Sum256([]byte(a))
	hb := sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(ha[:], hb[:]) == 1
}

// --- approvals (local-only) -------------------------------------------------

func (s *Server) hold(caller, subject string, r *http.Request, body []byte, risk analyzer.Result) (*pending, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expireLocked()
	maxPending := s.cfg.MaxPending
	if maxPending <= 0 {
		maxPending = defaultMaxPending
	}
	active := 0
	for _, p := range s.pending {
		if p.status == "pending" {
			active++
		}
	}
	if active >= maxPending {
		return nil, fmt.Errorf("too many pending approvals (%d)", maxPending)
	}
	id, err := newApprovalID()
	if err != nil {
		return nil, err
	}
	now := s.now()
	p := &pending{
		id: id, caller: caller, subject: subject, method: r.Method, path: r.URL.Path,
		rawQuery: r.URL.RawQuery, headers: s.forwardHeaders(r.Header),
		body: append([]byte(nil), body...), risk: risk, kind: "request",
		createdAt: now, expiresAt: now.Add(s.cfg.approvalTTL()), status: "pending",
	}
	s.pending[id] = p
	return p, nil
}

// holdResponse stores a masked upstream response matched by an
// http_status / response http_header hold rule. The upstream call
// already ran; approval releases the stored response to the
// approver and the caller polls status, exactly like a request
// hold. Expiry/rejection drops the body and it is never released.
func (s *Server) holdResponse(caller, subject string, r *http.Request, body []byte, risk analyzer.Result, status int, headers http.Header, respBody []byte) (*pending, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expireLocked()
	maxPending := s.cfg.MaxPending
	if maxPending <= 0 {
		maxPending = defaultMaxPending
	}
	active := 0
	for _, p := range s.pending {
		if p.status == "pending" {
			active++
		}
	}
	if active >= maxPending {
		return nil, fmt.Errorf("too many pending approvals (%d)", maxPending)
	}
	id, err := newApprovalID()
	if err != nil {
		return nil, err
	}
	now := s.now()
	p := &pending{
		id: id, caller: caller, subject: subject, method: r.Method, path: r.URL.Path,
		rawQuery: r.URL.RawQuery, headers: s.forwardHeaders(r.Header),
		body: append([]byte(nil), body...), risk: risk, kind: "response",
		respStatus: status, respHeaders: headers,
		respBody:  append([]byte(nil), respBody...),
		createdAt: now, expiresAt: now.Add(s.cfg.approvalTTL()), status: "pending",
	}
	s.pending[id] = p
	return p, nil
}

// approvalRandRead is a seam for fault-injection tests (crypto/rand.Read
// itself is fatal on entropy failure in current Go).
var approvalRandRead = rand.Read

func newApprovalID() (string, error) {
	var b [16]byte
	if _, err := approvalRandRead(b[:]); err != nil {
		return "", err
	}
	return "appr_" + hex.EncodeToString(b[:]), nil
}

func (s *Server) expireLocked() {
	now := s.now()
	for _, p := range s.pending {
		if p.status == "pending" && now.After(p.expiresAt) {
			p.status = "expired"
			p.body = nil
			p.respBody = nil
		}
	}
}

// serveApproval handles GET /_curlix/approvals/{id} (caller or approver
// token: status only) and POST .../approve|reject (approver token only).
func (s *Server) serveApproval(w http.ResponseWriter, r *http.Request, start time.Time) {
	rest := strings.TrimPrefix(r.URL.Path, "/_curlix/approvals/")
	parts := strings.Split(rest, "/")
	id := parts[0]
	action := ""
	if len(parts) == 2 {
		action = parts[1]
	} else if len(parts) != 1 || id == "" {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "not_found"})
		return
	}

	isApprover := s.cfg.ApproverToken != "" && tokenEqual(approvalToken(r), s.cfg.ApproverToken)
	if !isApprover && s.approverV != nil {
		if _, err := s.approverV.Verify(r.Context(), approvalToken(r)); err == nil {
			isApprover = true
		}
	}
	_, _, isCaller := s.authenticate(r)

	s.mu.Lock()
	s.expireLocked()
	p, ok := s.pending[id]
	var snapshot pending
	if ok {
		snapshot = *p
	}
	s.mu.Unlock()
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "approval_not_found"})
		return
	}

	switch {
	case r.Method == http.MethodGet && action == "":
		if !isApprover && !isCaller {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"approval_id": snapshot.id, "status": snapshot.status, "kind": snapshot.kind,
			"caller": snapshot.caller, "method": snapshot.method,
			"path": s.maskedPath(snapshot.path), "listener": s.cfg.Name,
			"risk_score": snapshot.risk.Score, "risk_level": snapshot.risk.Level, "risk_rules": snapshot.risk.Rules(),
			"expires_at": snapshot.expiresAt.UTC().Format(time.RFC3339),
		})
	case r.Method == http.MethodPost && (action == "approve" || action == "reject"):
		if s.cfg.ApproverToken == "" && s.approverV == nil {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "approvals_disabled", "detail": "no approver configured on this listener"})
			return
		}
		if !isApprover {
			s.auditEvent(start, snapshot.caller, snapshot.method, snapshot.path, "deny_approval_auth", http.StatusUnauthorized, map[string]any{"approval_id": id})
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized", "detail": "approver token required"})
			return
		}
		s.mu.Lock()
		s.expireLocked()
		p = s.pending[id]
		if p.status != "pending" {
			status := p.status
			s.mu.Unlock()
			writeJSON(w, http.StatusConflict, map[string]any{"error": "approval_not_pending", "status": status})
			return
		}
		if action == "reject" {
			p.status = "rejected"
			p.body = nil
			p.respBody = nil
			s.mu.Unlock()
			extra := riskExtra(snapshot.risk)
			extra["approval_id"] = id
			_ = s.record(r, snapshot.caller, snapshot.subject, "reject", http.StatusOK, snapshot.risk, "approval_id="+id)
			s.auditEvent(start, snapshot.caller, snapshot.method, snapshot.path, "reject", http.StatusOK, extra)
			writeJSON(w, http.StatusOK, map[string]any{"approval_id": id, "status": "rejected"})
			return
		}
		p.status = "approved"
		exec := *p
		s.mu.Unlock()
		extra := riskExtra(snapshot.risk)
		extra["approval_id"] = id
		if err := s.record(r, snapshot.caller, snapshot.subject, "approve", http.StatusOK, snapshot.risk, "approval_id="+id); err != nil {
			s.markExecuted(id, false)
			s.auditEvent(start, snapshot.caller, snapshot.method, snapshot.path, "deny_recording_unavailable", http.StatusServiceUnavailable, extra)
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "recording_unavailable", "detail": "session recording is configured but unavailable; call refused"})
			return
		}
		s.auditEvent(start, snapshot.caller, snapshot.method, snapshot.path, "approve", http.StatusOK, extra)
		if exec.kind == "response" {
			// Release the held masked response to the approver
			// exactly once; the original caller polls status.
			for k, vs := range exec.respHeaders {
				w.Header()[k] = append([]string(nil), vs...)
			}
			w.Header().Set("X-Curlix-Listener", s.cfg.Name)
			w.Header().Set("X-Curlix-Approval-Id", id)
			writeRiskHeaders(w, exec.risk)
			w.WriteHeader(exec.respStatus)
			if exec.method != http.MethodHead {
				_, _ = w.Write(exec.respBody)
			}
			s.markExecuted(id, true)
			extra["upstream_status"] = exec.respStatus
			s.auditEvent(start, snapshot.caller, snapshot.method, snapshot.path, "allow", exec.respStatus, extra)
			return
		}
		// Execute exactly once; the approver receives the masked upstream
		// response. The original caller polls status (executed/failed).
		s.proxy(w, r, exec.caller, exec.subject, exec.method, exec.path, exec.rawQuery, exec.headers, exec.body, start, id, exec.risk)
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method_not_allowed"})
	}
}

func approvalToken(r *http.Request) string {
	if t := bearerToken(r); t != "" {
		return t
	}
	return r.Header.Get("X-Curlix-Approver-Token")
}

func (s *Server) markExecuted(id string, ok bool) {
	if id == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if p, exists := s.pending[id]; exists {
		if ok {
			p.status = "executed"
		} else {
			p.status = "failed"
		}
		p.body = nil
		p.respBody = nil
	}
}

// --- upstream proxy + masking ------------------------------------------------

var hopHeaders = map[string]bool{
	"Connection": true, "Keep-Alive": true, "Proxy-Authenticate": true,
	"Proxy-Authorization": true, "Te": true, "Trailers": true,
	"Transfer-Encoding": true, "Upgrade": true, "Host": true,
	"Content-Length": true, "Authorization": true, "Cookie": true,
	"X-Curlix-Caller-Token": true, "X-Curlix-Approver-Token": true,
	"X-Curlix-Session-Id": true,
}

func (s *Server) forwardHeaders(h http.Header) http.Header {
	out := http.Header{}
	for k, vs := range h {
		if hopHeaders[http.CanonicalHeaderKey(k)] {
			continue
		}
		out[k] = append([]string(nil), vs...)
	}
	s.cfg.Options.StripIdentityHeaders(out)
	return out
}

func (s *Server) proxy(w http.ResponseWriter, r *http.Request, caller, subject, method, path, rawQuery string, headers http.Header, body []byte, start time.Time, approvalID string, risk analyzer.Result) {
	target, err := s.upstreamURL(path, rawQuery)
	if err != nil {
		s.markExecuted(approvalID, false)
		s.auditEvent(start, caller, method, path, "deny_bad_path", http.StatusBadRequest, approvalExtra(approvalID))
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "bad_path"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), s.cfg.upstreamTimeout())
	defer cancel()
	var bodyReader io.Reader
	if len(body) > 0 {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, target, bodyReader)
	if err != nil {
		s.markExecuted(approvalID, false)
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": "upstream_unavailable"})
		return
	}
	req.Header = s.forwardHeaders(headers)
	poolCred := ""
	if s.pool != nil {
		cred, err := s.pool.Next()
		if err != nil {
			s.markExecuted(approvalID, false)
			s.auditEvent(start, caller, method, path, "deny_credential_pool", http.StatusServiceUnavailable, approvalExtra(approvalID))
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "credential_pool_unavailable", "detail": "every upstream credential is in failure cooldown"})
			return
		}
		poolCred = cred.Name
		req.Header.Set("Authorization", "Bearer "+cred.Token)
	} else if s.cfg.UpstreamToken != "" {
		req.Header.Set("Authorization", "Bearer "+s.cfg.UpstreamToken)
	}
	// subject is always set here: token callers carry their required
	// caller name, OIDC callers a required sub, and a configured
	// identity header replaces it with a non-empty identity.
	req.Header.Set("X-Curlix-Agent-Identity", subject)
	req.Header.Set("X-Curlix-Listener", s.cfg.Name)
	if approvalID != "" {
		req.Header.Set("X-Curlix-Approval-Id", approvalID)
	}

	resp, err := s.client.Do(req)
	if err != nil {
		if poolCred != "" {
			s.pool.MarkFailure(poolCred)
		}
		s.markExecuted(approvalID, false)
		s.auditEvent(start, caller, method, path, "upstream_error", http.StatusBadGateway, approvalExtra(approvalID))
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": "upstream_unavailable"})
		return
	}
	if poolCred != "" {
		// Health skip: auth/rate-limit/server failures cool the
		// credential down; any other response proves it works.
		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden ||
			resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
			s.pool.MarkFailure(poolCred)
		} else {
			s.pool.MarkSuccess(poolCred)
		}
	}
	defer resp.Body.Close()
	maxResp := s.cfg.MaxResponseBytes
	if maxResp <= 0 {
		maxResp = defaultMaxResponseBytes
	}
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxResp+1))
	if err != nil || int64(len(respBody)) > maxResp {
		s.markExecuted(approvalID, false)
		s.auditEvent(start, caller, method, path, "deny_response_too_large", http.StatusBadGateway, approvalExtra(approvalID))
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": "upstream_response_too_large"})
		return
	}

	maskedCount := 0
	if s.masker != nil && len(bytes.TrimSpace(respBody)) > 0 {
		masked, count, merr := s.maskJSON(respBody)
		if merr != nil {
			// Fail closed: masking is configured, so an unmaskable body
			// (non-JSON, malformed) never reaches the caller.
			s.markExecuted(approvalID, false)
			s.auditEvent(start, caller, method, path, "deny_unmaskable_response", http.StatusBadGateway, approvalExtra(approvalID))
			writeJSON(w, http.StatusBadGateway, map[string]any{"error": "response_masking_failed", "detail": "upstream response was not maskable JSON"})
			return
		}
		respBody, maskedCount = masked, count
	}

	// Typed Safety Rules on the response (http_status, response
	// http_header), judged on the masked body/headers before the
	// caller sees anything. Deny withholds the response; hold
	// stores it for approval (the upstream call already ran, and
	// the audit record says hold, not allow); observe audits
	// would-deny/would-hold and releases it.
	if respMatch := s.policy.MatchHTTPResponse(resp.StatusCode, resp.Header); respMatch != nil {
		extra := approvalExtra(approvalID)
		for k, v := range riskExtra(risk) {
			extra[k] = v
		}
		for k, v := range ruleExtra(respMatch) {
			extra[k] = v
		}
		extra["upstream_status"] = resp.StatusCode
		switch {
		case s.policy.Observe():
			would := "would_deny"
			if respMatch.Rule.Action == safetyrules.ActionHold {
				would = "would_hold"
			}
			_ = s.record(r, caller, subject, would, resp.StatusCode, risk, "safety_rule="+respMatch.Rule.Name+" "+respMatch.Detail)
			s.auditEvent(start, caller, method, path, would, resp.StatusCode, extra)
		case respMatch.Rule.Action == safetyrules.ActionHold && approvalID == "":
			stored := http.Header{}
			for k, vs := range resp.Header {
				if hopHeaders[http.CanonicalHeaderKey(k)] || strings.EqualFold(k, "Set-Cookie") {
					continue
				}
				stored[k] = append([]string(nil), vs...)
			}
			p, herr := s.holdResponse(caller, subject, r, body, risk, resp.StatusCode, stored, respBody)
			if herr != nil {
				extra["reason"] = herr.Error()
				_ = s.record(r, caller, subject, "deny_hold_unavailable", http.StatusServiceUnavailable, risk, herr.Error())
				s.auditEvent(start, caller, method, path, "deny_hold_unavailable", http.StatusServiceUnavailable, extra)
				writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "approval_unavailable", "detail": herr.Error()})
				return
			}
			extra["approval_id"] = p.id
			_ = s.record(r, caller, subject, "hold", http.StatusAccepted, risk, "approval_id="+p.id+" safety_rule="+respMatch.Rule.Name+" "+respMatch.Detail)
			s.auditEvent(start, caller, method, path, "hold", http.StatusAccepted, extra)
			writeRiskHeaders(w, risk)
			writeJSON(w, http.StatusAccepted, map[string]any{
				"status": "pending_approval", "approval_id": p.id, "kind": "response",
				"listener": s.cfg.Name, "caller": caller,
				"method": method, "path": s.maskedPath(path),
				"safety_rule": respMatch.Rule.Name, "detail": respMatch.Message(),
				"risk_score": risk.Score, "risk_level": risk.Level, "risk_rules": risk.Rules(),
				"expires_at": p.expiresAt.UTC().Format(time.RFC3339),
			})
			return
		default:
			// Deny, or a response hold inside an approved execution
			// (already decided once; never re-hold): withhold.
			s.markExecuted(approvalID, false)
			extra["reason"] = respMatch.Message()
			_ = s.record(r, caller, subject, "block", http.StatusForbidden, risk, "safety_rule="+respMatch.Rule.Name+" "+respMatch.Detail)
			s.auditEvent(start, caller, method, path, "block", http.StatusForbidden, extra)
			writeRiskHeaders(w, risk)
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "blocked_by_safety_rules", "detail": respMatch.Message(), "safety_rule": respMatch.Rule.Name})
			return
		}
	}

	for k, vs := range resp.Header {
		if hopHeaders[http.CanonicalHeaderKey(k)] || strings.EqualFold(k, "Set-Cookie") {
			continue
		}
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	w.Header().Set("X-Curlix-Listener", s.cfg.Name)
	writeRiskHeaders(w, risk)
	if approvalID != "" {
		w.Header().Set("X-Curlix-Approval-Id", approvalID)
	}
	w.WriteHeader(resp.StatusCode)
	if method != http.MethodHead {
		_, _ = w.Write(respBody)
	}
	s.markExecuted(approvalID, resp.StatusCode < 500)
	extra := approvalExtra(approvalID)
	for k, v := range riskExtra(risk) {
		extra[k] = v
	}
	// Byte count only: subject may be a raw identity-header value,
	// which must never land in the audit log in clear text. The
	// recording actor and upstream identity header keep attribution.
	extra["identity_subject_bytes"] = len(subject)
	if poolCred != "" {
		extra["credential_pool"] = poolCred
	}
	extra["upstream_status"] = resp.StatusCode
	extra["masked_values"] = maskedCount
	extra["response_bytes"] = len(respBody)
	s.auditEvent(start, caller, method, path, "allow", resp.StatusCode, extra)
}

// riskExtra is the audit shape for a score: numbers and rule names only.
func riskExtra(risk analyzer.Result) map[string]any {
	return map[string]any{
		"risk_score": risk.Score, "risk_level": risk.Level, "risk_rules": risk.Rules(),
	}
}

func writeRiskHeaders(w http.ResponseWriter, risk analyzer.Result) {
	w.Header().Set("X-Curlix-Risk-Score", fmt.Sprintf("%d", risk.Score))
	w.Header().Set("X-Curlix-Risk-Level", risk.Level)
}

func approvalExtra(id string) map[string]any {
	if id == "" {
		return map[string]any{}
	}
	return map[string]any{"approval_id": id}
}

func (s *Server) upstreamURL(path, rawQuery string) (string, error) {
	base, err := url.Parse(s.cfg.Upstream)
	if err != nil {
		return "", err
	}
	for _, seg := range strings.Split(path, "/") {
		if seg == ".." {
			return "", errors.New("path traversal")
		}
	}
	base.Path = strings.TrimSuffix(base.Path, "/") + "/" + strings.TrimPrefix(path, "/")
	base.RawQuery = rawQuery
	return base.String(), nil
}

// marshalJSON is a seam for fault-injection tests; decoded JSON values
// cannot fail to marshal through the public path.
var marshalJSON = json.Marshal

// maskJSON masks configured fields (any depth) and entity patterns in every
// string value. Returns the re-encoded JSON and how many values changed.
func (s *Server) maskJSON(body []byte) ([]byte, int, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, 0, err
	}
	count := 0
	v = s.maskValue(v, "", &count)
	out, err := marshalJSON(v)
	if err != nil {
		return nil, 0, err
	}
	return out, count, nil
}

func (s *Server) maskValue(v any, key string, count *int) any {
	if key != "" && s.fields[strings.ToLower(key)] {
		*count++
		return "[REDACTED:" + strings.ToLower(key) + "]"
	}
	switch t := v.(type) {
	case map[string]any:
		for k, val := range t {
			t[k] = s.maskValue(val, k, count)
		}
		return t
	case []any:
		for i, val := range t {
			t[i] = s.maskValue(val, "", count)
		}
		return t
	case string:
		if s.masker == nil {
			return t
		}
		masked, err := s.masker.MaskText(t)
		if err != nil {
			return "[REDACTED]"
		}
		if masked != t {
			*count++
		}
		return masked
	default:
		return v
	}
}

func (s *Server) maskedPath(path string) string {
	masked, err := s.pathMasker.MaskText(path)
	if err != nil {
		return "/[REDACTED]"
	}
	return masked
}

// auditEvent writes one audit record. No payloads, no query string, no
// tokens; the path is entity-masked.
func (s *Server) auditEvent(start time.Time, caller, method, path, decision string, status int, extra map[string]any) {
	attrs := []any{
		"event", "http_listener_request",
		"listener", s.cfg.Name,
		"caller", caller,
		"method", method,
		"path", s.maskedPath(path),
		"decision", decision,
		"status", status,
		"duration_ms", s.now().Sub(start).Milliseconds(),
	}
	if len(s.cfg.Labels) > 0 {
		attrs = append(attrs, "labels", s.cfg.Labels)
	}
	keys := make([]string, 0, len(extra))
	for k := range extra {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		attrs = append(attrs, k, extra[k])
	}
	s.audit.Info("http listener audit", attrs...)
}

func writeJSON(w http.ResponseWriter, status int, v map[string]any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
