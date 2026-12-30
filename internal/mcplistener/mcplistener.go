// Package mcplistener is a governed MCP (Model Context Protocol) listener
// for the agent role: an MCP client calls tools through this agent listener instead
// of reaching an upstream MCP server directly, and every tools/call is
// judged against tool policy before anything runs.
//
// Flow per call:
//
//	caller token -> caller identity -> tool policy (allow | block | hold,
//	default block) tightened by the analyzer risk score (deterministic
//	rules floor, optional inference score that can only raise it) ->
//	upstream MCP server -> response masking -> caller, with one audit
//	record per decision and no payload in the record. Risk thresholds
//	only tighten policy: a risky allow-listed call is held for exact-call
//	approval, and a blocked call stays blocked.
//
// A held call never runs on approval. Approval (local approver token or a
// signed Slack button callback) authorizes exactly one retry of the
// identical call: same caller, same tool, same canonical arguments. A
// changed retry is a different call and is judged from scratch; an approved
// call that is not retried before it expires never runs. Held and approved
// calls live in memory only and are lost on restart (fail closed).
//
// Fail-closed defaults: no caller token match is refused; a tool with no
// matching policy rule is blocked; unknown JSON-RPC methods are refused;
// response masking is on unless explicitly disabled, and an unmaskable
// upstream response is withheld rather than passed through.
package mcplistener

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
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/curlix-io/curlix/internal/accessgrant"
	"github.com/curlix-io/curlix/internal/analyzer"
	"github.com/curlix-io/curlix/internal/approver"
	"github.com/curlix-io/curlix/internal/identity"
	"github.com/curlix-io/curlix/internal/listeneropts"
	"github.com/curlix-io/curlix/internal/mask"
	"github.com/curlix-io/curlix/internal/recording"
	"github.com/curlix-io/curlix/internal/safetyrules"
)

// Tool actions.
const (
	ActionAllow = "allow"
	ActionBlock = "block"
	ActionHold  = "hold"
)

const (
	defaultMaxRequestBytes  = 1 << 20
	defaultMaxResponseBytes = 4 << 20
	defaultApprovalTTL      = 15 * time.Minute
	defaultMaxPending       = 256
	defaultUpstreamTimeout  = 30 * time.Second
	slackAPIBase            = "https://slack.com/api"
)

// ToolPolicy judges tools whose name matches Name: an exact name, or a
// prefix pattern ending in "*" (for example "read_*"). The most specific
// match wins; on a tie block beats hold beats allow.
type ToolPolicy struct {
	Name   string `json:"name"`
	Action string `json:"action"` // allow | block | hold
}

// Caller is one MCP client identity, authenticated by a bearer token.
type Caller struct {
	Name  string `json:"name"`
	Token string `json:"token"`
	// RequireGrant additionally requires a current approved access
	// grant for this caller on this listener (agent.accessGrants).
	RequireGrant bool `json:"requireGrant,omitempty"`
}

// Masking configures response masking. It is active unless Enabled is
// explicitly false. Entities are detector entity types, or ["*"] for the
// default set (the default when none are listed). Fields are JSON object
// keys masked at any depth (case-insensitive).
type Masking struct {
	Enabled     *bool          `json:"enabled,omitempty"`
	Entities    []string       `json:"entities,omitempty"`
	Fields      []string       `json:"fields,omitempty"`
	Anonymizers map[string]any `json:"anonymizers,omitempty"`
}

func (m Masking) active() bool { return m.Enabled == nil || *m.Enabled }

// Slack configures approval requests posted to a Slack channel with
// Approve/Reject buttons. BotToken and SigningSecret are secrets and must
// arrive through {env:}/{file:} references in YAML, never inline.
// ApproverUserIDs is required: only those Slack users may decide, even
// though every callback is also signature-verified.
type Slack struct {
	BotToken        string   `json:"botToken"`
	SigningSecret   string   `json:"signingSecret"`
	Channel         string   `json:"channel"`
	ApproverUserIDs []string `json:"approverUserIds"`
	// APIBaseURL overrides the Slack Web API base (tests, proxies). It
	// must be https, or http on a loopback host.
	APIBaseURL string `json:"apiBaseUrl,omitempty"`
}

// Config is one MCP listener. It is authored as agent.mcpListeners[] in
// the nested YAML config (secrets as {env:}/{file:} refs) and carried to
// the agent as JSON; see internal/config.
type Config struct {
	listeneropts.Options
	Name     string `json:"name"`
	Listen   string `json:"listen"`
	Upstream string `json:"upstream"` // MCP server URL, e.g. https://tools.internal/mcp
	// UpstreamToken, when set, is sent upstream as a bearer token. The
	// caller token is never forwarded.
	UpstreamToken string       `json:"upstreamToken,omitempty"`
	Callers       []Caller     `json:"callers"`
	Tools         []ToolPolicy `json:"tools,omitempty"`
	// DefaultAction judges tools with no matching rule: block (default),
	// hold, or allow. Allow is an explicit opt-in to unlisted tools.
	DefaultAction string `json:"defaultAction,omitempty"`
	// RulePolicy is the global typed Safety Rule policy; mcp_tool
	// and metadata rules judge every tools/call, merged with this
	// listener's tighten-only policyOverride.
	RulePolicy safetyrules.Policy `json:"rulePolicy,omitempty"`
	Masking    Masking            `json:"masking,omitempty"`
	// Analyzer thresholds tighten tool policy by risk score: at or
	// above HoldAt an allowed call is held for exact-call approval;
	// at or above BlockAt it is blocked. Zero disables that action;
	// scoring itself always runs into held/audit records.
	Analyzer analyzer.Thresholds `json:"analyzer,omitempty"`
	// ApproverToken guards /_curlix/approvals/*. Empty disables the local
	// approval endpoints; Slack/Teams may still decide held calls.
	ApproverToken string `json:"approverToken,omitempty"`
	Slack         *Slack `json:"slack,omitempty"`
	Teams         *Teams `json:"teams,omitempty"`
	ApprovalTTL   string `json:"approvalTtl,omitempty"` // Go duration, default 15m
	MaxPending    int    `json:"maxPending,omitempty"`
	// Bounds; zero selects the default.
	MaxRequestBytes  int64  `json:"maxRequestBytes,omitempty"`
	MaxResponseBytes int64  `json:"maxResponseBytes,omitempty"`
	UpstreamTimeout  string `json:"upstreamTimeout,omitempty"` // Go duration, default 30s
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
		return nil, fmt.Errorf("mcp listeners config: %w", err)
	}
	seen := map[string]bool{}
	for i := range cfgs {
		if err := cfgs[i].Validate(); err != nil {
			return nil, fmt.Errorf("mcpListeners[%d]: %w", i, err)
		}
		if seen[cfgs[i].Name] {
			return nil, fmt.Errorf("mcpListeners[%d]: duplicate listener name %q", i, cfgs[i].Name)
		}
		seen[cfgs[i].Name] = true
	}
	return cfgs, nil
}

func validAction(a string) bool {
	switch strings.ToLower(a) {
	case ActionAllow, ActionBlock, ActionHold:
		return true
	}
	return false
}

// Validate checks one listener config; every problem is a startup error.
func (c *Config) Validate() error {
	if strings.TrimSpace(c.Name) == "" {
		return errors.New("name is required")
	}
	if err := c.Options.Validate(c.Listen); err != nil {
		return err
	}
	u, err := url.Parse(c.Upstream)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("upstream %q must be an http(s) URL", c.Upstream)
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
		if len(caller.Token) < 16 && !googleCaller {
			return fmt.Errorf("callers[%d] %q: token must be at least 16 characters (use a secret ref)", i, caller.Name)
		}
		if caller.Token != "" && len(caller.Token) < 16 {
			return fmt.Errorf("callers[%d] %q: token must be at least 16 characters (use a secret ref)", i, caller.Name)
		}
	}
	if !c.Analyzer.Validate() {
		return errors.New("analyzer thresholds must be 1..100 with holdAt below blockAt")
	}
	if c.DefaultAction != "" && !validAction(c.DefaultAction) {
		return fmt.Errorf("defaultAction %q (want allow, block, or hold)", c.DefaultAction)
	}
	patterns := map[string]bool{}
	for i, tool := range c.Tools {
		if strings.TrimSpace(tool.Name) == "" {
			return fmt.Errorf("tools[%d]: name is required", i)
		}
		if strings.Contains(strings.TrimSuffix(tool.Name, "*"), "*") {
			return fmt.Errorf("tools[%d]: name %q may only use a trailing *", i, tool.Name)
		}
		if patterns[tool.Name] {
			return fmt.Errorf("tools[%d]: duplicate tool pattern %q", i, tool.Name)
		}
		patterns[tool.Name] = true
		if !validAction(tool.Action) {
			return fmt.Errorf("tools[%d] %q: action %q (want allow, block, or hold)", i, tool.Name, tool.Action)
		}
	}
	if c.ApproverToken != "" && len(c.ApproverToken) < 16 {
		return errors.New("approverToken must be at least 16 characters (use a secret ref)")
	}
	if c.Slack != nil {
		if err := c.Slack.validate(); err != nil {
			return err
		}
	}
	if c.Teams != nil {
		if err := c.Teams.validate(); err != nil {
			return err
		}
	}
	if c.ApprovalTTL != "" {
		if d, err := time.ParseDuration(c.ApprovalTTL); err != nil || d <= 0 {
			return fmt.Errorf("approvalTtl %q must be a positive duration", c.ApprovalTTL)
		}
	}
	if c.UpstreamTimeout != "" {
		if d, err := time.ParseDuration(c.UpstreamTimeout); err != nil || d <= 0 {
			return fmt.Errorf("upstreamTimeout %q must be a positive duration", c.UpstreamTimeout)
		}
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
		return fmt.Errorf("google_identity caller %q matches no configured caller; add a callers entry with that name", c.GoogleIdentity.CallerName())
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
	if effective.HasHoldFor(safetyrules.TypeMCPTool, safetyrules.TypeMetadata, safetyrules.TypePII) &&
		c.ApproverToken == "" && c.Slack == nil && c.Teams == nil {
		return errors.New("a hold Safety Rule needs approverToken, slack, or teams so a human can decide")
	}
	return nil
}

// EffectivePolicy is the global rule policy merged with this
// listener's tighten-only override.
func (c Config) EffectivePolicy() safetyrules.Policy {
	effective, _ := c.Options.EffectivePolicy(c.RulePolicy) // validated
	return effective
}

func (s *Slack) validate() error {
	if len(s.BotToken) < 10 {
		return errors.New("slack.botToken is required (use a secret ref)")
	}
	if len(s.SigningSecret) < 16 {
		return errors.New("slack.signingSecret must be at least 16 characters (use a secret ref)")
	}
	if strings.TrimSpace(s.Channel) == "" {
		return errors.New("slack.channel is required")
	}
	if len(s.ApproverUserIDs) == 0 {
		return errors.New("slack.approverUserIds must list at least one Slack user id")
	}
	for _, id := range s.ApproverUserIDs {
		if strings.TrimSpace(id) == "" {
			return errors.New("slack.approverUserIds must not contain empty ids")
		}
	}
	if s.APIBaseURL != "" {
		u, err := url.Parse(s.APIBaseURL)
		if err != nil || u.Host == "" || (u.Scheme != "https" && !(u.Scheme == "http" && isLoopbackHost(u.Hostname()))) {
			return fmt.Errorf("slack.apiBaseUrl %q must be https (http only on loopback)", s.APIBaseURL)
		}
		if u.User != nil {
			return errors.New("slack.apiBaseUrl must not embed credentials")
		}
	}
	return nil
}

func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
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

func (c Config) defaultAction() string {
	if c.DefaultAction == "" {
		return ActionBlock
	}
	return strings.ToLower(c.DefaultAction)
}

// actionFor judges one tool name. Most specific pattern wins (exact over
// wildcard, longer prefix over shorter); ties fail closed.
func (c Config) actionFor(tool string) string {
	best, bestScore := "", -1
	for _, rule := range c.Tools {
		score, ok := matchScore(rule.Name, tool)
		if !ok {
			continue
		}
		action := strings.ToLower(rule.Action)
		if score > bestScore || (score == bestScore && stricter(action, best)) {
			best, bestScore = action, score
		}
	}
	if best == "" {
		return c.defaultAction()
	}
	return best
}

func matchScore(pattern, tool string) (int, bool) {
	if strings.HasSuffix(pattern, "*") {
		prefix := strings.TrimSuffix(pattern, "*")
		if strings.HasPrefix(tool, prefix) {
			return len(prefix), true
		}
		return 0, false
	}
	if pattern == tool {
		return len(pattern) + 1<<20, true
	}
	return 0, false
}

func stricter(a, b string) bool { return strictness(a) > strictness(b) }

func strictness(action string) int {
	switch action {
	case ActionBlock:
		return 2
	case ActionHold:
		return 1
	}
	return 0
}

// pending is one held exact call. It stores no arguments: only the
// fingerprint an identical retry must reproduce.
type pending struct {
	id          string
	caller      string
	tool        string
	fingerprint string
	risk        analyzer.Result
	status      string // pending | approved | rejected | expired | consumed
	createdAt   time.Time
	expiresAt   time.Time
	decidedBy   string
	route       approver.Decision // approver routing for this hold
}

// Server is one running listener. Construct with New, serve with Run or
// mount Handler() in tests.
type Server struct {
	cfg         Config
	audit       *slog.Logger
	client      *http.Client
	modelScorer analyzer.ModelScorer
	model       *analyzer.Runtime
	routing     *approver.Config
	masker      *mask.Local
	fields      map[string]bool
	slackDo     func(req *http.Request) (*http.Response, error)
	teamsDo     func(req *http.Request) (*http.Response, error)
	teamsVerify *identity.Verifier
	recorder    *recording.Store
	grants      *accessgrant.Service
	google      GoogleVerifier
	pool        *listeneropts.Pool
	policy      safetyrules.Policy

	teamsMu       sync.Mutex
	teamsToken    string
	teamsTokenExp time.Time

	mu      sync.Mutex
	byID    map[string]*pending
	byPrint map[string]*pending
	now     func() time.Time
}

// Options customizes a Server (tests inject a client / clock).
type Options struct {
	Audit  *slog.Logger
	Client *http.Client
	Now    func() time.Time
	// ModelScorer is an optional inference risk scorer. It receives
	// labels only (tool name, argument key names, rules floor) and
	// can only raise the score; an error fails closed.
	ModelScorer analyzer.ModelScorer
	// Model is the wired analyzer: runtime (trigger, budget,
	// actions, fail_open). When set it supersedes ModelScorer.
	Model *analyzer.Runtime
	// ApproverRouting routes held calls to approver groups by
	// risk/resource; the local approver endpoint then only accepts
	// decisions from a routed human candidate.
	ApproverRouting *approver.Config
	// Recorder, when set, captures every governed decision in the
	// hash-chained session log; an allow that cannot be recorded is
	// refused instead of executing unrecorded.
	Recorder *recording.Store
	// Grants enforces callers with requireGrant. Required when any
	// caller sets it; New fails closed otherwise.
	Grants *accessgrant.Service
	// GoogleVerifier overrides the Google ID-token verifier (tests).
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
	for _, caller := range cfg.Callers {
		if caller.RequireGrant && opts.Grants == nil {
			return nil, fmt.Errorf("caller %q requires an access grant but agent.accessGrants is not configured", caller.Name)
		}
	}
	audit := opts.Audit
	if audit == nil {
		audit = slog.New(slog.NewJSONHandler(stdout{}, nil))
	}
	client := opts.Client
	if client == nil {
		client = defaultClient(cfg)
	}
	s := &Server{
		cfg: cfg, audit: audit, client: client, modelScorer: opts.ModelScorer,
		model: opts.Model, routing: opts.ApproverRouting,
		recorder: opts.Recorder, grants: opts.Grants,
		byID: map[string]*pending{}, byPrint: map[string]*pending{},
		now: opts.Now,
	}
	s.policy = cfg.EffectivePolicy()
	cfg.Masking.Entities, cfg.Masking.Fields = cfg.Options.MergeMaskOverride(cfg.Masking.Entities, cfg.Masking.Fields)
	s.cfg.Masking = cfg.Masking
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
	s.slackDo = client.Do
	s.teamsDo = client.Do
	if cfg.Teams != nil {
		verifier, err := newTeamsVerifier(cfg.Teams.verifierConfig(), client, opts.Now)
		if err != nil {
			return nil, err
		}
		s.teamsVerify = verifier
	}
	if s.now == nil {
		s.now = time.Now
	}
	if cfg.Masking.active() {
		entities := cfg.Masking.Entities
		if len(entities) == 0 || (len(entities) == 1 && entities[0] == "*") {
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

// defaultClient builds the upstream client: no redirect following, no
// ambient proxy, bounded dial/TLS/header timeouts.
func defaultClient(cfg Config) *http.Client {
	transport := &http.Transport{
		Proxy: nil,
		DialContext: (&net.Dialer{
			Timeout: 10 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: cfg.upstreamTimeout(),
		MaxIdleConnsPerHost:   8,
		IdleConnTimeout:       90 * time.Second,
	}
	// Validate() already rejected a bad bundle/conflict; the
	// error config trusts nothing, never system roots.
	tlsCfg, _ := listeneropts.UpstreamTLSConfig(cfg.UpstreamCAPEM, cfg.UpstreamInsecureSkipVerify)
	transport.TLSClientConfig = tlsCfg
	return &http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// Seams for fault-injection tests.
var (
	listenAndServe  = func(srv *http.Server, ln net.Listener) error { return srv.Serve(ln) }
	shutdownTimeout = 5 * time.Second
	approvalRand    = rand.Read
	marshalJSON     = json.Marshal
)

// Run serves until ctx is cancelled.
func (s *Server) Run(ctx context.Context) error {
	ln, err := s.cfg.Options.Listen(s.cfg.Listen)
	if err != nil {
		return fmt.Errorf("mcp listener %q listen: %w", s.cfg.Name, err)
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
	s.audit.Info("mcp listener started",
		"event", "listener_start", "listener", s.cfg.Name,
		"listen", s.cfg.Listen, "upstream_host", upstreamHost(s.cfg.Upstream),
		"callers", callerNames(s.cfg.Callers), "masking", s.masker != nil,
		"default_action", s.cfg.defaultAction(),
		"approvals", s.cfg.ApproverToken != "" || s.cfg.Slack != nil || s.cfg.Teams != nil,
		"slack_approvals", s.cfg.Slack != nil,
		"teams_approvals", s.cfg.Teams != nil,
		"recording", s.recorder != nil)
	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			return err
		}
		if err := <-errCh; !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	case err := <-errCh:
		return err
	}
}

// RunAll starts every listener and blocks until ctx ends or one fails.
func RunAll(ctx context.Context, cfgs []Config, opts Options) error {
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
	// Wait for every listener to finish shutting down before
	// returning, so no listener goroutine outlives RunAll.
	// Each Run returns on ctx cancellation or failure; a failure
	// cancels the rest. Receiving every result drains all listeners.
	var firstErr error
	for range cfgs {
		if err := <-errCh; err != nil && firstErr == nil {
			firstErr = err
			cancel()
		}
	}
	return firstErr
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
	u, _ := url.Parse(raw)
	return u.Host
}

// Handler is the listener's HTTP handler.
func (s *Server) Handler() http.Handler { return http.HandlerFunc(s.serve) }

// rpcRequest is one JSON-RPC 2.0 request or notification.
type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	start := s.now()
	switch {
	case r.URL.Path == "/_curlix/healthz" && r.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "listener": s.cfg.Name})
	case strings.HasPrefix(r.URL.Path, "/_curlix/approvals/"):
		s.serveApproval(w, r, start)
	case r.URL.Path == "/_curlix/slack/callback":
		s.serveSlackCallback(w, r, start)
	case r.URL.Path == "/_curlix/teams/callback":
		s.serveTeamsCallback(w, r, start)
	case strings.HasPrefix(r.URL.Path, "/_curlix/"):
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "not_found"})
	default:
		s.serveMCP(w, r, start)
	}
}

// record captures one governed decision in the session log when
// recording is configured. Summary carries decision metadata only
// (approval id / fingerprint), never tool arguments.
func (s *Server) record(caller, method, tool, decision string, status, riskScore int, summary string) error {
	if s.recorder == nil {
		return nil
	}
	actor := caller
	if actor == "" {
		actor = "unauthenticated"
	}
	// Session names must never carry a raw identity-header value:
	// use the config caller name, else a constant. Computed before
	// the recorder nil-check so every path exercises it.
	sessionActor := s.callerConfig(actor).Name
	if sessionActor == "" {
		if actor == "unauthenticated" {
			sessionActor = "unauthenticated"
		} else {
			sessionActor = "identity"
		}
	}
	action := method
	if tool != "" {
		action = method + " " + tool
	}
	if action == "" {
		action = "mcp"
	}
	_, err := s.recorder.Record(recording.Input{
		SessionID: "mcp-" + s.cfg.Name + "-" + sessionActor,
		Actor:     actor,
		Resource:  s.cfg.Name,
		Protocol:  "mcp",
		Action:    action,
		Decision:  decision,
		Status:    status,
		RiskScore: riskScore,
		Summary:   summary,
	})
	return err
}

func (s *Server) callerConfig(name string) Caller {
	for _, caller := range s.cfg.Callers {
		if caller.Name == name {
			return caller
		}
	}
	return Caller{}
}

func (s *Server) serveMCP(w http.ResponseWriter, r *http.Request, start time.Time) {
	if r.Method != http.MethodPost {
		// No server-initiated SSE stream in this release; clients use
		// request/response POSTs only.
		writeRPCError(w, nil, http.StatusMethodNotAllowed, -32000, "only POST is supported")
		return
	}
	entry, caller, ok := s.authenticate(r)
	if !ok {
		_ = s.record("", "", "", "deny_unauthenticated", http.StatusUnauthorized, 0, "")
		s.auditEvent(start, "", "", "", "deny_unauthenticated", http.StatusUnauthorized, nil)
		writeRPCError(w, nil, http.StatusUnauthorized, -32001, "caller token required")
		return
	}
	if s.callerConfig(entry).RequireGrant {
		granted, gerr := s.grants.Check(caller, s.cfg.Name)
		if gerr != nil || !granted {
			_ = s.record(caller, "", "", "deny_no_grant", http.StatusForbidden, 0, "no current approved access grant")
			s.auditEvent(start, caller, "", "", "deny_no_grant", http.StatusForbidden, nil)
			writeRPCError(w, nil, http.StatusForbidden, -32001, "a current approved access grant is required for this caller")
			return
		}
	}
	if identity, configured, ierr := s.cfg.Options.Identity(r); configured {
		if ierr != nil {
			_ = s.record(caller, "", "", "deny_identity", http.StatusForbidden, 0, ierr.Error())
			s.auditEvent(start, caller, "", "", "deny_identity", http.StatusForbidden, nil)
			writeRPCError(w, nil, http.StatusForbidden, -32001, ierr.Error())
			return
		}
		caller = identity
	}
	maxReq := s.cfg.MaxRequestBytes
	if maxReq <= 0 {
		maxReq = defaultMaxRequestBytes
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxReq+1))
	if err != nil || int64(len(body)) > maxReq {
		_ = s.record(caller, "", "", "deny_request_too_large", http.StatusRequestEntityTooLarge, 0, "")
		s.auditEvent(start, caller, "", "", "deny_request_too_large", http.StatusRequestEntityTooLarge, nil)
		writeRPCError(w, nil, http.StatusRequestEntityTooLarge, -32000, "request too large")
		return
	}
	var req rpcRequest
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || req.JSONRPC != "2.0" || req.Method == "" {
		_ = s.record(caller, "", "", "deny_malformed_request", http.StatusBadRequest, 0, "")
		s.auditEvent(start, caller, "", "", "deny_malformed_request", http.StatusBadRequest, nil)
		writeRPCError(w, nil, http.StatusBadRequest, -32700, "malformed JSON-RPC request")
		return
	}
	switch req.Method {
	case "initialize", "ping", "tools/list":
		s.proxy(w, r, start, caller, req, body, "", "", analyzer.Result{})
	case "notifications/initialized", "notifications/cancelled":
		s.proxy(w, r, start, caller, req, body, "", "", analyzer.Result{})
	case "tools/call":
		s.serveToolCall(w, r, start, caller, req, body)
	default:
		_ = s.record(caller, req.Method, "", "block_method", http.StatusForbidden, 0, "")
		s.auditEvent(start, caller, req.Method, "", "block_method", http.StatusForbidden, nil)
		writeRPCError(w, req.ID, http.StatusForbidden, -32601, "method is not allowed through this listener")
	}
}

func (s *Server) serveToolCall(w http.ResponseWriter, r *http.Request, start time.Time, caller string, req rpcRequest, body []byte) {
	var params struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments,omitempty"`
	}
	if err := json.Unmarshal(req.Params, &params); err != nil || strings.TrimSpace(params.Name) == "" {
		_ = s.record(caller, req.Method, "", "deny_malformed_request", http.StatusBadRequest, 0, "")
		s.auditEvent(start, caller, req.Method, "", "deny_malformed_request", http.StatusBadRequest, nil)
		writeRPCError(w, req.ID, http.StatusBadRequest, -32602, "tools/call requires a tool name")
		return
	}
	tool := params.Name
	risk, modelAction := s.scoreCall(r.Context(), tool, params.Arguments)
	fingerprint, err := callFingerprint(caller, tool, params.Arguments)
	if err != nil {
		_ = s.record(caller, req.Method, tool, "deny_malformed_request", http.StatusBadRequest, risk.Score, "")
		s.auditEvent(start, caller, req.Method, tool, "deny_malformed_request", http.StatusBadRequest, nil)
		writeRPCError(w, req.ID, http.StatusBadRequest, -32602, "tool arguments must be a JSON object")
		return
	}
	// Typed Safety Rules (mcp_tool/metadata) tighten tool policy:
	// deny blocks, hold holds an otherwise-allowed call, observe
	// audits would-deny/would-hold and forwards.
	action := s.judgedActionModel(tool, risk, modelAction)
	if !s.policy.Empty() {
		metadata := s.cfg.Options.ContextMetadata(map[string]string{
			"protocol": "mcp", "caller": caller, "listener": s.cfg.Name, "tool": tool,
		})
		m, merr := s.policy.MatchContext(safetyrules.Context{Tool: tool, Metadata: metadata})
		if merr != nil {
			_ = s.record(caller, req.Method, tool, "deny_safety_rule_unavailable", http.StatusServiceUnavailable, risk.Score, "")
			s.auditEvent(start, caller, req.Method, tool, "deny_safety_rule_unavailable", http.StatusServiceUnavailable, nil)
			writeRPCError(w, req.ID, http.StatusServiceUnavailable, -32000, "a Safety Rule could not be evaluated; call refused")
			return
		}
		if m != nil {
			extra := riskExtra(risk)
			extra["call_fingerprint"] = fingerprint
			extra["safety_rule"] = m.Rule.Name
			extra["safety_rule_type"] = m.Rule.Type
			extra["safety_rule_action"] = m.Rule.Action
			extra["safety_rule_detail"] = m.Detail
			switch {
			case s.policy.Observe():
				would := "would_deny"
				if m.Rule.Action == safetyrules.ActionHold {
					would = "would_hold"
				}
				_ = s.record(caller, req.Method, tool, would, 0, risk.Score, "safety_rule="+m.Rule.Name+" "+m.Detail)
				s.auditEvent(start, caller, req.Method, tool, would, 0, extra)
			case m.Rule.Action == safetyrules.ActionDeny:
				_ = s.record(caller, req.Method, tool, "block", http.StatusForbidden, risk.Score, "safety_rule="+m.Rule.Name+" "+m.Detail)
				s.auditEvent(start, caller, req.Method, tool, "block", http.StatusForbidden, extra)
				writeToolResult(w, req.ID, true, map[string]any{
					"status": "blocked_by_policy", "tool": tool, "listener": s.cfg.Name,
					"safety_rule": m.Rule.Name, "detail": m.Message(),
					"risk_score": risk.Score, "risk_level": risk.Level, "risk_rules": risk.Rules(),
				})
				return
			case action == ActionAllow:
				action = ActionHold
			}
		}
	}
	switch action {
	case ActionAllow:
		s.proxy(w, r, start, caller, req, body, tool, fingerprint, risk)
	case ActionBlock:
		extra := riskExtra(risk)
		extra["call_fingerprint"] = fingerprint
		_ = s.record(caller, req.Method, tool, "block", http.StatusForbidden, risk.Score, "call_fingerprint="+fingerprint)
		s.auditEvent(start, caller, req.Method, tool, "block", http.StatusForbidden, extra)
		writeToolResult(w, req.ID, true, map[string]any{
			"status": "blocked_by_policy", "tool": tool, "listener": s.cfg.Name,
			"risk_score": risk.Score, "risk_level": risk.Level, "risk_rules": risk.Rules(),
		})
	default: // hold
		s.serveHeldCall(w, r, start, caller, req, body, tool, fingerprint, risk)
	}
}

// scoreCall runs the deterministic analyzer floor for one tool call
// and folds in the optional inference score (labels only out, score
// can only rise, error fails closed).
func (s *Server) scoreCall(ctx context.Context, tool string, raw json.RawMessage) (analyzer.Result, analyzer.Action) {
	keys, values := argumentShape(raw)
	floor := analyzer.AnalyzeToolCall(analyzer.ToolCallInput{
		Tool: tool, ArgumentKeys: keys, StringValues: values,
	})
	in := analyzer.ModelInput{
		Kind: "mcp_tool_call", Name: tool, Resource: s.cfg.Name,
		Operation: tool, ArgumentKeys: keys, Floor: floor,
	}
	if s.model != nil {
		return s.model.Evaluate(ctx, analyzer.ActionAllow, in)
	}
	if s.modelScorer == nil {
		return floor, analyzer.ActionAllow
	}
	score, err := s.modelScorer.ScoreModel(ctx, in)
	return analyzer.CombineModel(floor, score, err), analyzer.ActionAllow
}

// argumentShape collects argument key names and string values at any
// depth for local scoring. Values are never recorded or sent out.
func argumentShape(raw json.RawMessage) (keys, values []string) {
	if len(raw) == 0 {
		return nil, nil
	}
	var args any
	if err := json.Unmarshal(raw, &args); err != nil {
		return nil, nil
	}
	var walk func(v any)
	walk = func(v any) {
		switch t := v.(type) {
		case map[string]any:
			names := make([]string, 0, len(t))
			for k := range t {
				names = append(names, k)
			}
			sort.Strings(names)
			for _, k := range names {
				keys = append(keys, k)
				walk(t[k])
			}
		case []any:
			for _, item := range t {
				walk(item)
			}
		case string:
			values = append(values, t)
		}
	}
	walk(args)
	return keys, values
}

// judgedAction is tool policy tightened by the risk thresholds:
// risk can turn allow into hold or block, never loosen policy.
func (s *Server) judgedAction(tool string, risk analyzer.Result) string {
	return s.judgedActionModel(tool, risk, analyzer.ActionAllow)
}

// judgedActionModel additionally folds in the model action: block
// blocks, require_approval holds an otherwise-allowed call, warn
// proceeds (the model finding rides the audit record). It can only
// tighten tool policy, never loosen it.
func (s *Server) judgedActionModel(tool string, risk analyzer.Result, modelAction analyzer.Action) string {
	action := s.cfg.actionFor(tool)
	switch s.cfg.Analyzer.Decide(risk.Score) {
	case analyzer.ActionBlock:
		return ActionBlock
	case analyzer.ActionHold:
		if action == ActionAllow {
			action = ActionHold
		}
	}
	switch modelAction {
	case analyzer.ActionBlock:
		return ActionBlock
	case analyzer.ActionHold:
		if action == ActionAllow {
			return ActionHold
		}
	}
	return action
}

func riskExtra(risk analyzer.Result) map[string]any {
	return map[string]any{
		"risk_score": risk.Score, "risk_level": risk.Level, "risk_rules": risk.Rules(),
	}
}

// callFingerprint binds an approval to one exact call. Arguments are
// canonicalized (decoded, then re-encoded with sorted keys) so key order
// and whitespace do not change the fingerprint, but any value change does.
func callFingerprint(caller, tool string, raw json.RawMessage) (string, error) {
	if len(raw) == 0 {
		raw = json.RawMessage("{}")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var args any
	if err := dec.Decode(&args); err != nil {
		return "", err
	}
	if _, isObject := args.(map[string]any); !isObject {
		return "", errors.New("arguments must be an object")
	}
	canonical, err := marshalJSON(args)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(caller + "\x00" + tool + "\x00" + string(canonical)))
	return hex.EncodeToString(sum[:]), nil
}

func (s *Server) serveHeldCall(w http.ResponseWriter, r *http.Request, start time.Time, caller string, req rpcRequest, body []byte, tool, fingerprint string, risk analyzer.Result) {
	s.mu.Lock()
	s.expireLocked()
	existing := s.byPrint[fingerprint]
	if existing != nil {
		switch existing.status {
		case "approved":
			existing.status = "consumed"
			id := existing.id
			s.mu.Unlock()
			s.auditEvent(start, caller, req.Method, tool, "allow_approved_retry", http.StatusOK,
				heldExtra(id, fingerprint, risk))
			s.proxy(w, r, start, caller, req, body, tool, fingerprint, risk)
			return
		case "pending":
			id, expires := existing.id, existing.expiresAt
			s.mu.Unlock()
			_ = s.record(caller, req.Method, tool, "hold", http.StatusAccepted, risk.Score, "approval_id="+id+" call_fingerprint="+fingerprint)
			s.auditEvent(start, caller, req.Method, tool, "hold", http.StatusAccepted,
				heldExtra(id, fingerprint, risk))
			writeToolResult(w, req.ID, true, heldResult(s.cfg.Name, tool, id, expires, risk))
			return
		case "rejected":
			id := existing.id
			s.mu.Unlock()
			_ = s.record(caller, req.Method, tool, "block_rejected", http.StatusForbidden, risk.Score, "approval_id="+id+" call_fingerprint="+fingerprint)
			s.auditEvent(start, caller, req.Method, tool, "block_rejected", http.StatusForbidden,
				heldExtra(id, fingerprint, risk))
			writeToolResult(w, req.ID, true, map[string]any{
				"status": "rejected_by_approver", "tool": tool, "approval_id": id, "listener": s.cfg.Name,
			})
			return
		}
	}
	p, err := s.newPendingLocked(caller, tool, fingerprint, risk)
	s.mu.Unlock()
	if err != nil {
		_ = s.record(caller, req.Method, tool, "deny_hold_unavailable", http.StatusServiceUnavailable, risk.Score, "call_fingerprint="+fingerprint)
		s.auditEvent(start, caller, req.Method, tool, "deny_hold_unavailable", http.StatusServiceUnavailable,
			map[string]any{"call_fingerprint": fingerprint, "reason": err.Error()})
		writeRPCError(w, req.ID, http.StatusServiceUnavailable, -32000, "approval unavailable: "+err.Error())
		return
	}
	if s.cfg.Slack != nil {
		if err := s.postSlackApproval(r.Context(), p); err != nil {
			s.mu.Lock()
			p.status = "expired"
			s.mu.Unlock()
			_ = s.record(caller, req.Method, tool, "deny_hold_unavailable", http.StatusServiceUnavailable, risk.Score, "approval_id="+p.id+" call_fingerprint="+fingerprint)
			s.auditEvent(start, caller, req.Method, tool, "deny_hold_unavailable", http.StatusServiceUnavailable,
				heldExtraReason(p.id, fingerprint, risk, "slack approval request failed"))
			writeRPCError(w, req.ID, http.StatusServiceUnavailable, -32000, "approval unavailable: slack approval request failed")
			return
		}
	}
	if s.cfg.Teams != nil {
		if err := s.postTeamsApproval(r.Context(), p); err != nil {
			s.mu.Lock()
			p.status = "expired"
			s.mu.Unlock()
			_ = s.record(caller, req.Method, tool, "deny_hold_unavailable", http.StatusServiceUnavailable, risk.Score, "approval_id="+p.id+" call_fingerprint="+fingerprint)
			s.auditEvent(start, caller, req.Method, tool, "deny_hold_unavailable", http.StatusServiceUnavailable,
				heldExtraReason(p.id, fingerprint, risk, "teams approval request failed"))
			writeRPCError(w, req.ID, http.StatusServiceUnavailable, -32000, "approval unavailable: teams approval request failed")
			return
		}
	}
	_ = s.record(caller, req.Method, tool, "hold", http.StatusAccepted, risk.Score, "approval_id="+p.id+" call_fingerprint="+fingerprint)
	s.auditEvent(start, caller, req.Method, tool, "hold", http.StatusAccepted,
		heldExtra(p.id, fingerprint, risk))
	writeToolResult(w, req.ID, true, heldResult(s.cfg.Name, tool, p.id, p.expiresAt, risk))
}

func heldResult(listener, tool, id string, expires time.Time, risk analyzer.Result) map[string]any {
	return map[string]any{
		"status": "pending_approval", "tool": tool, "approval_id": id,
		"listener": listener, "expires_at": expires.UTC().Format(time.RFC3339),
		"risk_score": risk.Score, "risk_level": risk.Level, "risk_rules": risk.Rules(),
		"detail": "held for approval; after approval, retry the identical call once",
	}
}

func heldExtra(id, fingerprint string, risk analyzer.Result) map[string]any {
	extra := riskExtra(risk)
	extra["approval_id"] = id
	extra["call_fingerprint"] = fingerprint
	return extra
}

func heldExtraReason(id, fingerprint string, risk analyzer.Result, reason string) map[string]any {
	extra := heldExtra(id, fingerprint, risk)
	extra["reason"] = reason
	return extra
}

// newPendingLocked creates a held call; caller holds s.mu and has expired
// stale entries. The fingerprint index points at the newest entry.
func (s *Server) newPendingLocked(caller, tool, fingerprint string, risk analyzer.Result) (*pending, error) {
	maxPending := s.cfg.MaxPending
	if maxPending <= 0 {
		maxPending = defaultMaxPending
	}
	active := 0
	for _, p := range s.byID {
		if p.status == "pending" || p.status == "approved" {
			active++
		}
	}
	if active >= maxPending {
		return nil, fmt.Errorf("too many pending approvals (%d)", maxPending)
	}
	var b [16]byte
	if _, err := approvalRand(b[:]); err != nil {
		return nil, err
	}
	now := s.now()
	route := s.routing.Route(risk.Level, s.cfg.Name)
	if s.routing != nil && !route.Matched {
		route = s.routing.Route(risk.Level, tool)
	}
	p := &pending{
		id: "appr_" + hex.EncodeToString(b[:]), caller: caller, tool: tool,
		fingerprint: fingerprint, risk: risk, status: "pending",
		createdAt: now, expiresAt: now.Add(s.cfg.approvalTTL()), route: route,
	}
	s.byID[p.id] = p
	s.byPrint[fingerprint] = p
	return p, nil
}

func (s *Server) expireLocked() {
	now := s.now()
	for _, p := range s.byID {
		if (p.status == "pending" || p.status == "approved" || p.status == "rejected") && now.After(p.expiresAt) {
			p.status = "expired"
		}
	}
}

// decideApproval applies an approve/reject decision from the local
// approver endpoint or a verified Slack callback. Approval only arms one
// identical retry; it never executes the call.
// decideApproval returns the resulting status and whether this call made
// the decision (false when the approval was already decided or expired).
func (s *Server) decideApproval(id, action, decidedBy string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expireLocked()
	p, ok := s.byID[id]
	if !ok {
		return "", false
	}
	if p.status != "pending" {
		return p.status, false
	}
	p.decidedBy = decidedBy
	if action == "reject" {
		p.status = "rejected"
	} else {
		p.status = "approved"
		p.expiresAt = s.now().Add(s.cfg.approvalTTL())
	}
	return p.status, true
}

func (s *Server) approvalSnapshot(id string) (pending, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expireLocked()
	p, ok := s.byID[id]
	if !ok {
		return pending{}, false
	}
	return *p, true
}

// serveApproval handles GET /_curlix/approvals/{id} (caller or approver
// token: status only) and POST .../approve|reject (approver token only).
func (s *Server) serveApproval(w http.ResponseWriter, r *http.Request, start time.Time) {
	rest := strings.TrimPrefix(r.URL.Path, "/_curlix/approvals/")
	parts := strings.Split(rest, "/")
	id, action := parts[0], ""
	if len(parts) == 2 {
		action = parts[1]
	} else if len(parts) != 1 || id == "" {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "not_found"})
		return
	}
	snapshot, ok := s.approvalSnapshot(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "approval_not_found"})
		return
	}
	isApprover := s.cfg.ApproverToken != "" && tokenEqual(approvalToken(r), s.cfg.ApproverToken)
	_, _, isCaller := s.authenticate(r)
	switch {
	case r.Method == http.MethodGet && action == "":
		if !isApprover && !isCaller {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"approval_id": snapshot.id, "status": snapshot.status,
			"caller": snapshot.caller, "tool": snapshot.tool, "listener": s.cfg.Name,
			"call_fingerprint": snapshot.fingerprint,
			"risk_score":       snapshot.risk.Score, "risk_level": snapshot.risk.Level,
			"risk_rules":          snapshot.risk.Rules(),
			"expires_at":          snapshot.expiresAt.UTC().Format(time.RFC3339),
			"approver_groups":     snapshot.route.Groups,
			"approver_candidates": snapshot.route.Candidates,
			"advisory_groups":     snapshot.route.AdvisoryGroups,
			"decided_by":          snapshot.decidedBy,
		})
	case r.Method == http.MethodPost && (action == "approve" || action == "reject"):
		if s.cfg.ApproverToken == "" {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "approvals_disabled", "detail": "no local approver configured on this listener"})
			return
		}
		if !isApprover {
			s.auditEvent(start, snapshot.caller, "tools/call", snapshot.tool, "deny_approval_auth", http.StatusUnauthorized,
				map[string]any{"approval_id": id})
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized", "detail": "approver token required"})
			return
		}
		approverID := r.Header.Get("X-Curlix-Approver-Id")
		if s.routing != nil && !snapshot.route.CanDecide(approverID) {
			s.auditEvent(start, snapshot.caller, "tools/call", snapshot.tool, "deny_approval_routing", http.StatusForbidden,
				map[string]any{"approval_id": id})
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "approver_not_routed", "detail": "approver routing is configured; send X-Curlix-Approver-Id naming a routed human candidate"})
			return
		}
		decidedBy := "local-approver"
		if approverID != "" {
			decidedBy = approverID
		}
		status, decided := s.decideApproval(id, action, decidedBy)
		if !decided {
			writeJSON(w, http.StatusConflict, map[string]any{"error": "approval_not_pending", "status": status})
			return
		}
		decision := "approve"
		if action == "reject" {
			decision = "reject"
		}
		_ = s.record(snapshot.caller, "tools/call", snapshot.tool, decision, http.StatusOK, snapshot.risk.Score, "approval_id="+id+" call_fingerprint="+snapshot.fingerprint)
		s.auditEvent(start, snapshot.caller, "tools/call", snapshot.tool, decision, http.StatusOK,
			map[string]any{"approval_id": id, "call_fingerprint": snapshot.fingerprint, "decided_by": decidedBy})
		writeJSON(w, http.StatusOK, map[string]any{"approval_id": id, "status": status})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method_not_allowed"})
	}
}

// authenticate returns the caller entry name and the audit
// subject (entry name for token callers, verified email/sub for
// Google callers, whose entry is operator-bound, never chosen by
// token claims).
func (s *Server) authenticate(r *http.Request) (string, string, bool) {
	token := s.cfg.Options.CallerToken(r)
	if token != "" {
		for _, caller := range s.cfg.Callers {
			if caller.Token != "" && tokenEqual(token, caller.Token) {
				return caller.Name, caller.Name, true
			}
		}
	}
	if s.google != nil {
		if gt := bearerToken(r); gt != "" {
			if id, err := s.google.Verify(r.Context(), gt); err == nil {
				subject := id.Email
				if subject == "" {
					subject = id.Subject
				}
				return s.cfg.GoogleIdentity.CallerName(), subject, true
			}
		}
	}
	return "", "", false
}

func bearerToken(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if len(h) > 7 && strings.EqualFold(h[:7], "Bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

func approvalToken(r *http.Request) string {
	if t := bearerToken(r); t != "" {
		return t
	}
	return r.Header.Get("X-Curlix-Approver-Token")
}

func tokenEqual(a, b string) bool {
	ha := sha256.Sum256([]byte(a))
	hb := sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(ha[:], hb[:]) == 1
}

// proxy forwards one allowed JSON-RPC request upstream and returns the
// masked response. Upstream errors never leak bodies.
func (s *Server) proxy(w http.ResponseWriter, r *http.Request, start time.Time, caller string, req rpcRequest, body []byte, tool, fingerprint string, risk analyzer.Result) {
	summary := ""
	if fingerprint != "" {
		summary = "call_fingerprint=" + fingerprint
	}
	if err := s.record(caller, req.Method, tool, "allow", 0, risk.Score, summary); err != nil {
		s.auditEvent(start, caller, req.Method, tool, "deny_recording_unavailable", http.StatusServiceUnavailable, fingerprintExtra(fingerprint))
		writeRPCError(w, req.ID, http.StatusServiceUnavailable, -32000, "session recording is configured but unavailable; call refused")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), s.cfg.upstreamTimeout())
	defer cancel()
	upReq, err := http.NewRequestWithContext(ctx, http.MethodPost, s.cfg.Upstream, bytes.NewReader(body))
	if err != nil {
		s.auditEvent(start, caller, req.Method, tool, "upstream_error", http.StatusBadGateway, fingerprintExtra(fingerprint))
		writeRPCError(w, req.ID, http.StatusBadGateway, -32000, "upstream unavailable")
		return
	}
	upReq.Header.Set("Content-Type", "application/json")
	upReq.Header.Set("Accept", "application/json, text/event-stream")
	poolCred := ""
	if s.pool != nil {
		cred, err := s.pool.Next()
		if err != nil {
			s.auditEvent(start, caller, req.Method, tool, "deny_credential_pool", http.StatusServiceUnavailable, fingerprintExtra(fingerprint))
			writeRPCError(w, req.ID, http.StatusServiceUnavailable, -32000, "every upstream credential is in failure cooldown")
			return
		}
		poolCred = cred.Name
		upReq.Header.Set("Authorization", "Bearer "+cred.Token)
	} else if s.cfg.UpstreamToken != "" {
		upReq.Header.Set("Authorization", "Bearer "+s.cfg.UpstreamToken)
	}
	upReq.Header.Set("X-Curlix-Agent-Identity", caller)
	upReq.Header.Set("X-Curlix-Listener", s.cfg.Name)
	if session := r.Header.Get("Mcp-Session-Id"); session != "" {
		upReq.Header.Set("Mcp-Session-Id", session)
	}
	resp, err := s.client.Do(upReq)
	if err != nil {
		if poolCred != "" {
			s.pool.MarkFailure(poolCred)
		}
		s.auditEvent(start, caller, req.Method, tool, "upstream_error", http.StatusBadGateway, fingerprintExtra(fingerprint))
		writeRPCError(w, req.ID, http.StatusBadGateway, -32000, "upstream unavailable")
		return
	}
	defer resp.Body.Close()
	if poolCred != "" {
		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden ||
			resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
			s.pool.MarkFailure(poolCred)
		} else {
			s.pool.MarkSuccess(poolCred)
		}
	}
	maxResp := s.cfg.MaxResponseBytes
	if maxResp <= 0 {
		maxResp = defaultMaxResponseBytes
	}
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxResp+1))
	if err != nil || int64(len(respBody)) > maxResp {
		s.auditEvent(start, caller, req.Method, tool, "deny_response_too_large", http.StatusBadGateway, fingerprintExtra(fingerprint))
		writeRPCError(w, req.ID, http.StatusBadGateway, -32000, "upstream response too large")
		return
	}
	if len(bytes.TrimSpace(respBody)) == 0 {
		// Notification acknowledgement (typically 202, no body).
		s.auditEvent(start, caller, req.Method, tool, "allow", resp.StatusCode, fingerprintExtra(fingerprint))
		w.Header().Set("X-Curlix-Listener", s.cfg.Name)
		w.WriteHeader(resp.StatusCode)
		return
	}
	envelope, err := decodeUpstreamEnvelope(respBody, resp.Header.Get("Content-Type"))
	if err != nil {
		s.auditEvent(start, caller, req.Method, tool, "deny_unmaskable_response", http.StatusBadGateway, fingerprintExtra(fingerprint))
		writeRPCError(w, req.ID, http.StatusBadGateway, -32000, "upstream response was not valid JSON-RPC")
		return
	}
	if req.Method == "tools/list" {
		filterToolList(envelope, s.cfg)
	}
	maskedCount := 0
	if s.masker != nil {
		count := 0
		for _, key := range []string{"result", "error"} {
			if value, present := envelope[key]; present {
				envelope[key] = s.maskValue(value, "", &count)
			}
		}
		maskedCount = count
	}
	out, err := marshalJSON(envelope)
	if err != nil {
		s.auditEvent(start, caller, req.Method, tool, "deny_unmaskable_response", http.StatusBadGateway, fingerprintExtra(fingerprint))
		writeRPCError(w, req.ID, http.StatusBadGateway, -32000, "response masking failed")
		return
	}
	if session := resp.Header.Get("Mcp-Session-Id"); session != "" {
		w.Header().Set("Mcp-Session-Id", session)
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Curlix-Listener", s.cfg.Name)
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(out)
	extra := fingerprintExtra(fingerprint)
	if poolCred != "" {
		extra["credential_pool"] = poolCred
	}
	extra["upstream_status"] = resp.StatusCode
	extra["masked_values"] = maskedCount
	extra["response_bytes"] = len(out)
	s.auditEvent(start, caller, req.Method, tool, "allow", resp.StatusCode, extra)
}

func fingerprintExtra(fingerprint string) map[string]any {
	if fingerprint == "" {
		return map[string]any{}
	}
	return map[string]any{"call_fingerprint": fingerprint}
}

// decodeUpstreamEnvelope accepts a plain JSON body or a Streamable HTTP
// SSE body (the last data: JSON object wins).
func decodeUpstreamEnvelope(body []byte, contentType string) (map[string]any, error) {
	payload := body
	if strings.Contains(contentType, "text/event-stream") {
		payload = nil
		for _, line := range strings.Split(string(body), "\n") {
			if data, ok := strings.CutPrefix(strings.TrimSpace(line), "data:"); ok {
				payload = []byte(strings.TrimSpace(data))
			}
		}
		if payload == nil {
			return nil, errors.New("empty event stream")
		}
	}
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.UseNumber()
	var envelope map[string]any
	if err := dec.Decode(&envelope); err != nil {
		return nil, err
	}
	if envelope == nil {
		return nil, errors.New("empty envelope")
	}
	return envelope, nil
}

// filterToolList hides blocked tools from discovery. Held and allowed
// tools stay visible; a malformed list is left for masking to judge.
func filterToolList(envelope map[string]any, cfg Config) {
	result, ok := envelope["result"].(map[string]any)
	if !ok {
		return
	}
	tools, ok := result["tools"].([]any)
	if !ok {
		return
	}
	kept := make([]any, 0, len(tools))
	for _, entry := range tools {
		tool, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		name, _ := tool["name"].(string)
		if name == "" || cfg.actionFor(name) == ActionBlock {
			continue
		}
		kept = append(kept, entry)
	}
	result["tools"] = kept
}

// maskValue masks configured fields (any depth) and entity patterns in
// every string value.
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
		masked, err := s.masker.MaskText(t)
		if err != nil {
			*count++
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

// auditEvent writes one audit record. No arguments, no payloads, no
// tokens: caller, method, tool, decision, and the call fingerprint only.
func (s *Server) auditEvent(start time.Time, caller, method, tool, decision string, status int, extra map[string]any) {
	// Caller may be a raw identity-header value: audit logs carry
	// the config caller name (or a constant) and the byte count,
	// never the identity itself in clear text.
	auditCaller := s.callerConfig(caller).Name
	identityBytes := 0
	if auditCaller == "" && caller != "" {
		auditCaller = "identity"
		identityBytes = len(caller)
	}
	attrs := []any{
		"event", "mcp_listener_request",
		"listener", s.cfg.Name,
		"caller", auditCaller,
		"identity_bytes", identityBytes,
		"method", method,
		"tool", tool,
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
	s.audit.Info("mcp listener audit", attrs...)
}

func writeJSON(w http.ResponseWriter, status int, v map[string]any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// writeRPCError returns a JSON-RPC error envelope. A nil id (request not
// yet parsed) is encoded as JSON null, per JSON-RPC.
func writeRPCError(w http.ResponseWriter, id json.RawMessage, status, code int, message string) {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"jsonrpc": "2.0", "id": id,
		"error": map[string]any{"code": code, "message": message},
	})
}

// writeToolResult returns a governed outcome (blocked / held / rejected)
// as an MCP tool result with isError set, so the calling agent sees why
// the call did not run. structuredContent carries the machine-readable
// status, including the approval_id for a held call.
func writeToolResult(w http.ResponseWriter, id json.RawMessage, isError bool, structured map[string]any) {
	text, _ := marshalJSON(structured)
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"jsonrpc": "2.0", "id": id,
		"result": map[string]any{
			"content":           []any{map[string]any{"type": "text", "text": string(text)}},
			"structuredContent": structured,
			"isError":           isError,
		},
	})
}

// parseSlackTimestamp is shared with the callback verifier.
func parseSlackTimestamp(raw string) (int64, error) {
	return strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
}
