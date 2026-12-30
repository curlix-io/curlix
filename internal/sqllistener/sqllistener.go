// Package sqllistener is the Curlix Agent SQL listener for database
// engines reached over their HTTP/REST statement interfaces:
//
//   - clickhouse: the HTTP interface (statement in the query parameter
//     or request body, results in a named output format)
//   - oracle: the REST SQL endpoint (POST /_/sql with a statementText
//     JSON body, resultSet JSON response)
//   - spanner: the REST executeSql / executeStreamingSql endpoints
//     (sql JSON body, rows JSON / newline-delimited JSON response)
//
// The native binary protocols of these engines (ClickHouse native TCP,
// Oracle TNS/TTC, Spanner gRPC) are not terminated here; clients must
// use the HTTP/REST interfaces above. See docs/sql-listeners.md.
//
// Flow per statement:
//
//	client token -> statement extraction -> classification
//	(read / write / unknown, unknown counts as write) -> safety rule
//	floor (external-access constructs always refused; writes blocked
//	by default, or held for approval, or explicitly allowed) ->
//	local risk analyzer + statement gate (hold/block thresholds,
//	plus WASM safety rule plugins when wired, tighten-only) ->
//	upstream with agent-held credentials -> response
//	masking (entities + named columns) -> client, with a payload-free
//	audit record per decision (statement hash and score only).
//
// Fail-closed defaults: no client-token match = 401; an unparseable
// request or statement = 400 and nothing is forwarded; writes are
// blocked unless writeAction is hold or allow; when masking is on
// (the default), a result format the listener cannot mask is refused
// before forwarding, and an unparseable upstream result is withheld;
// upstream error bodies are never forwarded (they can embed data
// values). Client credentials are never forwarded: the upstream
// credential comes from agent config (secret refs in YAML).
package sqllistener

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/curlix-io/curlix/internal/analyzer"
	"github.com/curlix-io/curlix/internal/approver"
	"github.com/curlix-io/curlix/internal/listeneropts"
	"github.com/curlix-io/curlix/internal/mask"
	"github.com/curlix-io/curlix/internal/recording"
	"github.com/curlix-io/curlix/internal/statementgate"
	"github.com/curlix-io/curlix/internal/wasmplugin"
)

// Dialects.
const (
	DialectClickHouse = "clickhouse"
	DialectOracle     = "oracle"
	DialectSpanner    = "spanner"
)

// Write actions.
const (
	WriteBlock = "block" // default: writes never reach the upstream
	WriteHold  = "hold"  // writes wait for statement-gate approval
	WriteAllow = "allow" // writes run (statement gate thresholds still apply)
)

const (
	defaultMaxRequestBytes  = 1 << 20
	defaultMaxResponseBytes = 16 << 20
	defaultUpstreamTimeout  = 60 * time.Second
)

// Masking configures response masking. Enabled nil/true is on (the
// default): entity detection with the default detector set, or the
// listed Entities, plus whole-value redaction of named result columns
// (Fields, case-insensitive). Enabled false is an explicit opt-out:
// results pass through unmasked and any result format is allowed.
type Masking struct {
	Enabled     *bool          `json:"enabled,omitempty"`
	Entities    []string       `json:"entities,omitempty"`
	Fields      []string       `json:"fields,omitempty"`
	Anonymizers map[string]any `json:"anonymizers,omitempty"`
}

func (m Masking) active() bool { return m.Enabled == nil || *m.Enabled }

// Config is one SQL listener. It is authored as agent.sqlListeners[]
// in the nested YAML config (secrets as {env:}/{file:} refs) and
// carried to the agent as JSON; see internal/config.
type Config struct {
	Name     string `json:"name"`
	Dialect  string `json:"dialect"` // clickhouse | oracle | spanner
	Listen   string `json:"listen"`
	Upstream string `json:"upstream"` // base URL, no embedded credentials
	// ClientToken is the token clients present to the agent (dialect
	// native auth field). It is never forwarded upstream.
	ClientToken string `json:"clientToken"`
	// UpstreamUser/UpstreamPassword are the agent-held upstream
	// credential for clickhouse (password may be empty) and oracle.
	UpstreamUser     string `json:"upstreamUser,omitempty"`
	UpstreamPassword string `json:"upstreamPassword,omitempty"`
	// UpstreamToken is the agent-held bearer token for spanner. The
	// agent does not mint or refresh it; rotate it via the secret ref.
	UpstreamToken string `json:"upstreamToken,omitempty"`
	// UpstreamDatabase pins the clickhouse database, overriding any
	// client-supplied database.
	UpstreamDatabase string  `json:"upstreamDatabase,omitempty"`
	WriteAction      string  `json:"writeAction,omitempty"` // block (default) | hold | allow
	Masking          Masking `json:"masking,omitempty"`
	// StatementGate, when set, scores every statement and holds or
	// blocks at the configured thresholds. Required for writeAction
	// hold (with an approver configured). Without it, scoring is
	// audit-only and the writeAction safety rule is the floor.
	StatementGate              *statementgate.Config `json:"statementGate,omitempty"`
	MaxRequestBytes            int64                 `json:"maxRequestBytes,omitempty"`
	MaxResponseBytes           int64                 `json:"maxResponseBytes,omitempty"`
	UpstreamTimeout            string                `json:"upstreamTimeout,omitempty"`            // Go duration, default 60s
	UpstreamInsecureSkipVerify bool                  `json:"upstreamInsecureSkipVerify,omitempty"` // development only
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
		return nil, fmt.Errorf("sql listeners config: %w", err)
	}
	seen := map[string]bool{}
	listens := map[string]bool{}
	for i := range cfgs {
		if err := cfgs[i].Validate(); err != nil {
			return nil, fmt.Errorf("sqlListeners[%d]: %w", i, err)
		}
		if seen[cfgs[i].Name] {
			return nil, fmt.Errorf("sqlListeners[%d]: duplicate listener name %q", i, cfgs[i].Name)
		}
		if listens[cfgs[i].Listen] {
			return nil, fmt.Errorf("sqlListeners[%d]: duplicate listen address %q", i, cfgs[i].Listen)
		}
		seen[cfgs[i].Name] = true
		listens[cfgs[i].Listen] = true
	}
	return cfgs, nil
}

// KnownEntities lists detector entity types usable in masking.entities.
func KnownEntities() []string {
	return mask.LocalEntities()
}

func knownEntity(e string) bool {
	for _, k := range KnownEntities() {
		if strings.EqualFold(e, k) {
			return true
		}
	}
	return false
}

// Validate checks one listener config; every problem is a startup
// error (fail closed rather than running half-configured). Dialect
// and WriteAction are normalized to lowercase.
func (c *Config) Validate() error {
	if strings.TrimSpace(c.Name) == "" {
		return errors.New("name is required")
	}
	c.Dialect = strings.ToLower(strings.TrimSpace(c.Dialect))
	switch c.Dialect {
	case DialectClickHouse, DialectOracle, DialectSpanner:
	default:
		return fmt.Errorf("dialect %q (want clickhouse, oracle, or spanner)", c.Dialect)
	}
	if _, _, err := net.SplitHostPort(c.Listen); err != nil {
		return fmt.Errorf("listen %q is not host:port", c.Listen)
	}
	u, err := url.Parse(c.Upstream)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("upstream %q must be an http(s) base URL", c.Upstream)
	}
	if u.User != nil {
		return errors.New("upstream URL must not embed credentials; use upstreamUser/upstreamPassword/upstreamToken secret refs")
	}
	if err := listeneropts.ValidateUpstreamCA(c.UpstreamCAPEM, c.UpstreamInsecureSkipVerify); err != nil {
		return err
	}
	if len(c.ClientToken) < 16 {
		return errors.New("clientToken must be at least 16 characters (use a secret ref)")
	}
	switch c.Dialect {
	case DialectSpanner:
		if c.UpstreamToken == "" {
			return errors.New("upstreamToken is required for spanner (use a secret ref)")
		}
		if c.UpstreamUser != "" || c.UpstreamPassword != "" || c.UpstreamDatabase != "" {
			return errors.New("upstreamUser/upstreamPassword/upstreamDatabase do not apply to spanner")
		}
	default:
		if strings.TrimSpace(c.UpstreamUser) == "" {
			return fmt.Errorf("upstreamUser is required for %s", c.Dialect)
		}
		if c.Dialect == DialectOracle && c.UpstreamPassword == "" {
			return errors.New("upstreamPassword is required for oracle (use a secret ref)")
		}
		if c.UpstreamToken != "" {
			return fmt.Errorf("upstreamToken does not apply to %s", c.Dialect)
		}
		if c.Dialect == DialectOracle && c.UpstreamDatabase != "" {
			return errors.New("upstreamDatabase does not apply to oracle")
		}
	}
	c.WriteAction = strings.ToLower(strings.TrimSpace(c.WriteAction))
	switch c.WriteAction {
	case "", WriteBlock, WriteHold, WriteAllow:
	default:
		return fmt.Errorf("writeAction %q (want block, hold, or allow)", c.WriteAction)
	}
	if c.WriteAction == WriteHold &&
		(c.StatementGate == nil || len(c.StatementGate.ApproverToken) < 16 || strings.TrimSpace(c.StatementGate.ApproverListen) == "") {
		return errors.New("writeAction hold requires statementGate with approverToken and approverListen (approver decides held writes)")
	}
	if c.StatementGate != nil {
		if err := c.StatementGate.Validate(); err != nil {
			return err
		}
	}
	for _, e := range c.Masking.Entities {
		if !knownEntity(e) {
			return fmt.Errorf("masking entity %q is not a detector entity (want one of %s)", e, strings.Join(KnownEntities(), ", "))
		}
	}
	if err := mask.ValidateAnonymizers(c.Masking.Anonymizers); err != nil {
		return err
	}
	if c.UpstreamTimeout != "" {
		if _, err := time.ParseDuration(c.UpstreamTimeout); err != nil {
			return fmt.Errorf("upstreamTimeout: %w", err)
		}
	}
	return nil
}

func (c Config) writeAction() string {
	if c.WriteAction == "" {
		return WriteBlock
	}
	return c.WriteAction
}

func (c Config) upstreamTimeout() time.Duration {
	if d, err := time.ParseDuration(c.UpstreamTimeout); err == nil && d > 0 {
		return d
	}
	return defaultUpstreamTimeout
}

type textMasker interface {
	MaskText(text string) (string, error)
}

// Server is one running listener. Construct with New, serve with Run
// or mount Handler() in tests.
type Server struct {
	cfg    Config
	audit  *slog.Logger
	client *http.Client
	masker textMasker // nil when masking disabled
	fields map[string]bool
	gate   *statementgate.Gate
	now    func() time.Time
}

// Options customizes a Server (tests inject a client / clock).
type Options struct {
	Audit  *slog.Logger
	Client *http.Client
	Now    func() time.Time
	// Recorder, when set, captures statement decisions in the
	// session recording (hash + score only, via the gate; a
	// record-only gate is created when no statementGate is
	// configured, so recording alone never holds or blocks).
	Recorder *recording.Store
	// Plugins, when set, judges every statement through the
	// statement gate (safety rule hook, tighten-only; a gate is
	// created even without statementGate config so a configured
	// plugin is never silently skipped). Mask-hook plugins do not
	// run here: this listener's JSON masking has no per-cell column
	// context, so a plugin would see metadata strings as well as
	// values. Mask plugins run on the native wire paths, where
	// cells are column-scoped.
	Plugins *wasmplugin.Set
	// Model is the wired analyzer: runtime; ApproverRouting the
	// approvers: routing. Both attach to the statement gate (a
	// gate is created for the model alone, like plugins).
	Model           *analyzer.Runtime
	ApproverRouting *approver.Config
}

// New validates cfg and builds a Server.
func New(cfg Config, opts Options) (*Server, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	audit := opts.Audit
	if audit == nil {
		audit = slog.Default()
	}
	client := opts.Client
	if client == nil {
		// Validate() rejects a bad bundle at startup; the error
		// config trusts nothing, never system roots.
		tlsCfg, _ := listeneropts.UpstreamTLSConfig(cfg.UpstreamCAPEM, cfg.UpstreamInsecureSkipVerify)
		client = &http.Client{Transport: &http.Transport{TLSClientConfig: tlsCfg}}
	}
	s := &Server{cfg: cfg, audit: audit, client: client, now: opts.Now, fields: map[string]bool{}}
	if s.now == nil {
		s.now = time.Now
	}
	if cfg.Masking.active() {
		entities := make([]string, 0, len(cfg.Masking.Entities))
		for _, e := range cfg.Masking.Entities {
			entities = append(entities, strings.ToUpper(e))
		}
		s.masker = mask.NewLocal(mask.LocalConfig{Entities: entities, Anonymizers: cfg.Masking.Anonymizers, ConnectionKey: cfg.Name})
		for _, f := range cfg.Masking.Fields {
			s.fields[strings.ToLower(strings.TrimSpace(f))] = true
		}
	}
	if cfg.StatementGate != nil {
		// cfg.Validate above already validated the gate config.
		s.gate, _ = statementgate.New(*cfg.StatementGate, audit, s.now)
	} else if opts.Plugins.HasSafetyRule() || opts.Model != nil {
		s.gate, _ = statementgate.New(statementgate.Config{
			AllowForceOnly: true, ForceOnlyNoApprover: true,
		}, audit, s.now)
	} else if opts.Recorder != nil {
		// Recording alone records statement decisions without
		// turning on holds or blocks.
		s.gate, _ = statementgate.New(statementgate.Config{
			AllowForceOnly: true, ForceOnlyNoApprover: true, RecordOnly: true,
		}, audit, s.now)
	}
	if s.gate != nil {
		if opts.Recorder != nil {
			s.gate.SetRecorder(opts.Recorder)
		}
		if opts.Plugins.HasSafetyRule() {
			s.gate.SetPlugins(opts.Plugins)
		}
		if opts.Model != nil {
			s.gate.SetModel(opts.Model)
		}
		if opts.ApproverRouting != nil {
			s.gate.SetApproverRouting(opts.ApproverRouting)
		}
	}
	return s, nil
}

// Seams for fault-injection tests of Run's shutdown paths.
var (
	listenAndServe  = func(srv *http.Server) error { return srv.ListenAndServe() }
	shutdownTimeout = 5 * time.Second
)

// Run serves until ctx is cancelled. The statement-gate approver API
// (when holds are configured) runs alongside on its own listen
// address; either failing stops the listener.
func (s *Server) Run(ctx context.Context) error {
	srv := &http.Server{Addr: s.cfg.Listen, Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	errCh := make(chan error, 2)
	workers := 1
	serve := listenAndServe // capture: seam may be swapped by tests after Run returns
	go func() { errCh <- serve(srv) }()
	if s.gate.HasApprover() {
		workers++
		go func() { errCh <- s.gate.ServeApprover(ctx) }()
	}
	s.audit.Info("sql listener started",
		"event", "sql_listener_start", "listener", s.cfg.Name,
		"dialect", s.cfg.Dialect, "listen", s.cfg.Listen,
		"upstream_host", upstreamHost(s.cfg.Upstream),
		"write_action", s.cfg.writeAction(), "masking", s.masker != nil,
		"statement_gate", s.gate != nil)
	// Wait for every worker before returning: a worker that outlives Run
	// races seam swaps and leaks a serving goroutine past shutdown. The
	// wait is bounded by shutdownTimeout so a wedged worker cannot hang
	// shutdown forever.
	drain := func(remaining int) {
		timer := time.NewTimer(shutdownTimeout)
		defer timer.Stop()
		for remaining > 0 {
			select {
			case <-errCh:
				remaining--
			case <-timer.C:
				return
			}
		}
	}
	shutdown := func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}
	select {
	case <-ctx.Done():
		cancel()
		shutdown()
		drain(workers)
		return nil
	case err := <-errCh:
		cancel()
		shutdown()
		drain(workers - 1)
		return err
	}
}

// RunAll starts every listener and blocks until ctx ends or one fails.
func RunAll(ctx context.Context, cfgs []Config, audit *slog.Logger) error {
	return RunAllOpts(ctx, cfgs, Options{Audit: audit})
}

// RunAllOpts is RunAll with full Options (recorder wiring).
func RunAllOpts(ctx context.Context, cfgs []Config, opts Options) error {
	if len(cfgs) == 0 {
		<-ctx.Done()
		return nil
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	errCh := make(chan error, len(cfgs))
	started := 0
	// Wait for every started listener before returning: a child that has
	// not run yet still reads package seams, so returning early races
	// callers (and leaks serving goroutines past shutdown).
	drain := func(remaining int) {
		for ; remaining > 0; remaining-- {
			<-errCh
		}
	}
	for _, cfg := range cfgs {
		srv, err := New(cfg, opts)
		if err != nil {
			cancel()
			drain(started)
			return err
		}
		started++
		go func() { errCh <- srv.Run(ctx) }()
	}
	select {
	case <-ctx.Done():
		cancel()
		drain(started)
		return nil
	case err := <-errCh:
		cancel()
		drain(started - 1)
		return err
	}
}

func upstreamHost(raw string) string {
	u, _ := url.Parse(raw) // validated in New
	return u.Host
}

// Handler is the listener's HTTP handler.
func (s *Server) Handler() http.Handler { return http.HandlerFunc(s.serve) }

// extracted is one client request decoded into the statement to gate
// (empty for non-statement operations) and the upstream request to
// forward once allowed.
type extracted struct {
	statement   string
	hasStmt     bool
	method      string
	path        string // upstream path, appended to the upstream base
	query       url.Values
	body        []byte
	contentType string
	format      string // clickhouse result format, lowercased
	streaming   bool   // spanner executeStreamingSql
}

type extractError struct {
	status int
	code   string
}

func (e *extractError) Error() string { return e.code }

func badRequest(code string) *extractError { return &extractError{http.StatusBadRequest, code} }

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	start := s.now()
	if r.URL.Path == "/_curlix/healthz" && r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "listener": s.cfg.Name, "dialect": s.cfg.Dialect})
		return
	}
	if !s.authenticated(r) {
		s.auditEvent(start, "deny_unauthenticated", http.StatusUnauthorized, "", analyzer.Result{}, false)
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
		return
	}
	maxReq := s.cfg.MaxRequestBytes
	if maxReq <= 0 {
		maxReq = defaultMaxRequestBytes
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxReq+1))
	if err != nil || int64(len(body)) > maxReq {
		s.auditEvent(start, "deny_request_too_large", http.StatusRequestEntityTooLarge, "", analyzer.Result{}, false)
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": "request_too_large"})
		return
	}
	ex, err := s.extract(r, body)
	if err != nil {
		var ee *extractError
		errors.As(err, &ee) // extract only returns extractError
		s.auditEvent(start, "deny_unparseable", ee.status, "", analyzer.Result{}, false)
		writeJSON(w, ee.status, map[string]any{"error": ee.code})
		return
	}
	if !ex.hasStmt {
		s.forward(w, r, start, ex, "", analyzer.Result{}, false, "allow_no_statement")
		return
	}
	risk := analyzer.AnalyzeSQL(ex.statement)
	write := classifyWrite(ex.statement)
	if safetyRuleDeny(s.cfg.Dialect, ex.statement) {
		s.auditEvent(start, "deny_safety_rule", http.StatusForbidden, ex.statement, risk, write)
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "statement_blocked", "detail": "external-access construct refused by safetyRule"})
		return
	}
	if multipleStatements(s.cfg.Dialect, ex.statement) {
		s.auditEvent(start, "deny_multiple_statements", http.StatusBadRequest, ex.statement, risk, write)
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "multiple_statements", "detail": "one statement per request"})
		return
	}
	if write && s.cfg.writeAction() == WriteBlock {
		s.auditEvent(start, "deny_write_blocked", http.StatusForbidden, ex.statement, risk, write)
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "write_blocked", "detail": "writes are blocked on this listener (writeAction)"})
		return
	}
	if s.masker != nil && s.cfg.Dialect == DialectClickHouse && !write && !maskableFormat(ex.format) {
		s.auditEvent(start, "deny_unmaskable_format", http.StatusBadRequest, ex.statement, risk, write)
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "unmaskable_format", "detail": "result format cannot be masked; use JSON, JSONEachRow, JSONCompact, TabSeparated, TabSeparatedWithNames, CSV, or CSVWithNames"})
		return
	}
	if s.gate != nil {
		var gateErr error
		if write && s.cfg.writeAction() == WriteHold {
			// Force the hold regardless of score; a score at/above
			// blockAt still blocks (Force never loosens).
			gateErr = s.gate.CheckRequest(r.Context(), statementgate.Request{
				Protocol: s.cfg.Dialect, Summary: ex.statement,
				Hash: statementgate.HashBytes([]byte(ex.statement)), Risk: risk,
				Force: analyzer.ActionHold,
			})
		} else {
			gateErr = s.gate.Check(r.Context(), s.cfg.Dialect, ex.statement)
		}
		if gateErr != nil {
			s.auditEvent(start, "deny_statement_gate", http.StatusForbidden, ex.statement, risk, write)
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "statement_blocked", "detail": "held statement was not approved, or risk score at/above blockAt"})
			return
		}
	}
	s.forward(w, r, start, ex, ex.statement, risk, write, "allow")
}

// authenticated checks the client token in the dialect's native auth
// field. The presented credential is compared in constant time and
// never forwarded.
func (s *Server) authenticated(r *http.Request) bool {
	var presented string
	switch s.cfg.Dialect {
	case DialectClickHouse:
		presented = r.Header.Get("X-ClickHouse-Key")
		if presented == "" {
			_, pw, _ := r.BasicAuth()
			presented = pw
		}
		if presented == "" {
			presented = r.URL.Query().Get("password")
		}
	case DialectOracle:
		_, pw, _ := r.BasicAuth()
		presented = pw
	case DialectSpanner:
		if h := r.Header.Get("Authorization"); len(h) > 7 && strings.EqualFold(h[:7], "Bearer ") {
			presented = strings.TrimSpace(h[7:])
		}
	}
	if presented == "" {
		return false
	}
	ha := sha256.Sum256([]byte(presented))
	hb := sha256.Sum256([]byte(s.cfg.ClientToken))
	return subtle.ConstantTimeCompare(ha[:], hb[:]) == 1
}

func (s *Server) extract(r *http.Request, body []byte) (*extracted, error) {
	switch s.cfg.Dialect {
	case DialectClickHouse:
		return s.extractClickHouse(r, body)
	case DialectOracle:
		return s.extractOracle(r, body)
	default:
		return s.extractSpanner(r, body)
	}
}

var clickHouseFormatRe = regexp.MustCompile(`(?i)\bformat\s+([a-z0-9_]+)\s*;?\s*$`)

func (s *Server) extractClickHouse(r *http.Request, body []byte) (*extracted, error) {
	if r.URL.Path == "/ping" {
		if r.Method != http.MethodGet && r.Method != http.MethodPost {
			return nil, &extractError{http.StatusMethodNotAllowed, "method_not_allowed"}
		}
		return &extracted{method: http.MethodGet, path: "/ping"}, nil
	}
	if r.URL.Path != "/" {
		return nil, &extractError{http.StatusNotFound, "not_found"}
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		return nil, &extractError{http.StatusMethodNotAllowed, "method_not_allowed"}
	}
	q := r.URL.Query()
	statement := q.Get("query")
	dataBody := body
	if statement == "" {
		statement = string(body)
		dataBody = nil
	} else if len(body) > 0 && !isInsert(statement) {
		// A body alongside a non-INSERT query parameter could hide a
		// second statement; refuse rather than guess.
		return nil, badRequest("ambiguous_statement")
	}
	if strings.TrimSpace(statement) == "" {
		return nil, badRequest("empty_statement")
	}
	format := strings.ToLower(q.Get("default_format"))
	if m := clickHouseFormatRe.FindStringSubmatch(blankLiterals(statement)); m != nil {
		format = strings.ToLower(m[1])
	}
	if format == "" {
		format = "tabseparated"
	}
	// Forward the original request shape minus client credentials.
	fwd := url.Values{}
	for k, vs := range q {
		if k == "user" || k == "password" {
			continue
		}
		fwd[k] = append([]string{}, vs...)
	}
	if s.cfg.UpstreamDatabase != "" {
		fwd.Set("database", s.cfg.UpstreamDatabase)
	}
	ct := r.Header.Get("Content-Type")
	if ct == "" {
		ct = "text/plain"
	}
	return &extracted{
		statement: statement, hasStmt: true, method: r.Method, path: "/",
		query: fwd, body: dataBody, contentType: ct, format: format,
	}, nil
}

func (s *Server) extractOracle(r *http.Request, body []byte) (*extracted, error) {
	if r.URL.Path != "/_/sql" {
		return nil, &extractError{http.StatusNotFound, "not_found"}
	}
	if r.Method != http.MethodPost {
		return nil, &extractError{http.StatusMethodNotAllowed, "method_not_allowed"}
	}
	var req struct {
		StatementText string `json:"statementText"`
	}
	if err := json.Unmarshal(body, &req); err != nil || strings.TrimSpace(req.StatementText) == "" {
		return nil, badRequest("unparseable_statement")
	}
	return &extracted{
		statement: req.StatementText, hasStmt: true, method: http.MethodPost,
		path: "/_/sql", body: body, contentType: "application/json",
	}, nil
}

var spannerPathRe = regexp.MustCompile(`^/v1/projects/[^/]+/instances/[^/]+/databases/[^/]+/sessions(?:/([^/:]+))?(?::([a-zA-Z]+))?$`)

func (s *Server) extractSpanner(r *http.Request, body []byte) (*extracted, error) {
	m := spannerPathRe.FindStringSubmatch(r.URL.Path)
	if m == nil {
		return nil, &extractError{http.StatusNotFound, "not_found"}
	}
	session, verb := m[1], m[2]
	switch {
	case verb == "" && session == "" && r.Method == http.MethodPost: // create session
	case verb == "" && session != "" && r.Method == http.MethodDelete: // delete session
	case verb != "" && session != "" && r.Method == http.MethodPost:
		switch verb {
		case "executeSql", "executeStreamingSql":
			var req struct {
				SQL string `json:"sql"`
			}
			if err := json.Unmarshal(body, &req); err != nil || strings.TrimSpace(req.SQL) == "" {
				return nil, badRequest("unparseable_statement")
			}
			return &extracted{
				statement: req.SQL, hasStmt: true, method: http.MethodPost,
				path: r.URL.Path, body: body, contentType: "application/json",
				streaming: verb == "executeStreamingSql",
			}, nil
		case "beginTransaction", "commit", "rollback":
			// Transaction control carries no statement; the DML inside
			// was gated at executeSql time.
		default:
			return nil, &extractError{http.StatusNotFound, "not_found"}
		}
	default:
		return nil, &extractError{http.StatusMethodNotAllowed, "method_not_allowed"}
	}
	return &extracted{method: r.Method, path: r.URL.Path, body: body, contentType: "application/json"}, nil
}

var (
	literalRe  = regexp.MustCompile(`'(?:[^']|'')*'`)
	leadingRe  = regexp.MustCompile(`(?s)^\s*(?:--[^\n]*\n|/\*.*?\*/|\()\s*`)
	keywordRe  = regexp.MustCompile(`^[a-z_]+`)
	withDMLRe  = regexp.MustCompile(`\b(insert|update|delete)\b`)
	intoRe     = regexp.MustCompile(`\binto\b`)
	multiRe    = regexp.MustCompile(`;\s*\S`)
	plsqlStart = regexp.MustCompile(`^(begin|declare)\b`)
)

func blankLiterals(statement string) string {
	return literalRe.ReplaceAllString(statement, "''")
}

// firstKeyword returns the statement's leading keyword, lowercased,
// skipping leading comments and parentheses.
func firstKeyword(statement string) string {
	s := strings.ToLower(blankLiterals(statement))
	for {
		trimmed := leadingRe.ReplaceAllString(s, "")
		if trimmed == s {
			break
		}
		s = trimmed
	}
	return keywordRe.FindString(strings.TrimSpace(s))
}

func isInsert(statement string) bool { return firstKeyword(statement) == "insert" }

// classifyWrite reports whether a statement writes (or is not
// provably a read). Unknown leading keywords count as writes.
func classifyWrite(statement string) bool {
	s := strings.ToLower(blankLiterals(statement))
	switch firstKeyword(statement) {
	case "select":
		return intoRe.MatchString(s)
	case "with":
		return withDMLRe.MatchString(s) || intoRe.MatchString(s)
	case "show", "describe", "desc", "explain", "exists":
		return withDMLRe.MatchString(s)
	default:
		return true
	}
}

var safetyRuleRes = map[string]*regexp.Regexp{
	DialectClickHouse: regexp.MustCompile(`\b(url|remote|remotesecure|s3|hdfs|file|mysql|postgresql|mongodb|redis|jdbc|odbc|executable|cluster|clusterallreplicas)\s*\(|\binto\s+outfile\b`),
	DialectOracle:     regexp.MustCompile(`\b(dbms_[a-z0-9_]+|utl_[a-z0-9_]+)\b|\bcreate\s+(public\s+)?database\s+link\b|\balter\s+system\b`),
	DialectSpanner:    regexp.MustCompile(`\bcreate\s+(external\s+)?(table|database)\b.*\bexternal\b`),
}

// safetyRuleDeny is the deterministic floor no threshold can loosen:
// constructs that reach outside the database (external table
// functions, file/package access, database links).
func safetyRuleDeny(dialect, statement string) bool {
	return safetyRuleRes[dialect].MatchString(strings.ToLower(blankLiterals(statement)))
}

// multipleStatements reports a second statement after a semicolon.
// Oracle PL/SQL blocks (BEGIN/DECLARE) legitimately contain
// semicolons and are exempt; they classify as writes.
func multipleStatements(dialect, statement string) bool {
	s := strings.ToLower(blankLiterals(statement))
	if dialect == DialectOracle && plsqlStart.MatchString(strings.TrimSpace(s)) {
		return false
	}
	return multiRe.MatchString(strings.TrimSuffix(strings.TrimSpace(s), ";"))
}

func maskableFormat(format string) bool {
	switch format {
	case "json", "jsoneachrow", "jsoncompact", "tabseparated", "tabseparatedwithnames", "csv", "csvwithnames":
		return true
	}
	return false
}

// forward sends the extracted request upstream with agent-held
// credentials, masks the result, and writes the client response.
// Upstream error bodies are replaced with a generic error: they can
// embed data values (constraint violations, cast failures).
func (s *Server) forward(w http.ResponseWriter, r *http.Request, start time.Time, ex *extracted, statement string, risk analyzer.Result, write bool, decision string) {
	upstream := strings.TrimSuffix(s.cfg.Upstream, "/") + ex.path
	if len(ex.query) > 0 {
		upstream += "?" + ex.query.Encode()
	}
	ctx, cancel := context.WithTimeout(r.Context(), s.cfg.upstreamTimeout())
	defer cancel()
	var reqBody io.Reader
	if len(ex.body) > 0 {
		reqBody = bytes.NewReader(ex.body)
	}
	req, err := http.NewRequestWithContext(ctx, ex.method, upstream, reqBody)
	if err != nil {
		// Upstream base was validated in New and ex.path is fixed or
		// regex-matched; treat any construction failure as fail-closed.
		s.auditEvent(start, "deny_upstream_request", http.StatusBadGateway, statement, risk, write)
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": "upstream_unavailable"})
		return
	}
	if ex.contentType != "" && len(ex.body) > 0 {
		req.Header.Set("Content-Type", ex.contentType)
	}
	switch s.cfg.Dialect {
	case DialectClickHouse:
		req.Header.Set("X-ClickHouse-User", s.cfg.UpstreamUser)
		if s.cfg.UpstreamPassword != "" {
			req.Header.Set("X-ClickHouse-Key", s.cfg.UpstreamPassword)
		}
		if s.cfg.UpstreamDatabase != "" {
			req.Header.Set("X-ClickHouse-Database", s.cfg.UpstreamDatabase)
		}
	case DialectOracle:
		req.SetBasicAuth(s.cfg.UpstreamUser, s.cfg.UpstreamPassword)
	case DialectSpanner:
		req.Header.Set("Authorization", "Bearer "+s.cfg.UpstreamToken)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		s.auditEvent(start, "deny_upstream_unavailable", http.StatusBadGateway, statement, risk, write)
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": "upstream_unavailable"})
		return
	}
	defer resp.Body.Close()
	maxResp := s.cfg.MaxResponseBytes
	if maxResp <= 0 {
		maxResp = defaultMaxResponseBytes
	}
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxResp+1))
	if err != nil || int64(len(respBody)) > maxResp {
		s.auditEvent(start, "deny_response_too_large", http.StatusBadGateway, statement, risk, write)
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": "response_too_large"})
		return
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		s.auditEvent(start, "upstream_error", resp.StatusCode, statement, risk, write)
		writeJSON(w, resp.StatusCode, map[string]any{"error": "upstream_error", "status": resp.StatusCode})
		return
	}
	out := respBody
	// Only statement results are masked; non-statement responses
	// (ping, session/transaction control) carry no result rows.
	if s.masker != nil && ex.hasStmt && len(respBody) > 0 {
		masked, err := s.maskResponse(ex, respBody)
		if err != nil {
			s.auditEvent(start, "deny_unmaskable_response", http.StatusBadGateway, statement, risk, write)
			writeJSON(w, http.StatusBadGateway, map[string]any{"error": "unmaskable_response", "detail": "upstream result could not be parsed for masking and was withheld"})
			return
		}
		out = masked
	}
	s.auditEvent(start, decision, resp.StatusCode, statement, risk, write)
	if ct := resp.Header.Get("Content-Type"); ct != "" {
		w.Header().Set("Content-Type", ct)
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(out)
}

// maskResponse masks one upstream result in the dialect's shape.
func (s *Server) maskResponse(ex *extracted, body []byte) ([]byte, error) {
	switch s.cfg.Dialect {
	case DialectClickHouse:
		return s.maskClickHouse(ex.format, body)
	case DialectSpanner:
		if ex.streaming {
			return s.maskSpannerStream(body)
		}
		return s.maskJSONDocument(body, true)
	default: // oracle resultSet items are column-keyed objects
		return s.maskJSONDocument(body, false)
	}
}

func (s *Server) maskJSONDocument(body []byte, spannerRows bool) ([]byte, error) {
	var doc any
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, err
	}
	if spannerRows {
		s.maskSpannerChunk(doc, nil)
	}
	masked, err := s.maskValue(doc, "")
	if err != nil {
		return nil, err
	}
	return json.Marshal(masked)
}

// maskSpannerStream masks newline-delimited JSON chunks. Column
// names arrive in the first chunk's metadata and apply to later
// chunks' rows.
func (s *Server) maskSpannerStream(body []byte) ([]byte, error) {
	var names []string
	var out bytes.Buffer
	for _, line := range strings.Split(strings.TrimSuffix(string(body), "\n"), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var chunk any
		if err := json.Unmarshal([]byte(line), &chunk); err != nil {
			return nil, err
		}
		names = s.maskSpannerChunk(chunk, names)
		masked, err := s.maskValue(chunk, "")
		if err != nil {
			return nil, err
		}
		encoded, _ := json.Marshal(masked) // plain JSON values: cannot fail
		out.Write(encoded)
		out.WriteByte('\n')
	}
	return out.Bytes(), nil
}

// maskSpannerChunk redacts named columns in a chunk's rows in place
// (entity masking of the remaining strings happens in maskValue) and
// returns the column names in effect after this chunk.
func (s *Server) maskSpannerChunk(chunk any, names []string) []string {
	obj, ok := chunk.(map[string]any)
	if !ok {
		return names
	}
	if meta, ok := obj["metadata"].(map[string]any); ok {
		if rowType, ok := meta["rowType"].(map[string]any); ok {
			if fields, ok := rowType["fields"].([]any); ok {
				names = make([]string, len(fields))
				for i, f := range fields {
					if field, ok := f.(map[string]any); ok {
						names[i], _ = field["name"].(string)
					}
				}
			}
		}
	}
	rows, ok := obj["rows"].([]any)
	if !ok {
		return names
	}
	for _, rowAny := range rows {
		row, ok := rowAny.([]any)
		if !ok {
			continue
		}
		for i, cell := range row {
			if i < len(names) && names[i] != "" && s.fields[strings.ToLower(names[i])] && cell != nil {
				row[i] = "[REDACTED:" + strings.ToLower(names[i]) + "]"
			}
		}
	}
	return names
}

// maskValue entity-masks every string in a decoded JSON value and
// whole-value redacts object keys named in masking.fields.
func (s *Server) maskValue(v any, key string) (any, error) {
	if key != "" && s.fields[strings.ToLower(key)] && v != nil {
		return "[REDACTED:" + strings.ToLower(key) + "]", nil
	}
	switch t := v.(type) {
	case map[string]any:
		for k, val := range t {
			masked, err := s.maskValue(val, k)
			if err != nil {
				return nil, err
			}
			t[k] = masked
		}
		return t, nil
	case []any:
		for i, val := range t {
			masked, err := s.maskValue(val, "")
			if err != nil {
				return nil, err
			}
			t[i] = masked
		}
		return t, nil
	case string:
		return s.masker.MaskText(t)
	default:
		return v, nil
	}
}

func (s *Server) maskClickHouse(format string, body []byte) ([]byte, error) {
	switch format {
	case "json", "jsoncompact":
		var doc map[string]any
		if err := json.Unmarshal(body, &doc); err != nil {
			return nil, err
		}
		if format == "jsoncompact" {
			s.maskCompactRows(doc)
		}
		masked, err := s.maskValue(doc, "")
		if err != nil {
			return nil, err
		}
		return json.Marshal(masked)
	case "jsoneachrow":
		var out bytes.Buffer
		for _, line := range strings.Split(strings.TrimSuffix(string(body), "\n"), "\n") {
			if strings.TrimSpace(line) == "" {
				continue
			}
			var row any
			if err := json.Unmarshal([]byte(line), &row); err != nil {
				return nil, err
			}
			masked, err := s.maskValue(row, "")
			if err != nil {
				return nil, err
			}
			encoded, _ := json.Marshal(masked)
			out.Write(encoded)
			out.WriteByte('\n')
		}
		return out.Bytes(), nil
	case "csv", "csvwithnames":
		return s.maskDelimited(body, format == "csvwithnames", true)
	default: // tabseparated, tabseparatedwithnames; other formats were refused pre-forward for reads
		if !maskableFormat(format) {
			// A write with an unmaskable FORMAT clause returns no rows;
			// a non-empty body here cannot be verified, so withhold it.
			return nil, fmt.Errorf("unmaskable format %q", format)
		}
		return s.maskDelimited(body, format == "tabseparatedwithnames", false)
	}
}

// maskCompactRows redacts named columns in JSONCompact data arrays
// using the meta column names, in place.
func (s *Server) maskCompactRows(doc map[string]any) {
	meta, _ := doc["meta"].([]any)
	names := make([]string, len(meta))
	for i, m := range meta {
		if col, ok := m.(map[string]any); ok {
			names[i], _ = col["name"].(string)
		}
	}
	data, _ := doc["data"].([]any)
	for _, rowAny := range data {
		row, ok := rowAny.([]any)
		if !ok {
			continue
		}
		for i, cell := range row {
			if i < len(names) && names[i] != "" && s.fields[strings.ToLower(names[i])] && cell != nil {
				row[i] = "[REDACTED:" + strings.ToLower(names[i]) + "]"
			}
		}
	}
}

// maskDelimited masks TSV/CSV result bodies cell by cell. With
// withNames, the first row is the header: it is preserved verbatim
// and drives named-column redaction.
func (s *Server) maskDelimited(body []byte, withNames, csvFormat bool) ([]byte, error) {
	var rows [][]string
	if csvFormat {
		parsed, err := csv.NewReader(bytes.NewReader(body)).ReadAll()
		if err != nil {
			return nil, err
		}
		rows = parsed
	} else {
		for _, line := range strings.Split(strings.TrimSuffix(string(body), "\n"), "\n") {
			rows = append(rows, strings.Split(line, "\t"))
		}
	}
	var names []string
	start := 0
	if withNames && len(rows) > 0 {
		names = rows[0]
		start = 1
	}
	for ri := start; ri < len(rows); ri++ {
		for ci, cell := range rows[ri] {
			if ci < len(names) && s.fields[strings.ToLower(names[ci])] {
				rows[ri][ci] = "[REDACTED:" + strings.ToLower(names[ci]) + "]"
				continue
			}
			masked, err := s.masker.MaskText(cell)
			if err != nil {
				return nil, err
			}
			rows[ri][ci] = masked
		}
	}
	if csvFormat {
		var out bytes.Buffer
		w := csv.NewWriter(&out)
		_ = w.WriteAll(rows) // bytes.Buffer writes cannot fail
		return out.Bytes(), nil
	}
	lines := make([]string, len(rows))
	for i, row := range rows {
		lines[i] = strings.Join(row, "\t")
	}
	return []byte(strings.Join(lines, "\n") + "\n"), nil
}

func (s *Server) auditEvent(start time.Time, decision string, status int, statement string, risk analyzer.Result, write bool) {
	hash := ""
	if statement != "" {
		sum := sha256.Sum256([]byte(statement))
		hash = hex.EncodeToString(sum[:8])
	}
	s.audit.Info("sql listener audit",
		"event", "sql_listener", "listener", s.cfg.Name, "dialect", s.cfg.Dialect,
		"decision", decision, "status", status, "write", write,
		"statement_hash", hash, "risk_score", risk.Score,
		"risk_level", risk.Level, "risk_rules", risk.Rules(),
		"duration_ms", s.now().Sub(start).Milliseconds())
}

func writeJSON(w http.ResponseWriter, status int, v map[string]any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
