// Package adminaudit implements the opt-in local admin surface and
// the audit sink knobs (admin: / audit: in curlix.yaml).
//
// Admin: read-only health/stats/config/events/metrics on
// admin.listen. The listen address defaults to loopback when the
// admin block is present; a non-loopback address requires an auth
// token (secret reference in YAML) and every endpoint except the
// minimal health check then requires that bearer token. The config
// endpoint only ever serves redacted values: secret-shaped keys,
// credentialed URLs, and the admin token itself are scrubbed again
// here, defense in depth behind the caller's own redaction.
//
// Audit: audit records (one JSON object per decision) go to stdout
// or audit.file (0600, append). Statements are redacted to a
// byte count only (no hash of sensitive text is retained)
// by default (audit.redact_statements: true); when redaction is
// explicitly off, statements are still truncated to
// audit.max_statement_bytes. Secret-shaped fields are always
// stripped. audit.async_queue_size > 0 queues writes;
// audit.memory_buffer caps the in-memory event ring the admin
// events endpoint serves. audit.fail_open defaults to false: an
// audit write failure is returned to the writer and fires the
// failure callback so the process stops serving instead of
// running unaudited. fail_open: true drops failed records with a
// counter and must be an explicit operator choice (config loading
// warns).
package adminaudit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Defaults applied by ParseConfig when a block is present.
const (
	DefaultAdminListen       = "127.0.0.1:18092"
	DefaultMaxStatementBytes = 8192
	DefaultMemoryBuffer      = 1024
	maxStatementBytesCap     = 1 << 20
	maxQueueCap              = 100000
	minTokenBytes            = 16
)

// Config is the resolved admin/audit configuration. It is carried
// internally as JSON (CURLIX_AGENT_ADMIN_AUDIT) because it contains
// the admin token; that env key is treated as secret everywhere.
type Config struct {
	AdminEnabled      bool   `json:"adminEnabled,omitempty"`
	AdminListen       string `json:"adminListen,omitempty"`
	AdminToken        string `json:"adminToken,omitempty"`
	AuditEnabled      bool   `json:"auditEnabled,omitempty"`
	AuditFile         string `json:"auditFile,omitempty"`
	RedactStatements  *bool  `json:"redactStatements,omitempty"`
	MaxStatementBytes int    `json:"maxStatementBytes,omitempty"`
	AsyncQueueSize    int    `json:"asyncQueueSize,omitempty"`
	MemoryBuffer      int    `json:"memoryBuffer,omitempty"`
	FailOpen          bool   `json:"failOpen,omitempty"`
}

// Enabled reports whether either block was configured.
func (c *Config) Enabled() bool {
	return c != nil && (c.AdminEnabled || c.AuditEnabled || c.AdminListen != "")
}

// Redact reports the resolved redact_statements setting (default true).
func (c *Config) Redact() bool {
	return c == nil || c.RedactStatements == nil || *c.RedactStatements
}

// ParseConfig parses and validates the internal JSON form. Empty
// input means the feature is off (nil, nil). Validation fails
// closed: a non-loopback admin listen without a token, a short
// token, or out-of-range audit knobs are startup errors.
func ParseConfig(raw string) (*Config, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var cfg Config
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("admin/audit config: %w", err)
	}
	if cfg.AdminListen != "" {
		cfg.AdminEnabled = true
	}
	if cfg.AdminEnabled && cfg.AdminListen == "" {
		cfg.AdminListen = DefaultAdminListen
	}
	if cfg.AdminEnabled {
		host, port, err := net.SplitHostPort(cfg.AdminListen)
		if err != nil {
			return nil, fmt.Errorf("admin.listen %q must be host:port: %w", cfg.AdminListen, err)
		}
		if p, err := strconv.Atoi(port); err != nil || p < 0 || p > 65535 {
			return nil, fmt.Errorf("admin.listen %q has an invalid port", cfg.AdminListen)
		}
		if !isLoopbackHost(host) && cfg.AdminToken == "" {
			return nil, fmt.Errorf("admin.listen %q is not loopback: admin.token ({env:}/{file:} reference) is required", cfg.AdminListen)
		}
	}
	if cfg.AdminToken != "" && len(cfg.AdminToken) < minTokenBytes {
		return nil, fmt.Errorf("admin.token must be at least %d characters", minTokenBytes)
	}
	if cfg.MaxStatementBytes == 0 {
		cfg.MaxStatementBytes = DefaultMaxStatementBytes
	}
	if cfg.MaxStatementBytes < 256 || cfg.MaxStatementBytes > maxStatementBytesCap {
		return nil, fmt.Errorf("audit.max_statement_bytes %d out of range (256..%d)", cfg.MaxStatementBytes, maxStatementBytesCap)
	}
	if cfg.AsyncQueueSize < 0 || cfg.AsyncQueueSize > maxQueueCap {
		return nil, fmt.Errorf("audit.async_queue_size %d out of range (0..%d)", cfg.AsyncQueueSize, maxQueueCap)
	}
	if cfg.MemoryBuffer == 0 {
		cfg.MemoryBuffer = DefaultMemoryBuffer
	}
	if cfg.MemoryBuffer < 1 || cfg.MemoryBuffer > maxQueueCap {
		return nil, fmt.Errorf("audit.memory_buffer %d out of range (1..%d)", cfg.MemoryBuffer, maxQueueCap)
	}
	if cfg.AuditFile != "" {
		if strings.ContainsRune(cfg.AuditFile, 0) {
			return nil, fmt.Errorf("audit.file must not contain NUL")
		}
		cfg.AuditEnabled = true
	}
	return &cfg, nil
}

// isLoopbackHost reports whether host binds loopback only. An empty
// host (all interfaces), a wildcard, a routable address, or any
// hostname other than localhost is not loopback.
func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// IsLoopbackListen reports whether a host:port admin address is
// loopback-only.
func IsLoopbackListen(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	return err == nil && isLoopbackHost(host)
}

// --- audit sink -------------------------------------------------------------

var statementKeys = map[string]bool{
	"statement": true, "query": true, "sql": true, "command": true,
	"payload": true, "body": true, "request_body": true,
	"response_body": true, "args": true, "arguments": true, "input": true,
}

var secretKeyFragments = []string{
	"token", "password", "passwd", "secret", "authorization",
	"api_key", "apikey", "credential", "private_key", "cookie", "dsn",
}

func isSecretKey(key string) bool {
	k := strings.ToLower(key)
	for _, frag := range secretKeyFragments {
		if strings.Contains(k, frag) {
			return true
		}
	}
	return false
}

// Sink is the audit writer: redaction/truncation, optional file,
// optional async queue, and the in-memory event ring.
type Sink struct {
	cfg       *Config
	out       io.Writer
	file      *os.File
	queue     chan []byte
	done      chan struct{}
	closeOnce sync.Once
	closed    atomic.Bool

	writeMu sync.Mutex // serializes destination writes (record order)
	mu      sync.Mutex // guards ring only; never held across out.Write
	ring    [][]byte

	written atomic.Int64
	dropped atomic.Int64
	errs    atomic.Int64
	lastErr atomic.Value // string

	// OnFailure fires on an audit write failure when fail_open is
	// false. The process wires it to stop serving (fail closed).
	OnFailure func(error)
}

// chmodAuditFile is a test seam: a real chmod failure (foreign-owned
// file, exotic filesystem) cannot be staged portably in tests.
var chmodAuditFile = func(f *os.File) error { return f.Chmod(0o600) }

// NewSink opens the audit destination. audit.file is created 0600
// (and tightened to 0600 if it already exists wider); its parent
// directory must exist. Without a file, records go to stdout.
func NewSink(cfg *Config, stdout io.Writer) (*Sink, error) {
	if cfg == nil {
		return nil, errors.New("adminaudit: nil config")
	}
	s := &Sink{cfg: cfg, out: stdout}
	if cfg.AuditFile != "" {
		if dir := filepath.Dir(cfg.AuditFile); dir != "." {
			if info, err := os.Stat(dir); err != nil || !info.IsDir() {
				return nil, fmt.Errorf("audit.file: parent directory %s does not exist", dir)
			}
		}
		f, err := os.OpenFile(cfg.AuditFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return nil, fmt.Errorf("audit.file: %w", err)
		}
		if err := chmodAuditFile(f); err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("audit.file: chmod 0600: %w", err)
		}
		s.file, s.out = f, f
	}
	if s.out == nil {
		s.out = io.Discard
	}
	if cfg.AsyncQueueSize > 0 {
		s.queue = make(chan []byte, cfg.AsyncQueueSize)
		s.done = make(chan struct{})
		go s.worker()
	}
	return s, nil
}

func (s *Sink) worker() {
	defer close(s.done)
	for line := range s.queue {
		// Async destination failures take the same fail path as
		// synchronous ones: counted, and OnFailure fires when
		// fail_open is false instead of silently losing records.
		if err := s.writeLine(line); err != nil {
			_ = s.fail(err)
		}
	}
}

// Logger returns an slog logger whose records pass through the sink.
func (s *Sink) Logger(component string, level slog.Level) *slog.Logger {
	return slog.New(slog.NewJSONHandler(s, &slog.HandlerOptions{Level: level})).
		With("component", component)
}

// Write transforms one audit record (redact/truncate/strip secrets)
// and writes it, or queues it in async mode. With fail_open false a
// failure is returned and OnFailure fires; with fail_open true the
// record is dropped, counted, and nil is returned.
func (s *Sink) Write(p []byte) (int, error) {
	line := s.transform(p)
	if s.closed.Load() {
		return len(p), s.fail(errors.New("audit sink is closed"))
	}
	if s.queue != nil {
		select {
		case s.queue <- line:
			return len(p), nil
		default:
			return len(p), s.fail(errors.New("audit async queue is full"))
		}
	}
	if err := s.writeLine(line); err != nil {
		return len(p), s.fail(err)
	}
	return len(p), nil
}

// writeLine appends the transformed record to the ring and the
// destination. Ring first, so /events still shows the record when
// the destination is failing. The ring lock is released before the
// destination write, so a slow or stuck destination cannot hang
// Stats/Events (and therefore /healthz, /stats, /events);
// writeMu alone serializes writers so record order is preserved.
func (s *Sink) writeLine(line []byte) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.mu.Lock()
	s.ring = append(s.ring, append([]byte(nil), line...))
	if cap := s.cfg.MemoryBuffer; len(s.ring) > cap {
		s.ring = append([][]byte(nil), s.ring[len(s.ring)-cap:]...)
	}
	s.mu.Unlock()
	if _, err := s.out.Write(append(append([]byte(nil), line...), '\n')); err != nil {
		return err
	}
	s.written.Add(1)
	return nil
}

func (s *Sink) fail(err error) error {
	s.errs.Add(1)
	s.lastErr.Store(err.Error())
	if s.cfg.FailOpen {
		s.dropped.Add(1)
		return nil
	}
	if s.OnFailure != nil {
		s.OnFailure(err)
	}
	return err
}

// transform redacts/truncates one record. Non-JSON input is treated
// as a bare statement: redacted to a byte count, or truncated.
func (s *Sink) transform(p []byte) []byte {
	trimmed := bytes.TrimSpace(p)
	var obj map[string]any
	if err := json.Unmarshal(trimmed, &obj); err != nil {
		if s.cfg.Redact() {
			b, _ := json.Marshal(map[string]any{"statement": redactStatement(string(trimmed))})
			return b
		}
		b, _ := json.Marshal(map[string]any{"statement": truncate(string(trimmed), s.cfg.MaxStatementBytes)})
		return b
	}
	s.scrubRecord(obj)
	// obj came from json.Unmarshal, so its values are only nil,
	// bool, float64, string, []any, and map[string]any: Marshal
	// cannot fail on them.
	b, _ := json.Marshal(obj)
	return b
}

func (s *Sink) scrubRecord(v any) {
	switch t := v.(type) {
	case map[string]any:
		for k, val := range t {
			lk := strings.ToLower(k)
			switch {
			case isSecretKey(k):
				t[k] = "<redacted>"
			case statementKeys[lk]:
				if str, ok := val.(string); ok {
					if s.cfg.Redact() {
						t[k] = redactStatement(str)
					} else {
						t[k] = truncate(str, s.cfg.MaxStatementBytes)
					}
				} else {
					s.scrubRecord(val)
				}
			default:
				s.scrubRecord(val)
			}
		}
	case []any:
		for _, e := range t {
			s.scrubRecord(e)
		}
	}
}

func redactStatement(stmt string) string {
	// Byte count only: never hash sensitive statement text into the
	// audit record (a fast hash of a low-entropy secret is crackable).
	return fmt.Sprintf("[redacted bytes=%d]", len(stmt))
}

func truncate(stmt string, max int) string {
	if len(stmt) <= max {
		return stmt
	}
	const marker = "...[truncated]"
	cut := max - len(marker)
	if cut < 0 {
		cut = 0
	}
	return strings.ToValidUTF8(stmt[:cut], "") + marker
}

// Events returns up to limit most recent transformed records,
// oldest first.
func (s *Sink) Events(limit int) []json.RawMessage {
	s.mu.Lock()
	defer s.mu.Unlock()
	if limit <= 0 || limit > len(s.ring) {
		limit = len(s.ring)
	}
	var out []json.RawMessage
	for _, line := range s.ring[len(s.ring)-limit:] {
		out = append(out, json.RawMessage(append([]byte(nil), line...)))
	}
	return out
}

// Stats is the audit sink snapshot served by /stats and /metrics.
type Stats struct {
	Written        int64  `json:"written"`
	Dropped        int64  `json:"dropped"`
	Errors         int64  `json:"errors"`
	LastError      string `json:"lastError,omitempty"`
	QueueDepth     int    `json:"queueDepth"`
	QueueSize      int    `json:"queueSize"`
	BufferedEvents int    `json:"bufferedEvents"`
	MemoryBuffer   int    `json:"memoryBuffer"`
	Redact         bool   `json:"redactStatements"`
	FailOpen       bool   `json:"failOpen"`
	File           string `json:"file,omitempty"`
}

// Stats returns the current sink snapshot.
func (s *Sink) Stats() Stats {
	st := Stats{
		Written: s.written.Load(), Dropped: s.dropped.Load(),
		Errors: s.errs.Load(), QueueSize: s.cfg.AsyncQueueSize,
		MemoryBuffer: s.cfg.MemoryBuffer, Redact: s.cfg.Redact(),
		FailOpen: s.cfg.FailOpen, File: s.cfg.AuditFile,
	}
	if v := s.lastErr.Load(); v != nil {
		st.LastError, _ = v.(string)
	}
	if s.queue != nil {
		st.QueueDepth = len(s.queue)
	}
	s.mu.Lock()
	st.BufferedEvents = len(s.ring)
	s.mu.Unlock()
	return st
}

// Close flushes the async queue and closes the audit file.
func (s *Sink) Close() error {
	var err error
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		if s.queue != nil {
			close(s.queue)
			<-s.done
		}
		if s.file != nil {
			err = s.file.Close()
		}
	})
	return err
}

// --- config redaction -------------------------------------------------------

// RedactConfigValue deep-copies v with every secret-shaped value
// replaced: secret-named keys, name/value rows whose name is
// secret-shaped, strings containing a known secret, credentialed
// URLs, and key=value secret fragments. The admin /config endpoint
// runs every response through it; raw config is never served.
func RedactConfigValue(v any, secrets ...string) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		name, _ := t["name"].(string)
		for k, val := range t {
			if isSecretKey(k) || (k == "value" && isSecretKey(name)) {
				out[k] = "<redacted>"
			} else {
				out[k] = RedactConfigValue(val, secrets...)
			}
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, e := range t {
			out[i] = RedactConfigValue(e, secrets...)
		}
		return out
	case []map[string]string:
		rows := make([]any, len(t))
		for i, row := range t {
			m := make(map[string]any, len(row))
			for k, val := range row {
				m[k] = val
			}
			rows[i] = RedactConfigValue(m, secrets...)
		}
		return rows
	case string:
		for _, secret := range secrets {
			if secret != "" && strings.Contains(t, secret) {
				return "<redacted>"
			}
		}
		if hasCredentialedURL(t) || hasSecretFragment(t) {
			return "<redacted>"
		}
		return t
	default:
		return v
	}
}

func hasCredentialedURL(s string) bool {
	i := strings.Index(s, "://")
	if i < 0 {
		return false
	}
	rest := s[i+3:]
	at := strings.Index(rest, "@")
	return at > 0 && strings.Contains(rest[:at], ":")
}

func hasSecretFragment(s string) bool {
	lower := strings.ToLower(s)
	for _, frag := range []string{"password=", "passwd=", "token=", "secret=", "api_key=", "apikey=", "authorization:"} {
		if strings.Contains(lower, frag) {
			return true
		}
	}
	return false
}

// --- admin server -----------------------------------------------------------

// Server is the read-only admin HTTP surface.
type Server struct {
	cfg      *Config
	sink     *Sink
	configFn func() any
	started  time.Time

	requests     atomic.Int64
	authFailures atomic.Int64
	rateLimited  atomic.Int64

	limitPerMin int
	mu          sync.Mutex
	windows     map[string]*rateWindow
}

type rateWindow struct {
	start time.Time
	count int
}

// NewServer builds the admin surface. configFn supplies the
// already-redacted resolved config; it is scrubbed again before
// serving. sink may be nil (health/stats then report no audit).
func NewServer(cfg *Config, sink *Sink, configFn func() any) *Server {
	return &Server{
		cfg: cfg, sink: sink, configFn: configFn, started: time.Now(),
		limitPerMin: 120, windows: map[string]*rateWindow{},
	}
}

// Handler returns the admin routes. GET only; /healthz is minimal
// and unauthenticated, everything else requires the bearer token
// when one is configured (always, on a non-loopback listen).
func (srv *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", srv.health)
	mux.HandleFunc("/stats", srv.authed(srv.stats))
	mux.HandleFunc("/config", srv.authed(srv.config))
	mux.HandleFunc("/events", srv.authed(srv.events))
	mux.HandleFunc("/metrics", srv.authed(srv.metrics))
	return srv.guard(mux)
}

// Serve binds admin.listen and serves until ctx ends or a bind /
// serve error occurs. A bind failure is returned so the caller can
// fail closed instead of running without the configured surface.
func (srv *Server) Serve(ctx context.Context) error {
	ln, err := net.Listen("tcp", srv.cfg.AdminListen)
	if err != nil {
		return fmt.Errorf("admin.listen %s: %w", srv.cfg.AdminListen, err)
	}
	return srv.serve(ctx, ln)
}

// serve runs the admin HTTP server on ln until ctx ends (clean
// shutdown, nil) or Serve fails (returned, so the caller stops).
func (srv *Server) serve(ctx context.Context, ln net.Listener) error {
	httpSrv := &http.Server{
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdownCtx)
	}()
	if err := httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func (srv *Server) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		srv.requests.Add(1)
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'none'")
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !srv.allow(r) {
			srv.rateLimited.Add(1)
			http.Error(w, "rate limited", http.StatusTooManyRequests)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// allow is a per-client-IP fixed-window rate limit.
func (srv *Server) allow(r *http.Request) bool {
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		ip = r.RemoteAddr
	}
	now := time.Now()
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if len(srv.windows) > 4096 { // bound memory under address churn
		for k, win := range srv.windows {
			if now.Sub(win.start) >= time.Minute {
				delete(srv.windows, k)
			}
		}
	}
	win := srv.windows[ip]
	if win == nil || now.Sub(win.start) >= time.Minute {
		srv.windows[ip] = &rateWindow{start: now, count: 1}
		return true
	}
	win.count++
	return win.count <= srv.limitPerMin
}

func (srv *Server) authed(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if srv.cfg.AdminToken != "" {
			got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			gotSum := sha256.Sum256([]byte(got))
			wantSum := sha256.Sum256([]byte(srv.cfg.AdminToken))
			if got == r.Header.Get("Authorization") ||
				subtle.ConstantTimeCompare(gotSum[:], wantSum[:]) != 1 {
				srv.authFailures.Add(1)
				w.Header().Set("WWW-Authenticate", "Bearer")
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
		}
		next(w, r)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (srv *Server) health(w http.ResponseWriter, _ *http.Request) {
	if srv.sink != nil {
		if st := srv.sink.Stats(); st.Errors > 0 && !st.FailOpen {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"status": "audit_error"})
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
}

func (srv *Server) stats(w http.ResponseWriter, _ *http.Request) {
	out := map[string]any{
		"uptimeSeconds": int64(time.Since(srv.started).Seconds()),
		"adminListen":   srv.cfg.AdminListen,
		"adminLoopback": IsLoopbackListen(srv.cfg.AdminListen),
		"adminAuth":     srv.cfg.AdminToken != "",
		"requests":      srv.requests.Load(),
		"authFailures":  srv.authFailures.Load(),
		"rateLimited":   srv.rateLimited.Load(),
	}
	if srv.sink != nil {
		out["audit"] = srv.sink.Stats()
	}
	writeJSON(w, http.StatusOK, out)
}

func (srv *Server) config(w http.ResponseWriter, _ *http.Request) {
	var raw any
	if srv.configFn != nil {
		raw = srv.configFn()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"config": RedactConfigValue(raw, srv.cfg.AdminToken),
	})
}

func (srv *Server) events(w http.ResponseWriter, r *http.Request) {
	limit := 100
	if q := r.URL.Query().Get("limit"); q != "" {
		n, err := strconv.Atoi(q)
		if err != nil || n < 1 {
			http.Error(w, "limit must be a positive integer", http.StatusBadRequest)
			return
		}
		limit = n
	}
	if limit > 1000 {
		limit = 1000
	}
	var events []json.RawMessage
	if srv.sink != nil {
		events = srv.sink.Events(limit)
	}
	if events == nil {
		events = []json.RawMessage{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": events})
}

func (srv *Server) metrics(w http.ResponseWriter, _ *http.Request) {
	var st Stats
	if srv.sink != nil {
		st = srv.sink.Stats()
	}
	lines := []string{
		"# TYPE curlix_admin_requests_total counter",
		fmt.Sprintf("curlix_admin_requests_total %d", srv.requests.Load()),
		"# TYPE curlix_admin_auth_failures_total counter",
		fmt.Sprintf("curlix_admin_auth_failures_total %d", srv.authFailures.Load()),
		"# TYPE curlix_admin_rate_limited_total counter",
		fmt.Sprintf("curlix_admin_rate_limited_total %d", srv.rateLimited.Load()),
		"# TYPE curlix_audit_written_total counter",
		fmt.Sprintf("curlix_audit_written_total %d", st.Written),
		"# TYPE curlix_audit_dropped_total counter",
		fmt.Sprintf("curlix_audit_dropped_total %d", st.Dropped),
		"# TYPE curlix_audit_errors_total counter",
		fmt.Sprintf("curlix_audit_errors_total %d", st.Errors),
		"# TYPE curlix_audit_queue_depth gauge",
		fmt.Sprintf("curlix_audit_queue_depth %d", st.QueueDepth),
		"# TYPE curlix_audit_buffered_events gauge",
		fmt.Sprintf("curlix_audit_buffered_events %d", st.BufferedEvents),
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	_, _ = io.WriteString(w, strings.Join(lines, "\n")+"\n")
}
