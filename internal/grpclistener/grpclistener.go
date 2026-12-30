// Package grpclistener is the Curlix Agent generic gRPC proxy: a
// agent listener that forwards any gRPC service to an upstream
// without a compiled service descriptor, enforcing caller identity,
// per-method safety rules, local risk scoring with hold/block, and
// schema-free response masking before anything reaches the caller.
//
// Flow per call:
//
//	caller token -> method safety rules (allow/block patterns,
//	read-only, write block/hold/allow) -> local risk analyzer
//	(score in audit; holdAt/blockAt only tighten) -> upstream ->
//	protobuf response masking (entities + field numbers) -> caller,
//	with an audit record per decision (hash/score only, no payload).
//
// Method read/write classification is by verb (Get/List/... read;
// Create/Update/Delete/... write; unknown verbs are writes, fail
// closed). Writes are blocked unless the caller explicitly configures
// writeAction hold|allow. A held call is not forwarded upstream until
// an approver (separate token) approves it via the approver API
// (GET /_curlix/statements, POST .../{id}/approve|reject on
// approverListen); rejection, expiry, or a full pending queue fails
// closed. The caller's token never forwards; upstreamToken, when
// set, is sent upstream instead. Secrets come from {env:}/{file:}
// references in YAML (see internal/config), never inline.
package grpclistener

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/curlix-io/curlix/internal/accessgrant"
	"github.com/curlix-io/curlix/internal/analyzer"
	"github.com/curlix-io/curlix/internal/httplistener"
	"github.com/curlix-io/curlix/internal/listeneropts"
	"github.com/curlix-io/curlix/internal/mask"
	"github.com/curlix-io/curlix/internal/recording"
	"github.com/curlix-io/curlix/internal/statementgate"
)

// Write actions for a caller (same vocabulary as the HTTP listener).
const (
	WriteBlock = "block" // default: writes never reach the upstream
	WriteHold  = "hold"  // writes wait for local approval
	WriteAllow = "allow" // writes run immediately (explicit opt-in)
)

const (
	defaultMaxMessageBytes = 4 << 20
	defaultApprovalTTL     = 15 * time.Minute
)

// Safety Rules bound what one caller identity may do. The zero value is
// read-only in effect: writes are blocked.
type SafetyRules struct {
	ReadOnly    bool   `json:"readOnly,omitempty"`
	WriteAction string `json:"writeAction,omitempty"` // block (default) | hold | allow
	// AllowedMethods, when non-empty, restricts to matching method
	// patterns (exact "/pkg.Service/Method", or prefix with a
	// trailing "/*" or "*"). BlockedMethods always wins.
	AllowedMethods []string `json:"allowedMethods,omitempty"`
	BlockedMethods []string `json:"blockedMethods,omitempty"`
}

// Caller is one managed-agent identity, authenticated by a bearer
// token in the call metadata (authorization: Bearer <token>).
type Caller struct {
	Name        string      `json:"name"`
	Token       string      `json:"token"`
	SafetyRules SafetyRules `json:"safetyRules,omitempty"`
	// RequireGrant additionally requires a current approved access
	// grant for this caller on this listener (agent.accessGrants).
	RequireGrant bool `json:"requireGrant,omitempty"`
}

// Masking configures schema-free protobuf response masking. Entities
// are detector entity types (empty with Fields set means field-number
// redaction only; ["*"] means the full default entity set). Fields
// are protobuf field numbers redacted at any depth. Strict refuses a
// response containing an opaque length-delimited field that is
// neither text nor a nested message, instead of forwarding it
// uninspected.
type Masking struct {
	Enabled     *bool          `json:"enabled,omitempty"`
	Entities    []string       `json:"entities,omitempty"`
	Fields      []int          `json:"fields,omitempty"`
	Strict      bool           `json:"strict,omitempty"`
	Anonymizers map[string]any `json:"anonymizers,omitempty"`
}

func (m Masking) active() bool {
	if m.Enabled != nil && !*m.Enabled {
		return false
	}
	return len(m.Entities) > 0 || len(m.Fields) > 0 || len(m.Anonymizers) > 0
}

// Analyzer configures local risk-score thresholds (1..100); zero
// disables that action. Scoring always lands in the audit record.
type Analyzer struct {
	HoldAt  int `json:"holdAt,omitempty"`
	BlockAt int `json:"blockAt,omitempty"`
}

// Config is one gRPC listener. It is authored as
// agent.grpcListeners[] in the nested YAML config (tokens as
// {env:}/{file:} secret refs) and carried to the agent as JSON.
type Config struct {
	Name     string `json:"name"`
	Listen   string `json:"listen"`
	Upstream string `json:"upstream"` // host:port of the gRPC upstream
	// UpstreamToken, when set, is sent upstream as a bearer token.
	// The caller's token is never forwarded.
	UpstreamToken string   `json:"upstreamToken,omitempty"`
	Callers       []Caller `json:"callers"`
	Masking       Masking  `json:"masking,omitempty"`
	Analyzer      Analyzer `json:"analyzer,omitempty"`
	// ApproverToken + ApproverListen guard the approval API. Both are
	// required when any caller can hold a write or analyzer.holdAt
	// is set.
	ApproverToken  string `json:"approverToken,omitempty"`
	ApproverListen string `json:"approverListen,omitempty"`
	ApprovalTTL    string `json:"approvalTtl,omitempty"`
	MaxPending     int    `json:"maxPending,omitempty"`
	// MaxMessageBytes bounds one gRPC message in each direction.
	MaxMessageBytes int `json:"maxMessageBytes,omitempty"`
	// UpstreamTLS dials the upstream with TLS (system roots unless
	// UpstreamCAFile is set; UpstreamServerName overrides SNI).
	UpstreamTLS    bool   `json:"upstreamTls,omitempty"`
	UpstreamCAFile string `json:"upstreamCaFile,omitempty"`
	// UpstreamCAPEM is the trust.ca_file/ca_dir root bundle
	// (injected by the config layer); implies upstream TLS.
	UpstreamCAPEM      string `json:"upstreamCaPem,omitempty"`
	UpstreamServerName string `json:"upstreamServerName,omitempty"`
	// UpstreamInsecureSkipVerify is development-only.
	UpstreamInsecureSkipVerify bool `json:"upstreamInsecureSkipVerify,omitempty"`
	// ListenCertFile/ListenKeyFile terminate TLS on the listener.
	ListenCertFile string `json:"listenCertFile,omitempty"`
	ListenKeyFile  string `json:"listenKeyFile,omitempty"`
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
		return nil, fmt.Errorf("grpc listeners config: %w", err)
	}
	seen := map[string]bool{}
	for i := range cfgs {
		if err := cfgs[i].Validate(); err != nil {
			return nil, fmt.Errorf("grpcListeners[%d]: %w", i, err)
		}
		if seen[cfgs[i].Name] {
			return nil, fmt.Errorf("grpcListeners[%d]: duplicate listener name %q", i, cfgs[i].Name)
		}
		seen[cfgs[i].Name] = true
	}
	return cfgs, nil
}

func (c Config) holdPossible() bool {
	if c.Analyzer.HoldAt > 0 {
		return true
	}
	for _, caller := range c.Callers {
		if strings.EqualFold(caller.SafetyRules.WriteAction, WriteHold) && !caller.SafetyRules.ReadOnly {
			return true
		}
	}
	return false
}

// Validate checks one listener config; every problem is a startup
// error (fail closed rather than running half-configured).
func (c *Config) Validate() error {
	if strings.TrimSpace(c.Name) == "" {
		return errors.New("name is required")
	}
	if _, _, err := net.SplitHostPort(c.Listen); err != nil {
		return fmt.Errorf("listen %q is not host:port", c.Listen)
	}
	if _, _, err := net.SplitHostPort(c.Upstream); err != nil {
		return fmt.Errorf("upstream %q is not host:port", c.Upstream)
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
		if len(caller.Token) < 16 {
			return fmt.Errorf("callers[%d] %q: token must be at least 16 characters (use a secret ref)", i, caller.Name)
		}
		switch strings.ToLower(caller.SafetyRules.WriteAction) {
		case "", WriteBlock, WriteHold, WriteAllow:
		default:
			return fmt.Errorf("callers[%d] %q: writeAction %q (want block, hold, or allow)", i, caller.Name, caller.SafetyRules.WriteAction)
		}
		for _, p := range append(append([]string{}, caller.SafetyRules.AllowedMethods...), caller.SafetyRules.BlockedMethods...) {
			if !strings.HasPrefix(p, "/") {
				return fmt.Errorf("callers[%d] %q: method pattern %q must start with /", i, caller.Name, p)
			}
		}
	}
	if !(analyzer.Thresholds{HoldAt: c.Analyzer.HoldAt, BlockAt: c.Analyzer.BlockAt}).Validate() {
		return errors.New("analyzer holdAt/blockAt must be 1..100 with holdAt below blockAt")
	}
	if c.ApproverToken != "" && len(c.ApproverToken) < 16 {
		return errors.New("approverToken must be at least 16 characters (use a secret ref)")
	}
	if c.holdPossible() {
		if c.ApproverToken == "" {
			return errors.New("approverToken is required when writes can be held (writeAction hold or analyzer.holdAt)")
		}
		if _, _, err := net.SplitHostPort(c.ApproverListen); err != nil {
			return errors.New("approverListen (host:port) is required when writes can be held")
		}
	}
	if c.ApprovalTTL != "" {
		if _, err := time.ParseDuration(c.ApprovalTTL); err != nil {
			return fmt.Errorf("approvalTtl: %w", err)
		}
	}
	if c.UpstreamCAPEM != "" && c.UpstreamCAFile != "" {
		return errors.New("upstreamCaPem (trust) and upstreamCaFile both set; keep one")
	}
	if err := listeneropts.ValidateUpstreamCA(c.UpstreamCAPEM, c.UpstreamInsecureSkipVerify); err != nil {
		return err
	}
	if c.MaxMessageBytes < 0 {
		return errors.New("maxMessageBytes must not be negative")
	}
	if (c.ListenCertFile == "") != (c.ListenKeyFile == "") {
		return errors.New("listenCertFile and listenKeyFile must be set together")
	}
	for _, e := range c.Masking.Entities {
		if e == "*" {
			continue
		}
		known := false
		for _, k := range httplistener.KnownEntities() {
			if strings.EqualFold(e, k) {
				known = true
			}
		}
		if !known {
			return fmt.Errorf("masking entity %q is not a detector entity (want one of %s, or *)", e, strings.Join(httplistener.KnownEntities(), ", "))
		}
	}
	if err := mask.ValidateAnonymizers(c.Masking.Anonymizers); err != nil {
		return err
	}
	for _, f := range c.Masking.Fields {
		if f <= 0 || f > 536870911 {
			return fmt.Errorf("masking field number %d is out of range", f)
		}
	}
	return nil
}

func (c Config) maxMessageBytes() int {
	if c.MaxMessageBytes > 0 {
		return c.MaxMessageBytes
	}
	return defaultMaxMessageBytes
}

func (c Config) approvalTTL() time.Duration {
	if d, err := time.ParseDuration(c.ApprovalTTL); err == nil && d > 0 {
		return d
	}
	return defaultApprovalTTL
}

// rawCodec passes message bytes through untouched; masking and
// safety rules operate on the wire bytes, not a decoded message.
type rawCodec struct{}

func (rawCodec) Marshal(v any) ([]byte, error) {
	b, ok := v.([]byte)
	if !ok {
		return nil, fmt.Errorf("grpclistener: raw codec cannot marshal %T", v)
	}
	return append([]byte{}, b...), nil
}

func (rawCodec) Unmarshal(data []byte, v any) error {
	p, ok := v.(*[]byte)
	if !ok {
		return fmt.Errorf("grpclistener: raw codec cannot unmarshal into %T", v)
	}
	*p = append([]byte{}, data...)
	return nil
}

func (rawCodec) Name() string { return "proto" }

// Server is one running listener.
type Server struct {
	cfg      Config
	audit    *slog.Logger
	gate     *statementgate.Gate
	masker   *protoMasker // nil when masking inactive
	now      func() time.Time
	dial     func(ctx context.Context, cfg Config) (*grpc.ClientConn, error)
	recorder *recording.Store
	grants   *accessgrant.Service

	mu   sync.Mutex
	conn *grpc.ClientConn
}

// Options customizes a Server (tests inject a clock / upstream conn).
type Options struct {
	Audit *slog.Logger
	Now   func() time.Time
	// Dial overrides upstream dialing (tests use bufconn).
	Dial func(ctx context.Context, cfg Config) (*grpc.ClientConn, error)
	// Recorder, when set, captures gate decisions (via the statement
	// gate, fail-closed on allow) plus unauthenticated, safety rule,
	// and grant denials in the hash-chained session log.
	Recorder *recording.Store
	// Grants enforces callers with requireGrant. Required when any
	// caller sets it; New fails closed otherwise.
	Grants *accessgrant.Service
}

// New validates cfg and builds a Server.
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
	s := &Server{cfg: cfg, audit: audit, now: opts.Now, recorder: opts.Recorder, grants: opts.Grants}
	if s.now == nil {
		s.now = time.Now
	}
	gateCfg := statementgate.Config{
		HoldAt: cfg.Analyzer.HoldAt, BlockAt: cfg.Analyzer.BlockAt,
		ApproverToken: cfg.ApproverToken, ApproverListen: cfg.ApproverListen,
		ApprovalTTL: cfg.approvalTTL().String(), MaxPending: cfg.MaxPending,
	}
	if cfg.ApproverToken != "" {
		gateCfg.AllowForceOnly = true
	} else if gateCfg.HoldAt == 0 && gateCfg.BlockAt == 0 {
		gateCfg.BlockAt = 100 // forced blocks only; never holds
	}
	gate, err := newGate(gateCfg, audit, s.now)
	if err != nil {
		return nil, err
	}
	if opts.Recorder != nil {
		gate.SetRecorder(opts.Recorder)
	}
	s.gate = gate
	if cfg.Masking.active() {
		pm := &protoMasker{fields: map[int]bool{}, strict: cfg.Masking.Strict}
		for _, f := range cfg.Masking.Fields {
			pm.fields[f] = true
		}
		if len(cfg.Masking.Entities) > 0 || len(cfg.Masking.Anonymizers) > 0 {
			entities := cfg.Masking.Entities
			if len(entities) == 1 && entities[0] == "*" {
				entities = nil // detector default set
			}
			upper := make([]string, 0, len(entities))
			for _, e := range entities {
				upper = append(upper, strings.ToUpper(e))
			}
			pm.masker = mask.NewLocal(mask.LocalConfig{Entities: upper, Anonymizers: cfg.Masking.Anonymizers, ConnectionKey: cfg.Name})
		}
		s.masker = pm
	}
	if opts.Dial != nil {
		s.dial = opts.Dial
	} else {
		s.dial = dialUpstream
	}
	return s, nil
}

type stdout struct{}

func (stdout) Write(p []byte) (int, error) { return fmt.Print(string(p)) }

// Seams for fault-injection tests.
var (
	newGate     = statementgate.New
	listenTCP   = net.Listen
	readCAFile  = os.ReadFile
	loadKeyPair = tls.LoadX509KeyPair
)

func dialUpstream(ctx context.Context, cfg Config) (*grpc.ClientConn, error) {
	var creds credentials.TransportCredentials
	if cfg.UpstreamTLS || cfg.UpstreamInsecureSkipVerify || cfg.UpstreamCAPEM != "" {
		// InsecureSkipVerify is an explicit dev-only opt-in and
		// conflicts with a CA bundle (Validate rejects both).
		tlsCfg, err := listeneropts.UpstreamTLSConfig(cfg.UpstreamCAPEM, cfg.UpstreamInsecureSkipVerify)
		if err != nil {
			return nil, err
		}
		if tlsCfg == nil {
			tlsCfg = &tls.Config{MinVersion: tls.VersionTLS12}
		}
		if cfg.UpstreamCAFile != "" {
			pem, err := readCAFile(cfg.UpstreamCAFile)
			if err != nil {
				return nil, fmt.Errorf("upstreamCaFile: %w", err)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(pem) {
				return nil, errors.New("upstreamCaFile: no certificates parsed")
			}
			tlsCfg.RootCAs = pool
		}
		if cfg.UpstreamServerName != "" {
			tlsCfg.ServerName = cfg.UpstreamServerName
		}
		creds = credentials.NewTLS(tlsCfg)
	} else {
		creds = insecure.NewCredentials()
	}
	return grpc.NewClient(cfg.Upstream,
		grpc.WithTransportCredentials(creds),
		grpc.WithDefaultCallOptions(
			grpc.ForceCodec(rawCodec{}),
			grpc.MaxCallRecvMsgSize(cfg.maxMessageBytes()),
			grpc.MaxCallSendMsgSize(cfg.maxMessageBytes()),
		))
}

// upstreamConn lazily dials (and caches) the upstream connection.
func (s *Server) upstreamConn(ctx context.Context) (*grpc.ClientConn, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn != nil {
		return s.conn, nil
	}
	conn, err := s.dial(ctx, s.cfg)
	if err != nil {
		return nil, err
	}
	s.conn = conn
	return conn, nil
}

// GRPCServer builds the grpc.Server (tests serve it on bufconn).
func (s *Server) GRPCServer() (*grpc.Server, error) {
	opts := []grpc.ServerOption{
		grpc.UnknownServiceHandler(s.handle),
		grpc.ForceServerCodec(rawCodec{}),
		grpc.MaxRecvMsgSize(s.cfg.maxMessageBytes()),
		grpc.MaxSendMsgSize(s.cfg.maxMessageBytes()),
	}
	if s.cfg.ListenCertFile != "" {
		cert, err := loadKeyPair(s.cfg.ListenCertFile, s.cfg.ListenKeyFile)
		if err != nil {
			return nil, fmt.Errorf("listen TLS: %w", err)
		}
		opts = append(opts, grpc.Creds(credentials.NewTLS(&tls.Config{
			Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12,
		})))
	}
	return grpc.NewServer(opts...), nil
}

// Run serves the listener (and approver API, when configured) until
// ctx ends.
func (s *Server) Run(ctx context.Context) error {
	lis, err := listenTCP("tcp", s.cfg.Listen)
	if err != nil {
		return fmt.Errorf("grpc listener %s: %w", s.cfg.Name, err)
	}
	srv, err := s.GRPCServer()
	if err != nil {
		_ = lis.Close()
		return err
	}
	s.audit.Info("grpc listener started",
		"event", "listener_start", "listener", s.cfg.Name,
		"listen", s.cfg.Listen, "upstream", s.cfg.Upstream,
		"callers", callerNames(s.cfg.Callers), "masking", s.masker != nil,
		"recording", s.recorder != nil)
	errCh := make(chan error, 2)
	go func() { errCh <- srv.Serve(lis) }()
	if s.cfg.ApproverListen != "" {
		go func() { errCh <- s.gate.ServeApprover(ctx) }()
	}
	select {
	case <-ctx.Done():
		srv.GracefulStop()
		s.closeConn()
		return nil
	case err := <-errCh:
		srv.Stop()
		s.closeConn()
		return runResult(ctx, err)
	}
}

// runResult maps a serve/approver failure to Run's return value: a
// failure racing with shutdown is a clean stop, not an error.
func runResult(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return nil
	}
	return err
}

func (s *Server) closeConn() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn != nil {
		_ = s.conn.Close()
		s.conn = nil
	}
}

// RunAll runs every listener until ctx ends or one fails.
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
	// Each Run returns on ctx cancellation or failure; a failure
	// cancels the rest. Receiving every result drains all listeners
	// so no listener goroutine outlives RunAll.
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

// authenticate matches the bearer token in call metadata to a caller.
// Comparison is constant-time over token hashes.
func (s *Server) authenticate(ctx context.Context) (Caller, bool) {
	md, _ := metadata.FromIncomingContext(ctx)
	token := ""
	for _, v := range md.Get("authorization") {
		if len(v) > 7 && strings.EqualFold(v[:7], "Bearer ") {
			token = strings.TrimSpace(v[7:])
		}
	}
	if token == "" {
		for _, v := range md.Get("x-curlix-caller-token") {
			token = strings.TrimSpace(v)
		}
	}
	if token == "" {
		return Caller{}, false
	}
	got := sha256.Sum256([]byte(token))
	for _, caller := range s.cfg.Callers {
		want := sha256.Sum256([]byte(caller.Token))
		if subtle.ConstantTimeCompare(got[:], want[:]) == 1 {
			return caller, true
		}
	}
	return Caller{}, false
}

func methodMatches(pattern, method string) bool {
	if strings.HasSuffix(pattern, "/*") {
		return strings.HasPrefix(method, strings.TrimSuffix(pattern, "*"))
	}
	if strings.HasSuffix(pattern, "*") {
		return strings.HasPrefix(method, strings.TrimSuffix(pattern, "*"))
	}
	return pattern == method
}

func methodListed(patterns []string, method string) bool {
	for _, p := range patterns {
		if methodMatches(p, method) {
			return true
		}
	}
	return false
}

// decide returns the forced gate action for a call, or a denial
// reason when safety rules refuse it outright.
func decide(caller Caller, method string) (force analyzer.Action, deny string) {
	g := caller.SafetyRules
	if methodListed(g.BlockedMethods, method) {
		return "", "method_blocked"
	}
	if len(g.AllowedMethods) > 0 && !methodListed(g.AllowedMethods, method) {
		return "", "method_not_allowed"
	}
	if analyzer.ClassifyGRPCMethod(method) == analyzer.GRPCRead {
		return "", ""
	}
	// Writes and unknown verbs.
	if g.ReadOnly {
		return "", "read_only"
	}
	switch strings.ToLower(g.WriteAction) {
	case WriteAllow:
		return "", ""
	case WriteHold:
		return analyzer.ActionHold, ""
	default:
		return analyzer.ActionBlock, ""
	}
}

// record captures a denial the statement gate never sees
// (unauthenticated, safety rule, grant, malformed) in the session log.
// Gate decisions (allow/block/hold/approved) are recorded by the gate
// itself, fail-closed on allow. Summary carries no payload.
func (s *Server) record(caller, method, decision string, riskScore int) {
	if s.recorder == nil {
		return
	}
	actor := caller
	if actor == "" {
		actor = "unauthenticated"
	}
	_, _ = s.recorder.Record(recording.Input{
		SessionID: "grpc-" + s.cfg.Name + "-" + actor,
		Actor:     actor,
		Resource:  s.cfg.Name,
		Protocol:  "grpc",
		Action:    method,
		Decision:  decision,
		RiskScore: riskScore,
	})
}

// handle is the unknown-service handler: every method of every
// service lands here with raw message bytes.
func (s *Server) handle(_ any, stream grpc.ServerStream) error {
	start := s.now()
	ctx := stream.Context()
	method, _ := grpc.MethodFromServerStream(stream)
	caller, ok := s.authenticate(ctx)
	if !ok {
		s.record("", method, "deny_unauthenticated", 0)
		s.auditEvent(start, "", method, "deny_unauthenticated", codes.Unauthenticated, nil)
		return status.Error(codes.Unauthenticated, "unauthorized")
	}
	risk := analyzer.AnalyzeGRPC(method)
	if caller.RequireGrant {
		granted, gerr := s.grants.Check(caller.Name, s.cfg.Name)
		if gerr != nil || !granted {
			s.record(caller.Name, method, "deny_no_grant", risk.Score)
			s.auditEvent(start, caller.Name, method, "deny_no_grant", codes.PermissionDenied, map[string]any{
				"risk_score": risk.Score, "risk_level": risk.Level, "risk_rules": risk.Rules(),
			})
			return status.Error(codes.PermissionDenied, "a current approved access grant is required for this caller")
		}
	}
	force, deny := decide(caller, method)
	if deny != "" {
		s.record(caller.Name, method, "deny_"+deny, risk.Score)
		s.auditEvent(start, caller.Name, method, "deny_"+deny, codes.PermissionDenied, map[string]any{
			"risk_score": risk.Score, "risk_level": risk.Level, "risk_rules": risk.Rules(),
		})
		return status.Error(codes.PermissionDenied, "method not allowed for this caller")
	}

	// Read the first request message before any forwarding, so a
	// held call has not reached the upstream in any form. EOF means
	// the client half-closed with no message.
	var first []byte
	firstErr := stream.RecvMsg(&first)
	if firstErr != nil && !errors.Is(firstErr, io.EOF) {
		s.record(caller.Name, method, "deny_bad_request", risk.Score)
		s.auditEvent(start, caller.Name, method, "deny_bad_request", codes.InvalidArgument, nil)
		return status.Error(codes.InvalidArgument, "could not read request")
	}
	hashInput := append([]byte(method+"\x00"), first...)
	if err := s.gate.CheckRequest(ctx, statementgate.Request{
		Protocol: "grpc",
		Summary:  fmt.Sprintf("grpc %s caller=%s", method, caller.Name),
		Hash:     statementgate.HashBytes(hashInput),
		Risk:     risk,
		Force:    force,
	}); err != nil {
		decision := "deny_blocked"
		if force == analyzer.ActionHold {
			decision = "deny_not_approved"
		}
		s.auditEvent(start, caller.Name, method, decision, codes.PermissionDenied, map[string]any{
			"risk_score": risk.Score, "risk_level": risk.Level, "risk_rules": risk.Rules(),
			"request_hash": statementgate.HashBytes(hashInput),
		})
		return status.Error(codes.PermissionDenied, "call blocked by policy")
	}
	return s.forward(start, caller, method, risk, first, firstErr, stream)
}

// forward opens the upstream stream and pumps both directions,
// masking response messages. Client->upstream errors and
// upstream->client completion race; the upstream status wins.
func (s *Server) forward(start time.Time, caller Caller, method string, risk analyzer.Result, first []byte, firstErr error, stream grpc.ServerStream) error {
	ctx := stream.Context()
	conn, err := s.upstreamConn(ctx)
	if err != nil {
		s.auditEvent(start, caller.Name, method, "deny_upstream_unavailable", codes.Unavailable, nil)
		return status.Error(codes.Unavailable, "upstream unavailable")
	}
	outCtx := metadata.NewOutgoingContext(ctx, s.forwardMetadata(ctx))
	desc := &grpc.StreamDesc{ServerStreams: true, ClientStreams: true}
	up, err := conn.NewStream(outCtx, desc, method, grpc.ForceCodec(rawCodec{}))
	if err != nil {
		s.auditEvent(start, caller.Name, method, "deny_upstream_unavailable", codes.Unavailable, nil)
		return status.Error(codes.Unavailable, "upstream unavailable")
	}

	sendErr := make(chan error, 1)
	go func() {
		sendErr <- pumpClientToUpstream(first, firstErr,
			func(msg *[]byte) error { return stream.RecvMsg(msg) },
			func(msg []byte) error { return up.SendMsg(msg) },
			up.CloseSend)
	}()

	masked := 0
	var headerSent bool
	for {
		var msg []byte
		err := up.RecvMsg(&msg)
		if err != nil {
			<-sendErr
			if header, herr := up.Header(); herr == nil && !headerSent {
				_ = stream.SendHeader(header)
			}
			stream.SetTrailer(up.Trailer())
			if errors.Is(err, io.EOF) {
				s.auditEvent(start, caller.Name, method, "allow", codes.OK, map[string]any{
					"risk_score": risk.Score, "risk_level": risk.Level, "risk_rules": risk.Rules(),
					"masked_values": masked,
				})
				return nil
			}
			st := status.Convert(err)
			s.auditEvent(start, caller.Name, method, "upstream_error", st.Code(), map[string]any{
				"risk_score": risk.Score, "masked_values": masked,
			})
			return status.Error(st.Code(), s.maskedStatusMessage(st.Message()))
		}
		if !headerSent {
			if header, herr := up.Header(); herr == nil {
				_ = stream.SendHeader(header)
			}
			headerSent = true
		}
		if s.masker != nil {
			out, count, merr := s.masker.maskMessage(msg)
			if merr != nil {
				// Fail closed: an unmaskable response never reaches
				// the caller when masking is configured.
				s.auditEvent(start, caller.Name, method, "deny_unmaskable_response", codes.Internal, map[string]any{
					"risk_score": risk.Score,
				})
				return status.Error(codes.Internal, "response masking failed")
			}
			msg, masked = out, masked+count
		}
		if err := stream.SendMsg(msg); err != nil {
			return err
		}
	}
}

// pumpClientToUpstream forwards the first message (already read for
// the gate decision) and then every following client message, half-
// closing the upstream when the client does.
func pumpClientToUpstream(first []byte, firstErr error, recv func(*[]byte) error, send func([]byte) error, closeSend func() error) error {
	if firstErr != nil { // client already half-closed
		return closeSend()
	}
	if err := send(first); err != nil {
		return err
	}
	for {
		var msg []byte
		if err := recv(&msg); err != nil {
			if errors.Is(err, io.EOF) {
				return closeSend()
			}
			return err
		}
		if err := send(msg); err != nil {
			return err
		}
	}
}

// forwardMetadata copies call metadata upstream minus credentials and
// hop-by-hop keys, injecting the upstream token when configured.
func (s *Server) forwardMetadata(ctx context.Context) metadata.MD {
	md, _ := metadata.FromIncomingContext(ctx)
	out := metadata.MD{}
	for k, values := range md {
		lower := strings.ToLower(k)
		if lower == "authorization" || lower == "x-curlix-caller-token" ||
			lower == "content-type" || lower == "user-agent" ||
			strings.HasPrefix(lower, "grpc-") || strings.HasPrefix(lower, ":") {
			continue
		}
		out[lower] = append([]string{}, values...)
	}
	if s.cfg.UpstreamToken != "" {
		out.Set("authorization", "Bearer "+s.cfg.UpstreamToken)
	}
	return out
}

// maskedStatusMessage entity-masks an upstream error message when
// masking is configured, so errors cannot leak what responses hide.
func (s *Server) maskedStatusMessage(msg string) string {
	if s.masker == nil || s.masker.masker == nil {
		return msg
	}
	masked, err := s.masker.masker.MaskText(msg)
	if err != nil {
		return "upstream error"
	}
	return masked
}

// auditEvent writes one audit record: no payloads, no tokens.
func (s *Server) auditEvent(start time.Time, caller, method, decision string, code codes.Code, extra map[string]any) {
	attrs := []any{
		"event", "grpc_listener_request",
		"listener", s.cfg.Name,
		"caller", caller,
		"method", method,
		"decision", decision,
		"status", code.String(),
		"duration_ms", s.now().Sub(start).Milliseconds(),
	}
	keys := make([]string, 0, len(extra))
	for k := range extra {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		attrs = append(attrs, k, extra[k])
	}
	s.audit.Info("grpc listener audit", attrs...)
}
