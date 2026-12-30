package httplistener

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/curlix-io/curlix/internal/analyzer"
	"github.com/curlix-io/curlix/internal/mask"
)

func covConfig() Config {
	return Config{Name: "x", Listen: "127.0.0.1:0", Upstream: "https://api.internal",
		Callers: []Caller{{Name: "a", Token: readerToken}}}
}

func TestCoverage100ParseAndValidate(t *testing.T) {
	one := `[{"name":"x","listen":"127.0.0.1:0","upstream":"https://api.internal","callers":[{"name":"a","token":"` + readerToken + `"}]}]`
	cfgs, err := ParseConfigs(one)
	if err != nil || len(cfgs) != 1 || cfgs[0].Name != "x" {
		t.Fatalf("valid: %v %v", cfgs, err)
	}
	// Duplicate listener names rejected.
	dup := strings.TrimSuffix(one, "]") + "," + strings.TrimPrefix(one, "[")
	if _, err := ParseConfigs(dup); err == nil || !strings.Contains(err.Error(), "duplicate listener") {
		t.Fatalf("dup: %v", err)
	}
	// Per-entry validation failure is wrapped with its index.
	bad := `[{"name":"","listen":"127.0.0.1:0","upstream":"https://api.internal","callers":[{"name":"a","token":"` + readerToken + `"}]}]`
	if _, err := ParseConfigs(bad); err == nil || !strings.Contains(err.Error(), "httpListeners[0]") {
		t.Fatalf("bad entry: %v", err)
	}

	cases := map[string]func(*Config){
		"empty name":        func(c *Config) { c.Name = "  " },
		"empty caller name": func(c *Config) { c.Callers[0].Name = "" },
		"bad path pattern":  func(c *Config) { c.Callers[0].SafetyRules.AllowedPaths = []string{"admin"} },
		"short approver":    func(c *Config) { c.ApproverToken = "short" },
		"bad approval ttl":  func(c *Config) { c.ApprovalTTL = "soon" },
		"bad upstream ttl":  func(c *Config) { c.UpstreamTimeout = "later" },
	}
	for name, mutate := range cases {
		cfg := covConfig()
		mutate(&cfg)
		if err := cfg.Validate(); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
	if !knownEntity("*") || !knownEntity("email_address") || !knownEntity("PERSON") || knownEntity("NRP") {
		t.Fatal("knownEntity")
	}
	if got := (Config{UpstreamTimeout: "3s"}).upstreamTimeout(); got != 3*time.Second {
		t.Fatalf("upstreamTimeout %v", got)
	}
	if got := (Config{UpstreamTimeout: "-1s"}).upstreamTimeout(); got != defaultUpstreamTimeout {
		t.Fatalf("upstreamTimeout negative %v", got)
	}
}

func TestCoverage100NewDefaultsAndClient(t *testing.T) {
	if _, err := New(Config{}, Options{}); err == nil {
		t.Fatal("invalid config must fail")
	}
	// Nil audit/client: defaults built; "*" masking selects detector defaults.
	cfg := covConfig()
	cfg.Masking.Entities = []string{"*"}
	cfg.UpstreamInsecureSkipVerify = true
	srv, err := New(cfg, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if srv.audit == nil || srv.client == nil || srv.masker == nil {
		t.Fatal("defaults not built")
	}
	tr, ok := srv.client.Transport.(*http.Transport)
	if !ok || tr.TLSClientConfig == nil || !tr.TLSClientConfig.InsecureSkipVerify {
		t.Fatal("insecure opt-in not applied to transport")
	}
	if err := srv.client.CheckRedirect(nil, nil); !errors.Is(err, http.ErrUseLastResponse) {
		t.Fatalf("redirect policy: %v", err)
	}
	// stdout audit sink writes through.
	if n, err := (stdout{}).Write([]byte("")); n != 0 || err != nil {
		t.Fatalf("stdout write: %d %v", n, err)
	}
	// Secure default: no TLS config override.
	secure := defaultClient(covConfig())
	if secure.Transport.(*http.Transport).TLSClientConfig != nil {
		t.Fatal("secure client must not skip verify")
	}
	if got := callerNames([]Caller{{Name: "b"}, {Name: "a"}}); len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Fatalf("callerNames %v", got)
	}
	if upstreamHost("https://api.internal:8443/v1") != "api.internal:8443" {
		t.Fatal("upstreamHost")
	}
	if upstreamHost("http://[::1") != "" {
		t.Fatal("upstreamHost invalid must be empty")
	}
}

func TestCoverage100RunAndRunAll(t *testing.T) {
	audit := slog.New(slog.NewJSONHandler(io.Discard, nil))
	// Run until cancelled on a real listener.
	srv, err := New(covConfig(), Options{Audit: audit})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Run(ctx) }()
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run cancelled: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not stop")
	}
	// Run on an occupied port surfaces the bind error.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	occupied := covConfig()
	occupied.Listen = ln.Addr().String()
	srv2, err := New(occupied, Options{Audit: audit})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv2.Run(context.Background()); err == nil {
		t.Fatal("occupied port must error")
	}
	// RunAll: no listeners waits for ctx.
	ctx, cancel = context.WithCancel(context.Background())
	cancel()
	if err := RunAll(ctx, nil, audit); err != nil {
		t.Fatalf("RunAll empty: %v", err)
	}
	// RunAll: invalid config fails fast.
	if err := RunAll(context.Background(), []Config{{}}, audit); err == nil {
		t.Fatal("RunAll invalid must error")
	}
	// RunAll: one good listener, cancelled.
	ctx, cancel = context.WithCancel(context.Background())
	done = make(chan error, 1)
	go func() { done <- RunAll(ctx, []Config{covConfig()}, audit) }()
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("RunAll cancelled: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("RunAll did not stop")
	}
	// RunAll: bind failure propagates.
	if err := RunAll(context.Background(), []Config{occupied}, audit); err == nil {
		t.Fatal("RunAll occupied must error")
	}
}

func TestCoverage100RequestLimitsAndHoldCap(t *testing.T) {
	ts, _, _ := testServer(t, func(c *Config) { c.MaxRequestBytes = 4 })
	if status, body, _ := do(t, http.MethodPost, ts.URL+"/customers", writerToken, `{"email":"x@example.com"}`); status != http.StatusRequestEntityTooLarge || body["error"] != "request_too_large" {
		t.Fatalf("too large: %d %v", status, body)
	}
	// Hold cap: second pending write is refused, first stays pending.
	ts2, _, _ := testServer(t, func(c *Config) { c.MaxPending = 1 })
	if status, _, _ := do(t, http.MethodPost, ts2.URL+"/customers", writerToken, `{}`); status != http.StatusAccepted {
		t.Fatalf("first hold: %d", status)
	}
	if status, body, _ := do(t, http.MethodPost, ts2.URL+"/customers", writerToken, `{}`); status != http.StatusServiceUnavailable || body["error"] != "approval_unavailable" {
		t.Fatalf("hold cap: %d %v", status, body)
	}
}

func TestCoverage100ApprovalIDEntropyFailure(t *testing.T) {
	orig := approvalRandRead
	approvalRandRead = func([]byte) (int, error) { return 0, errors.New("entropy unavailable") }
	defer func() { approvalRandRead = orig }()
	if _, err := newApprovalID(); err == nil {
		t.Fatal("entropy failure must surface")
	}
	// hold() propagates it instead of creating an unguessable-less entry.
	ts, _, _ := testServer(t, nil)
	if status, body, _ := do(t, http.MethodPost, ts.URL+"/customers", writerToken, `{}`); status != http.StatusServiceUnavailable || body["error"] != "approval_unavailable" {
		t.Fatalf("hold entropy: %d %v", status, body)
	}
}

func TestCoverage100ApprovalRouting(t *testing.T) {
	ts, _, _ := testServer(t, nil)
	_, body, _ := do(t, http.MethodPost, ts.URL+"/customers", writerToken, `{"email":"n@example.com"}`)
	id, _ := body["approval_id"].(string)
	if id == "" {
		t.Fatal("no approval id")
	}
	// Malformed approval paths.
	for _, path := range []string{"/_curlix/approvals/", "/_curlix/approvals/a/b/c"} {
		if status, _, _ := do(t, http.MethodGet, ts.URL+path, approverToken, ""); status != http.StatusNotFound {
			t.Errorf("%s: %d", path, status)
		}
	}
	// Unknown id.
	if status, body, _ := do(t, http.MethodGet, ts.URL+"/_curlix/approvals/appr_nope", approverToken, ""); status != http.StatusNotFound || body["error"] != "approval_not_found" {
		t.Fatalf("unknown: %d %v", status, body)
	}
	// Status poll requires caller or approver token.
	if status, _, _ := do(t, http.MethodGet, ts.URL+"/_curlix/approvals/"+id, "", ""); status != http.StatusUnauthorized {
		t.Fatalf("anon poll: %d", status)
	}
	// Unsupported method/action combination.
	if status, _, _ := do(t, http.MethodDelete, ts.URL+"/_curlix/approvals/"+id, approverToken, ""); status != http.StatusMethodNotAllowed {
		t.Fatalf("delete approval: %d", status)
	}
	// Approver token via dedicated header (not bearer) approves.
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/_curlix/approvals/"+id+"/approve", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Curlix-Approver-Token", approverToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("header approver: %d", resp.StatusCode)
	}
	// Approvals disabled when no approver token configured.
	ts2, _, _ := testServer(t, func(c *Config) { c.ApproverToken = "" })
	_, body, _ = do(t, http.MethodPost, ts2.URL+"/customers", writerToken, `{}`)
	id2, _ := body["approval_id"].(string)
	if status, body, _ := do(t, http.MethodPost, ts2.URL+"/_curlix/approvals/"+id2+"/approve", writerToken, ""); status != http.StatusForbidden || body["error"] != "approvals_disabled" {
		t.Fatalf("disabled approvals: %d %v", status, body)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func covServer(t *testing.T, mutate func(*Config), client *http.Client) *Server {
	t.Helper()
	cfg := covConfig()
	cfg.Upstream = "http://upstream.internal"
	cfg.ApproverToken = approverToken
	cfg.Callers = []Caller{{Name: "writer-agent", Token: writerToken, SafetyRules: SafetyRules{WriteAction: WriteHold}}}
	if mutate != nil {
		mutate(&cfg)
	}
	srv, err := New(cfg, Options{Audit: slog.New(slog.NewJSONHandler(io.Discard, nil)), Client: client})
	if err != nil {
		t.Fatal(err)
	}
	return srv
}

func TestCoverage100ProxyFailures(t *testing.T) {
	now := time.Now()
	// Bad upstream URL (config mutated after validation) -> bad_path.
	srv := covServer(t, nil, &http.Client{})
	srv.cfg.Upstream = "http://[::1"
	rec := httptest.NewRecorder()
	srv.proxy(rec, httptest.NewRequest(http.MethodGet, "/x", nil), "writer-agent", "writer-agent", http.MethodGet, "/x", "", nil, nil, now, "", analyzer.Result{})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad upstream: %d", rec.Code)
	}
	if _, err := covServer(t, nil, &http.Client{}).upstreamURL("/../etc", ""); err == nil {
		t.Fatal("traversal must error")
	}
	// Invalid method cannot build the upstream request.
	srv = covServer(t, nil, &http.Client{})
	rec = httptest.NewRecorder()
	srv.proxy(rec, httptest.NewRequest(http.MethodGet, "/x", nil), "writer-agent", "writer-agent", "BAD METHOD", "/x", "", nil, nil, now, "", analyzer.Result{})
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("bad method: %d", rec.Code)
	}
	// Transport error -> upstream_unavailable, approval marked failed.
	srv = covServer(t, nil, &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("dial refused")
	})})
	srv.pending["appr_x"] = &pending{id: "appr_x", status: "approved"}
	rec = httptest.NewRecorder()
	srv.proxy(rec, httptest.NewRequest(http.MethodPost, "/x", nil), "writer-agent", "writer-agent", http.MethodPost, "/x", "", nil, []byte(`{}`), now, "appr_x", analyzer.Result{})
	if rec.Code != http.StatusBadGateway || srv.pending["appr_x"].status != "failed" {
		t.Fatalf("transport: %d status %q", rec.Code, srv.pending["appr_x"].status)
	}
	// Oversized upstream body refused.
	big := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{},
			Body: io.NopCloser(strings.NewReader(strings.Repeat("x", 100))), Request: r}, nil
	})}
	srv = covServer(t, func(c *Config) { c.MaxResponseBytes = 8 }, big)
	rec = httptest.NewRecorder()
	srv.proxy(rec, httptest.NewRequest(http.MethodGet, "/x", nil), "writer-agent", "writer-agent", http.MethodGet, "/x", "", nil, nil, now, "", analyzer.Result{})
	if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "upstream_response_too_large") {
		t.Fatalf("big response: %d %s", rec.Code, rec.Body)
	}
	// Upstream 5xx marks the approval failed (not executed).
	five := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusInternalServerError, Header: http.Header{},
			Body: io.NopCloser(strings.NewReader(`{"error":"boom"}`)), Request: r}, nil
	})}
	srv = covServer(t, nil, five)
	srv.pending["appr_y"] = &pending{id: "appr_y", status: "approved"}
	rec = httptest.NewRecorder()
	srv.proxy(rec, httptest.NewRequest(http.MethodPost, "/x", nil), "writer-agent", "writer-agent", http.MethodPost, "/x", "", nil, []byte(`{}`), now, "appr_y", analyzer.Result{})
	if rec.Code != http.StatusInternalServerError || srv.pending["appr_y"].status != "failed" {
		t.Fatalf("5xx: %d status %q", rec.Code, srv.pending["appr_y"].status)
	}
}

func brokenMasker() *mask.Local {
	return mask.NewLocal(mask.LocalConfig{AdHocRecognizers: []any{
		map[string]any{"supported_entity": "X", "patterns": []any{
			map[string]any{"regex": "[unclosed"},
		}},
	}})
}

func TestCoverage100MaskingCases(t *testing.T) {
	// Field-only masking (masker nil path in maskValue string case is via
	// a Server whose fields are set but entity masker absent).
	s := &Server{fields: map[string]bool{"ssn": true}}
	out, count, err := s.maskJSON([]byte(`{"ssn":"123-45-6789","note":"hello world"}`))
	if err != nil || count != 1 || !strings.Contains(string(out), "[REDACTED:ssn]") || !strings.Contains(string(out), "hello world") {
		t.Fatalf("field masking: %s %d %v", out, count, err)
	}
	// Broken recognizer: string values fail closed to [REDACTED], paths too.
	s = &Server{masker: brokenMasker(), pathMasker: brokenMasker(), fields: map[string]bool{}}
	out, _, err = s.maskJSON([]byte(`{"note":"hello world, this is long"}`))
	if err != nil || !strings.Contains(string(out), "[REDACTED]") {
		t.Fatalf("broken masker: %s %v", out, err)
	}
	if got := s.maskedPath("/customers/ada@example.com"); got != "/[REDACTED]" {
		t.Fatalf("maskedPath broken: %q", got)
	}
	// Marshal failure surfaces (fault injection via seam).
	orig := marshalJSON
	marshalJSON = func(any) ([]byte, error) { return nil, errors.New("marshal boom") }
	defer func() { marshalJSON = orig }()
	if _, _, err := s.maskJSON([]byte(`{"a":1}`)); err == nil {
		t.Fatal("marshal error must surface")
	}
	// A bytes.Buffer audit sink sanity: auditEvent writes masked path only.
	var buf bytes.Buffer
	s2 := covServer(t, nil, &http.Client{})
	s2.audit = slog.New(slog.NewJSONHandler(&buf, nil))
	s2.auditEvent(time.Now(), "writer-agent", http.MethodGet, "/customers", "allow", http.StatusOK, nil)
	if !strings.Contains(buf.String(), `"decision":"allow"`) {
		t.Fatalf("audit: %s", buf.String())
	}
}

func TestCoverage100RunShutdownPaths(t *testing.T) {
	audit := slog.New(slog.NewJSONHandler(io.Discard, nil))
	origListen, origTimeout := listenAndServe, shutdownTimeout
	defer func() { listenAndServe, shutdownTimeout = origListen, origTimeout }()

	// Serve failure arriving after cancellation is drained and returned.
	release := make(chan struct{})
	listenAndServe = func(*http.Server, net.Listener) error { <-release; return errors.New("serve boom") }
	srv, err := New(covConfig(), Options{Audit: audit})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Run(ctx) }()
	time.Sleep(20 * time.Millisecond)
	cancel()
	time.Sleep(20 * time.Millisecond) // Shutdown (never started) returns, drain waits
	close(release)
	if err := <-done; err == nil || !strings.Contains(err.Error(), "serve boom") {
		t.Fatalf("drain error: %v", err)
	}

	// Shutdown that cannot finish in time surfaces its error: a request
	// is in flight against a hanging upstream when ctx cancels.
	listenAndServe = origListen
	shutdownTimeout = 50 * time.Millisecond
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	hang := make(chan struct{})
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		<-hang
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{},
			Body: io.NopCloser(strings.NewReader(`{}`)), Request: r}, nil
	})}
	cfg := covConfig()
	cfg.Listen = addr
	srv, err = New(cfg, Options{Audit: audit, Client: client})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel = context.WithCancel(context.Background())
	go func() { done <- srv.Run(ctx) }()
	time.Sleep(50 * time.Millisecond)
	req, _ := http.NewRequest(http.MethodGet, "http://"+addr+"/customers", nil)
	req.Header.Set("Authorization", "Bearer "+readerToken)
	go func() {
		resp, err := http.DefaultClient.Do(req)
		if err == nil {
			resp.Body.Close()
		}
	}()
	time.Sleep(50 * time.Millisecond) // request in flight
	cancel()
	if err := <-done; err == nil {
		t.Fatal("shutdown timeout must surface")
	}
	close(hang)
}
