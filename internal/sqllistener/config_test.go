package sqllistener

import (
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

	"github.com/curlix-io/curlix/internal/statementgate"
)

func TestParseConfigs(t *testing.T) {
	if cfgs, err := ParseConfigs("  "); cfgs != nil || err != nil {
		t.Fatalf("empty: %v %v", cfgs, err)
	}
	if _, err := ParseConfigs(`[{`); err == nil {
		t.Fatal("invalid JSON accepted")
	}
	if _, err := ParseConfigs(`[{"name":"x","bogus":1}]`); err == nil {
		t.Fatal("unknown field accepted")
	}
	valid := `[
	 {"name":"ch","dialect":"ClickHouse","listen":"127.0.0.1:18123","upstream":"http://ch:8123","clientToken":"client-token-0123456789","upstreamUser":"svc"},
	 {"name":"ora","dialect":"oracle","listen":"127.0.0.1:18080","upstream":"https://db:8443/ords/hr","clientToken":"client-token-0123456789","upstreamUser":"hr","upstreamPassword":"pw"},
	 {"name":"sp","dialect":"spanner","listen":"127.0.0.1:18081","upstream":"https://spanner.googleapis.com","clientToken":"client-token-0123456789","upstreamToken":"tok"}
	]`
	cfgs, err := ParseConfigs(valid)
	if err != nil || len(cfgs) != 3 || cfgs[0].Dialect != DialectClickHouse {
		t.Fatalf("valid: %v %+v", err, cfgs)
	}
	dupName := strings.Replace(valid, `"name":"ora"`, `"name":"ch"`, 1)
	if _, err := ParseConfigs(dupName); err == nil || !strings.Contains(err.Error(), "duplicate listener name") {
		t.Fatalf("duplicate name: %v", err)
	}
	dupListen := strings.Replace(valid, `"listen":"127.0.0.1:18080"`, `"listen":"127.0.0.1:18123"`, 1)
	if _, err := ParseConfigs(dupListen); err == nil || !strings.Contains(err.Error(), "duplicate listen") {
		t.Fatalf("duplicate listen: %v", err)
	}
	invalid := strings.Replace(valid, `"dialect":"oracle"`, `"dialect":"db2"`, 1)
	if _, err := ParseConfigs(invalid); err == nil {
		t.Fatal("invalid dialect accepted")
	}
}

func TestValidateErrors(t *testing.T) {
	mutate := func(cfg Config, fn func(*Config)) Config { fn(&cfg); return cfg }
	cases := []struct {
		name string
		cfg  Config
	}{
		{"no name", mutate(chConfig(), func(c *Config) { c.Name = " " })},
		{"bad dialect", mutate(chConfig(), func(c *Config) { c.Dialect = "db2" })},
		{"bad listen", mutate(chConfig(), func(c *Config) { c.Listen = "nope" })},
		{"bad upstream", mutate(chConfig(), func(c *Config) { c.Upstream = "ftp://x" })},
		{"upstream creds", mutate(chConfig(), func(c *Config) { c.Upstream = "http://user:pw@x:8123" })},
		{"short token", mutate(chConfig(), func(c *Config) { c.ClientToken = "short" })},
		{"spanner no token", mutate(spannerConfig(), func(c *Config) { c.UpstreamToken = "" })},
		{"spanner user", mutate(spannerConfig(), func(c *Config) { c.UpstreamUser = "x" })},
		{"ch no user", mutate(chConfig(), func(c *Config) { c.UpstreamUser = "" })},
		{"oracle no password", mutate(oracleConfig(), func(c *Config) { c.UpstreamPassword = "" })},
		{"ch token", mutate(chConfig(), func(c *Config) { c.UpstreamToken = "x" })},
		{"oracle database", mutate(oracleConfig(), func(c *Config) { c.UpstreamDatabase = "x" })},
		{"bad write action", mutate(chConfig(), func(c *Config) { c.WriteAction = "maybe" })},
		{"hold without gate", mutate(chConfig(), func(c *Config) { c.WriteAction = WriteHold })},
		{"hold gate no approver", mutate(chConfig(), func(c *Config) {
			c.WriteAction = WriteHold
			c.StatementGate = &statementgate.Config{BlockAt: 90}
		})},
		{"bad gate", mutate(chConfig(), func(c *Config) {
			c.StatementGate = &statementgate.Config{HoldAt: 90, BlockAt: 50}
		})},
		{"bad entity", mutate(chConfig(), func(c *Config) { c.Masking.Entities = []string{"NAME"} })},
		{"bad timeout", mutate(chConfig(), func(c *Config) { c.UpstreamTimeout = "soon" })},
	}
	for _, tc := range cases {
		cfg := tc.cfg
		if cfg.Upstream == "" || strings.HasPrefix(cfg.Upstream, "/") {
			cfg.Upstream = "http://upstream:8123" + cfg.Upstream
		}
		if err := cfg.Validate(); err == nil {
			t.Errorf("%s: accepted", tc.name)
		}
	}
	// Normalization + defaults.
	cfg := chConfig()
	cfg.Upstream = "http://ch:8123"
	cfg.WriteAction = " ALLOW "
	cfg.UpstreamTimeout = "5s"
	if err := cfg.Validate(); err != nil || cfg.WriteAction != WriteAllow || cfg.writeAction() != WriteAllow ||
		cfg.upstreamTimeout() != 5*time.Second {
		t.Fatalf("normalize: %v %+v", err, cfg)
	}
	empty := Config{}
	if empty.writeAction() != WriteBlock || empty.upstreamTimeout() != defaultUpstreamTimeout {
		t.Fatal("defaults wrong")
	}
	if len(KnownEntities()) != 45 || !knownEntity("email_address") || knownEntity("NAME") {
		t.Fatal("known entities wrong")
	}
}

func TestNewDefaultsAndInvalid(t *testing.T) {
	if _, err := New(Config{}, Options{}); err == nil {
		t.Fatal("invalid config accepted")
	}
	cfg := chConfig()
	cfg.Upstream = "http://ch:8123"
	cfg.UpstreamInsecureSkipVerify = true
	cfg.Masking.Entities = []string{"email_address"}
	s, err := New(cfg, Options{})
	if err != nil || s.masker == nil || s.client == nil || s.now == nil {
		t.Fatalf("defaults: %v", err)
	}
	off := false
	cfg.Masking.Enabled = &off
	s, err = New(cfg, Options{Audit: slog.New(slog.NewJSONHandler(io.Discard, nil)), Now: time.Now})
	if err != nil || s.masker != nil {
		t.Fatalf("masking off: %v", err)
	}
}

func TestClassifyAndSafetyRules(t *testing.T) {
	reads := []string{
		"SELECT email FROM users WHERE id = 1",
		"-- comment\nSELECT 1",
		"/* c */ (SELECT 1)",
		"WITH t AS (SELECT 1) SELECT * FROM t",
		"SHOW TABLES", "DESCRIBE users", "DESC users", "EXPLAIN SELECT 1", "EXISTS TABLE users",
	}
	for _, stmt := range reads {
		if classifyWrite(stmt) {
			t.Errorf("read classified write: %q", stmt)
		}
	}
	writes := []string{
		"INSERT INTO t VALUES (1)", "UPDATE t SET x = 1", "DELETE FROM t",
		"WITH t AS (SELECT 1) DELETE FROM users", "SELECT email INTO outfile FROM users",
		"EXPLAIN INSERT INTO t VALUES (1)", "CREATE TABLE t (x INT)", "BEGIN delete from t; END;",
		"PRAGMA foreign_keys = ON", "12345",
	}
	for _, stmt := range writes {
		if !classifyWrite(stmt) {
			t.Errorf("write classified read: %q", stmt)
		}
	}
	if !safetyRuleDeny(DialectOracle, "CREATE DATABASE LINK x CONNECT TO y") ||
		!safetyRuleDeny(DialectOracle, "ALTER SYSTEM SET x = 1") ||
		!safetyRuleDeny(DialectClickHouse, "SELECT * FROM s3('https://x')") ||
		safetyRuleDeny(DialectClickHouse, "SELECT 'url(' FROM t") {
		t.Fatal("safety rule deny wrong")
	}
	if multipleStatements(DialectOracle, "BEGIN a; b; END;") ||
		!multipleStatements(DialectOracle, "SELECT 1; SELECT 2") ||
		multipleStatements(DialectClickHouse, "SELECT ';'") ||
		multipleStatements(DialectClickHouse, "SELECT 1;") {
		t.Fatal("multiple statements wrong")
	}
	if firstKeyword("/*x*/ /*y*/ SELECT 1") != "select" {
		t.Fatal("firstKeyword comments wrong")
	}
}

type failingMasker struct{}

func (failingMasker) MaskText(string) (string, error) { return "", errors.New("masker down") }

type failingBody struct{}

func (failingBody) Read([]byte) (int, error) { return 0, errors.New("read failed") }
func (failingBody) Close() error             { return nil }

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestFaultInjection(t *testing.T) {
	// Masker failure withholds the response.
	s, _, _ := newServer(t, chConfig(), respond(200, "text/plain", "ada@example.com\n"))
	s.masker = failingMasker{}
	if rec := do(t, s, chReq("POST", "/", "SELECT email FROM users WHERE id=1")); rec.Code != 502 {
		t.Errorf("masker failure: %d", rec.Code)
	}
	// Upstream body read failure.
	cfg := chConfig()
	cfg.Upstream = "http://upstream:8123"
	s2, err := New(cfg, Options{
		Audit: slog.New(slog.NewJSONHandler(io.Discard, nil)),
		Client: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Header: http.Header{}, Body: failingBody{}}, nil
		})},
	})
	if err != nil {
		t.Fatal(err)
	}
	if rec := do(t, s2, chReq("POST", "/", "SELECT 1 WHERE x=1")); rec.Code != 502 {
		t.Errorf("body read failure: %d", rec.Code)
	}
	// Client request body read failure.
	req := chReq("POST", "/", "")
	req.Body = io.NopCloser(failingBody{})
	if rec := do(t, s2, req); rec.Code != 413 {
		t.Errorf("request body failure: %d", rec.Code)
	}
	// Upstream request construction failure (space in session id).
	s3, _, _ := newServer(t, spannerConfig(), respond(200, "application/json", `{}`))
	if rec := do(t, s3, spannerReq("DELETE", spannerBase+"/s%01x", "")); rec.Code != 502 {
		t.Errorf("request construction failure: %d %s", rec.Code, rec.Body)
	}
	// Unparseable masked bodies per shape.
	bad := []struct {
		cfg  Config
		body string
		req  *http.Request
	}{
		{chConfig(), "{bad", chReq("POST", "/", "SELECT email FROM users FORMAT JSON")},
		{chConfig(), "{bad\n", chReq("POST", "/", "SELECT email FROM users FORMAT JSONEachRow")},
		{chConfig(), "\"unterminated\n", chReq("POST", "/", "SELECT email FROM users FORMAT CSV")},
		{spannerConfig(), "{bad\n", spannerReq("POST", spannerBase+"/s1:executeStreamingSql", `{"sql":"SELECT 1"}`)},
		{spannerConfig(), "{bad", spannerReq("POST", spannerBase+"/s1:executeSql", `{"sql":"SELECT 1"}`)},
	}
	for i, tc := range bad {
		sx, _, _ := newServer(t, tc.cfg, respond(200, "application/json", tc.body))
		if rec := do(t, sx, tc.req); rec.Code != 502 {
			t.Errorf("bad body %d: %d %s", i, rec.Code, rec.Body)
		}
	}
	// Masker failure withholds every result shape.
	maskFail := []struct {
		cfg  Config
		body string
		req  *http.Request
	}{
		{oracleConfig(), `{"items":[{"resultSet":{"items":[{"EMAIL":"ada@example.com"}]}}]}`,
			func() *http.Request {
				r := httptest.NewRequest("POST", "/_/sql", strings.NewReader(`{"statementText":"select email from users where id=1"}`))
				r.SetBasicAuth("anyone", clientToken)
				return r
			}()},
		{spannerConfig(), "{\"rows\":[[\"ada@example.com\"]]}\n", spannerReq("POST", spannerBase+"/s1:executeStreamingSql", `{"sql":"SELECT email FROM users WHERE id=1"}`)},
		{chConfig(), `{"data":[{"email":"ada@example.com"}]}`, chReq("POST", "/", "SELECT email FROM users FORMAT JSON")},
		{chConfig(), "{\"email\":\"ada@example.com\"}\n", chReq("POST", "/", "SELECT email FROM users FORMAT JSONEachRow")},
		{chConfig(), "ada@example.com\n", chReq("POST", "/", "SELECT email FROM users FORMAT TabSeparated")},
	}
	for i, tc := range maskFail {
		sx, _, _ := newServer(t, tc.cfg, respond(200, "application/json", tc.body))
		sx.masker = failingMasker{}
		if rec := do(t, sx, tc.req); rec.Code != 502 {
			t.Errorf("masker failure shape %d: %d %s", i, rec.Code, rec.Body)
		}
	}
	if (&extractError{status: 400, code: "x"}).Error() != "x" {
		t.Fatal("extractError.Error wrong")
	}
	// Blank lines in streaming / each-row bodies are skipped.
	s4, _, _ := newServer(t, spannerConfig(), respond(200, "application/json", "\n{\"rows\":[]}\n\n"))
	if rec := do(t, s4, spannerReq("POST", spannerBase+"/s1:executeStreamingSql", `{"sql":"SELECT 1"}`)); rec.Code != 200 {
		t.Errorf("stream blank lines: %d %s", rec.Code, rec.Body)
	}
	s5, _, _ := newServer(t, chConfig(), respond(200, "text/plain", "\n{\"email\":\"ada@example.com\"}\n\n"))
	rec := do(t, s5, chReq("POST", "/", "SELECT email FROM users FORMAT JSONEachRow"))
	if rec.Code != 200 || strings.Contains(rec.Body.String(), "ada@example.com") {
		t.Errorf("eachrow blank lines: %d %s", rec.Code, rec.Body)
	}
}

func TestMaskValueShapes(t *testing.T) {
	s, _, _ := newServer(t, chConfig(), respond(200, "", ""))
	out, err := s.maskValue(map[string]any{
		"ssn": nil, "nested": []any{"ada@example.com", 42.0, true, nil},
		"obj": map[string]any{"SSN": "123-45-6789"},
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	text := out.(map[string]any)["nested"].([]any)[0].(string)
	if strings.Contains(text, "ada@example.com") {
		t.Fatalf("nested not masked: %v", out)
	}
	// Spanner chunk shapes that carry no rows/metadata.
	if names := s.maskSpannerChunk("not-a-map", []string{"email"}); len(names) != 1 {
		t.Fatal("non-map chunk changed names")
	}
	if names := s.maskSpannerChunk(map[string]any{"rows": "nope"}, nil); names != nil {
		t.Fatal("non-array rows changed names")
	}
	chunk := map[string]any{
		"metadata": map[string]any{"rowType": map[string]any{"fields": []any{
			map[string]any{"name": "ssn"}, map[string]any{}, "junk",
		}}},
		"rows": []any{"junk-row", []any{"123-45-6789", "x", "y", "extra"}},
	}
	names := s.maskSpannerChunk(chunk, nil)
	if len(names) != 3 || names[0] != "ssn" {
		t.Fatalf("names: %v", names)
	}
	row := chunk["rows"].([]any)[1].([]any)
	if row[0] != "[REDACTED:ssn]" {
		t.Fatalf("row not redacted: %v", row)
	}
	// JSONCompact without meta/data arrays.
	doc := map[string]any{"data": []any{"junk", []any{"x"}}}
	s.maskCompactRows(doc)
}

func TestRunAndRunAll(t *testing.T) {
	cfg := chConfig()
	cfg.Upstream = "http://ch:8123"
	cfg.Listen = "127.0.0.1:0"
	s, err := New(cfg, Options{Audit: slog.New(slog.NewJSONHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	time.Sleep(50 * time.Millisecond)
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Run cancel: %v", err)
	}

	// Listen failure surfaces.
	orig := listenAndServe
	listenAndServe = func(*http.Server) error { return errors.New("bind failed") }
	defer func() { listenAndServe = orig }()
	if err := s.Run(context.Background()); err == nil {
		t.Fatal("Run listen failure swallowed")
	}
	listenAndServe = orig

	// Approver bind failure surfaces (port already occupied).
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	cfg.StatementGate = &statementgate.Config{
		HoldAt: 50, ApproverToken: "approver-token-0123456", ApproverListen: ln.Addr().String(),
	}
	s2, err := New(cfg, Options{Audit: slog.New(slog.NewJSONHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	release := make(chan struct{})
	listenAndServe = func(*http.Server) error { <-release; return http.ErrServerClosed }
	defer close(release)
	// The mocked serve worker never returns, so Run's bounded drain must
	// give up after shutdownTimeout instead of hanging.
	origTimeout := shutdownTimeout
	shutdownTimeout = 50 * time.Millisecond
	defer func() { shutdownTimeout = origTimeout }()
	if err := s2.Run(context.Background()); err == nil {
		t.Fatal("Run approver failure swallowed")
	}
	shutdownTimeout = origTimeout
	listenAndServe = orig

	// RunAll: empty, invalid, and one live listener.
	ctx, cancel = context.WithCancel(context.Background())
	done = make(chan error, 1)
	go func() { done <- RunAll(ctx, nil, nil) }()
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("RunAll empty: %v", err)
	}
	if err := RunAll(context.Background(), []Config{{}}, nil); err == nil {
		t.Fatal("RunAll invalid config accepted")
	}
	cfg.StatementGate = nil
	ctx, cancel = context.WithCancel(context.Background())
	go func() { done <- RunAll(ctx, []Config{cfg}, slog.New(slog.NewJSONHandler(io.Discard, nil))) }()
	time.Sleep(50 * time.Millisecond)
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("RunAll cancel: %v", err)
	}
	// RunAll listener failure surfaces.
	bad := cfg
	bad.Listen = "127.0.0.1:99999"
	if err := RunAll(context.Background(), []Config{bad}, slog.New(slog.NewJSONHandler(io.Discard, nil))); err == nil {
		t.Fatal("RunAll listen failure swallowed")
	}
	// RunAll waits for started listeners when a later config is invalid
	// or a sibling fails: no child goroutine outlives the return.
	if err := RunAll(context.Background(), []Config{cfg, {}}, slog.New(slog.NewJSONHandler(io.Discard, nil))); err == nil {
		t.Fatal("RunAll late invalid config accepted")
	}
	if err := RunAll(context.Background(), []Config{cfg, bad}, slog.New(slog.NewJSONHandler(io.Discard, nil))); err == nil {
		t.Fatal("RunAll sibling listen failure swallowed")
	}
}

// A malformed masking strategy op fails listener validation at
// startup; the same config with a valid partial op passes.
func TestConfigValidateAnonymizers(t *testing.T) {
	cfg := Config{
		Name: "x", Dialect: DialectClickHouse, Listen: "127.0.0.1:18123",
		Upstream:    "https://clickhouse.internal:8123",
		ClientToken: "client-token-0123456789", UpstreamUser: "svc",
		Masking: Masking{
			Entities: []string{"US_SSN"},
			Anonymizers: map[string]any{"US_SSN": map[string]any{
				"type": "partial", "curlix_strategy": true, "keep_last": float64(99),
			}},
		},
	}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "masking anonymizer") {
		t.Fatalf("invalid anonymizer: err = %v", err)
	}
	cfg.Masking.Anonymizers["US_SSN"].(map[string]any)["keep_last"] = float64(4)
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid anonymizer: %v", err)
	}
}
