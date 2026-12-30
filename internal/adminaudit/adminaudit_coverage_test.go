package adminaudit

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestEnabledAndRedactNilAndVariants(t *testing.T) {
	var nilCfg *Config
	if nilCfg.Enabled() {
		t.Error("nil config must not be enabled")
	}
	if !nilCfg.Redact() {
		t.Error("nil config must redact by default")
	}
	for name, cfg := range map[string]*Config{
		"empty":        {},
		"token only":   {AdminToken: "0123456789abcdef"},
		"failOpenOnly": {FailOpen: true},
	} {
		if cfg.Enabled() {
			t.Errorf("%s: Enabled() = true, want false", name)
		}
	}
	for name, cfg := range map[string]*Config{
		"admin":  {AdminEnabled: true},
		"audit":  {AuditEnabled: true},
		"listen": {AdminListen: "127.0.0.1:18092"},
	} {
		if !cfg.Enabled() {
			t.Errorf("%s: Enabled() = false, want true", name)
		}
	}
	if (&Config{RedactStatements: boolPtr(false)}).Redact() {
		t.Error("explicit redact_statements=false must not redact")
	}
}

func TestParseConfigMoreValidation(t *testing.T) {
	for name, raw := range map[string]string{
		"port too big":     `{"adminListen":"127.0.0.1:65536"}`,
		"port not numeric": `{"adminListen":"127.0.0.1:abc"}`,
		"port negative":    `{"adminListen":"127.0.0.1:-1"}`,
		"nul audit file":   "{\"auditFile\":\"a\\u0000b\"}",
		"max too big":      `{"auditEnabled":true,"maxStatementBytes":1048577}`,
		"queue too big":    `{"auditEnabled":true,"asyncQueueSize":100001}`,
		"buffer negative":  `{"auditEnabled":true,"memoryBuffer":-1}`,
		"malformed json":   `{not json`,
	} {
		if _, err := ParseConfig(raw); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
	for _, listen := range []string{"localhost:18092", "[::1]:18092", "127.0.0.2:18092"} {
		cfg, err := ParseConfig(`{"adminListen":"` + listen + `"}`)
		if err != nil {
			t.Errorf("loopback %s without token: %v", listen, err)
		} else if !IsLoopbackListen(cfg.AdminListen) {
			t.Errorf("%s must be loopback", listen)
		}
	}
	if IsLoopbackListen("not-an-address") || IsLoopbackListen("10.0.0.1:18092") {
		t.Error("non-loopback/invalid listen reported loopback")
	}
	if cfg, err := ParseConfig("  \n "); cfg != nil || err != nil {
		t.Errorf("whitespace = %v, %v; want nil, nil", cfg, err)
	}
}

func TestNewSinkErrorsAndDefaults(t *testing.T) {
	if _, err := NewSink(nil, io.Discard); err == nil {
		t.Error("nil config: want error")
	}
	dir := t.TempDir()
	fileParent := filepath.Join(dir, "afile")
	if err := os.WriteFile(fileParent, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, path := range map[string]string{
		"missing parent": filepath.Join(dir, "nope", "audit.log"),
		"parent is file": filepath.Join(fileParent, "audit.log"),
		"path is dir":    dir,
	} {
		cfg, err := ParseConfig(`{"auditFile":` + jsonString(path) + `}`)
		if err != nil {
			t.Fatal(err)
		}
		if sink, err := NewSink(cfg, io.Discard); err == nil {
			sink.Close()
			t.Errorf("%s: want error", name)
		}
	}

	// Chmod failure is a startup error (fail closed), via the seam.
	orig := chmodAuditFile
	chmodAuditFile = func(*os.File) error { return errors.New("chmod boom") }
	t.Cleanup(func() { chmodAuditFile = orig })
	cfg, _ := ParseConfig(`{"auditFile":` + jsonString(filepath.Join(dir, "chmod.log")) + `}`)
	if _, err := NewSink(cfg, io.Discard); err == nil || !strings.Contains(err.Error(), "chmod 0600") {
		t.Errorf("chmod failure = %v, want wrapped startup error", err)
	}
	chmodAuditFile = orig

	// Existing wider file is tightened to 0600; relative path (parent ".")
	// works from the working directory.
	t.Chdir(dir)
	if err := os.WriteFile("audit.log", []byte("old\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, _ = ParseConfig(`{"auditFile":"audit.log"}`)
	sink, err := NewSink(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sink.Write([]byte(`{"msg":"q"}`)); err != nil {
		t.Fatal(err)
	}
	if err := sink.Close(); err != nil {
		t.Fatal(err)
	}
	if err := sink.Close(); err != nil {
		t.Errorf("second Close = %v, want nil (idempotent)", err)
	}
	info, err := os.Stat(filepath.Join(dir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("tightened mode = %o, want 600", info.Mode().Perm())
	}

	// Nil stdout without a file discards instead of panicking.
	cfg, _ = ParseConfig(`{"auditEnabled":true}`)
	sink, err = NewSink(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	if _, err := sink.Write([]byte(`{"msg":"q"}`)); err != nil {
		t.Errorf("nil stdout write = %v", err)
	}
}

func TestSinkLoggerRedactsAndTagsComponent(t *testing.T) {
	cfg, _ := ParseConfig(`{"auditEnabled":true}`)
	var buf bytes.Buffer
	sink, err := NewSink(cfg, &buf)
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	sink.Logger("curlix-test", slog.LevelInfo).Info("decision",
		"statement", "SELECT secret_literal", "token", "leak-me")
	out := buf.String()
	for _, leak := range []string{"secret_literal", "leak-me"} {
		if strings.Contains(out, leak) {
			t.Errorf("logger leaked %q: %s", leak, out)
		}
	}
	if !strings.Contains(out, `"component":"curlix-test"`) ||
		!strings.Contains(out, "[redacted bytes=") {
		t.Errorf("logger output = %s", out)
	}
}

func TestSinkWriteAfterClose(t *testing.T) {
	cfg, _ := ParseConfig(`{"auditEnabled":true}`)
	sink, err := NewSink(cfg, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	fired := 0
	sink.OnFailure = func(error) { fired++ }
	if err := sink.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := sink.Write([]byte(`{"msg":"q"}`)); err == nil {
		t.Fatal("write after close must fail closed")
	}
	if fired != 1 {
		t.Errorf("OnFailure fired %d, want 1", fired)
	}

	cfg.FailOpen = true
	sink2, err := NewSink(cfg, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if err := sink2.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := sink2.Write([]byte(`{"msg":"q"}`)); err != nil {
		t.Errorf("fail_open write after close = %v, want nil drop", err)
	}
	if st := sink2.Stats(); st.Dropped != 1 || st.LastError == "" {
		t.Errorf("stats = %+v, want dropped=1 with last error", st)
	}
}

// blockingWriter blocks inside Write until released, so the async
// queue state is deterministic.
type blockingWriter struct {
	entered chan struct{}
	release chan struct{}
	once    atomic.Bool
}

func (w *blockingWriter) Write(p []byte) (int, error) {
	if w.once.CompareAndSwap(false, true) {
		close(w.entered)
		<-w.release
	}
	return len(p), nil
}

func TestSinkAsyncQueueFullFailsClosed(t *testing.T) {
	cfg, _ := ParseConfig(`{"auditEnabled":true,"asyncQueueSize":1}`)
	bw := &blockingWriter{entered: make(chan struct{}), release: make(chan struct{})}
	sink, err := NewSink(cfg, bw)
	if err != nil {
		t.Fatal(err)
	}
	var fired atomic.Int64
	sink.OnFailure = func(error) { fired.Add(1) }
	if _, err := sink.Write([]byte(`{"n":1}`)); err != nil { // worker picks it up, blocks
		t.Fatal(err)
	}
	<-bw.entered
	if _, err := sink.Write([]byte(`{"n":2}`)); err != nil { // fills the queue
		t.Fatal(err)
	}
	// Stats must answer while the destination write is blocked
	// (the ring lock is never held across out.Write).
	if st := sink.Stats(); st.QueueDepth != 1 || st.QueueSize != 1 {
		t.Errorf("queue stats = %+v", st)
	}
	if _, err := sink.Write([]byte(`{"n":3}`)); err == nil {
		t.Fatal("full async queue must fail closed, not drop silently")
	}
	if fired.Load() != 1 {
		t.Errorf("OnFailure fired %d, want 1", fired.Load())
	}
	close(bw.release)
	if err := sink.Close(); err != nil {
		t.Fatal(err)
	}
	if st := sink.Stats(); st.Written != 2 || st.Errors != 1 || st.Dropped != 0 {
		t.Errorf("stats = %+v, want written=2 errors=1 dropped=0", st)
	}
}

func TestSinkAsyncDestinationFailureFailsClosed(t *testing.T) {
	cfg, _ := ParseConfig(`{"auditEnabled":true,"asyncQueueSize":4}`)
	sink, err := NewSink(cfg, failWriter{})
	if err != nil {
		t.Fatal(err)
	}
	var fired atomic.Int64
	sink.OnFailure = func(error) { fired.Add(1) }
	if _, err := sink.Write([]byte(`{"msg":"q"}`)); err != nil {
		t.Fatal(err) // queued; failure surfaces in the worker
	}
	if err := sink.Close(); err != nil { // drains the queue
		t.Fatal(err)
	}
	if fired.Load() != 1 {
		t.Errorf("async write failure: OnFailure fired %d, want 1 (fail closed)", fired.Load())
	}
	if st := sink.Stats(); st.Errors != 1 || st.Written != 0 || st.Dropped != 0 {
		t.Errorf("stats = %+v", st)
	}

	cfg.FailOpen = true
	sink2, err := NewSink(cfg, failWriter{})
	if err != nil {
		t.Fatal(err)
	}
	sink2.OnFailure = func(error) { t.Error("fail_open must not fire OnFailure") }
	if _, err := sink2.Write([]byte(`{"msg":"q"}`)); err != nil {
		t.Fatal(err)
	}
	if err := sink2.Close(); err != nil {
		t.Fatal(err)
	}
	if st := sink2.Stats(); st.Dropped != 1 || st.Errors != 1 {
		t.Errorf("fail_open async stats = %+v, want dropped=1 errors=1", st)
	}
}

func TestSinkTransformNonJSONAndNested(t *testing.T) {
	cfg, _ := ParseConfig(`{"auditEnabled":true,"maxStatementBytes":256}`)
	var buf bytes.Buffer
	sink, err := NewSink(cfg, &buf)
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()

	// Bare (non-JSON) input is a statement: redacted to a byte count.
	if _, err := sink.Write([]byte("SELECT secret_literal")); err != nil {
		t.Fatal(err)
	}
	// JSON array/scalar input is not a record object: same treatment.
	if _, err := sink.Write([]byte(`["SELECT secret_literal"]`)); err != nil {
		t.Fatal(err)
	}
	// Statement key with a non-string value and arrays are scrubbed
	// recursively; secret keys anywhere are stripped.
	if _, err := sink.Write([]byte(
		`{"statement":{"password":"hunter2","sql":"SELECT x"},"args":[{"token":"leak-me"}],"items":[{"api_key":"k"}]}`)); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, leak := range []string{"secret_literal", "hunter2", "leak-me", `"k"`} {
		if strings.Contains(out, leak) {
			t.Errorf("transform leaked %q: %s", leak, out)
		}
	}
	if strings.Count(out, "[redacted bytes=") < 2 {
		t.Errorf("bare statements not redacted: %s", out)
	}

	// Redaction off: bare input kept but truncated; short kept whole.
	cfg.RedactStatements = boolPtr(false)
	buf.Reset()
	sink2, err := NewSink(cfg, &buf)
	if err != nil {
		t.Fatal(err)
	}
	defer sink2.Close()
	if _, err := sink2.Write([]byte("SELECT 1")); err != nil {
		t.Fatal(err)
	}
	if _, err := sink2.Write([]byte(strings.Repeat("y", 1000))); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 2 || !strings.Contains(lines[0], "SELECT 1") {
		t.Fatalf("short bare statement = %s", buf.String())
	}
	if len(lines[1]) > 300 || !strings.Contains(lines[1], "...[truncated]") {
		t.Errorf("long bare statement not truncated: len=%d", len(lines[1]))
	}
	// Short statement value with redaction off is kept whole.
	buf.Reset()
	if _, err := sink2.Write([]byte(`{"statement":"SELECT 2"}`)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "SELECT 2") {
		t.Errorf("short statement = %s", buf.String())
	}
}

func TestTruncateEdges(t *testing.T) {
	if got := truncate("abc", 256); got != "abc" {
		t.Errorf("short = %q", got)
	}
	if got := truncate(strings.Repeat("x", 100), 5); got != "...[truncated]" {
		t.Errorf("max below marker = %q, want marker only", got)
	}
	// Multibyte cut must stay valid UTF-8.
	got := truncate(strings.Repeat("é", 100), 32)
	if len(got) > 32 || !strings.HasSuffix(got, "...[truncated]") {
		t.Errorf("utf8 truncate = %q len=%d", got, len(got))
	}
}

func TestRedactConfigValueScalarAndRows(t *testing.T) {
	if got := RedactConfigValue(42); got != 42 {
		t.Errorf("int = %v", got)
	}
	if got := RedactConfigValue(true); got != true {
		t.Errorf("bool = %v", got)
	}
	if got := RedactConfigValue(nil); got != nil {
		t.Errorf("nil = %v", got)
	}
	rows := RedactConfigValue([]map[string]string{
		{"name": "CURLIX_AGENT_TOKEN", "value": "raw"},
		{"name": "plain", "value": "https://user:pass@host/x"},
		{"name": "plain2", "value": "ok"},
	})
	s := fmt.Sprintf("%v", rows)
	for _, leak := range []string{"raw", "user:pass"} {
		if strings.Contains(s, leak) {
			t.Errorf("rows leaked %q: %s", leak, s)
		}
	}
	if !strings.Contains(s, "ok") {
		t.Errorf("rows lost plain value: %s", s)
	}
	// Empty secret must not redact everything; fragment forms redact.
	if got := RedactConfigValue("hello", ""); got != "hello" {
		t.Errorf("empty secret = %v", got)
	}
	if got := RedactConfigValue("Authorization: Bearer x"); got != "<redacted>" {
		t.Errorf("auth fragment = %v", got)
	}
	if got := RedactConfigValue("https://host/path?x=1"); got != "https://host/path?x=1" {
		t.Errorf("plain URL = %v", got)
	}
}

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

func TestServerServeRealHTTPAndShutdown(t *testing.T) {
	addr := freeAddr(t)
	cfg, err := ParseConfig(`{"adminListen":` + jsonString(addr) +
		`,"adminToken":"0123456789abcdef","auditEnabled":true}`)
	if err != nil {
		t.Fatal(err)
	}
	sink, err := NewSink(cfg, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	srv := NewServer(cfg, sink, func() any { return map[string]any{"k": "v"} })
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx) }()

	deadline := time.Now().Add(5 * time.Second)
	var resp *http.Response
	for time.Now().Before(deadline) {
		resp, err = http.Get("http://" + addr + "/healthz") //nolint:bodyclose // closed below
		if err == nil {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("admin surface never came up: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(body), `"ok"`) {
		t.Errorf("healthz = %d %s", resp.StatusCode, body)
	}
	if resp.Header.Get("Cache-Control") != "no-store" ||
		resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("security headers = %v", resp.Header)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Serve after cancel = %v, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not shut down on ctx cancel")
	}
}

func TestServerServeBindFailure(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	cfg, _ := ParseConfig(`{"adminListen":` + jsonString(ln.Addr().String()) + `}`)
	srv := NewServer(cfg, nil, nil)
	if err := srv.Serve(context.Background()); err == nil ||
		!strings.Contains(err.Error(), "admin.listen") {
		t.Errorf("bind failure = %v, want admin.listen error (fail closed)", err)
	}
}

type errListener struct{ addr net.Addr }

func (l errListener) Accept() (net.Conn, error) { return nil, errors.New("accept boom") }
func (l errListener) Close() error              { return nil }
func (l errListener) Addr() net.Addr            { return l.addr }

func TestServerServeAcceptFailure(t *testing.T) {
	cfg, _ := ParseConfig(`{"adminEnabled":true}`)
	srv := NewServer(cfg, nil, nil)
	ln := errListener{addr: &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 18092}}
	if err := srv.serve(context.Background(), ln); err == nil ||
		!strings.Contains(err.Error(), "accept boom") {
		t.Errorf("accept failure = %v, want it returned so caller stops", err)
	}
}

func adminGet(t *testing.T, h http.Handler, path, remote string) (int, string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	if remote != "" {
		req.RemoteAddr = remote
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

func TestAdminNilSinkEndpoints(t *testing.T) {
	cfg, _ := ParseConfig(`{"adminEnabled":true}`)
	srv := NewServer(cfg, nil, nil)
	h := srv.Handler()
	if code, body := adminGet(t, h, "/events", "127.0.0.1:1"); code != 200 ||
		!strings.Contains(body, `"events":[]`) {
		t.Errorf("nil-sink /events = %d %s", code, body)
	}
	if code, body := adminGet(t, h, "/stats", "127.0.0.1:1"); code != 200 ||
		strings.Contains(body, `"audit"`) {
		t.Errorf("nil-sink /stats = %d %s", code, body)
	}
	if code, body := adminGet(t, h, "/metrics", "127.0.0.1:1"); code != 200 ||
		!strings.Contains(body, "curlix_audit_written_total 0") {
		t.Errorf("nil-sink /metrics = %d %s", code, body)
	}
	if code, body := adminGet(t, h, "/config", "127.0.0.1:1"); code != 200 ||
		!strings.Contains(body, `"config":null`) {
		t.Errorf("nil-configFn /config = %d %s", code, body)
	}
	if code, _ := adminGet(t, h, "/healthz", "127.0.0.1:1"); code != 200 {
		t.Errorf("nil-sink /healthz = %d", code)
	}
}

func TestAdminHealthAuditError(t *testing.T) {
	cfg, _ := ParseConfig(`{"adminEnabled":true,"auditEnabled":true}`)
	sink, err := NewSink(cfg, failWriter{})
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	if _, err := sink.Write([]byte(`{"msg":"q"}`)); err == nil {
		t.Fatal("want write failure")
	}
	h := NewServer(cfg, sink, nil).Handler()
	if code, body := adminGet(t, h, "/healthz", "127.0.0.1:1"); code != http.StatusServiceUnavailable ||
		!strings.Contains(body, "audit_error") {
		t.Errorf("healthz with audit error = %d %s, want 503 audit_error", code, body)
	}

	// fail_open: errors are dropped by design, health stays ok.
	cfg.FailOpen = true
	sink2, err := NewSink(cfg, failWriter{})
	if err != nil {
		t.Fatal(err)
	}
	defer sink2.Close()
	if _, err := sink2.Write([]byte(`{"msg":"q"}`)); err != nil {
		t.Fatal(err)
	}
	h = NewServer(cfg, sink2, nil).Handler()
	if code, _ := adminGet(t, h, "/healthz", "127.0.0.1:1"); code != 200 {
		t.Errorf("fail_open healthz = %d, want 200", code)
	}
}

func TestAdminEventsLimitValidation(t *testing.T) {
	cfg, _ := ParseConfig(`{"adminEnabled":true,"auditEnabled":true}`)
	sink, err := NewSink(cfg, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	for i := 0; i < 3; i++ {
		if _, err := sink.Write([]byte(fmt.Sprintf(`{"n":%d}`, i))); err != nil {
			t.Fatal(err)
		}
	}
	h := NewServer(cfg, sink, nil).Handler()
	for _, path := range []string{"/events?limit=abc", "/events?limit=0", "/events?limit=-2"} {
		if code, _ := adminGet(t, h, path, "127.0.0.1:1"); code != http.StatusBadRequest {
			t.Errorf("%s = %d, want 400", path, code)
		}
	}
	if code, body := adminGet(t, h, "/events?limit=1", "127.0.0.1:1"); code != 200 ||
		!strings.Contains(body, `"n":2`) || strings.Contains(body, `"n":0`) {
		t.Errorf("limit=1 = %d %s, want most recent only", code, body)
	}
	// Over-cap limit clamps instead of erroring.
	if code, body := adminGet(t, h, "/events?limit=5000", "127.0.0.1:1"); code != 200 ||
		!strings.Contains(body, `"n":0`) {
		t.Errorf("limit=5000 = %d %s, want clamped with all events", code, body)
	}
	if got := sink.Events(0); len(got) != 3 {
		t.Errorf("Events(0) = %d, want all 3", len(got))
	}
	if got := sink.Events(-1); len(got) != 3 {
		t.Errorf("Events(-1) = %d, want all 3", len(got))
	}
}

func TestAdminRateLimitWindowExpiryPruneAndBogusAddr(t *testing.T) {
	cfg, _ := ParseConfig(`{"adminEnabled":true}`)
	srv := NewServer(cfg, nil, nil)
	srv.limitPerMin = 1
	h := srv.Handler()

	// Expired window resets instead of limiting forever.
	srv.windows["10.0.0.9"] = &rateWindow{start: time.Now().Add(-2 * time.Minute), count: 999}
	if code, _ := adminGet(t, h, "/healthz", "10.0.0.9:1234"); code != 200 {
		t.Errorf("expired window = %d, want 200", code)
	}
	if code, _ := adminGet(t, h, "/healthz", "10.0.0.9:1234"); code != http.StatusTooManyRequests {
		t.Errorf("second in window = %d, want 429", code)
	}

	// RemoteAddr without a port still rate-limits by the raw value.
	if code, _ := adminGet(t, h, "/healthz", "bogus-addr"); code != 200 {
		t.Errorf("bogus addr first = %d, want 200", code)
	}
	if code, _ := adminGet(t, h, "/healthz", "bogus-addr"); code != http.StatusTooManyRequests {
		t.Errorf("bogus addr second = %d, want 429", code)
	}

	// Address churn: expired windows are pruned once the map is large,
	// fresh windows survive.
	for i := 0; i < 4100; i++ {
		srv.windows[fmt.Sprintf("10.1.%d.%d", i/256, i%256)] =
			&rateWindow{start: time.Now().Add(-2 * time.Minute), count: 1}
	}
	srv.windows["10.9.9.9"] = &rateWindow{start: time.Now(), count: 1}
	if code, _ := adminGet(t, h, "/healthz", "10.2.2.2:1234"); code != 200 {
		t.Errorf("prune request = %d, want 200", code)
	}
	if len(srv.windows) > 10 {
		t.Errorf("windows not pruned: %d entries", len(srv.windows))
	}
	if _, ok := srv.windows["10.9.9.9"]; !ok {
		t.Error("fresh window pruned, want kept")
	}
}
