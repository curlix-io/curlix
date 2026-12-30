package adminaudit

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func boolPtr(b bool) *bool { return &b }

func TestParseConfigDefaultsAndValidation(t *testing.T) {
	cfg, err := ParseConfig(`{"adminEnabled":true,"auditEnabled":true}`)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AdminListen != DefaultAdminListen || !IsLoopbackListen(cfg.AdminListen) {
		t.Errorf("admin listen = %q, want loopback default", cfg.AdminListen)
	}
	if !cfg.Redact() {
		t.Error("redact_statements must default true")
	}
	if cfg.FailOpen {
		t.Error("fail_open must default false")
	}
	if cfg.MaxStatementBytes != DefaultMaxStatementBytes || cfg.MemoryBuffer != DefaultMemoryBuffer {
		t.Errorf("defaults = %d/%d", cfg.MaxStatementBytes, cfg.MemoryBuffer)
	}
	for name, raw := range map[string]string{
		"non-loopback no token": `{"adminListen":"0.0.0.0:18092"}`,
		"wildcard no token":     `{"adminListen":":18092"}`,
		"hostname no token":     `{"adminListen":"admin.internal:18092"}`,
		"short token":           `{"adminListen":"127.0.0.1:18092","adminToken":"short"}`,
		"bad listen":            `{"adminListen":"nope"}`,
		"max too small":         `{"auditEnabled":true,"maxStatementBytes":10}`,
		"queue negative":        `{"auditEnabled":true,"asyncQueueSize":-1}`,
		"buffer too big":        `{"auditEnabled":true,"memoryBuffer":100001}`,
		"unknown field":         `{"bogus":true}`,
	} {
		if _, err := ParseConfig(raw); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
	cfg, err = ParseConfig(`{"adminListen":"0.0.0.0:18092","adminToken":"0123456789abcdef"}`)
	if err != nil || IsLoopbackListen(cfg.AdminListen) {
		t.Errorf("non-loopback with token: cfg=%+v err=%v", cfg, err)
	}
	if cfg, err := ParseConfig(""); cfg != nil || err != nil {
		t.Errorf("empty = %v, %v; want nil, nil", cfg, err)
	}
}

func TestAdminAuthNegativeAndEndpoints(t *testing.T) {
	cfg, err := ParseConfig(`{"adminListen":"127.0.0.1:18092","adminToken":"0123456789abcdef","auditEnabled":true}`)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	sink, err := NewSink(cfg, &buf)
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	if _, err := sink.Write([]byte(`{"msg":"decision","statement":"SELECT secret_literal","token":"leak-me"}`)); err != nil {
		t.Fatal(err)
	}
	srv := NewServer(cfg, sink, func() any {
		return []map[string]string{
			{"name": "CURLIX_AGENT_KEY", "value": "curlix://org:rawsecret@host?agent_id=a"},
			{"name": "CURLIX_AGENT_LOG_LEVEL", "value": "info"},
			{"name": "nested", "value": "password=hunter2"},
		}
	})
	h := srv.Handler()
	get := func(path, auth string) (int, string) {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.RemoteAddr = "127.0.0.1:1234"
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}
	// Health is minimal and open; everything else needs the token.
	if code, body := get("/healthz", ""); code != 200 || strings.Contains(body, "0123456789abcdef") {
		t.Errorf("healthz = %d %s", code, body)
	}
	for _, path := range []string{"/stats", "/config", "/events", "/metrics"} {
		if code, _ := get(path, ""); code != http.StatusUnauthorized {
			t.Errorf("%s without token = %d, want 401", path, code)
		}
		if code, _ := get(path, "Bearer wrong-token-value"); code != http.StatusUnauthorized {
			t.Errorf("%s wrong token = %d, want 401", path, code)
		}
		if code, _ := get(path, "0123456789abcdef"); code != http.StatusUnauthorized {
			t.Errorf("%s non-Bearer = %d, want 401", path, code)
		}
	}
	code, body := get("/config", "Bearer 0123456789abcdef")
	if code != 200 {
		t.Fatalf("/config = %d %s", code, body)
	}
	for _, leak := range []string{"rawsecret", "hunter2", "0123456789abcdef", "curlix://"} {
		if strings.Contains(body, leak) {
			t.Errorf("/config leaked %q: %s", leak, body)
		}
	}
	if !strings.Contains(body, "info") {
		t.Errorf("/config lost non-secret value: %s", body)
	}
	code, body = get("/events", "Bearer 0123456789abcdef")
	if code != 200 || strings.Contains(body, "secret_literal") || strings.Contains(body, "leak-me") {
		t.Errorf("/events = %d %s", code, body)
	}
	if code, body = get("/metrics", "Bearer 0123456789abcdef"); code != 200 ||
		!strings.Contains(body, "curlix_audit_written_total 1") {
		t.Errorf("/metrics = %d %s", code, body)
	}
	if code, _ = get("/stats", "Bearer 0123456789abcdef"); code != 200 {
		t.Errorf("/stats = %d", code)
	}
	req := httptest.NewRequest(http.MethodPost, "/stats", nil)
	req.RemoteAddr = "127.0.0.1:1234"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST /stats = %d, want 405", rec.Code)
	}
}

func TestAdminRateLimit(t *testing.T) {
	cfg, _ := ParseConfig(`{"adminEnabled":true}`)
	srv := NewServer(cfg, nil, nil)
	srv.limitPerMin = 2
	h := srv.Handler()
	for i, want := range []int{200, 200, http.StatusTooManyRequests} {
		req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
		req.RemoteAddr = "127.0.0.1:9999"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Errorf("request %d = %d, want %d", i, rec.Code, want)
		}
	}
}

func TestAuditFileWriteRedactTruncate(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	cfg, err := ParseConfig(`{"auditFile":` + jsonString(path) + `,"maxStatementBytes":256}`)
	if err != nil {
		t.Fatal(err)
	}
	sink, err := NewSink(cfg, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	long := "SELECT '" + strings.Repeat("x", 1000) + "'"
	rec, _ := json.Marshal(map[string]any{"msg": "q", "statement": long, "password": "hunter2"})
	if _, err := sink.Write(rec); err != nil {
		t.Fatal(err)
	}
	if err := sink.Close(); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("audit file mode = %o, want 600", info.Mode().Perm())
	}
	b, _ := os.ReadFile(path)
	if strings.Contains(string(b), "xxxx") || strings.Contains(string(b), "hunter2") ||
		!strings.Contains(string(b), "[redacted bytes=") {
		t.Errorf("redacted audit file = %s", b)
	}

	// Redaction explicitly off: statement kept but truncated.
	cfg.RedactStatements = boolPtr(false)
	cfg.AuditFile = ""
	var buf bytes.Buffer
	sink, err = NewSink(cfg, &buf)
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	if _, err := sink.Write(rec); err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &out); err != nil {
		t.Fatal(err)
	}
	stmt, _ := out["statement"].(string)
	if len(stmt) > 256 || !strings.HasSuffix(stmt, "...[truncated]") {
		t.Errorf("truncated statement len=%d suffix ok=%v", len(stmt), strings.HasSuffix(stmt, "...[truncated]"))
	}
	if out["password"] != "<redacted>" {
		t.Errorf("secret field not stripped: %v", out["password"])
	}
}

func jsonString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func TestAuditFailOpenFalseBlocks(t *testing.T) {
	cfg, _ := ParseConfig(`{"auditEnabled":true}`)
	sink, err := NewSink(cfg, failWriter{})
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	fired := 0
	sink.OnFailure = func(error) { fired++ }
	if _, err := sink.Write([]byte(`{"msg":"q"}`)); err == nil {
		t.Fatal("fail_open=false: write failure must be returned (blocks)")
	}
	if fired != 1 {
		t.Errorf("OnFailure fired %d times, want 1 (process stops serving)", fired)
	}
	if st := sink.Stats(); st.Errors != 1 || st.Dropped != 0 || st.FailOpen {
		t.Errorf("stats = %+v", st)
	}

	cfg.FailOpen = true
	sink2, err := NewSink(cfg, failWriter{})
	if err != nil {
		t.Fatal(err)
	}
	defer sink2.Close()
	sink2.OnFailure = func(error) { t.Error("fail_open=true must not fire OnFailure") }
	if _, err := sink2.Write([]byte(`{"msg":"q"}`)); err != nil {
		t.Errorf("fail_open=true: want nil, got %v", err)
	}
	if st := sink2.Stats(); st.Dropped != 1 {
		t.Errorf("dropped = %d, want 1", st.Dropped)
	}
}

func TestAuditAsyncQueueAndRingCap(t *testing.T) {
	cfg, _ := ParseConfig(`{"auditEnabled":true,"asyncQueueSize":16,"memoryBuffer":2}`)
	var buf bytes.Buffer
	sink, err := NewSink(cfg, &buf)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if _, err := sink.Write([]byte(`{"msg":"q","n":` + string(rune('0'+i)) + `}`)); err != nil {
			t.Fatal(err)
		}
	}
	if err := sink.Close(); err != nil {
		t.Fatal(err)
	}
	if got := sink.Stats().Written; got != 3 {
		t.Errorf("written = %d, want 3", got)
	}
	events := sink.Events(10)
	if len(events) != 2 || !strings.Contains(string(events[1]), `"n":2`) {
		t.Errorf("ring cap: events = %s", events)
	}
}

func TestRedactConfigValueLeak(t *testing.T) {
	raw := map[string]any{
		"adminToken": "0123456789abcdef",
		"nested":     map[string]any{"dbPassword": "hunter2", "listen": "127.0.0.1:1"},
		"dsn":        "postgres://user:pass@db.internal:5432/app",
		"note":       "token is 0123456789abcdef ok",
		"rows":       []any{map[string]any{"name": "CURLIX_AGENT_TOKEN", "value": "raw"}},
	}
	b, _ := json.Marshal(RedactConfigValue(raw, "0123456789abcdef"))
	for _, leak := range []string{"0123456789abcdef", "hunter2", "user:pass", `"raw"`} {
		if strings.Contains(string(b), leak) {
			t.Errorf("leaked %q in %s", leak, b)
		}
	}
	if !strings.Contains(string(b), "127.0.0.1:1") {
		t.Errorf("lost non-secret: %s", b)
	}
}
