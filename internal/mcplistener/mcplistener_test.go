package mcplistener

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/curlix-io/curlix/internal/mask"
)

const (
	callerToken   = "caller-token-0123456789"
	approverToken = "approver-token-0123456789"
	upstreamToken = "upstream-token-0123456789"
)

type fakeUpstream struct {
	mu       sync.Mutex
	calls    []string
	auth     string
	identity string
	session  string
	handler  func(w http.ResponseWriter, r *http.Request, body []byte)
}

func (f *fakeUpstream) serveHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	f.calls = append(f.calls, string(body))
	f.auth = r.Header.Get("Authorization")
	f.identity = r.Header.Get("X-Curlix-Agent-Identity")
	f.session = r.Header.Get("Mcp-Session-Id")
	handler := f.handler
	f.mu.Unlock()
	if handler != nil {
		handler(w, r, body)
		return
	}
	var req struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
	}
	_ = json.Unmarshal(body, &req)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Mcp-Session-Id", "session-1")
	switch req.Method {
	case "tools/list":
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":` + string(req.ID) + `,"result":{"tools":[` +
			`{"name":"read_customer"},{"name":"delete_customer"},{"name":"export_customer"},` +
			`{"name":"unlisted_tool"},{"description":"no name"},"junk"]}}`))
	case "tools/call":
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":` + string(req.ID) + `,"result":{` +
			`"content":[{"type":"text","text":"mail jane@example.com ssn 123-45-6789"}],` +
			`"structuredContent":{"email":"jane@example.com","ssn":"123-45-6789","count":3,"ok":true}}}`))
	default:
		if len(req.ID) == 0 {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":` + string(req.ID) + `,"result":{}}`))
	}
}

func (f *fakeUpstream) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func baseConfig(upstream string) Config {
	return Config{
		Name: "tools", Listen: "127.0.0.1:18090", Upstream: upstream,
		UpstreamToken: upstreamToken,
		Callers:       []Caller{{Name: "agent-1", Token: callerToken}},
		Tools: []ToolPolicy{
			{Name: "read_*", Action: ActionAllow},
			{Name: "delete_*", Action: ActionBlock},
			{Name: "export_*", Action: ActionHold},
		},
		Masking:       Masking{Fields: []string{"ssn"}},
		ApproverToken: approverToken,
	}
}

type testServer struct {
	srv      *Server
	upstream *fakeUpstream
	audit    *bytes.Buffer
	now      time.Time
}

func newTestServer(t *testing.T, mutate func(*Config)) *testServer {
	t.Helper()
	up := &fakeUpstream{}
	upSrv := httptest.NewServer(http.HandlerFunc(up.serveHTTP))
	t.Cleanup(upSrv.Close)
	cfg := baseConfig(upSrv.URL + "/mcp")
	if mutate != nil {
		mutate(&cfg)
	}
	ts := &testServer{upstream: up, audit: &bytes.Buffer{}, now: time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)}
	srv, err := New(cfg, Options{
		Audit: slog.New(slog.NewJSONHandler(ts.audit, nil)),
		Now:   func() time.Time { return ts.now },
	})
	if err != nil {
		t.Fatal(err)
	}
	ts.srv = srv
	return ts
}

func (ts *testServer) do(method, path, token, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	ts.srv.Handler().ServeHTTP(rec, req)
	return rec
}

func rpc(method, params string) string {
	if params == "" {
		params = "{}"
	}
	return `{"jsonrpc":"2.0","id":7,"method":"` + method + `","params":` + params + `}`
}

func toolCall(tool, args string) string {
	return rpc("tools/call", `{"name":"`+tool+`","arguments":`+args+`}`)
}

func structured(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var envelope struct {
		Result struct {
			Structured map[string]any `json:"structuredContent"`
			IsError    bool           `json:"isError"`
		} `json:"result"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode %q: %v", rec.Body.String(), err)
	}
	if !envelope.Result.IsError {
		t.Fatalf("expected isError result: %s", rec.Body.String())
	}
	return envelope.Result.Structured
}

func TestAllowMasksResponseAndAuditHasNoPayload(t *testing.T) {
	ts := newTestServer(t, nil)
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(
		toolCall("read_customer", `{"id":42,"note":"secret-note-value"}`)))
	req.Header.Set("Authorization", "Bearer "+callerToken)
	req.Header.Set("Mcp-Session-Id", "session-9")
	rec := httptest.NewRecorder()
	ts.srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d body %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, leaked := range []string{"jane@example.com", "123-45-6789"} {
		if strings.Contains(body, leaked) {
			t.Fatalf("response leaked %q: %s", leaked, body)
		}
	}
	if !strings.Contains(body, "[REDACTED:ssn]") {
		t.Fatalf("field masking missing: %s", body)
	}
	if ts.upstream.auth != "Bearer "+upstreamToken || ts.upstream.identity != "agent-1" ||
		ts.upstream.session != "session-9" {
		t.Fatalf("upstream headers auth=%q identity=%q session=%q",
			ts.upstream.auth, ts.upstream.identity, ts.upstream.session)
	}
	if rec.Header().Get("Mcp-Session-Id") != "session-1" {
		t.Fatalf("session header not relayed: %v", rec.Header())
	}
	audit := ts.audit.String()
	for _, leaked := range []string{"secret-note-value", "jane@example.com", callerToken, upstreamToken} {
		if strings.Contains(audit, leaked) {
			t.Fatalf("audit leaked %q: %s", leaked, audit)
		}
	}
	if !strings.Contains(audit, `"decision":"allow"`) || !strings.Contains(audit, `"tool":"read_customer"`) {
		t.Fatalf("audit missing decision: %s", audit)
	}
}

func TestBlockAndDefaultBlockNeverReachUpstream(t *testing.T) {
	ts := newTestServer(t, nil)
	for _, tool := range []string{"delete_customer", "unlisted_tool"} {
		rec := ts.do(http.MethodPost, "/mcp", callerToken, toolCall(tool, `{"id":1}`))
		if got := structured(t, rec)["status"]; got != "blocked_by_policy" {
			t.Fatalf("%s status %v body %s", tool, got, rec.Body.String())
		}
	}
	if ts.upstream.count() != 0 {
		t.Fatalf("blocked calls reached upstream: %d", ts.upstream.count())
	}
}

func TestToolsListHidesBlockedAndUnlisted(t *testing.T) {
	ts := newTestServer(t, nil)
	rec := ts.do(http.MethodPost, "/mcp", callerToken, rpc("tools/list", ""))
	body := rec.Body.String()
	for _, hidden := range []string{"delete_customer", "unlisted_tool"} {
		if strings.Contains(body, hidden) {
			t.Fatalf("tools/list exposed %s: %s", hidden, body)
		}
	}
	for _, shown := range []string{"read_customer", "export_customer"} {
		if !strings.Contains(body, shown) {
			t.Fatalf("tools/list hid %s: %s", shown, body)
		}
	}
}

func TestHoldApproveIdenticalRetryOnly(t *testing.T) {
	ts := newTestServer(t, nil)
	args := `{"id":42,"format":"csv"}`
	rec := ts.do(http.MethodPost, "/mcp", callerToken, toolCall("export_customer", args))
	held := structured(t, rec)
	if held["status"] != "pending_approval" {
		t.Fatalf("held: %v", held)
	}
	id, _ := held["approval_id"].(string)
	if id == "" || ts.upstream.count() != 0 {
		t.Fatalf("approval id %q upstream calls %d", id, ts.upstream.count())
	}
	// Identical retry while pending returns the same approval, no duplicate.
	rec = ts.do(http.MethodPost, "/mcp", callerToken,
		toolCall("export_customer", `{"format":"csv","id":42}`))
	if structured(t, rec)["approval_id"] != id {
		t.Fatalf("pending retry changed approval: %s", rec.Body.String())
	}
	// Status is visible to the caller; approval needs the approver token.
	rec = ts.do(http.MethodGet, "/_curlix/approvals/"+id, callerToken, "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"status":"pending"`) {
		t.Fatalf("status: %d %s", rec.Code, rec.Body.String())
	}
	rec = ts.do(http.MethodPost, "/_curlix/approvals/"+id+"/approve", callerToken, "")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("caller approving own call: %d", rec.Code)
	}
	rec = ts.do(http.MethodPost, "/_curlix/approvals/"+id+"/approve", approverToken, "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"status":"approved"`) {
		t.Fatalf("approve: %d %s", rec.Code, rec.Body.String())
	}
	if ts.upstream.count() != 0 {
		t.Fatal("approval executed the call; it must only arm an identical retry")
	}
	// A changed retry is a different call: held again, not executed.
	rec = ts.do(http.MethodPost, "/mcp", callerToken,
		toolCall("export_customer", `{"id":43,"format":"csv"}`))
	changed := structured(t, rec)
	if changed["status"] != "pending_approval" || changed["approval_id"] == id {
		t.Fatalf("changed retry: %v", changed)
	}
	if ts.upstream.count() != 0 {
		t.Fatal("changed retry reached upstream")
	}
	// The identical retry runs exactly once, masked.
	rec = ts.do(http.MethodPost, "/mcp", callerToken, toolCall("export_customer", args))
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "jane@example.com") {
		t.Fatalf("approved retry: %d %s", rec.Code, rec.Body.String())
	}
	if ts.upstream.count() != 1 {
		t.Fatalf("upstream calls %d, want 1", ts.upstream.count())
	}
	// A second identical retry needs a fresh approval.
	rec = ts.do(http.MethodPost, "/mcp", callerToken, toolCall("export_customer", args))
	if structured(t, rec)["status"] != "pending_approval" || ts.upstream.count() != 1 {
		t.Fatalf("approval replayed: %s calls=%d", rec.Body.String(), ts.upstream.count())
	}
}

func TestRejectAndExpiryFailClosed(t *testing.T) {
	ts := newTestServer(t, nil)
	rec := ts.do(http.MethodPost, "/mcp", callerToken, toolCall("export_customer", `{"id":1}`))
	id := structured(t, rec)["approval_id"].(string)
	rec = ts.do(http.MethodPost, "/_curlix/approvals/"+id+"/reject", approverToken, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("reject: %d %s", rec.Code, rec.Body.String())
	}
	// Identical retry after rejection is refused, not re-asked.
	rec = ts.do(http.MethodPost, "/mcp", callerToken, toolCall("export_customer", `{"id":1}`))
	if structured(t, rec)["status"] != "rejected_by_approver" || ts.upstream.count() != 0 {
		t.Fatalf("rejected retry: %s", rec.Body.String())
	}
	// Deciding twice conflicts.
	rec = ts.do(http.MethodPost, "/_curlix/approvals/"+id+"/approve", approverToken, "")
	if rec.Code != http.StatusConflict {
		t.Fatalf("second decision: %d %s", rec.Code, rec.Body.String())
	}
	// After expiry a fresh hold is created; the expired one never runs.
	ts.now = ts.now.Add(16 * time.Minute)
	rec = ts.do(http.MethodPost, "/mcp", callerToken, toolCall("export_customer", `{"id":1}`))
	fresh := structured(t, rec)
	if fresh["status"] != "pending_approval" || fresh["approval_id"] == id {
		t.Fatalf("after expiry: %v", fresh)
	}
	rec = ts.do(http.MethodGet, "/_curlix/approvals/"+id, approverToken, "")
	if !strings.Contains(rec.Body.String(), `"status":"expired"`) {
		t.Fatalf("expired status: %s", rec.Body.String())
	}
	// An approved call that is not retried in time expires too.
	freshID := fresh["approval_id"].(string)
	ts.do(http.MethodPost, "/_curlix/approvals/"+freshID+"/approve", approverToken, "")
	ts.now = ts.now.Add(16 * time.Minute)
	rec = ts.do(http.MethodPost, "/mcp", callerToken, toolCall("export_customer", `{"id":1}`))
	if structured(t, rec)["status"] != "pending_approval" || ts.upstream.count() != 0 {
		t.Fatalf("stale approval executed: %s", rec.Body.String())
	}
}

func TestAuthAndProtocolRefusals(t *testing.T) {
	ts := newTestServer(t, nil)
	cases := []struct {
		name, method, path, token, body string
		want                            int
	}{
		{"healthz", http.MethodGet, "/_curlix/healthz", "", "", http.StatusOK},
		{"unknown curlix path", http.MethodGet, "/_curlix/nope", "", "", http.StatusNotFound},
		{"get mcp", http.MethodGet, "/mcp", callerToken, "", http.StatusMethodNotAllowed},
		{"no token", http.MethodPost, "/mcp", "", rpc("ping", ""), http.StatusUnauthorized},
		{"wrong token", http.MethodPost, "/mcp", "wrong-token-0123456789", rpc("ping", ""), http.StatusUnauthorized},
		{"malformed", http.MethodPost, "/mcp", callerToken, "{nope", http.StatusBadRequest},
		{"wrong version", http.MethodPost, "/mcp", callerToken,
			`{"jsonrpc":"1.0","id":1,"method":"ping"}`, http.StatusBadRequest},
		{"unknown method", http.MethodPost, "/mcp", callerToken, rpc("resources/read", ""), http.StatusForbidden},
		{"call without name", http.MethodPost, "/mcp", callerToken, rpc("tools/call", `{}`), http.StatusBadRequest},
		{"call bad params", http.MethodPost, "/mcp", callerToken, rpc("tools/call", `"x"`), http.StatusBadRequest},
		{"call array arguments", http.MethodPost, "/mcp", callerToken,
			toolCall("read_customer", `[1]`), http.StatusBadRequest},
		{"call malformed arguments", http.MethodPost, "/mcp", callerToken,
			`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_customer","arguments":{`, http.StatusBadRequest},
		{"approval not found", http.MethodGet, "/_curlix/approvals/appr_nope", approverToken, "", http.StatusNotFound},
		{"approval bad path", http.MethodGet, "/_curlix/approvals/a/b/c", approverToken, "", http.StatusNotFound},
		{"approval empty id", http.MethodGet, "/_curlix/approvals/", approverToken, "", http.StatusNotFound},
	}
	for _, tc := range cases {
		rec := ts.do(tc.method, tc.path, tc.token, tc.body)
		if rec.Code != tc.want {
			t.Errorf("%s: status %d, want %d (%s)", tc.name, rec.Code, tc.want, rec.Body.String())
		}
	}
	// Caller-token header form also authenticates.
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(rpc("ping", "")))
	req.Header.Set("X-Curlix-Caller-Token", callerToken)
	rec := httptest.NewRecorder()
	ts.srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("header token: %d %s", rec.Code, rec.Body.String())
	}
	// Notification: upstream 202 with no body is relayed.
	rec = ts.do(http.MethodPost, "/mcp", callerToken,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("notification: %d %s", rec.Code, rec.Body.String())
	}
	rec = ts.do(http.MethodPost, "/mcp", callerToken, rpc("initialize", ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("initialize: %d", rec.Code)
	}
}

func TestApprovalEndpointCases(t *testing.T) {
	// No local approver: decisions are disabled, status still readable.
	ts := newTestServer(t, func(c *Config) { c.ApproverToken = "" })
	rec := ts.do(http.MethodPost, "/mcp", callerToken, toolCall("export_customer", `{}`))
	id := structured(t, rec)["approval_id"].(string)
	rec = ts.do(http.MethodPost, "/_curlix/approvals/"+id+"/approve", approverToken, "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("disabled approvals: %d %s", rec.Code, rec.Body.String())
	}
	rec = ts.do(http.MethodGet, "/_curlix/approvals/"+id, "", "")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous status: %d", rec.Code)
	}
	rec = ts.do(http.MethodDelete, "/_curlix/approvals/"+id, callerToken, "")
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("delete approval: %d", rec.Code)
	}
	// Approver-token header form.
	ts2 := newTestServer(t, nil)
	rec = ts2.do(http.MethodPost, "/mcp", callerToken, toolCall("export_customer", `{}`))
	id = structured(t, rec)["approval_id"].(string)
	req := httptest.NewRequest(http.MethodPost, "/_curlix/approvals/"+id+"/reject", nil)
	req.Header.Set("X-Curlix-Approver-Token", approverToken)
	rec2 := httptest.NewRecorder()
	ts2.srv.Handler().ServeHTTP(rec2, req)
	if rec2.Code != http.StatusOK {
		t.Fatalf("approver header: %d %s", rec2.Code, rec2.Body.String())
	}
}

func TestUpstreamFailuresFailClosed(t *testing.T) {
	// Unparseable upstream body is withheld.
	ts := newTestServer(t, nil)
	ts.upstream.handler = func(w http.ResponseWriter, r *http.Request, body []byte) {
		_, _ = w.Write([]byte("jane@example.com not json"))
	}
	rec := ts.do(http.MethodPost, "/mcp", callerToken, toolCall("read_customer", `{}`))
	if rec.Code != http.StatusBadGateway || strings.Contains(rec.Body.String(), "jane@example.com") {
		t.Fatalf("unmaskable: %d %s", rec.Code, rec.Body.String())
	}
	// SSE upstream bodies are decoded and masked.
	ts.upstream.handler = func(w http.ResponseWriter, r *http.Request, body []byte) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{\"text\":\"jane@example.com\"}}\n\n"))
	}
	rec = ts.do(http.MethodPost, "/mcp", callerToken, toolCall("read_customer", `{}`))
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "jane@example.com") {
		t.Fatalf("sse: %d %s", rec.Code, rec.Body.String())
	}
	// Empty SSE stream fails closed.
	ts.upstream.handler = func(w http.ResponseWriter, r *http.Request, body []byte) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("event: ping\n\n"))
	}
	rec = ts.do(http.MethodPost, "/mcp", callerToken, toolCall("read_customer", `{}`))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("empty sse: %d", rec.Code)
	}
	// Oversized upstream response is withheld.
	ts2 := newTestServer(t, func(c *Config) { c.MaxResponseBytes = 16 })
	rec = ts2.do(http.MethodPost, "/mcp", callerToken, toolCall("read_customer", `{}`))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("oversized response: %d %s", rec.Code, rec.Body.String())
	}
	// Oversized request is refused before policy.
	ts3 := newTestServer(t, func(c *Config) { c.MaxRequestBytes = 16 })
	rec = ts3.do(http.MethodPost, "/mcp", callerToken, toolCall("read_customer", `{}`))
	if rec.Code != http.StatusRequestEntityTooLarge || ts3.upstream.count() != 0 {
		t.Fatalf("oversized request: %d", rec.Code)
	}
	// Upstream connection failure is a generic 502.
	dead := newTestServer(t, func(c *Config) { c.Upstream = "http://127.0.0.1:1/mcp" })
	rec = dead.do(http.MethodPost, "/mcp", callerToken, toolCall("read_customer", `{}`))
	if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "upstream unavailable") {
		t.Fatalf("dead upstream: %d %s", rec.Code, rec.Body.String())
	}
	// Upstream error envelope is masked too.
	ts.upstream.handler = func(w http.ResponseWriter, r *http.Request, body []byte) {
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":7,"error":{"code":-1,"message":"failed for jane@example.com"}}`))
	}
	rec = ts.do(http.MethodPost, "/mcp", callerToken, toolCall("read_customer", `{}`))
	if strings.Contains(rec.Body.String(), "jane@example.com") {
		t.Fatalf("error envelope leaked: %s", rec.Body.String())
	}
	// tools/list with a malformed result shape passes through masked.
	ts.upstream.handler = func(w http.ResponseWriter, r *http.Request, body []byte) {
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":7,"result":{"tools":"nope"}}`))
	}
	rec = ts.do(http.MethodPost, "/mcp", callerToken, rpc("tools/list", ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("malformed tools list: %d %s", rec.Code, rec.Body.String())
	}
	ts.upstream.handler = func(w http.ResponseWriter, r *http.Request, body []byte) {
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":7,"result":"nope"}`))
	}
	rec = ts.do(http.MethodPost, "/mcp", callerToken, rpc("tools/list", ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("scalar result: %d", rec.Code)
	}
	// JSON null envelope fails closed.
	ts.upstream.handler = func(w http.ResponseWriter, r *http.Request, body []byte) {
		_, _ = w.Write([]byte(`null`))
	}
	rec = ts.do(http.MethodPost, "/mcp", callerToken, rpc("ping", ""))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("null envelope: %d", rec.Code)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("read boom") }

func TestFaultInjectionPaths(t *testing.T) {
	audit := slog.New(slog.NewJSONHandler(io.Discard, nil))
	// Request body read error.
	ts := newTestServer(t, nil)
	req := httptest.NewRequest(http.MethodPost, "/mcp", errReader{})
	req.Header.Set("Authorization", "Bearer "+callerToken)
	rec := httptest.NewRecorder()
	ts.srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("request read error: %d", rec.Code)
	}
	// Upstream response read error.
	cfg := baseConfig("http://upstream.invalid/mcp")
	srv, err := New(cfg, Options{Audit: audit, Client: &http.Client{Transport: roundTripFunc(
		func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{},
				Body: io.NopCloser(errReader{}), Request: r}, nil
		})}})
	if err != nil {
		t.Fatal(err)
	}
	req = httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(toolCall("read_customer", `{}`)))
	req.Header.Set("Authorization", "Bearer "+callerToken)
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("response read error: %d", rec.Code)
	}
	// Marshal failure while masking fails closed.
	origMarshal := marshalJSON
	marshalJSON = func(any) ([]byte, error) { return nil, errors.New("marshal boom") }
	defer func() { marshalJSON = origMarshal }()
	rec = ts.do(http.MethodPost, "/mcp", callerToken, rpc("ping", ""))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("marshal failure: %d %s", rec.Code, rec.Body.String())
	}
	// Fingerprint canonicalization failure is a malformed call.
	rec = ts.do(http.MethodPost, "/mcp", callerToken, toolCall("read_customer", `{}`))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("fingerprint marshal failure: %d %s", rec.Code, rec.Body.String())
	}
	marshalJSON = origMarshal
	// Approval id entropy failure fails the hold closed.
	origRand := approvalRand
	approvalRand = func([]byte) (int, error) { return 0, errors.New("entropy boom") }
	defer func() { approvalRand = origRand }()
	rec = ts.do(http.MethodPost, "/mcp", callerToken, toolCall("export_customer", `{}`))
	if rec.Code != http.StatusServiceUnavailable || ts.upstream.count() == 0 && false {
		t.Fatalf("entropy failure: %d %s", rec.Code, rec.Body.String())
	}
	approvalRand = origRand
	// Pending bound.
	bounded := newTestServer(t, func(c *Config) { c.MaxPending = 1 })
	bounded.do(http.MethodPost, "/mcp", callerToken, toolCall("export_customer", `{"id":1}`))
	rec = bounded.do(http.MethodPost, "/mcp", callerToken, toolCall("export_customer", `{"id":2}`))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("pending bound: %d %s", rec.Code, rec.Body.String())
	}
	// Bad upstream URL reaching proxy (config mutated after New).
	ts.srv.cfg.Upstream = "http://exa mple.invalid/mcp"
	rec = ts.do(http.MethodPost, "/mcp", callerToken, toolCall("read_customer", `{}`))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("bad upstream url: %d %s", rec.Code, rec.Body.String())
	}
}

func TestMaskingModes(t *testing.T) {
	// Explicitly disabled masking passes the response through.
	off := false
	ts := newTestServer(t, func(c *Config) { c.Masking = Masking{Enabled: &off} })
	rec := ts.do(http.MethodPost, "/mcp", callerToken, toolCall("read_customer", `{}`))
	if !strings.Contains(rec.Body.String(), "jane@example.com") {
		t.Fatalf("masking off should pass through: %s", rec.Body.String())
	}
	// Explicit entity list and "*" both mask.
	for _, entities := range [][]string{{"EMAIL_ADDRESS"}, {"*"}} {
		ts = newTestServer(t, func(c *Config) { c.Masking.Entities = entities })
		rec = ts.do(http.MethodPost, "/mcp", callerToken, toolCall("read_customer", `{}`))
		if strings.Contains(rec.Body.String(), "jane@example.com") {
			t.Fatalf("entities %v did not mask: %s", entities, rec.Body.String())
		}
	}
	// No arguments at all fingerprints as {}.
	ts = newTestServer(t, nil)
	rec = ts.do(http.MethodPost, "/mcp", callerToken, rpc("tools/call", `{"name":"export_customer"}`))
	if structured(t, rec)["status"] != "pending_approval" {
		t.Fatalf("no-arguments hold: %s", rec.Body.String())
	}
}

func TestActionForSpecificity(t *testing.T) {
	cfg := Config{
		DefaultAction: ActionHold,
		Tools: []ToolPolicy{
			{Name: "read_*", Action: ActionAllow},
			{Name: "read_secret_*", Action: ActionBlock},
			{Name: "read_public", Action: ActionHold},
			{Name: "*", Action: ActionAllow},
			{Name: "write_*", Action: ActionHold},
		},
	}
	cases := map[string]string{
		"read_customer":    ActionAllow,
		"read_secret_keys": ActionBlock, // longer prefix wins
		"read_public":      ActionHold,  // exact wins
		"write_customer":   ActionHold,
		"anything_else":    ActionAllow, // "*" rule
	}
	for tool, want := range cases {
		if got := cfg.actionFor(tool); got != want {
			t.Errorf("actionFor(%q) = %q, want %q", tool, got, want)
		}
	}
	// No rules: default block. Explicit default hold/allow honored.
	if got := (Config{}).actionFor("x"); got != ActionBlock {
		t.Errorf("zero config action = %q", got)
	}
	if got := (Config{DefaultAction: "ALLOW"}).actionFor("x"); got != ActionAllow {
		t.Errorf("default allow = %q", got)
	}
	// Tie between equal-length patterns cannot happen (duplicates are
	// rejected), but strictness ordering is still defined.
	if !stricter(ActionBlock, ActionHold) || !stricter(ActionHold, ActionAllow) ||
		stricter(ActionAllow, ActionBlock) {
		t.Error("strictness ordering wrong")
	}
}

func TestValidateAndParseConfigs(t *testing.T) {
	valid := baseConfig("https://tools.internal/mcp")
	if err := valid.Validate(); err != nil {
		t.Fatal(err)
	}
	mutate := func(fn func(*Config)) Config {
		cfg := baseConfig("https://tools.internal/mcp")
		fn(&cfg)
		return cfg
	}
	bad := []Config{
		mutate(func(c *Config) { c.Name = " " }),
		mutate(func(c *Config) { c.Listen = "nope" }),
		mutate(func(c *Config) { c.Upstream = "ftp://x" }),
		mutate(func(c *Config) { c.Upstream = "https://user:pass@tools.internal/mcp" }),
		mutate(func(c *Config) { c.Callers = nil }),
		mutate(func(c *Config) { c.Callers[0].Name = "" }),
		mutate(func(c *Config) { c.Callers = append(c.Callers, c.Callers[0]) }),
		mutate(func(c *Config) { c.Callers[0].Token = "short" }),
		mutate(func(c *Config) { c.DefaultAction = "maybe" }),
		mutate(func(c *Config) { c.Tools = []ToolPolicy{{Name: "", Action: ActionAllow}} }),
		mutate(func(c *Config) { c.Tools = []ToolPolicy{{Name: "re*d", Action: ActionAllow}} }),
		mutate(func(c *Config) {
			c.Tools = []ToolPolicy{{Name: "a", Action: ActionAllow}, {Name: "a", Action: ActionBlock}}
		}),
		mutate(func(c *Config) { c.Tools = []ToolPolicy{{Name: "a", Action: "maybe"}} }),
		mutate(func(c *Config) { c.ApproverToken = "short" }),
		mutate(func(c *Config) { c.ApprovalTTL = "nope" }),
		mutate(func(c *Config) { c.ApprovalTTL = "-1m" }),
		mutate(func(c *Config) { c.UpstreamTimeout = "0s" }),
		mutate(func(c *Config) { c.Masking.Entities = []string{"NOPE"} }),
		mutate(func(c *Config) { c.Slack = &Slack{} }),
	}
	for i, cfg := range bad {
		if err := cfg.Validate(); err == nil {
			t.Errorf("bad[%d] validated: %+v", i, cfg)
		}
		if _, err := New(cfg, Options{}); err == nil {
			t.Errorf("bad[%d] constructed", i)
		}
	}
	if cfgs, err := ParseConfigs("  "); err != nil || cfgs != nil {
		t.Fatalf("empty ParseConfigs: %v %v", cfgs, err)
	}
	if _, err := ParseConfigs("{nope"); err == nil {
		t.Fatal("malformed ParseConfigs accepted")
	}
	raw, _ := json.Marshal([]Config{valid, valid})
	if _, err := ParseConfigs(string(raw)); err == nil {
		t.Fatal("duplicate listener names accepted")
	}
	invalid := valid
	invalid.Listen = "nope"
	raw, _ = json.Marshal([]Config{invalid})
	if _, err := ParseConfigs(string(raw)); err == nil {
		t.Fatal("invalid listener accepted")
	}
	raw, _ = json.Marshal([]Config{valid})
	cfgs, err := ParseConfigs(string(raw))
	if err != nil || len(cfgs) != 1 {
		t.Fatalf("ParseConfigs: %v %v", cfgs, err)
	}
	// Defaults: approval TTL / upstream timeout fall back.
	if (Config{}).approvalTTL() != defaultApprovalTTL ||
		(Config{ApprovalTTL: "1m"}).approvalTTL() != time.Minute ||
		(Config{}).upstreamTimeout() != defaultUpstreamTimeout ||
		(Config{UpstreamTimeout: "2s"}).upstreamTimeout() != 2*time.Second {
		t.Fatal("duration defaults wrong")
	}
	if !knownEntity("*") || !knownEntity("email_address") || knownEntity("nope") {
		t.Fatal("knownEntity wrong")
	}
	if len(KnownEntities()) == 0 {
		t.Fatal("KnownEntities empty")
	}
}

func TestNewDefaultsAndRun(t *testing.T) {
	if n, err := (stdout{}).Write([]byte("")); n != 0 || err != nil {
		t.Fatalf("stdout write: %d %v", n, err)
	}
	cfg := baseConfig("https://tools.internal/mcp")
	cfg.Listen = "127.0.0.1:0"
	cfg.UpstreamInsecureSkipVerify = true
	srv, err := New(cfg, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if srv.masker == nil || srv.client == nil {
		t.Fatal("defaults not built")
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
	// Occupied port surfaces the bind error.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	occupied := baseConfig("https://tools.internal/mcp")
	occupied.Listen = ln.Addr().String()
	srv2, err := New(occupied, Options{Audit: slog.New(slog.NewJSONHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv2.Run(context.Background()); err == nil {
		t.Fatal("Run on occupied port succeeded")
	}
	// RunAll: empty waits for ctx; bad config errors; one listener runs.
	ctx, cancel = context.WithCancel(context.Background())
	go func() { time.Sleep(20 * time.Millisecond); cancel() }()
	if err := RunAll(ctx, nil, Options{}); err != nil {
		t.Fatalf("RunAll empty: %v", err)
	}
	bad := baseConfig("https://tools.internal/mcp")
	bad.Listen = "nope"
	if err := RunAll(context.Background(), []Config{bad}, Options{}); err == nil {
		t.Fatal("RunAll bad config accepted")
	}
	one := baseConfig("https://tools.internal/mcp")
	one.Listen = "127.0.0.1:0"
	ctx, cancel = context.WithCancel(context.Background())
	done = make(chan error, 1)
	go func() {
		done <- RunAll(ctx, []Config{one}, Options{Audit: slog.New(slog.NewJSONHandler(io.Discard, nil))})
	}()
	time.Sleep(50 * time.Millisecond)
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("RunAll cancelled: %v", err)
	}
	// RunAll surfaces a listener failure.
	occupied.Listen = ln.Addr().String()
	if err := RunAll(context.Background(), []Config{occupied},
		Options{Audit: slog.New(slog.NewJSONHandler(io.Discard, nil))}); err == nil {
		t.Fatal("RunAll occupied port succeeded")
	}
}

func TestRunShutdownPaths(t *testing.T) {
	audit := slog.New(slog.NewJSONHandler(io.Discard, nil))
	origListen, origTimeout := listenAndServe, shutdownTimeout
	defer func() { listenAndServe, shutdownTimeout = origListen, origTimeout }()
	// Serve fails on its own, before any ctx cancellation: Run
	// surfaces that error directly.
	listenAndServe = func(*http.Server, net.Listener) error { return errors.New("serve failed early") }
	earlyCfg := baseConfig("https://tools.internal/mcp")
	earlyCfg.Listen = "127.0.0.1:0"
	earlySrv, err := New(earlyCfg, Options{Audit: audit})
	if err != nil {
		t.Fatal(err)
	}
	if err := earlySrv.Run(context.Background()); err == nil ||
		!strings.Contains(err.Error(), "serve failed early") {
		t.Fatalf("early serve error: %v", err)
	}
	release := make(chan struct{})
	listenAndServe = func(*http.Server, net.Listener) error { <-release; return errors.New("serve boom") }
	cfg := baseConfig("https://tools.internal/mcp")
	srv, err := New(cfg, Options{Audit: audit})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Run(ctx) }()
	time.Sleep(20 * time.Millisecond)
	cancel()
	time.Sleep(20 * time.Millisecond)
	close(release)
	if err := <-done; err == nil || !strings.Contains(err.Error(), "serve boom") {
		t.Fatalf("drain error: %v", err)
	}
	// Shutdown timeout with a hanging in-flight request.
	listenAndServe = origListen
	shutdownTimeout = 50 * time.Millisecond
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	hang := make(chan struct{})
	defer close(hang)
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		<-hang
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{},
			Body: io.NopCloser(strings.NewReader(`{}`)), Request: r}, nil
	})}
	cfg.Listen = addr
	srv, err = New(cfg, Options{Audit: audit, Client: client})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel = context.WithCancel(context.Background())
	go func() { done <- srv.Run(ctx) }()
	time.Sleep(50 * time.Millisecond)
	req, _ := http.NewRequest(http.MethodPost, "http://"+addr+"/mcp",
		strings.NewReader(toolCall("read_customer", `{}`)))
	req.Header.Set("Authorization", "Bearer "+callerToken)
	go func() {
		resp, err := http.DefaultClient.Do(req)
		if err == nil {
			resp.Body.Close()
		}
	}()
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("shutdown timeout not surfaced")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after shutdown timeout")
	}
}

func TestCoverageCases(t *testing.T) {
	// Redirects are not followed by the default client.
	client := defaultClient(Config{UpstreamInsecureSkipVerify: true})
	if err := client.CheckRedirect(nil, nil); err != http.ErrUseLastResponse {
		t.Fatalf("CheckRedirect: %v", err)
	}
	// Fingerprint rejects undecodable arguments directly.
	if _, err := callFingerprint("agent-1", "read_customer", json.RawMessage(`{`)); err == nil {
		t.Fatal("malformed arguments fingerprinted")
	}
	// Deciding an unknown approval reports not-found.
	ts := newTestServer(t, nil)
	if status, decided := ts.srv.decideApproval("appr_nope", "approve", "local-approver"); status != "" || decided {
		t.Fatalf("unknown decision: %q %v", status, decided)
	}
	// A broken recognizer fails string masking closed to [REDACTED].
	ts.srv.masker = brokenMasker()
	count := 0
	if got := ts.srv.maskValue("hello world, this is long", "", &count); got != "[REDACTED]" || count != 1 {
		t.Fatalf("broken masker: %v count %d", got, count)
	}
	// Tool result without a request id encodes id as null.
	rec := httptest.NewRecorder()
	writeToolResult(rec, nil, true, map[string]any{"status": "blocked_by_policy"})
	if !strings.Contains(rec.Body.String(), `"id":null`) {
		t.Fatalf("null id tool result: %s", rec.Body.String())
	}
}

func brokenMasker() *mask.Local {
	return mask.NewLocal(mask.LocalConfig{AdHocRecognizers: []any{
		map[string]any{"supported_entity": "X", "patterns": []any{
			map[string]any{"regex": "[unclosed"},
		}},
	}})
}

// A malformed masking strategy op fails listener validation at
// startup; the same config with a valid partial op passes.
func TestConfigValidateAnonymizers(t *testing.T) {
	cfg := Config{
		Name: "x", Listen: "127.0.0.1:18081", Upstream: "https://tools.internal/mcp",
		Callers: []Caller{{Name: "c", Token: callerToken}},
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

func TestUpstreamCAPEMValidation(t *testing.T) {
	cfg := baseConfig("https://mcp.internal")
	cfg.UpstreamCAPEM = "not pem"
	if err := cfg.Validate(); err == nil {
		t.Fatal("bad upstreamCaPem accepted")
	}
	cfg.UpstreamCAPEM = ""
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	tr, ok := defaultClient(cfg).Transport.(*http.Transport)
	if !ok || tr.TLSClientConfig != nil {
		t.Fatalf("transport=%+v", tr)
	}
}
