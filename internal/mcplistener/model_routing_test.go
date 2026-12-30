package mcplistener

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/curlix-io/curlix/internal/analyzer"
	"github.com/curlix-io/curlix/internal/approver"
)

// Wired analyzer runtime on the MCP path: model-high holds an
// allowed tool call, approval-status lookup shows routing, only a
// routed human candidate approves, and the identical retry then runs.
func TestMCPModelHoldRoutingAndStatusLookup(t *testing.T) {
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), "secret-value") {
			t.Errorf("argument value reached model endpoint: %s", body)
		}
		_, _ = io.WriteString(w, `{"choices":[{"message":{"content":"{\"score\": 72}"}}]}`)
	}))
	t.Cleanup(model.Close)
	rt, err := analyzer.NewRuntime(analyzer.RuntimeConfig{
		Provider: "openai-compatible", Model: "risk-1", Endpoint: model.URL + "/v1",
		Timeout: "5s", Actions: analyzer.Actions{}.WithDefaults(),
	}, "test-key-value")
	if err != nil {
		t.Fatal(err)
	}
	routing, err := approver.ParseConfig(`{"groups":[
		{"name":"dba","candidates":["alice"]},
		{"name":"model-review","kind":"ai"}],
		"routes":[{"risk":"high","resource":"tools","groups":["model-review","dba"]}],
		"defaultGroup":"dba"}`)
	if err != nil {
		t.Fatal(err)
	}
	up := &fakeUpstream{}
	upSrv := httptest.NewServer(http.HandlerFunc(up.serveHTTP))
	t.Cleanup(upSrv.Close)
	audit := &bytes.Buffer{}
	srv, err := New(baseConfig(upSrv.URL+"/mcp"), Options{
		Audit:           slog.New(slog.NewJSONHandler(audit, nil)),
		Now:             func() time.Time { return time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC) },
		Model:           rt,
		ApproverRouting: routing,
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := &testServer{srv: srv, upstream: up, audit: audit}
	args := `{"id":1,"note":"secret-value"}`
	rec := ts.do(http.MethodPost, "/mcp", callerToken, toolCall("read_customers", args))
	st := structured(t, rec)
	if st["status"] != "pending_approval" || up.count() != 0 {
		t.Fatalf("model-high call not held: %v upstream=%d", st, up.count())
	}
	id, _ := st["approval_id"].(string)

	// Approval-status lookup (caller token): status + routing, no args.
	rec = ts.do(http.MethodGet, "/_curlix/approvals/"+id, callerToken, "")
	var status map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &status); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("status lookup = %d %s", rec.Code, rec.Body.String())
	}
	if status["status"] != "pending" ||
		!strings.Contains(rec.Body.String(), `"alice"`) ||
		!strings.Contains(rec.Body.String(), `"model-review"`) ||
		strings.Contains(rec.Body.String(), "secret-value") {
		t.Fatalf("status = %s", rec.Body.String())
	}
	approve := func(approverID string) int {
		req := httptest.NewRequest(http.MethodPost, "/_curlix/approvals/"+id+"/approve", nil)
		req.Header.Set("Authorization", "Bearer "+approverToken)
		if approverID != "" {
			req.Header.Set("X-Curlix-Approver-Id", approverID)
		}
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec.Code
	}
	for _, approverID := range []string{"", "model-review", "mallory"} {
		if code := approve(approverID); code != http.StatusForbidden {
			t.Fatalf("approve as %q = %d, want 403", approverID, code)
		}
	}
	if code := approve("alice"); code != http.StatusOK {
		t.Fatalf("approve as alice = %d", code)
	}
	// Status now reports approved + decided_by; identical retry runs.
	rec = ts.do(http.MethodGet, "/_curlix/approvals/"+id, approverToken, "")
	if !strings.Contains(rec.Body.String(), `"status":"approved"`) ||
		!strings.Contains(rec.Body.String(), `"decided_by":"alice"`) {
		t.Fatalf("approved status = %s", rec.Body.String())
	}
	rec = ts.do(http.MethodPost, "/mcp", callerToken, toolCall("read_customers", args))
	if rec.Code != http.StatusOK || up.count() != 1 {
		t.Fatalf("identical retry = %d upstream=%d body=%s", rec.Code, up.count(), rec.Body.String())
	}
}

// Model outage on MCP blocks by default (fail_open false).
func TestMCPModelOutageFailsClosed(t *testing.T) {
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	t.Cleanup(down.Close)
	rt, err := analyzer.NewRuntime(analyzer.RuntimeConfig{
		Provider: "custom", Model: "risk-1", Endpoint: down.URL,
		Timeout: "5s", Actions: analyzer.Actions{}.WithDefaults(),
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	up := &fakeUpstream{}
	upSrv := httptest.NewServer(http.HandlerFunc(up.serveHTTP))
	t.Cleanup(upSrv.Close)
	srv, err := New(baseConfig(upSrv.URL+"/mcp"), Options{Model: rt})
	if err != nil {
		t.Fatal(err)
	}
	ts := &testServer{srv: srv, upstream: up, audit: &bytes.Buffer{}}
	rec := ts.do(http.MethodPost, "/mcp", callerToken, toolCall("read_customers", `{"id":1}`))
	if structured(t, rec)["status"] != "blocked_by_policy" || up.count() != 0 {
		t.Fatalf("outage must block: %s upstream=%d", rec.Body.String(), up.count())
	}
	// judgedActionModel: model hold/block tighten, never loosen.
	if got := srv.judgedActionModel("delete_customer", analyzer.Result{}, analyzer.ActionAllow); got != ActionBlock {
		t.Fatalf("policy block loosened: %s", got)
	}
	if got := srv.judgedActionModel("read_customers", analyzer.Result{}, analyzer.ActionHold); got != ActionHold {
		t.Fatalf("model hold = %s", got)
	}
	if got := srv.judgedActionModel("read_customers", analyzer.Result{}, analyzer.ActionWarn); got != ActionAllow {
		t.Fatalf("model warn = %s", got)
	}
}

// Route fallback: listener name misses, tool name matches.
func TestMCPRouteFallbackToTool(t *testing.T) {
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"score": 72}`)
	}))
	t.Cleanup(model.Close)
	rt, err := analyzer.NewRuntime(analyzer.RuntimeConfig{
		Provider: "custom", Model: "risk-1", Endpoint: model.URL,
		Actions: analyzer.Actions{}.WithDefaults(),
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	routing, err := approver.ParseConfig(`{"groups":[{"name":"dba","candidates":["alice"]}],
		"routes":[{"risk":"high","resource":"read_customers","groups":["dba"]}]}`)
	if err != nil {
		t.Fatal(err)
	}
	up := &fakeUpstream{}
	upSrv := httptest.NewServer(http.HandlerFunc(up.serveHTTP))
	t.Cleanup(upSrv.Close)
	srv, err := New(baseConfig(upSrv.URL+"/mcp"), Options{Model: rt, ApproverRouting: routing})
	if err != nil {
		t.Fatal(err)
	}
	ts := &testServer{srv: srv, upstream: up, audit: &bytes.Buffer{}}
	rec := ts.do(http.MethodPost, "/mcp", callerToken, toolCall("read_customers", `{"id":1}`))
	id, _ := structured(t, rec)["approval_id"].(string)
	if id == "" {
		t.Fatalf("not held: %s", rec.Body.String())
	}
	req := httptest.NewRequest(http.MethodPost, "/_curlix/approvals/"+id+"/approve", nil)
	req.Header.Set("Authorization", "Bearer "+approverToken)
	req.Header.Set("X-Curlix-Approver-Id", "alice")
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("tool-fallback approve = %d %s", rec.Code, rec.Body.String())
	}
}
