package mcplistener

import (
	"bytes"
	"context"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/curlix-io/curlix/internal/accessgrant"
	"github.com/curlix-io/curlix/internal/recording"
)

func testRecorder(t *testing.T) *recording.Store {
	t.Helper()
	store, err := recording.NewStore(recording.Config{
		Enabled: true, Dir: filepath.Join(t.TempDir(), "rec"),
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func testGrants(t *testing.T, resources ...string) *accessgrant.Service {
	t.Helper()
	svc, err := accessgrant.New(accessgrant.Config{
		Enabled: true, Listen: "127.0.0.1:0",
		Dir:           filepath.Join(t.TempDir(), "grants"),
		ApproverToken: "grant-approver-token-0123456789",
		Resources:     resources,
	}, accessgrant.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return svc
}

func newGovernedServer(t *testing.T, opts Options, mutate func(*Config)) *testServer {
	t.Helper()
	up := &fakeUpstream{}
	upSrv := httptest.NewServer(http.HandlerFunc(up.serveHTTP))
	t.Cleanup(upSrv.Close)
	cfg := baseConfig(upSrv.URL + "/mcp")
	if mutate != nil {
		mutate(&cfg)
	}
	ts := &testServer{upstream: up, audit: &bytes.Buffer{},
		now: time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)}
	opts.Audit = slog.New(slog.NewJSONHandler(ts.audit, nil))
	opts.Now = func() time.Time { return ts.now }
	srv, err := New(cfg, opts)
	if err != nil {
		t.Fatal(err)
	}
	ts.srv = srv
	return ts
}

func decisions(t *testing.T, store *recording.Store, session string) []string {
	t.Helper()
	events, err := store.Replay(session)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]string, 0, len(events))
	for _, e := range events {
		out = append(out, e.Decision)
		if strings.Contains(e.Summary+e.Action, "jane@example.com") ||
			strings.Contains(e.Summary, "secret-note-value") {
			t.Fatalf("recording leaked payload: %+v", e)
		}
	}
	return out
}

func TestRecordingCapturesMCPDecisions(t *testing.T) {
	store := testRecorder(t)
	ts := newGovernedServer(t, Options{Recorder: store}, nil)
	// Unauthenticated, allow, block, hold, approve, approved retry.
	_ = ts.do(http.MethodPost, "/mcp", "", toolCall("read_customer", `{}`))
	_ = ts.do(http.MethodPost, "/mcp", callerToken, toolCall("read_customer", `{}`))
	_ = ts.do(http.MethodPost, "/mcp", callerToken, toolCall("delete_customer", `{}`))
	rec := ts.do(http.MethodPost, "/mcp", callerToken,
		toolCall("export_customer", `{"note":"secret-note-value"}`))
	id := structured(t, rec)["approval_id"].(string)
	_ = ts.do(http.MethodPost, "/_curlix/approvals/"+id+"/approve", approverToken, "")
	_ = ts.do(http.MethodPost, "/mcp", callerToken,
		toolCall("export_customer", `{"note":"secret-note-value"}`))
	got := decisions(t, store, "mcp-tools-agent-1")
	want := []string{"allow", "block", "hold", "approve", "allow"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("recorded decisions %v, want %v", got, want)
	}
	if got := decisions(t, store, "mcp-tools-unauthenticated"); len(got) != 1 || got[0] != "deny_unauthenticated" {
		t.Fatalf("unauthenticated recording %v", got)
	}
	if err := store.Verify("mcp-tools-agent-1"); err != nil {
		t.Fatal(err)
	}
}

func TestRecordingFailureRefusesAllow(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "rec")
	store, err := recording.NewStore(recording.Config{Enabled: true, Dir: dir}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ts := newGovernedServer(t, Options{Recorder: store}, nil)
	// Corrupt the session file: recording must fail closed on allow.
	session := filepath.Join(dir, "mcp-tools-agent-1.jsonl")
	if err := os.WriteFile(session, []byte("{corrupt\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rec := ts.do(http.MethodPost, "/mcp", callerToken, toolCall("read_customer", `{}`))
	if rec.Code != http.StatusServiceUnavailable || ts.upstream.count() != 0 {
		t.Fatalf("recording failure: %d %s upstream=%d", rec.Code, rec.Body.String(), ts.upstream.count())
	}
	if !strings.Contains(ts.audit.String(), "deny_recording_unavailable") {
		t.Fatalf("audit missing recording denial: %s", ts.audit.String())
	}
}

func TestRequireGrantEnforcedOnMCP(t *testing.T) {
	// requireGrant without a grant service is a startup error.
	cfg := baseConfig("https://tools.internal/mcp")
	cfg.Callers[0].RequireGrant = true
	if _, err := New(cfg, Options{}); err == nil {
		t.Fatal("requireGrant without grants service accepted")
	}
	store := testRecorder(t)
	grants := testGrants(t, "tools")
	ts := newGovernedServer(t, Options{Recorder: store, Grants: grants},
		func(c *Config) { c.Callers[0].RequireGrant = true })
	// No grant: refused before upstream, recorded.
	rec := ts.do(http.MethodPost, "/mcp", callerToken, toolCall("read_customer", `{}`))
	if rec.Code != http.StatusForbidden || ts.upstream.count() != 0 {
		t.Fatalf("no grant: %d %s upstream=%d", rec.Code, rec.Body.String(), ts.upstream.count())
	}
	// Pending grant does not authorize.
	grant, err := grants.Request("agent-1", "tools", "incident", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	rec = ts.do(http.MethodPost, "/mcp", callerToken, toolCall("read_customer", `{}`))
	if rec.Code != http.StatusForbidden || ts.upstream.count() != 0 {
		t.Fatalf("pending grant: %d upstream=%d", rec.Code, ts.upstream.count())
	}
	// Approved grant authorizes; revoke refuses again.
	if _, err := grants.Approve(grant.ID, "approver"); err != nil {
		t.Fatal(err)
	}
	rec = ts.do(http.MethodPost, "/mcp", callerToken, toolCall("read_customer", `{}`))
	if rec.Code != http.StatusOK || ts.upstream.count() != 1 {
		t.Fatalf("approved grant: %d %s upstream=%d", rec.Code, rec.Body.String(), ts.upstream.count())
	}
	if _, err := grants.Revoke(grant.ID, "approver"); err != nil {
		t.Fatal(err)
	}
	rec = ts.do(http.MethodPost, "/mcp", callerToken, toolCall("read_customer", `{}`))
	if rec.Code != http.StatusForbidden || ts.upstream.count() != 1 {
		t.Fatalf("revoked grant: %d upstream=%d", rec.Code, ts.upstream.count())
	}
	got := decisions(t, store, "mcp-tools-agent-1")
	want := []string{"deny_no_grant", "deny_no_grant", "allow", "deny_no_grant"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("recorded decisions %v, want %v", got, want)
	}
	// A grant for another actor/resource does not authorize this caller.
	other, err := grants.Request("someone-else", "tools", "x", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := grants.Approve(other.ID, "approver"); err != nil {
		t.Fatal(err)
	}
	rec = ts.do(http.MethodPost, "/mcp", callerToken, toolCall("read_customer", `{}`))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("other actor grant: %d", rec.Code)
	}
}

func TestCallerConfigLookup(t *testing.T) {
	ts := newTestServer(t, nil)
	if got := ts.srv.callerConfig("agent-1"); got.Name != "agent-1" {
		t.Fatalf("callerConfig known: %+v", got)
	}
	if got := ts.srv.callerConfig("nobody"); got.Name != "" {
		t.Fatalf("callerConfig unknown: %+v", got)
	}
}

func TestRunAllDrainsListenersOnFailure(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	occupied := baseConfig("https://tools.internal/mcp")
	occupied.Listen = ln.Addr().String()
	running := baseConfig("https://tools.internal/mcp")
	running.Name = "running"
	running.Listen = "127.0.0.1:0"
	// One listener fails to bind; RunAll cancels and drains the other
	// instead of returning while its goroutine still runs.
	if err := RunAll(context.Background(), []Config{running, occupied}, Options{}); err == nil {
		t.Fatal("RunAll with occupied listener succeeded")
	}
	// Both failing also surfaces one error after draining both.
	occupied2 := occupied
	occupied2.Name = "occupied-2"
	if err := RunAll(context.Background(), []Config{occupied, occupied2}, Options{}); err == nil {
		t.Fatal("RunAll with two occupied listeners succeeded")
	}
}

func TestRecordingUnknownIdentityCallerUsesConstantSession(t *testing.T) {
	store := testRecorder(t)
	ts := newGovernedServer(t, Options{Recorder: store}, nil)
	// Caller identity not present in config callers: session name must
	// use the constant, never the raw identity value.
	if err := ts.srv.record("jane@example.com", "tools/call", "read_customer", "allow", 200, 0, "ok"); err != nil {
		t.Fatal(err)
	}
	if got := decisions(t, store, "mcp-tools-identity"); len(got) != 1 || got[0] != "allow" {
		t.Fatalf("identity recording %v", got)
	}
}
