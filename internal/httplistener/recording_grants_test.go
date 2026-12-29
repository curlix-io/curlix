package httplistener

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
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

func grantService(t *testing.T) *accessgrant.Service {
	t.Helper()
	svc, err := accessgrant.New(accessgrant.Config{
		Listen: "127.0.0.1:0", Dir: t.TempDir(),
		ApproverToken: approverToken, Resources: []string{"demo-api"},
	}, accessgrant.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return svc
}

func recordingStore(t *testing.T) *recording.Store {
	t.Helper()
	store, err := recording.NewStore(recording.Config{Dir: t.TempDir()}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func listenerWith(t *testing.T, opts Options, mutate func(*Config)) (*httptest.Server, *demoAPI) {
	t.Helper()
	demo := &demoAPI{}
	upstream := httptest.NewServer(demo.handler())
	t.Cleanup(upstream.Close)
	cfg := Config{
		Name: "demo-api", Listen: "127.0.0.1:0", Upstream: upstream.URL,
		ApproverToken: approverToken,
		Callers: []Caller{
			{Name: "reader-agent", Token: readerToken, SafetyRules: SafetyRules{ReadOnly: true, BlockedPaths: []string{"/admin/*"}}},
			{Name: "writer-agent", Token: writerToken, SafetyRules: SafetyRules{WriteAction: WriteHold}},
		},
	}
	if mutate != nil {
		mutate(&cfg)
	}
	if opts.Audit == nil {
		opts.Audit = slog.New(slog.NewJSONHandler(&bytes.Buffer{}, nil))
	}
	srv, err := New(cfg, opts)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, demo
}

func call(t *testing.T, method, url, token, session, body string) (int, map[string]any) {
	t.Helper()
	req, err := http.NewRequest(method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if session != "" {
		req.Header.Set("X-Curlix-Session-Id", session)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return resp.StatusCode, out
}

func TestRequireGrantFailsClosed(t *testing.T) {
	grants := grantService(t)
	require := func(cfg *Config) { cfg.Callers[0].RequireGrant = true }
	// Startup refuses requireGrant without the grant service.
	demo := &demoAPI{}
	upstream := httptest.NewServer(demo.handler())
	defer upstream.Close()
	cfg := Config{Name: "demo-api", Listen: "127.0.0.1:0", Upstream: upstream.URL,
		Callers: []Caller{{Name: "reader-agent", Token: readerToken, RequireGrant: true}}}
	if _, err := New(cfg, Options{}); err == nil {
		t.Fatal("requireGrant without grants service must fail startup")
	}

	store := recordingStore(t)
	ts, _ := listenerWith(t, Options{Grants: grants, Recorder: store}, require)
	// No grant: 403, recorded.
	code, out := call(t, "GET", ts.URL+"/customers", readerToken, "sess-grant", "")
	if code != http.StatusForbidden || out["error"] != "no_access_grant" {
		t.Fatalf("no grant: %d %v", code, out)
	}
	// Pending grant still fails closed.
	grant, err := grants.Request("reader-agent", "demo-api", "debug", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if code, _ := call(t, "GET", ts.URL+"/customers", readerToken, "sess-grant", ""); code != http.StatusForbidden {
		t.Fatalf("pending grant: %d", code)
	}
	// Approved grant allows; revoke denies again.
	if _, err := grants.Approve(grant.ID, "approver"); err != nil {
		t.Fatal(err)
	}
	if code, _ := call(t, "GET", ts.URL+"/customers", readerToken, "sess-grant", ""); code != http.StatusOK {
		t.Fatalf("approved grant: %d", code)
	}
	if _, err := grants.Revoke(grant.ID, "approver"); err != nil {
		t.Fatal(err)
	}
	if code, _ := call(t, "GET", ts.URL+"/customers", readerToken, "sess-grant", ""); code != http.StatusForbidden {
		t.Fatalf("revoked grant: %d", code)
	}
	events, err := store.Replay("sess-grant")
	if err != nil {
		t.Fatal(err)
	}
	decisions := []string{}
	for _, e := range events {
		decisions = append(decisions, e.Decision)
	}
	want := "deny_no_grant,deny_no_grant,allow,deny_no_grant"
	if strings.Join(decisions, ",") != want {
		t.Fatalf("decisions %v", decisions)
	}
}

func TestRecordingCapturesDecisionsRedacted(t *testing.T) {
	store := recordingStore(t)
	ts, _ := listenerWith(t, Options{Recorder: store}, func(cfg *Config) {
		cfg.Analyzer = Analyzer{BlockAt: 40}
		cfg.MaxRequestBytes = 8
		cfg.Callers[1].SafetyRules.WriteAction = WriteAllow
	})
	// Unauthenticated, too large, analyzer block, safety rule block, hold.
	if code, _ := call(t, "GET", ts.URL+"/customers", "", "sess-1", ""); code != http.StatusUnauthorized {
		t.Fatalf("unauth %d", code)
	}
	if code, _ := call(t, "POST", ts.URL+"/customers", writerToken, "sess-1", `{"email":"ada@example.com","pad":"0123456789"}`); code != http.StatusRequestEntityTooLarge {
		t.Fatalf("too large %d", code)
	}
	// Analyzer blocks the DELETE (score 45 >= blockAt 40).
	if code, _ := call(t, "DELETE", ts.URL+"/customers/1", writerToken, "sess-1", ""); code != http.StatusForbidden {
		t.Fatalf("analyzer block %d", code)
	}
	events, err := store.Replay("sess-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 3 || events[0].Decision != "deny_unauthenticated" ||
		events[1].Decision != "deny_request_too_large" || events[2].Decision != "block_analyzer" {
		t.Fatalf("events %+v", events)
	}
	raw, _ := os.ReadFile(filepath.Join(store.Dir(), "sess-1.jsonl"))
	if strings.Contains(string(raw), "ada@example.com") || strings.Contains(string(raw), readerToken) {
		t.Fatalf("recording leaked PII/secret: %s", raw)
	}
	if err := store.Verify("sess-1"); err != nil {
		t.Fatal(err)
	}
}

func TestRecordingHoldApproveRejectAndDefaultSession(t *testing.T) {
	store := recordingStore(t)
	ts, demo := listenerWith(t, Options{Recorder: store}, nil)
	// Hold a write, reject it.
	code, out := call(t, "POST", ts.URL+"/customers", writerToken, "", `{"email":"ada@example.com"}`)
	if code != http.StatusAccepted {
		t.Fatalf("hold %d %v", code, out)
	}
	id, _ := out["approval_id"].(string)
	if code, _ := call(t, "POST", ts.URL+"/_curlix/approvals/"+id+"/reject", approverToken, "", ""); code != http.StatusOK {
		t.Fatalf("reject %d", code)
	}
	// Hold another, approve it; upstream executes exactly once.
	code, out = call(t, "POST", ts.URL+"/customers", writerToken, "", `{"email":"ada@example.com"}`)
	if code != http.StatusAccepted {
		t.Fatalf("hold2 %d %v", code, out)
	}
	id, _ = out["approval_id"].(string)
	if code, _ := call(t, "POST", ts.URL+"/_curlix/approvals/"+id+"/approve", approverToken, "", ""); code != http.StatusCreated {
		t.Fatalf("approve %d", code)
	}
	if len(demo.created) != 1 {
		t.Fatalf("created %v", demo.created)
	}
	// Default session is per caller+listener.
	events, err := store.Replay("http-demo-api-writer-agent")
	if err != nil {
		t.Fatal(err)
	}
	decisions := []string{}
	for _, e := range events {
		decisions = append(decisions, e.Decision)
	}
	if strings.Join(decisions, ",") != "hold,reject,hold,approve" {
		t.Fatalf("decisions %v", decisions)
	}
	// Safety Rule block is recorded too.
	if code, _ := call(t, "GET", ts.URL+"/admin/keys", readerToken, "sess-block", ""); code != http.StatusForbidden {
		t.Fatalf("block %d", code)
	}
	events, err = store.Replay("sess-block")
	if err != nil || len(events) != 1 || events[0].Decision != "block" {
		t.Fatalf("block events %+v %v", events, err)
	}
}

func TestRecordingUnavailableFailsClosed(t *testing.T) {
	store := recordingStore(t)
	ts, demo := listenerWith(t, Options{Recorder: store}, nil)
	// Corrupt the caller's session chain: allow path must refuse.
	if err := os.WriteFile(filepath.Join(store.Dir(), "sess-bad.jsonl"), []byte("{bad}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out := call(t, "GET", ts.URL+"/customers", readerToken, "sess-bad", "")
	if code != http.StatusServiceUnavailable || out["error"] != "recording_unavailable" {
		t.Fatalf("recording unavailable: %d %v", code, out)
	}
	// Approved held write also refuses when recording is unavailable.
	code, out = call(t, "POST", ts.URL+"/customers", writerToken, "sess-ok", `{"email":"ada@example.com"}`)
	if code != http.StatusAccepted {
		t.Fatalf("hold %d %v", code, out)
	}
	id, _ := out["approval_id"].(string)
	if err := os.WriteFile(filepath.Join(store.Dir(), "sess-approve-bad.jsonl"), []byte("{bad}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out = call(t, "POST", ts.URL+"/_curlix/approvals/"+id+"/approve", approverToken, "sess-approve-bad", "")
	if code != http.StatusServiceUnavailable || out["error"] != "recording_unavailable" {
		t.Fatalf("approve recording unavailable: %d %v", code, out)
	}
	if len(demo.created) != 0 {
		t.Fatalf("upstream executed despite recording failure: %v", demo.created)
	}
}

func TestRecordingHoldUnavailableAndGrantStoreError(t *testing.T) {
	store := recordingStore(t)
	grants := grantService(t)
	ts, _ := listenerWith(t, Options{Recorder: store, Grants: grants}, func(cfg *Config) {
		cfg.MaxPending = 1
		cfg.Callers[0].RequireGrant = true
	})
	// Grant store corruption fails closed.
	if err := os.WriteFile(filepath.Join(grants.Dir(), "grants.json"), []byte("{bad"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _ := call(t, "GET", ts.URL+"/customers", readerToken, "sess-err", ""); code != http.StatusForbidden {
		t.Fatalf("corrupt grant store: %d", code)
	}
	// Hold queue full records deny_hold_unavailable.
	if code, _ := call(t, "POST", ts.URL+"/customers", writerToken, "sess-hold", `{}`); code != http.StatusAccepted {
		t.Fatalf("hold1 %d", code)
	}
	if code, _ := call(t, "POST", ts.URL+"/customers", writerToken, "sess-hold", `{}`); code != http.StatusServiceUnavailable {
		t.Fatalf("hold2 %d", code)
	}
	events, err := store.Replay("sess-hold")
	if err != nil || len(events) != 2 || events[1].Decision != "deny_hold_unavailable" {
		t.Fatalf("hold events %+v %v", events, err)
	}
	// RunAllOpts with no listeners blocks until ctx ends.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := RunAllOpts(ctx, nil, Options{Recorder: store}); err != nil {
		t.Fatal(err)
	}
}
