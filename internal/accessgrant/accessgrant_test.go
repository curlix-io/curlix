package accessgrant

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/curlix-io/curlix/internal/identity"
	"github.com/curlix-io/curlix/internal/recording"
)

const (
	approverToken  = "approver-token-0123456789abcd"
	requesterToken = "requester-token-0123456789abc"
)

func testService(t *testing.T) (*Service, *time.Time, *bytes.Buffer) {
	t.Helper()
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	audit := &bytes.Buffer{}
	s, err := New(Config{
		Enabled: true, Listen: "127.0.0.1:18091", Dir: t.TempDir(),
		ApproverToken: approverToken, RequesterToken: requesterToken,
		Resources: []string{"demo-api", "main-db"},
	}, Options{
		Audit: slog.New(slog.NewJSONHandler(audit, nil)),
		Now:   func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	return s, &now, audit
}

func TestConfigValidateAndParse(t *testing.T) {
	if err := (Config{}).Validate(); err != nil {
		t.Fatal(err)
	}
	base := Config{Enabled: true, Listen: "127.0.0.1:1", Dir: "/tmp/x",
		ApproverToken: approverToken, Resources: []string{"r"}}
	if err := base.Validate(); err != nil {
		t.Fatal(err)
	}
	mutate := func(fn func(*Config)) Config { c := base; fn(&c); return c }
	for _, cfg := range []Config{
		mutate(func(c *Config) { c.Dir = "" }),
		mutate(func(c *Config) { c.Listen = "nope" }),
		mutate(func(c *Config) { c.ApproverToken = "" }),
		mutate(func(c *Config) { c.ApproverToken = "short" }),
		mutate(func(c *Config) { c.RequesterToken = "short" }),
		mutate(func(c *Config) { c.ApproverOIDC = &identity.Config{} }),
		mutate(func(c *Config) { c.Resources = nil }),
		mutate(func(c *Config) { c.Resources = []string{" "} }),
		mutate(func(c *Config) { c.MaxTTL = "nope" }),
		mutate(func(c *Config) { c.MaxTTL = "-1h" }),
		mutate(func(c *Config) { c.MaxTTL = "1000h" }),
		mutate(func(c *Config) { c.DefaultTTL = "nope" }),
		mutate(func(c *Config) { c.MaxTTL = "1h"; c.DefaultTTL = "2h" }),
		mutate(func(c *Config) { c.RequestTTL = "nope" }),
	} {
		if err := cfg.Validate(); err == nil {
			t.Fatalf("want error for %+v", cfg)
		}
	}
	if c, err := ParseConfig(""); c != nil || err != nil {
		t.Fatalf("empty %v %v", c, err)
	}
	if c, err := ParseConfig(`{"enabled":false}`); c != nil || err != nil {
		t.Fatalf("disabled %v %v", c, err)
	}
	if _, err := ParseConfig(`{bad`); err == nil {
		t.Fatal("bad json")
	}
	if _, err := ParseConfig(`{"enabled":true,"bogus":1}`); err == nil {
		t.Fatal("unknown field")
	}
	if _, err := ParseConfig(`{"enabled":true}`); err == nil {
		t.Fatal("invalid")
	}
	raw, _ := json.Marshal(base)
	c, err := ParseConfig(string(raw))
	if err != nil || c.Dir != "/tmp/x" {
		t.Fatalf("parse %+v %v", c, err)
	}
}

func TestGrantLifecycle(t *testing.T) {
	s, now, audit := testService(t)
	if s.Dir() == "" {
		t.Fatal("dir")
	}
	// Fail closed before any grant.
	if ok, err := s.Check("reader-agent", "demo-api"); ok || err != nil {
		t.Fatalf("check %v %v", ok, err)
	}
	g, err := s.Request("reader-agent", "demo-api", "debug jane.doe@example.com token=abcdef0123456789", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if g.Status != StatusPending || strings.Contains(g.Reason, "jane.doe@example.com") ||
		strings.Contains(g.Reason, "abcdef0123456789") {
		t.Fatalf("grant %+v", g)
	}
	// Duplicate pending conflicts; check still false while pending.
	if _, err := s.Request("reader-agent", "demo-api", "again", time.Hour); !errors.Is(err, ErrConflict) {
		t.Fatalf("dup %v", err)
	}
	if ok, _ := s.Check("reader-agent", "demo-api"); ok {
		t.Fatal("pending must not grant")
	}
	// Self-approval refused.
	if _, err := s.Approve(g.ID, "reader-agent"); !errors.Is(err, ErrConflict) {
		t.Fatalf("self approve %v", err)
	}
	approved, err := s.Approve(g.ID, "approver")
	if err != nil || approved.Status != StatusApproved || approved.ExpiresAt == "" {
		t.Fatalf("approve %+v %v", approved, err)
	}
	if ok, _ := s.Check("reader-agent", "demo-api"); !ok {
		t.Fatal("approved must grant")
	}
	if ok, _ := s.Check("other", "demo-api"); ok {
		t.Fatal("wrong actor")
	}
	if ok, _ := s.Check("reader-agent", "main-db"); ok {
		t.Fatal("wrong resource")
	}
	// Re-approve conflicts; duplicate active conflicts.
	if _, err := s.Approve(g.ID, "approver"); !errors.Is(err, ErrConflict) {
		t.Fatalf("re-approve %v", err)
	}
	if _, err := s.Request("reader-agent", "demo-api", "again", time.Hour); !errors.Is(err, ErrConflict) {
		t.Fatalf("dup active %v", err)
	}
	// Expiry.
	*now = now.Add(2 * time.Hour)
	if ok, _ := s.Check("reader-agent", "demo-api"); ok {
		t.Fatal("expired must not grant")
	}
	got, err := s.Get(g.ID)
	if err != nil || got.Status != StatusExpired {
		t.Fatalf("expired %+v %v", got, err)
	}
	// Audit has transitions, never the reason/PII.
	for _, want := range []string{"grant_requested", "grant_approved", "grant_expired"} {
		if !strings.Contains(audit.String(), want) {
			t.Fatalf("audit missing %s: %s", want, audit)
		}
	}
	if strings.Contains(audit.String(), "jane.doe") {
		t.Fatalf("audit leaked reason: %s", audit)
	}
}

func TestRejectRevokeAndPendingExpiry(t *testing.T) {
	s, now, _ := testService(t)
	g1, _ := s.Request("a1", "demo-api", "r", 0) // default TTL
	if g1.TTLSeconds != 3600 {
		t.Fatalf("default ttl %d", g1.TTLSeconds)
	}
	rejected, err := s.Reject(g1.ID, "approver")
	if err != nil || rejected.Status != StatusRejected {
		t.Fatalf("reject %+v %v", rejected, err)
	}
	if _, err := s.Reject(g1.ID, "approver"); !errors.Is(err, ErrConflict) {
		t.Fatalf("re-reject %v", err)
	}
	if _, err := s.Revoke(g1.ID, "approver"); !errors.Is(err, ErrConflict) {
		t.Fatalf("revoke rejected %v", err)
	}
	g2, _ := s.Request("a2", "demo-api", "r", time.Hour)
	revoked, err := s.Revoke(g2.ID, "approver")
	if err != nil || revoked.Status != StatusRevoked {
		t.Fatalf("revoke pending %+v %v", revoked, err)
	}
	g3, _ := s.Request("a3", "demo-api", "r", time.Hour)
	if _, err := s.Approve(g3.ID, "approver"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Revoke(g3.ID, "approver"); err != nil {
		t.Fatal(err)
	}
	if ok, _ := s.Check("a3", "demo-api"); ok {
		t.Fatal("revoked must not grant")
	}
	// Pending expiry after requestTTL (24h).
	g4, _ := s.Request("a4", "demo-api", "r", time.Hour)
	*now = now.Add(25 * time.Hour)
	if _, err := s.Approve(g4.ID, "approver"); !errors.Is(err, ErrConflict) {
		t.Fatalf("approve expired pending %v", err)
	}
	got, _ := s.Get(g4.ID)
	if got.Status != StatusExpired {
		t.Fatalf("pending expiry %+v", got)
	}
	// Unknown ids and empty decider.
	if _, err := s.Get("grant_nope"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("get %v", err)
	}
	if _, err := s.Approve("grant_nope", "approver"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("approve unknown %v", err)
	}
	if _, err := s.Approve(g4.ID, ""); err == nil {
		t.Fatal("empty decider")
	}
	// List filters.
	all, err := s.List("")
	if err != nil || len(all) != 4 {
		t.Fatalf("list %v %v", all, err)
	}
	expired, _ := s.List(StatusExpired)
	if len(expired) != 1 {
		t.Fatalf("expired list %v", expired)
	}
}

func TestRequestValidation(t *testing.T) {
	s, _, _ := testService(t)
	for _, tc := range []struct {
		actor, resource, reason string
		ttl                     time.Duration
	}{
		{"", "demo-api", "r", time.Hour},
		{"a", "", "r", time.Hour},
		{"a", "demo-api", " ", time.Hour},
		{"a", "not-allowed", "r", time.Hour},
		{"a", "demo-api", "r", -time.Hour},
		{"a", "demo-api", "r", 100 * time.Hour},
	} {
		if _, err := s.Request(tc.actor, tc.resource, tc.reason, tc.ttl); err == nil {
			t.Fatalf("want error %+v", tc)
		}
	}
	// Empty store lists as [].
	empty, err := s.List(StatusPending)
	if err != nil || empty == nil || len(empty) != 0 {
		t.Fatalf("empty list %v %v", empty, err)
	}
}

func TestStoreCorruptionFailsClosed(t *testing.T) {
	s, _, _ := testService(t)
	if err := os.WriteFile(filepath.Join(s.Dir(), storeFile), []byte("{bad"), 0o600); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.Check("a", "demo-api"); ok || err == nil {
		t.Fatalf("check corrupt %v %v", ok, err)
	}
	if _, err := s.Request("a", "demo-api", "r", time.Hour); err == nil {
		t.Fatal("request corrupt")
	}
	if _, err := s.List(""); err == nil {
		t.Fatal("list corrupt")
	}
}

func TestFaultInjection(t *testing.T) {
	boom := errors.New("boom")
	oldMkdir := osMkdirAll
	osMkdirAll = func(string, os.FileMode) error { return boom }
	if _, err := New(Config{Listen: "127.0.0.1:1", Dir: t.TempDir(),
		ApproverToken: approverToken, Resources: []string{"r"}}, Options{}); err == nil {
		t.Fatal("mkdir")
	}
	osMkdirAll = oldMkdir
	if _, err := New(Config{Enabled: true}, Options{}); err == nil {
		t.Fatal("validate")
	}
	// Defaults: nil audit/clock.
	s, err := New(Config{Listen: "127.0.0.1:1", Dir: t.TempDir(),
		ApproverToken: approverToken, Resources: []string{"r"}}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	// OIDC verifier construction failure (seam).
	oldVerifier := newVerifier
	newVerifier = func(identity.Config, *http.Client, func() time.Time) (*identity.Verifier, error) {
		return nil, boom
	}
	if _, err := New(Config{Listen: "127.0.0.1:1", Dir: t.TempDir(),
		ApproverOIDC: &identity.Config{Issuer: "https://issuer.example", Groups: []string{"g"}},
		Resources:    []string{"r"}}, Options{}); err == nil {
		t.Fatal("verifier")
	}
	newVerifier = oldVerifier

	// Read/write/rename/marshal/rand failures.
	oldRead := osReadFile
	osReadFile = func(string) ([]byte, error) { return nil, boom }
	if _, err := s.List(""); err == nil {
		t.Fatal("read")
	}
	osReadFile = oldRead

	oldMarshal := marshalJSON
	marshalJSON = func(any) ([]byte, error) { return nil, boom }
	if _, err := s.Request("a", "r", "reason", time.Hour); err == nil {
		t.Fatal("marshal")
	}
	marshalJSON = oldMarshal

	oldWrite := osWriteFile
	osWriteFile = func(string, []byte, os.FileMode) error { return boom }
	if _, err := s.Request("a", "r", "reason", time.Hour); err == nil {
		t.Fatal("write")
	}
	osWriteFile = oldWrite

	oldRename := osRename
	osRename = func(string, string) error { return boom }
	if _, err := s.Request("a", "r", "reason", time.Hour); err == nil {
		t.Fatal("rename")
	}
	osRename = oldRename

	oldRand := randRead
	randRead = func([]byte) (int, error) { return 0, boom }
	if _, err := s.Request("a", "r", "reason", time.Hour); err == nil {
		t.Fatal("rand")
	}
	randRead = oldRand

	// Expiry persistence failure inside mutate error path is best-effort:
	// approve an expired pending grant while writes fail; conflict wins.
	s2, now, _ := testService(t)
	g, _ := s2.Request("a", "demo-api", "r", time.Hour)
	*now = now.Add(25 * time.Hour)
	osWriteFile = func(string, []byte, os.FileMode) error { return boom }
	if _, err := s2.Approve(g.ID, "approver"); !errors.Is(err, ErrConflict) {
		t.Fatalf("expiry save best effort: %v", err)
	}
	osWriteFile = oldWrite
	// Unparseable stored times do not expire (defensive).
	raw := `[{"id":"grant_x","actor":"a","resource":"demo-api","reason":"r","status":"pending","ttlSeconds":60,"requestedAt":"junk"},` +
		`{"id":"grant_y","actor":"b","resource":"demo-api","reason":"r","status":"approved","ttlSeconds":60,"requestedAt":"2026-12-27T12:00:00Z","expiresAt":"junk"}]`
	if err := os.WriteFile(filepath.Join(s2.Dir(), storeFile), []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	list, err := s2.List("")
	if err != nil || len(list) != 2 {
		t.Fatalf("junk times %v %v", list, err)
	}
}

func doReq(t *testing.T, h http.Handler, method, path, token, body string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func TestHTTPAPI(t *testing.T) {
	s, _, _ := testService(t)
	h := s.Handler()
	// Unauthenticated everywhere.
	for _, tc := range []struct{ method, path string }{
		{"POST", "/_curlix/grants"}, {"GET", "/_curlix/grants"},
		{"GET", "/_curlix/grants/x"}, {"POST", "/_curlix/grants/x/approve"},
		{"GET", "/_curlix/recordings"}, {"GET", "/_curlix/recordings/x"},
	} {
		if code, _ := doReq(t, h, tc.method, tc.path, "", ""); code != http.StatusUnauthorized {
			t.Fatalf("%s %s = %d", tc.method, tc.path, code)
		}
	}
	// Requester can request but not list/approve.
	code, created := doReq(t, h, "POST", "/_curlix/grants", requesterToken,
		`{"actor":"reader-agent","resource":"demo-api","reason":"debug","ttl":"2h"}`)
	if code != http.StatusCreated {
		t.Fatalf("create %d %v", code, created)
	}
	id, _ := created["id"].(string)
	if code, _ := doReq(t, h, "GET", "/_curlix/grants", requesterToken, ""); code != http.StatusUnauthorized {
		t.Fatalf("requester list %d", code)
	}
	if code, _ := doReq(t, h, "POST", "/_curlix/grants/"+id+"/approve", requesterToken, ""); code != http.StatusUnauthorized {
		t.Fatalf("requester approve %d", code)
	}
	// Bad bodies.
	if code, _ := doReq(t, h, "POST", "/_curlix/grants", approverToken, `{bad`); code != http.StatusBadRequest {
		t.Fatalf("bad body %d", code)
	}
	if code, _ := doReq(t, h, "POST", "/_curlix/grants", approverToken,
		`{"actor":"a","resource":"demo-api","reason":"r","ttl":"nope"}`); code != http.StatusBadRequest {
		t.Fatalf("bad ttl %d", code)
	}
	if code, _ := doReq(t, h, "POST", "/_curlix/grants", approverToken,
		`{"actor":"a","resource":"nope","reason":"r"}`); code != http.StatusBadRequest {
		t.Fatalf("bad resource %d", code)
	}
	if code, _ := doReq(t, h, "POST", "/_curlix/grants", approverToken,
		`{"actor":"reader-agent","resource":"demo-api","reason":"dup"}`); code != http.StatusConflict {
		t.Fatalf("dup %d", code)
	}
	// Approver flow.
	if code, out := doReq(t, h, "GET", "/_curlix/grants?status=pending", approverToken, ""); code != 200 || out["grants"] == nil {
		t.Fatalf("list %d %v", code, out)
	}
	if code, _ := doReq(t, h, "GET", "/_curlix/grants/"+id, approverToken, ""); code != 200 {
		t.Fatalf("get %d", code)
	}
	if code, _ := doReq(t, h, "GET", "/_curlix/grants/grant_nope", approverToken, ""); code != http.StatusNotFound {
		t.Fatalf("get missing %d", code)
	}
	if code, out := doReq(t, h, "POST", "/_curlix/grants/"+id+"/approve", approverToken, ""); code != 200 || out["status"] != "approved" {
		t.Fatalf("approve %d %v", code, out)
	}
	if code, _ := doReq(t, h, "POST", "/_curlix/grants/"+id+"/approve", approverToken, ""); code != http.StatusConflict {
		t.Fatalf("re-approve %d", code)
	}
	if code, out := doReq(t, h, "POST", "/_curlix/grants/"+id+"/revoke", approverToken, ""); code != 200 || out["status"] != "revoked" {
		t.Fatalf("revoke %d %v", code, out)
	}
	// Reject path + unknown action + method handling + unknown route.
	_, created2 := doReq(t, h, "POST", "/_curlix/grants", approverToken,
		`{"actor":"a2","resource":"demo-api","reason":"r"}`)
	id2, _ := created2["id"].(string)
	if code, out := doReq(t, h, "POST", "/_curlix/grants/"+id2+"/reject", approverToken, ""); code != 200 || out["status"] != "rejected" {
		t.Fatalf("reject %d %v", code, out)
	}
	if code, _ := doReq(t, h, "POST", "/_curlix/grants/"+id2+"/bogus", approverToken, ""); code != http.StatusNotFound {
		t.Fatalf("bogus action %d", code)
	}
	if code, _ := doReq(t, h, "DELETE", "/_curlix/grants/"+id2, approverToken, ""); code != http.StatusMethodNotAllowed {
		t.Fatalf("method %d", code)
	}
	if code, _ := doReq(t, h, "GET", "/nope", approverToken, ""); code != http.StatusNotFound {
		t.Fatalf("route %d", code)
	}
	// Header-token forms.
	req := httptest.NewRequest("GET", "/_curlix/grants", nil)
	req.Header.Set("X-Curlix-Approver-Token", approverToken)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("header token %d", rec.Code)
	}
	req = httptest.NewRequest("POST", "/_curlix/grants", strings.NewReader(
		`{"actor":"a3","resource":"demo-api","reason":"r"}`))
	req.Header.Set("X-Curlix-Requester-Token", requesterToken)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("requester header %d", rec.Code)
	}
	// Recording API disabled.
	if code, _ := doReq(t, h, "GET", "/_curlix/recordings", approverToken, ""); code != http.StatusNotFound {
		t.Fatalf("recordings disabled %d", code)
	}
	if code, _ := doReq(t, h, "GET", "/_curlix/recordings/x", approverToken, ""); code != http.StatusNotFound {
		t.Fatalf("recording disabled %d", code)
	}
	// Corrupt store surfaces as invalid_request on list.
	if err := os.WriteFile(filepath.Join(s.Dir(), storeFile), []byte("{bad"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _ := doReq(t, h, "GET", "/_curlix/grants", approverToken, ""); code != http.StatusBadRequest {
		t.Fatalf("corrupt list %d", code)
	}
}

func TestHTTPRecordingAPI(t *testing.T) {
	rec, err := recording.NewStore(recording.Config{Dir: t.TempDir()}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rec.Record(recording.Input{
		SessionID: "sess-1", Actor: "reader-agent", Resource: "demo-api",
		Protocol: "http", Action: "GET /orders", Decision: "allow", Status: 200,
	}); err != nil {
		t.Fatal(err)
	}
	s, err := New(Config{Listen: "127.0.0.1:1", Dir: t.TempDir(),
		ApproverToken: approverToken, Resources: []string{"demo-api"}},
		Options{Recorder: rec})
	if err != nil {
		t.Fatal(err)
	}
	h := s.Handler()
	if code, out := doReq(t, h, "GET", "/_curlix/recordings", approverToken, ""); code != 200 || out["sessions"] == nil {
		t.Fatalf("sessions %d %v", code, out)
	}
	if code, out := doReq(t, h, "GET", "/_curlix/recordings/sess-1", approverToken, ""); code != 200 || out["events"] == nil {
		t.Fatalf("replay %d %v", code, out)
	}
	if code, _ := doReq(t, h, "GET", "/_curlix/recordings/missing", approverToken, ""); code != http.StatusNotFound {
		t.Fatalf("missing %d", code)
	}
	// Corrupt recording file: list errors.
	if err := os.WriteFile(filepath.Join(rec.Dir(), "bad.jsonl"), []byte("{bad}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _ := doReq(t, h, "GET", "/_curlix/recordings", approverToken, ""); code != http.StatusInternalServerError {
		t.Fatalf("corrupt list %d", code)
	}
}

func TestServe(t *testing.T) {
	s, _, _ := testService(t)
	oldListen, oldShutdown := listenAndServe, shutdownServer
	defer func() { listenAndServe, shutdownServer = oldListen, oldShutdown }()

	// Clean shutdown: serve returns ErrServerClosed after shutdown.
	release := make(chan struct{})
	listenAndServe = func(*http.Server) error { <-release; return http.ErrServerClosed }
	shutdownServer = func(*http.Server, context.Context) error { close(release); return nil }
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx) }()
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	// Shutdown failure. Listen blocks until shutdown runs so Serve
	// deterministically takes the ctx.Done branch (a pre-cancelled ctx
	// plus an immediately-returning listen races errCh in the select).
	release2 := make(chan struct{})
	listenAndServe = func(*http.Server) error { <-release2; return http.ErrServerClosed }
	shutdownServer = func(*http.Server, context.Context) error { close(release2); return errors.New("shutdown boom") }
	ctx, cancel = context.WithCancel(context.Background())
	cancel()
	if err := s.Serve(ctx); err == nil {
		t.Fatal("shutdown error")
	}
	// Serve failure after cancel (not ErrServerClosed). Same blocking
	// listen so the errCh-after-shutdown branch is deterministic.
	release3 := make(chan struct{})
	shutdownServer = func(*http.Server, context.Context) error { close(release3); return nil }
	listenAndServe = func(*http.Server) error { <-release3; return errors.New("serve boom") }
	ctx, cancel = context.WithCancel(context.Background())
	cancel()
	if err := s.Serve(ctx); err == nil {
		t.Fatal("serve error after cancel")
	}
	// Listen failure without cancel.
	listenAndServe = func(*http.Server) error { return errors.New("serve boom") }
	if err := s.Serve(context.Background()); err == nil {
		t.Fatal("listen error")
	}
}

func TestOIDCApproverIdentity(t *testing.T) {
	oldVerifier, oldVerify := newVerifier, verifyIdentity
	defer func() { newVerifier, verifyIdentity = oldVerifier, oldVerify }()
	newVerifier = func(identity.Config, *http.Client, func() time.Time) (*identity.Verifier, error) {
		return &identity.Verifier{}, nil
	}
	s, err := New(Config{Listen: "127.0.0.1:1", Dir: t.TempDir(),
		ApproverOIDC: &identity.Config{Issuer: "https://issuer.example", Groups: []string{"approvers"}},
		Resources:    []string{"demo-api"}}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	h := s.Handler()
	verifyIdentity = func(*identity.Verifier, context.Context, string) (identity.Identity, error) {
		return identity.Identity{Subject: "alice"}, nil
	}
	if code, _ := doReq(t, h, "GET", "/_curlix/grants", "jwt-token", ""); code != 200 {
		t.Fatalf("oidc approver %d", code)
	}
	verifyIdentity = func(*identity.Verifier, context.Context, string) (identity.Identity, error) {
		return identity.Identity{}, errors.New("bad jwt")
	}
	if code, _ := doReq(t, h, "GET", "/_curlix/grants", "jwt-token", ""); code != http.StatusUnauthorized {
		t.Fatalf("bad jwt %d", code)
	}
	// Get on corrupt store.
	if err := os.WriteFile(filepath.Join(s.Dir(), storeFile), []byte("{bad"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get("grant_x"); err == nil {
		t.Fatal("get corrupt")
	}
}

func TestSaveSortTieBreak(t *testing.T) {
	s, now, _ := testService(t)
	raw := `[{"id":"grant_z","actor":"a","resource":"demo-api","reason":"r","status":"rejected","ttlSeconds":60,"requestedAt":"2026-12-27T12:00:00Z"},` +
		`{"id":"grant_a","actor":"b","resource":"demo-api","reason":"r","status":"rejected","ttlSeconds":60,"requestedAt":"2026-12-27T12:00:00Z"}]`
	if err := os.WriteFile(filepath.Join(s.Dir(), storeFile), []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Request("c", "demo-api", "r", time.Hour); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(time.Hour)
	if _, err := s.Request("d", "main-db", "r", time.Hour); err != nil {
		t.Fatal(err)
	}
	list, err := s.List("")
	if err != nil || len(list) != 4 || list[3].Actor != "d" {
		t.Fatalf("sorted %v %v", list, err)
	}
	ids := []string{list[0].ID, list[1].ID, list[2].ID}
	if !(ids[0] < ids[1] && ids[1] < ids[2]) {
		t.Fatalf("tie-break order %v", ids)
	}
}

func TestSeamDefaults(t *testing.T) {
	if _, err := verifyIdentity(&identity.Verifier{}, context.Background(), "bad"); err == nil {
		t.Fatal("verify default")
	}
	if err := listenAndServe(&http.Server{Addr: "256.256.256.256:99999"}); err == nil {
		t.Fatal("listen default")
	}
	if err := shutdownServer(&http.Server{}, context.Background()); err != nil {
		t.Fatal(err)
	}
}
