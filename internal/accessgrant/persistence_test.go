package accessgrant

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/curlix-io/curlix/internal/recording"
)

func TestGrantsSurviveRestartAndBareArrayMigration(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	cfg := Config{Listen: "127.0.0.1:0", Dir: dir,
		ApproverToken: approverToken, Resources: []string{"demo-api"}}
	s, err := New(cfg, Options{Now: clock})
	if err != nil {
		t.Fatal(err)
	}
	g, err := s.Request("alice", "demo-api", "debug session", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Approve(g.ID, "approver"); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, storeFile))
	if !strings.Contains(string(raw), `"version":1`) {
		t.Fatalf("envelope not written: %s", raw)
	}
	// Restart: approved grant still checks, then revoke persists.
	s2, err := New(cfg, Options{Now: clock})
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := s2.Check("alice", "demo-api"); err != nil || !ok {
		t.Fatalf("check after restart: %v %v", ok, err)
	}
	if _, err := s2.Revoke(g.ID, "approver"); err != nil {
		t.Fatal(err)
	}
	s3, _ := New(cfg, Options{Now: clock})
	if ok, _ := s3.Check("alice", "demo-api"); ok {
		t.Fatal("revoke must survive restart")
	}
	// Expiry survives restart too.
	g2, err := s3.Request("bob", "demo-api", "debug", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s3.Approve(g2.ID, "approver"); err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Hour)
	s4, _ := New(cfg, Options{Now: clock})
	if ok, _ := s4.Check("bob", "demo-api"); ok {
		t.Fatal("expired grant must not check after restart")
	}
	// Bare-array file loads and migrates on next write.
	bare := `[{"id":"grant_old","actor":"carol","resource":"demo-api","reason":"r",` +
		`"status":"approved","ttlSeconds":3600,"requestedAt":"2026-12-27T12:00:00Z",` +
		`"expiresAt":"2027-12-27T12:00:00Z"}]`
	if err := os.WriteFile(filepath.Join(dir, storeFile), []byte(bare), 0o600); err != nil {
		t.Fatal(err)
	}
	now = time.Date(2026, 12, 27, 13, 0, 0, 0, time.UTC)
	s5, _ := New(cfg, Options{Now: clock})
	if ok, err := s5.Check("carol", "demo-api"); err != nil || !ok {
		t.Fatalf("bare-array check: %v %v", ok, err)
	}
	if _, err := s5.Revoke("grant_old", "approver"); err != nil {
		t.Fatal(err)
	}
	raw, _ = os.ReadFile(filepath.Join(dir, storeFile))
	if !strings.Contains(string(raw), `"version":1`) {
		t.Fatalf("bare array not migrated: %s", raw)
	}
	// Future-version store fails closed.
	if err := os.WriteFile(filepath.Join(dir, storeFile),
		[]byte(`{"version":99,"savedAt":"x","grants":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s5.List(""); err == nil {
		t.Fatal("future version must fail closed")
	}
}

func TestRecordingUIMountedOnApproverListener(t *testing.T) {
	recorder, err := recording.NewStore(recording.Config{Dir: t.TempDir()}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := recorder.Record(recording.Input{
		SessionID: "s1", Actor: "alice", Resource: "demo-api",
		Protocol: "http", Action: "GET /orders", Decision: "allow",
		Summary: "contact alice@example.com",
	}); err != nil {
		t.Fatal(err)
	}
	s, err := New(Config{Listen: "127.0.0.1:0", Dir: t.TempDir(),
		ApproverToken: approverToken, Resources: []string{"demo-api"}},
		Options{Recorder: recorder})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("GET", "/_curlix/recordings/ui", nil)
	req.Header.Set("Authorization", "Bearer "+approverToken)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Recorded sessions") {
		t.Fatalf("ui list: %d %s", rec.Code, rec.Body)
	}
	req = httptest.NewRequest("GET", "/_curlix/recordings/ui", nil)
	rec = httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("ui unauth: %d", rec.Code)
	}
}
