package statementgate

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/curlix-io/curlix/internal/approver"
)

func TestApprovalsSurviveRestart(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC()
	clock := func() time.Time { return now }
	cfg := Config{HoldAt: 50, ApproverToken: "approver-token-123456",
		ApproverListen: "127.0.0.1:0", ApprovalTTL: "15m", StoreDir: dir}
	g, err := New(cfg, nil, clock)
	if err != nil {
		t.Fatal(err)
	}
	// Hold a statement in a goroutine; it stays pending.
	done := make(chan error, 1)
	go func() { done <- g.Check(context.Background(), "postgres", "DELETE FROM users") }()
	deadline := time.Now().Add(2 * time.Second)
	for g.PendingCount() != 1 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if g.PendingCount() != 1 {
		t.Fatal("statement not held")
	}
	// The persisted record must not contain the statement text.
	raw, err := os.ReadFile(filepath.Join(dir, "approvals.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "DELETE FROM") {
		t.Fatalf("statement text persisted: %s", raw)
	}
	// Simulated restart: new gate, same store dir.
	g2, err := New(cfg, nil, clock)
	if err != nil {
		t.Fatal(err)
	}
	if g2.PendingCount() != 1 {
		t.Fatalf("recovered pending = %d", g2.PendingCount())
	}
	// Recovered approval is listed (summary unavailable) and decidable.
	req := httptest.NewRequest("GET", "/_curlix/statements", nil)
	req.Header.Set("Authorization", "Bearer approver-token-123456")
	rec := httptest.NewRecorder()
	g2.Handler().ServeHTTP(rec, req)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"summary_available":false`) {
		t.Fatalf("list recovered: %d %s", rec.Code, rec.Body)
	}
	var id string
	for pid := range g2.pending {
		id = pid
	}
	if !g2.decide(id, "rejected") {
		t.Fatal("decide recovered")
	}
	// Decision survives another restart; expiry still applies.
	g3, err := New(cfg, nil, clock)
	if err != nil {
		t.Fatal(err)
	}
	if g3.PendingCount() != 0 || g3.pending[id].status != "rejected" {
		t.Fatalf("decision not recovered: %+v", g3.pending[id])
	}
	// Release the original waiter.
	if !g.decide(id, "approved") {
		t.Fatal("decide original")
	}
	if err := <-done; err != nil {
		t.Fatalf("approved statement: %v", err)
	}
	// A pending approval that expires while down recovers as expired.
	g4, _ := New(cfg, nil, clock)
	p, err := g4.hold("postgres", "UPDATE t SET x = 1", "hash", g4.pending[id].risk, approver.Decision{})
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Hour)
	g5, err := New(cfg, nil, clock)
	if err != nil {
		t.Fatal(err)
	}
	if g5.pending[p.id].status != "expired" || g5.PendingCount() != 0 {
		t.Fatalf("expiry on recovery: %+v", g5.pending[p.id])
	}
}

func TestApprovalStoreFailuresFailClosed(t *testing.T) {
	now := func() time.Time { return time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC) }
	base := Config{HoldAt: 50, ApproverToken: "approver-token-123456",
		ApproverListen: "127.0.0.1:0", StoreDir: t.TempDir()}
	boom := errors.New("boom")
	oldOpen := openStore
	openStore = func(string) (approvalStore, error) { return nil, boom }
	if _, err := New(base, nil, now); err == nil {
		t.Fatal("open failure must fail startup")
	}
	openStore = func(string) (approvalStore, error) { return failStore{loadErr: boom}, nil }
	if _, err := New(base, nil, now); err == nil {
		t.Fatal("load failure must fail startup")
	}
	openStore = func(string) (approvalStore, error) { return failStore{saveErr: boom}, nil }
	g, err := New(base, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	openStore = oldOpen
	// Hold fails closed when the approval cannot persist.
	if err := g.Check(context.Background(), "postgres", "DELETE FROM users"); !errors.Is(err, ErrBlocked) {
		t.Fatalf("hold persist failure: %v", err)
	}
	if g.PendingCount() != 0 {
		t.Fatal("unpersisted approval must not stay pending")
	}
	// Decide/expire persist failures are audited, decision stands.
	g.pending["stmt_x"] = &pending{id: "stmt_x", status: "pending",
		expiresAt: now().Add(time.Hour), done: make(chan struct{})}
	if !g.decide("stmt_x", "approved") {
		t.Fatal("decide with save failure")
	}
	g.pending["stmt_y"] = &pending{id: "stmt_y", status: "pending",
		expiresAt: now().Add(-time.Hour), done: make(chan struct{})}
	g.expireLocked()
	if g.pending["stmt_y"].status != "expired" {
		t.Fatal("expire with save failure")
	}
	// No store dir: in-memory only, still works.
	g2, err := New(Config{HoldAt: 50, ApproverToken: "approver-token-123456",
		ApproverListen: "127.0.0.1:0"}, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := g2.persistLocked(); err != nil {
		t.Fatal(err)
	}
	_ = http.StatusOK
}

type failStore struct{ loadErr, saveErr error }

func (f failStore) Load(string, any) (bool, error) { return false, f.loadErr }
func (f failStore) Save(string, any) error         { return f.saveErr }

func TestPersistCapsRecords(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC()
	g, err := New(Config{HoldAt: 50, ApproverToken: "approver-token-123456",
		ApproverListen: "127.0.0.1:0", StoreDir: dir}, nil, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 1005; i++ {
		id := "stmt_" + string(rune('a'+i%26)) + time.Duration(i).String()
		g.pending[id] = &pending{id: id, status: "approved", createdAt: now.Add(time.Duration(i) * time.Second),
			expiresAt: now, done: make(chan struct{})}
	}
	g.mu.Lock()
	err = g.persistLocked()
	g.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	g2, err := New(Config{HoldAt: 50, ApproverToken: "approver-token-123456",
		ApproverListen: "127.0.0.1:0", StoreDir: dir}, nil, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	if len(g2.pending) != 1000 {
		t.Fatalf("capped records = %d", len(g2.pending))
	}
}
