package statementgate

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/curlix-io/curlix/internal/recording"
)

func TestRecorderCapturesDecisions(t *testing.T) {
	store, err := recording.NewStore(recording.Config{Dir: t.TempDir()}, nil)
	if err != nil {
		t.Fatal(err)
	}
	g, err := New(Config{HoldAt: 25, BlockAt: 90, ApproverToken: "approver-token-0123456789abcd",
		ApproverListen: "127.0.0.1:0", ApprovalTTL: "5s"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	g.SetRecorder(store)
	if err := g.Check(context.Background(), "postgres", "SELECT id FROM t WHERE id = 1 LIMIT 1"); err != nil {
		t.Fatal(err)
	}
	if err := g.Check(context.Background(), "postgres", "DROP TABLE users; GRANT ALL ON users TO x"); !errors.Is(err, ErrBlocked) {
		t.Fatalf("block %v", err)
	}
	done := make(chan error, 1)
	go func() {
		done <- g.Check(context.Background(), "postgres", "DELETE FROM orders")
	}()
	deadline := time.Now().Add(2 * time.Second)
	for g.PendingCount() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	g.mu.Lock()
	var id string
	for k := range g.pending {
		id = k
	}
	g.mu.Unlock()
	if id == "" {
		t.Fatal("no pending statement")
	}
	g.decide(id, "approved")
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	events, err := store.Replay("statement-gate-postgres")
	if err != nil {
		t.Fatal(err)
	}
	decisions := []string{}
	for _, e := range events {
		decisions = append(decisions, e.Decision)
	}
	if strings.Join(decisions, ",") != "allow,block,hold,approved" {
		t.Fatalf("decisions %v", decisions)
	}
	raw, _ := os.ReadFile(filepath.Join(store.Dir(), "statement-gate-postgres.jsonl"))
	if strings.Contains(string(raw), "ada@example.com") || strings.Contains(string(raw), "DELETE FROM") {
		t.Fatalf("recording leaked statement text/PII: %s", raw)
	}
}

func TestRecorderFailureFailsClosedOnAllow(t *testing.T) {
	store, err := recording.NewStore(recording.Config{Dir: t.TempDir()}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(store.Dir(), "statement-gate-postgres.jsonl"), []byte("{bad}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	g, err := New(Config{BlockAt: 90}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	g.SetRecorder(store)
	if err := g.Check(context.Background(), "postgres", "SELECT id FROM t WHERE id = 1 LIMIT 1"); !errors.Is(err, ErrBlocked) {
		t.Fatalf("allow with broken recording must block: %v", err)
	}
	// Block path still blocks (recording error does not unblock).
	if err := g.Check(context.Background(), "postgres", "DROP TABLE users; GRANT ALL ON users TO x"); !errors.Is(err, ErrBlocked) {
		t.Fatalf("block %v", err)
	}
	// Approved held statement blocks when recording breaks mid-hold.
	store2, err := recording.NewStore(recording.Config{Dir: t.TempDir()}, nil)
	if err != nil {
		t.Fatal(err)
	}
	g2, err := New(Config{HoldAt: 25, ApproverToken: "approver-token-0123456789abcd",
		ApproverListen: "127.0.0.1:0", ApprovalTTL: "5s"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	g2.SetRecorder(store2)
	done := make(chan error, 1)
	go func() { done <- g2.Check(context.Background(), "mysql", "DELETE FROM orders") }()
	deadline := time.Now().Add(2 * time.Second)
	for g2.PendingCount() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if err := os.WriteFile(filepath.Join(store2.Dir(), "statement-gate-mysql.jsonl"), []byte("{bad}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	g2.mu.Lock()
	var id string
	for k := range g2.pending {
		id = k
	}
	g2.mu.Unlock()
	g2.decide(id, "approved")
	if err := <-done; !errors.Is(err, ErrBlocked) {
		t.Fatalf("approved with broken recording must block: %v", err)
	}
}
