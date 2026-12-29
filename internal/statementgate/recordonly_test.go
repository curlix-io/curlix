package statementgate

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/curlix-io/curlix/internal/analyzer"
	"github.com/curlix-io/curlix/internal/recording"
)

func recordOnlyGate(t *testing.T) (*Gate, *recording.Store) {
	t.Helper()
	store, err := recording.NewStore(recording.Config{Dir: t.TempDir()}, nil)
	if err != nil {
		t.Fatal(err)
	}
	g, err := New(Config{AllowForceOnly: true, ForceOnlyNoApprover: true, RecordOnly: true}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	g.SetRecorder(store)
	return g, store
}

// A record-only gate records and forwards even a statement a
// governing gate would block, and a caller-forced block: enabling
// recording alone must not turn on governing.
func TestRecordOnlyAllowsAndRecords(t *testing.T) {
	g, store := recordOnlyGate(t)
	if !g.RecordOnly() {
		t.Fatal("RecordOnly must report true")
	}
	var nilGate *Gate
	if nilGate.RecordOnly() {
		t.Fatal("nil gate is not record-only")
	}
	if err := g.Check(context.Background(), "postgres", "DROP TABLE users; GRANT ALL ON users TO x"); err != nil {
		t.Fatalf("record-only must forward: %v", err)
	}
	if err := g.CheckRequest(context.Background(), Request{
		Protocol: "mongodb", Summary: "mongodb delete app.users",
		Hash: HashBytes([]byte("x")), Risk: analyzer.Result{Score: 100},
		Force: analyzer.ActionBlock,
	}); err != nil {
		t.Fatalf("record-only must ignore force: %v", err)
	}
	if err := g.RecordUnscorable("mysql", []byte{0x03, 0x01, 0x02}); err != nil {
		t.Fatalf("record unscorable: %v", err)
	}
	for session, want := range map[string]string{
		"statement-gate-postgres": "allow",
		"statement-gate-mongodb":  "allow",
		"statement-gate-mysql":    "allow_unscorable",
	} {
		events, err := store.Replay(session)
		if err != nil || len(events) != 1 || events[0].Decision != want {
			t.Fatalf("%s events %+v %v", session, events, err)
		}
		if strings.Contains(events[0].Summary, "DROP TABLE") {
			t.Fatalf("recording leaked statement text: %s", events[0].Summary)
		}
	}
}

// The one failure that still blocks a record-only gate is the
// recording write itself.
func TestRecordOnlyRecordingFailureFailsClosed(t *testing.T) {
	g, store := recordOnlyGate(t)
	if err := os.WriteFile(filepath.Join(store.Dir(), "statement-gate-postgres.jsonl"), []byte("{bad}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := g.Check(context.Background(), "postgres", "SELECT 1"); !errors.Is(err, ErrBlocked) {
		t.Fatalf("unrecordable statement must block: %v", err)
	}
	if err := os.WriteFile(filepath.Join(store.Dir(), "statement-gate-mysql.jsonl"), []byte("{bad}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := g.RecordUnscorable("mysql", []byte{1}); !errors.Is(err, ErrBlocked) {
		t.Fatalf("unrecordable unscorable message must block: %v", err)
	}
}

// A governing gate still refuses unscorable messages, and record-only
// config cannot be combined with thresholds or without force-only.
func TestRecordOnlyValidationAndGoverningRefusal(t *testing.T) {
	governing, err := New(Config{BlockAt: 90}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if governing.RecordOnly() {
		t.Fatal("governing gate is not record-only")
	}
	if err := governing.RecordUnscorable("mongodb", []byte{1}); !errors.Is(err, ErrBlocked) {
		t.Fatalf("governing gate must refuse unscorable: %v", err)
	}
	for _, cfg := range []Config{
		{RecordOnly: true},
		{RecordOnly: true, AllowForceOnly: true, BlockAt: 90},
		{RecordOnly: true, AllowForceOnly: true, HoldAt: 25,
			ApproverToken: "approver-token-0123456789abcd", ApproverListen: "127.0.0.1:0"},
	} {
		if _, err := New(cfg, nil, nil); err == nil {
			t.Fatalf("record-only config %+v must be rejected", cfg)
		}
	}
}
