package statementgate

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/curlix-io/curlix/internal/analyzer"
	"github.com/curlix-io/curlix/internal/recording"
	"github.com/curlix-io/curlix/internal/safetyrules"
)

func rulesGate(t *testing.T, cfg Config, audit *bytes.Buffer) *Gate {
	t.Helper()
	if audit == nil {
		audit = &bytes.Buffer{}
	}
	g, err := New(cfg, slog.New(slog.NewJSONHandler(audit, nil)), nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return g
}

func TestTableRuleDenyAndAllow(t *testing.T) {
	var audit bytes.Buffer
	g := rulesGate(t, Config{Rules: []safetyrules.Rule{
		{Name: "no-pay-write", Type: safetyrules.TypeTable, Table: "payments*", Access: safetyrules.AccessWrite, Message: "payments are read-only"},
	}}, &audit)
	if err := g.Check(context.Background(), "postgres", "SELECT id FROM payments WHERE id = 1"); err != nil {
		t.Fatalf("read must allow: %v", err)
	}
	err := g.Check(context.Background(), "postgres", "INSERT INTO payments (id) VALUES (1)")
	if !errors.Is(err, ErrBlocked) || !strings.Contains(err.Error(), "payments are read-only") {
		t.Fatalf("write must deny with operator message, got %v", err)
	}
	if !strings.Contains(audit.String(), `"safety_rule":"no-pay-write"`) ||
		!strings.Contains(audit.String(), `"decision":"block"`) {
		t.Errorf("audit missing rule block: %s", audit.String())
	}
	if strings.Contains(audit.String(), "INSERT INTO") {
		t.Errorf("audit leaks statement: %s", audit.String())
	}
}

func TestPIIAndMetadataRuleDeny(t *testing.T) {
	g := rulesGate(t, Config{Rules: []safetyrules.Rule{
		{Name: "no-ssn", Type: safetyrules.TypePII, Entities: []string{"US_SSN"}},
		{Name: "no-mysql", Type: safetyrules.TypeMetadata, Key: "protocol", Value: "mysql"},
	}}, nil)
	if err := g.Check(context.Background(), "postgres", "SELECT id FROM t WHERE id = 1"); err != nil {
		t.Fatalf("clean statement: %v", err)
	}
	if err := g.Check(context.Background(), "postgres", "SELECT * FROM t WHERE ssn = '123-45-6789'"); !errors.Is(err, ErrBlocked) {
		t.Fatalf("ssn in statement must deny, got %v", err)
	}
	if err := g.Check(context.Background(), "mysql", "SELECT id FROM t WHERE id = 1"); !errors.Is(err, ErrBlocked) {
		t.Fatalf("metadata protocol rule must deny, got %v", err)
	}
}

func TestObserveModeForwardsWithWouldDeny(t *testing.T) {
	var audit bytes.Buffer
	g := rulesGate(t, Config{
		Mode: safetyrules.ModeObserve,
		Rules: []safetyrules.Rule{
			{Name: "no-pay-write", Type: safetyrules.TypeTable, Table: "payments", Access: safetyrules.AccessWrite},
			{Name: "hold-ledger", Type: safetyrules.TypeTable, Table: "ledger", Action: safetyrules.ActionHold},
		},
	}, &audit)
	if err := g.Check(context.Background(), "postgres", "INSERT INTO payments (id) VALUES (1)"); err != nil {
		t.Fatalf("observe must forward would-deny: %v", err)
	}
	if err := g.Check(context.Background(), "postgres", "SELECT id FROM ledger WHERE id = 1"); err != nil {
		t.Fatalf("observe must forward would-hold without approver: %v", err)
	}
	for _, want := range []string{`"decision":"would_deny"`, `"decision":"would_hold"`, `"policy_mode":"observe"`} {
		if !strings.Contains(audit.String(), want) {
			t.Errorf("audit missing %s: %s", want, audit.String())
		}
	}
}

func TestObserveThresholdsStillEnforce(t *testing.T) {
	g := rulesGate(t, Config{
		Mode: safetyrules.ModeObserve, BlockAt: 90,
		Rules: []safetyrules.Rule{
			{Name: "no-pay-write", Type: safetyrules.TypeTable, Table: "payments", Access: safetyrules.AccessWrite},
		},
	}, nil)
	// Rule match is observed, but the score threshold still blocks.
	err := g.Check(context.Background(), "postgres", "DROP TABLE payments; GRANT ALL ON payments TO x")
	if !errors.Is(err, ErrBlocked) {
		t.Fatalf("threshold must still block in observe mode, got %v", err)
	}
}

func TestHoldRuleApprove(t *testing.T) {
	g := rulesGate(t, Config{
		ApproverToken: "approver-token-123456", ApproverListen: "127.0.0.1:0", ApprovalTTL: "5s",
		Rules: []safetyrules.Rule{
			{Name: "hold-ledger-read", Type: safetyrules.TypeTable, Table: "ledger", Access: safetyrules.AccessRead, Action: safetyrules.ActionHold},
		},
	}, nil)
	done := make(chan error, 1)
	go func() { done <- g.Check(context.Background(), "postgres", "SELECT id FROM ledger WHERE id = 1") }()
	deadline := time.Now().Add(2 * time.Second)
	for g.PendingCount() != 1 {
		if time.Now().After(deadline) {
			t.Fatal("statement was not held by rule")
		}
		time.Sleep(5 * time.Millisecond)
	}
	g.mu.Lock()
	var id string
	for k := range g.pending {
		id = k
	}
	g.mu.Unlock()
	if !g.decide(id, "approved") {
		t.Fatal("decide")
	}
	if err := <-done; err != nil {
		t.Fatalf("approved hold must allow: %v", err)
	}
}

func TestMongoCollectionTableRule(t *testing.T) {
	g := rulesGate(t, Config{Rules: []safetyrules.Rule{
		{Name: "no-pay-write", Type: safetyrules.TypeTable, Table: "payments", Access: safetyrules.AccessWrite},
	}}, nil)
	req := Request{
		Protocol: "mongodb", Summary: "mongodb delete app.payments documents=1",
		Hash: HashBytes([]byte("x")), Risk: analyzer.Result{},
		Tables:   []safetyrules.TableRef{{Name: "app.payments", Access: safetyrules.AccessWrite}},
		Metadata: map[string]string{"command": "delete", "collection": "payments"},
	}
	if err := g.CheckRequest(context.Background(), req); !errors.Is(err, ErrBlocked) {
		t.Fatalf("mongo collection write must deny, got %v", err)
	}
	req.Tables[0].Access = safetyrules.AccessRead
	if err := g.CheckRequest(context.Background(), req); err != nil {
		t.Fatalf("mongo collection read must allow: %v", err)
	}
}

func TestRulesConfigValidation(t *testing.T) {
	for name, raw := range map[string]string{
		"bad mode":         `{"mode":"audit","blockAt":90}`,
		"bad rule type":    `{"rules":[{"name":"a","type":"query"}]}`,
		"foreign field":    `{"rules":[{"name":"a","type":"table","table":"t","resource":"/x"}]}`,
		"hold no approver": `{"rules":[{"name":"a","type":"table","table":"t","action":"hold"}]}`,
		"unknown field":    `{"rules":[{"name":"a","type":"table","table":"t","bogus":1}]}`,
	} {
		if _, err := ParseConfig(raw); err == nil {
			t.Errorf("%s: want startup error", name)
		}
	}
	// Rules alone (no thresholds) and observe hold without an
	// approver are valid.
	for _, raw := range []string{
		`{"rules":[{"name":"a","type":"table","table":"t"}]}`,
		`{"mode":"observe","rules":[{"name":"a","type":"table","table":"t","action":"hold"}]}`,
		`{"mode":"observe","blockAt":90,"rules":[{"name":"a","type":"pii","entities":["US_SSN"]}]}`,
	} {
		if _, err := ParseConfig(raw); err != nil {
			t.Errorf("config %s must parse: %v", raw, err)
		}
	}
}

func TestRuleValidationRecordOnlyAndApprover(t *testing.T) {
	rule := []safetyrules.Rule{{Name: "a", Type: safetyrules.TypeTable, Table: "t"}}
	// Rules are an enforcing gate; record-only must reject them.
	if err := (Config{RecordOnly: true, AllowForceOnly: true, Rules: rule}).Validate(); err == nil {
		t.Error("recordOnly with rules must fail validation")
	}
	// No thresholds and no rules is still not a gate.
	if err := (Config{}).Validate(); err == nil {
		t.Error("empty gate config must fail validation")
	}
	// A hold rule with a token but no approver listen address has
	// nobody who can decide it.
	hold := []safetyrules.Rule{{Name: "a", Type: safetyrules.TypeTable, Table: "t", Action: safetyrules.ActionHold}}
	if err := (Config{Rules: hold, ApproverToken: "approver-token-123456"}).Validate(); err == nil ||
		!strings.Contains(err.Error(), "approverListen") {
		t.Errorf("hold rule without approverListen: %v", err)
	}
}

// A pii rule that cannot be evaluated blocks the statement instead
// of forwarding it unscanned; a SQL CheckRequest with no explicit
// PIIText scans the statement text itself.
func TestRuleScanUnavailableAndPIITextFallback(t *testing.T) {
	g := rulesGate(t, Config{Rules: []safetyrules.Rule{
		{Name: "no-ssn", Type: safetyrules.TypePII, Entities: []string{"US_SSN"}},
	}}, nil)
	req := Request{
		Protocol: "postgres", Summary: "SELECT * FROM t WHERE ssn = '123-45-6789'",
		Hash: HashBytes([]byte("x")), Risk: analyzer.Result{},
	}
	if err := g.CheckRequest(context.Background(), req); !errors.Is(err, ErrBlocked) {
		t.Fatalf("pii text fallback must deny, got %v", err)
	}
	// Inject an entity that startup validation would have rejected.
	g.cfg.Rules[0].Entities = []string{"DNA"}
	err := g.Check(context.Background(), "postgres", "SELECT id FROM t WHERE id = 1")
	if !errors.Is(err, ErrBlocked) || !strings.Contains(err.Error(), "pii scan unavailable") {
		t.Fatalf("scan unavailable must fail closed, got %v", err)
	}
}

// Observe mode forwards the statement, but if the would-deny audit
// record cannot be written the call does not execute unrecorded.
func TestObserveRuleRecordingFailureFailsClosed(t *testing.T) {
	store, err := recording.NewStore(recording.Config{Dir: t.TempDir()}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(store.Dir(), "statement-gate-postgres.jsonl"), []byte("{bad}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	g := rulesGate(t, Config{
		Mode: safetyrules.ModeObserve,
		Rules: []safetyrules.Rule{
			{Name: "no-pay-write", Type: safetyrules.TypeTable, Table: "payments", Access: safetyrules.AccessWrite},
		},
	}, nil)
	g.SetRecorder(store)
	err = g.Check(context.Background(), "postgres", "INSERT INTO payments (id) VALUES (1)")
	if !errors.Is(err, ErrBlocked) || !strings.Contains(err.Error(), "recording unavailable") {
		t.Fatalf("observe with broken recording must block, got %v", err)
	}
}
