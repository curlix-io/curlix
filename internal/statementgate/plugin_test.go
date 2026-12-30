package statementgate

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/curlix-io/curlix/internal/analyzer"
	"github.com/curlix-io/curlix/internal/wasmplugin"
)

// pluginSet compiles the shared keyword fixture (BLOCKME / HOLDME /
// EXIT3 / allow) into a loaded set.
func pluginSet(t *testing.T, enforced bool) *wasmplugin.Set {
	t.Helper()
	out := filepath.Join(t.TempDir(), "fixture.wasm")
	cmd := exec.Command("go", "build", "-o", out, "../wasmplugin/testdata/fixture.go")
	cmd.Env = append(os.Environ(), "GOOS=wasip1", "GOARCH=wasm", "CGO_ENABLED=0")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build fixture: %v\n%s", err, b)
	}
	sum, err := wasmplugin.ModuleFileDigest(out)
	if err != nil {
		t.Fatal(err)
	}
	set, err := wasmplugin.LoadSet(context.Background(), []wasmplugin.Config{{
		Name: "fixture", Path: out, SHA256: sum, Enforced: &enforced, Timeout: "5s",
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { set.Close(context.Background()) })
	return set
}

func TestPluginSafetyRuleTightensOnly(t *testing.T) {
	ctx := context.Background()
	g := testGate(t)
	g.SetPlugins(pluginSet(t, true))

	// Plugin allow: low-risk statement passes.
	if err := g.Check(ctx, "postgres", "SELECT id FROM t WHERE id = 1 LIMIT 1"); err != nil {
		t.Fatalf("plugin allow: %v", err)
	}
	// Plugin block tightens an otherwise-allowed statement.
	err := g.Check(ctx, "postgres", "SELECT 'BLOCKME'")
	if !errors.Is(err, ErrBlocked) || !strings.Contains(err.Error(), "safety rule plugin") {
		t.Fatalf("plugin block = %v", err)
	}
	// Plugin allow never loosens a score block.
	if err := g.Check(ctx, "postgres", "DROP TABLE users; GRANT ALL ON users TO x"); !errors.Is(err, ErrBlocked) {
		t.Fatalf("score block must stand, got %v", err)
	}
	// Plugin hold: held for the approver, then approved executes.
	done := make(chan error, 1)
	go func() { done <- g.Check(ctx, "mysql", "SELECT 'HOLDME'") }()
	deadline := time.Now().Add(2 * time.Second)
	for g.PendingCount() != 1 {
		if time.Now().After(deadline) {
			t.Fatal("plugin hold was not held")
		}
		time.Sleep(5 * time.Millisecond)
	}
	g.mu.Lock()
	var id string
	for pid := range g.pending {
		id = pid
	}
	g.mu.Unlock()
	if !g.decide(id, "approved") {
		t.Fatal("decide approved")
	}
	if err := <-done; err != nil {
		t.Fatalf("approved plugin hold: %v", err)
	}
}

func TestPluginSafetyRuleFailureModes(t *testing.T) {
	ctx := context.Background()
	// Enforced failure blocks (fail closed), and the audit log
	// carries the decision, never the statement or plugin stderr.
	buf := &bytes.Buffer{}
	g, err := New(Config{BlockAt: 90}, slog.New(slog.NewJSONHandler(buf, nil)), nil)
	if err != nil {
		t.Fatal(err)
	}
	g.SetPlugins(pluginSet(t, true))
	if err := g.Check(ctx, "postgres", "SELECT 'EXIT3-secret-value'"); !errors.Is(err, ErrBlocked) {
		t.Fatalf("enforced plugin failure must block, got %v", err)
	}
	if strings.Contains(buf.String(), "EXIT3-secret-value") || strings.Contains(buf.String(), "fixture failure") {
		t.Fatalf("audit leaked payload/plugin output: %s", buf.String())
	}
	if !strings.Contains(buf.String(), `"plugin_decision":"block"`) {
		t.Fatalf("audit missing plugin decision: %s", buf.String())
	}

	// Advisory failure: threshold decision stands.
	g2, err := New(Config{BlockAt: 90}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	g2.SetPlugins(pluginSet(t, false))
	if err := g2.Check(ctx, "postgres", "SELECT 'EXIT3'"); err != nil {
		t.Fatalf("advisory plugin failure must not block: %v", err)
	}
	// Advisory block still tightens.
	if err := g2.Check(ctx, "postgres", "SELECT 'BLOCKME'"); !errors.Is(err, ErrBlocked) {
		t.Fatalf("advisory plugin block must block, got %v", err)
	}
}

func TestPluginOnlyGateNoApprover(t *testing.T) {
	ctx := context.Background()
	// ForceOnlyNoApprover permits construction without an approver;
	// a plugin hold then fails closed immediately, block works,
	// allow works.
	g, err := New(Config{AllowForceOnly: true, ForceOnlyNoApprover: true}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if g.HasApprover() {
		t.Fatal("plugin-only gate must not claim an approver")
	}
	g.SetPlugins(pluginSet(t, true))
	if err := g.Check(ctx, "mongodb", "find users"); err != nil {
		t.Fatalf("plugin allow: %v", err)
	}
	if err := g.Check(ctx, "mongodb", "HOLDME"); !errors.Is(err, ErrBlocked) {
		t.Fatalf("plugin hold without approver must fail closed, got %v", err)
	}
	if err := g.Check(ctx, "mongodb", "BLOCKME"); !errors.Is(err, ErrBlocked) {
		t.Fatalf("plugin block: %v", err)
	}
	// ForceOnlyNoApprover never permits HoldAt without an approver,
	// and plain AllowForceOnly still requires one.
	if _, err := New(Config{HoldAt: 25, AllowForceOnly: true, ForceOnlyNoApprover: true}, nil, nil); err == nil {
		t.Fatal("HoldAt without approver must be a startup error")
	}
	if _, err := New(Config{AllowForceOnly: true}, nil, nil); err == nil {
		t.Fatal("AllowForceOnly without approver must be a startup error")
	}
	// HasApprover: nil gate and configured approver.
	var nilGate *Gate
	if nilGate.HasApprover() {
		t.Fatal("nil gate approver")
	}
	if !testGate(t).HasApprover() {
		t.Fatal("configured approver not reported")
	}
}

func TestPluginSeesSummaryNotPayload(t *testing.T) {
	// MongoDB-shaped request: PluginText empty, so the plugin
	// judges the value-free summary. A BLOCKME marker in the
	// summary blocks; the hash-bound payload is never sent.
	g, err := New(Config{AllowForceOnly: true, ForceOnlyNoApprover: true}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	g.SetPlugins(pluginSet(t, true))
	req := Request{
		Protocol: "mongodb", Summary: "mongodb delete app.users documents=1",
		Hash: HashBytes([]byte("raw-message")), Risk: analyzer.Result{Score: 10},
	}
	if err := g.CheckRequest(context.Background(), req); err != nil {
		t.Fatalf("summary allow: %v", err)
	}
	req.Summary = "mongodb delete app.BLOCKME documents=1"
	if err := g.CheckRequest(context.Background(), req); !errors.Is(err, ErrBlocked) {
		t.Fatalf("summary block: %v", err)
	}
	// Explicit PluginText wins over Summary.
	req.Summary = "mongodb find app.users"
	req.PluginText = "BLOCKME"
	if err := g.CheckRequest(context.Background(), req); !errors.Is(err, ErrBlocked) {
		t.Fatalf("plugin text block: %v", err)
	}
}
