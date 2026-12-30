package nativeproxy

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/curlix-io/curlix/internal/config"
	"github.com/curlix-io/curlix/internal/mask"
	"github.com/curlix-io/curlix/internal/wasmplugin"
)

// maskPluginSet compiles the shared keyword fixture (mask hook
// uppercases; EXIT3 fails) into a loaded set.
func maskPluginSet(t *testing.T, enforced bool, hooks []string) *wasmplugin.Set {
	t.Helper()
	out := filepath.Join(t.TempDir(), "fixture.wasm")
	cmd := exec.Command("go", "build", "-o", out, "../../wasmplugin/testdata/fixture.go")
	cmd.Env = append(os.Environ(), "GOOS=wasip1", "GOARCH=wasm", "CGO_ENABLED=0")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build fixture: %v\n%s", err, b)
	}
	sum, err := wasmplugin.ModuleFileDigest(out)
	if err != nil {
		t.Fatal(err)
	}
	set, err := wasmplugin.LoadSet(context.Background(), []wasmplugin.Config{{
		Name: "fixture", Path: out, SHA256: sum, Hooks: hooks, Enforced: &enforced, Timeout: "5s",
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { set.Close(context.Background()) })
	return set
}

func TestPluginMaskerEligibilityAndFailure(t *testing.T) {
	ctx := context.Background()
	cols := []mask.Column{
		{Name: "note", Text: true, FreeText: true},
		{Name: "amount", Text: true, FreeText: false, TypeKind: mask.TypeKindNumeric},
		{Name: "blob", Text: false, FreeText: true},
		{Name: "empty", Text: true, FreeText: true},
		{Name: "nul", Text: true, FreeText: true},
		{Name: "badutf8", Text: true, FreeText: true},
	}
	row := [][]byte{[]byte("hello"), []byte("42"), []byte("hello"), {}, nil, {0xff, 0xfe}}

	m := pluginMasker{plugins: maskPluginSet(t, true, []string{"mask"}), protocol: "postgres"}
	out, err := m.MaskRow(ctx, cols, row)
	if err != nil {
		t.Fatal(err)
	}
	if string(out[0]) != "HELLO" {
		t.Errorf("free-text cell = %q, want plugin-transformed", out[0])
	}
	if string(out[1]) != "42" || string(out[2]) != "hello" || len(out[3]) != 0 || out[4] != nil || out[5][0] != 0xff {
		t.Errorf("ineligible cells must be untouched: %q", out)
	}
	// Column metadata shorter than the row: extra cells untouched.
	out, err = m.MaskRow(ctx, cols[:1], [][]byte{[]byte("a"), []byte("b")})
	if err != nil || string(out[0]) != "A" || string(out[1]) != "b" {
		t.Errorf("short cols = %q, %v", out, err)
	}

	// Enforced failure: error, so the engine aborts the session
	// instead of forwarding the row.
	if _, err := m.MaskRow(ctx, cols[:1], [][]byte{[]byte("EXIT3")}); !errors.Is(err, wasmplugin.ErrEnforcedPlugin) {
		t.Fatalf("enforced mask failure = %v", err)
	}
	// Advisory failure: already-masked text stands.
	adv := pluginMasker{plugins: maskPluginSet(t, false, []string{"mask"}), protocol: "mysql"}
	out, err = adv.MaskRow(ctx, cols[:1], [][]byte{[]byte("EXIT3")})
	if err != nil || string(out[0]) != "EXIT3" {
		t.Errorf("advisory mask failure = %q, %v", out, err)
	}
}

func TestWrapPluginMaskerAndGateWiring(t *testing.T) {
	ctx := context.Background()
	base := mask.Noop{}
	if got := wrapPluginMasker(base, nil, "postgres"); got != mask.Masker(base) {
		t.Error("nil plugins must not wrap")
	}
	guardOnly := maskPluginSet(t, true, []string{"safety-rule"})
	if got := wrapPluginMasker(base, guardOnly, "postgres"); got != mask.Masker(base) {
		t.Error("safety-rule-only plugins must not wrap the masker")
	}
	maskSet := maskPluginSet(t, true, []string{"safety-rule", "mask"})
	if got := wrapPluginMasker(base, maskSet, "postgres"); got == mask.Masker(base) {
		t.Error("mask plugins must wrap the masker")
	}

	// Plugin-only gate: no statementGate config, safety rule plugin
	// still gates native statements; block works, hold fails
	// closed without an approver, allow passes.
	gate, err := buildStatementGate(ctx, config.NativeProxy{}, covLogger(), guardOnly)
	if err != nil || gate == nil {
		t.Fatalf("plugin-only gate: %v %v", gate, err)
	}
	if err := gate.Check(ctx, "postgres", "SELECT 1"); err != nil {
		t.Fatalf("plugin allow: %v", err)
	}
	if err := gate.Check(ctx, "postgres", "SELECT 'BLOCKME'"); err == nil {
		t.Fatal("plugin block must refuse the statement")
	}
	if err := gate.Check(ctx, "postgres", "SELECT 'HOLDME'"); err == nil {
		t.Fatal("plugin hold without approver must fail closed")
	}
	// Mask-only plugins do not create a gate.
	if gate, err := buildStatementGate(ctx, config.NativeProxy{}, covLogger(),
		maskPluginSet(t, true, []string{"mask"})); err != nil || gate != nil {
		t.Fatalf("mask-only gate: %v %v", gate, err)
	}
	// RunListener accepts the plugin set (fails on missing
	// upstream before binding anything).
	if err := RunListener(ctx, config.NativeProxy{}, covLogger(), guardOnly); err == nil {
		t.Fatal("RunListener without upstream must error")
	}
	// Gate config + plugins: both layers apply.
	gate, err = buildStatementGate(ctx,
		config.NativeProxy{StatementGateJSON: `{"blockAt":90}`}, covLogger(), guardOnly)
	if err != nil || gate == nil {
		t.Fatalf("gate+plugins: %v %v", gate, err)
	}
	if err := gate.Check(ctx, "postgres", "SELECT 'BLOCKME'"); err == nil {
		t.Fatal("plugin block with gate config must refuse")
	}
}
