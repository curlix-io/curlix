package wasmplugin

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
	"github.com/tetratelabs/wazero/sys"
)

var fixtureWasm []byte
var exampleWasm []byte

func buildWasm(t *testing.T, src string) []byte {
	t.Helper()
	out := filepath.Join(t.TempDir(), "plugin.wasm")
	cmd := exec.Command("go", "build", "-o", out, src)
	cmd.Env = append(os.Environ(), "GOOS=wasip1", "GOARCH=wasm", "CGO_ENABLED=0")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build %s: %v\n%s", src, err, b)
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestMain(m *testing.M) {
	// Compile fixtures once; go toolchain is present wherever the
	// test suite runs.
	tmp, err := os.MkdirTemp("", "wasmplugin-fixture")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(tmp)
	build := func(src, name string) []byte {
		out := filepath.Join(tmp, name)
		cmd := exec.Command("go", "build", "-o", out, src)
		cmd.Env = append(os.Environ(), "GOOS=wasip1", "GOARCH=wasm", "CGO_ENABLED=0")
		if b, err := cmd.CombinedOutput(); err != nil {
			panic("build " + src + ": " + err.Error() + "\n" + string(b))
		}
		raw, err := os.ReadFile(out)
		if err != nil {
			panic(err)
		}
		return raw
	}
	fixtureWasm = build("testdata/fixture.go", "fixture.wasm")
	exampleWasm = build("../../examples/wasm-plugin/main.go", "example.wasm")
	os.Exit(m.Run())
}

func loadFixture(t *testing.T, cfg Config) *Plugin {
	t.Helper()
	if cfg.Name == "" {
		cfg.Name = "fixture"
	}
	if cfg.Path == "" {
		cfg.Path = "fixture.wasm"
	}
	p, err := Compile(context.Background(), cfg, fixtureWasm)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close(context.Background()) })
	return p
}

func TestConfigValidateAndParse(t *testing.T) {
	bad := []Config{
		{Path: "x.wasm"},
		{Name: "a"},
		{Name: "a", Path: "x", Hooks: []string{"nope"}},
		{Name: "a", Path: "x", Timeout: "soon"},
		{Name: "a", Path: "x", Timeout: "-1s"},
		{Name: "a", Path: "x", Timeout: "11s"},
		{Name: "a", Path: "x", MemoryPages: maxMemPages + 1},
		{Name: "a", Path: "x", MaxOutputBytes: -1},
		{Name: "a", Path: "x", MaxOutputBytes: maxMaxOutput + 1},
	}
	for _, c := range bad {
		if err := c.Validate(); err == nil {
			t.Errorf("Validate(%+v) = nil, want error", c)
		}
	}
	good := Config{Name: "a", Path: "x.wasm", Hooks: []string{"safety-rule", "mask"}, Timeout: "1s"}
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	if !good.EnforcedOrDefault() {
		t.Error("enforced must default true")
	}
	off := false
	good.Enforced = &off
	if good.EnforcedOrDefault() {
		t.Error("enforced=false must resolve false")
	}
	if !good.Serves(KindMask) || !good.Serves(KindSafetyRule) {
		t.Error("Serves mismatch for explicit hooks")
	}
	def := Config{Name: "d", Path: "x"}
	if !def.Serves(KindSafetyRule) || def.Serves(KindMask) {
		t.Error("default hooks must be safety rule only")
	}
	if d, err := def.timeout(); err != nil || d != defaultTimeout {
		t.Errorf("default timeout = %v,%v", d, err)
	}
	if def.memoryPages() != defaultMemPages || def.maxOutput() != defaultMaxOutput {
		t.Error("default limits mismatch")
	}

	if cfgs, err := ParseConfigs("  "); err != nil || cfgs != nil {
		t.Errorf("empty ParseConfigs = %v,%v", cfgs, err)
	}
	if _, err := ParseConfigs(`{`); err == nil {
		t.Error("malformed JSON must error")
	}
	if _, err := ParseConfigs(`[{"name":"a","path":"x","bogus":1}]`); err == nil {
		t.Error("unknown field must error")
	}
	if _, err := ParseConfigs(`[{"path":"x"}]`); err == nil {
		t.Error("invalid entry must error")
	}
	if _, err := ParseConfigs(`[{"name":"a","path":"x","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},{"name":"a","path":"y","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]`); err == nil {
		t.Error("duplicate names must error")
	}
	cfgs, err := ParseConfigs(`[{"name":"a","path":"x","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","enforced":false}]`)
	if err != nil || len(cfgs) != 1 || cfgs[0].EnforcedOrDefault() {
		t.Errorf("ParseConfigs = %+v,%v", cfgs, err)
	}
}

func TestLoadErrors(t *testing.T) {
	ctx := context.Background()
	if _, err := Load(ctx, Config{Path: "x"}); err == nil {
		t.Error("invalid config must error")
	}
	if _, err := Load(ctx, Config{Name: "a", Path: filepath.Join(t.TempDir(), "missing.wasm"), SHA256: strings.Repeat("a", 64)}); err == nil {
		t.Error("missing file must error")
	}
	// Oversized file via seam.
	origStat, origRead := osStat, osReadFile
	defer func() { osStat, osReadFile = origStat, origRead }()
	osStat = func(string) (os.FileInfo, error) { return fakeInfo{size: maxPluginFileSize + 1}, nil }
	if _, err := Load(ctx, Config{Name: "a", Path: "big.wasm", SHA256: strings.Repeat("a", 64)}); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Errorf("oversized = %v", err)
	}
	osStat = func(string) (os.FileInfo, error) { return fakeInfo{size: 10}, nil }
	osReadFile = func(string) ([]byte, error) { return nil, errors.New("read boom") }
	if _, err := Load(ctx, Config{Name: "a", Path: "x.wasm", SHA256: strings.Repeat("a", 64)}); err == nil || !strings.Contains(err.Error(), "read boom") {
		t.Errorf("read error = %v", err)
	}
	// Compile errors: invalid config, garbage module.
	if _, err := Compile(ctx, Config{Path: "x"}, fixtureWasm); err == nil {
		t.Error("Compile invalid config must error")
	}
	if _, err := Compile(ctx, Config{Name: "a", Path: "x"}, []byte("not wasm")); err == nil {
		t.Error("Compile garbage must error")
	}
	// Load happy path from disk.
	path := filepath.Join(t.TempDir(), "fixture.wasm")
	if err := os.WriteFile(path, fixtureWasm, 0o600); err != nil {
		t.Fatal(err)
	}
	osStat, osReadFile = origStat, origRead
	p, err := Load(ctx, Config{Name: "disk", Path: path, SHA256: moduleIntegrityDigest(fixtureWasm)})
	if err != nil {
		t.Fatal(err)
	}
	if p.Name() != "disk" || !p.Enforced() || !p.Serves(KindSafetyRule) {
		t.Error("loaded plugin accessors mismatch")
	}
	if err := p.Close(ctx); err != nil {
		t.Fatal(err)
	}
}

type fakeInfo struct{ size int64 }

func (f fakeInfo) Name() string       { return "x.wasm" }
func (f fakeInfo) Size() int64        { return f.size }
func (f fakeInfo) Mode() os.FileMode  { return 0o600 }
func (f fakeInfo) ModTime() time.Time { return time.Time{} }
func (f fakeInfo) IsDir() bool        { return false }
func (f fakeInfo) Sys() any           { return nil }

func TestEvaluateAndMask(t *testing.T) {
	ctx := context.Background()
	p := loadFixture(t, Config{Hooks: []string{"safety-rule", "mask"}, Timeout: "2s"})
	for text, want := range map[string]Decision{"ls": Allow, "HOLDME": Hold, "BLOCKME": Block, "EXIT0": Allow} {
		out, err := p.Evaluate(ctx, Input{Protocol: "ssh", Text: text})
		if err != nil || out.Decision != want {
			t.Errorf("Evaluate(%q) = %+v,%v want %s", text, out, err, want)
		}
	}
	masked, err := p.Mask(ctx, Input{Protocol: "ssh", Text: "secret"})
	if err != nil || masked != "SECRET" {
		t.Errorf("Mask = %q,%v", masked, err)
	}
	for _, text := range []string{"EXIT3", "BADJSON", "BADDECISION", "UNKNOWNFIELD", "BIGOUT"} {
		if _, err := p.Evaluate(ctx, Input{Text: text}); err == nil {
			t.Errorf("Evaluate(%q) must error", text)
		}
	}
	for _, text := range []string{"EXIT3", "BADJSON", "UNKNOWNFIELD", "BIGOUT"} {
		if _, err := p.Mask(ctx, Input{Text: text}); err == nil {
			t.Errorf("Mask(%q) must error", text)
		}
	}
}

func TestSandboxTimeoutAndMemory(t *testing.T) {
	ctx := context.Background()
	p := loadFixture(t, Config{Timeout: "100ms"})
	start := time.Now()
	if _, err := p.Evaluate(ctx, Input{Text: "LOOP"}); err == nil {
		t.Error("looping plugin must time out")
	}
	if time.Since(start) > 5*time.Second {
		t.Errorf("timeout took %v", time.Since(start))
	}
	// 48 pages = 3MiB (just above the Go runtime minimum): fixture
	// ALLOC must trap/fail, not OOM the host.
	small := loadFixture(t, Config{Timeout: "5s", MemoryPages: 48})
	if _, err := small.Evaluate(ctx, Input{Text: "ALLOC"}); err == nil {
		t.Error("memory-hungry plugin must fail under page cap")
	}
}

func TestDecideFailClosed(t *testing.T) {
	enforced := loadFixture(t, Config{})
	off := false
	advisory := loadFixture(t, Config{Enforced: &off})
	boom := errors.New("boom")
	if d, err := Decide(enforced, Output{}, boom); d != Block || err == nil {
		t.Errorf("enforced failure = %s,%v want block", d, err)
	}
	if d, err := Decide(advisory, Output{}, boom); d != Allow || err == nil {
		t.Errorf("advisory failure = %s,%v want allow+err", d, err)
	}
	if d, err := Decide(enforced, Output{Decision: Hold}, nil); d != Hold || err != nil {
		t.Errorf("success = %s,%v", d, err)
	}
}

func TestSetEvaluateMaskAll(t *testing.T) {
	ctx := context.Background()
	var nilSet *Set
	if d, _, err := nilSet.EvaluateAll(ctx, Input{Text: "x"}); d != Allow || err != nil {
		t.Errorf("nil set evaluate = %s,%v", d, err)
	}
	if s, err := nilSet.MaskAll(ctx, Input{Text: "x"}); s != "x" || err != nil {
		t.Errorf("nil set mask = %q,%v", s, err)
	}
	if nilSet.Len() != 0 {
		t.Error("nil set Len")
	}
	nilSet.Close(ctx)

	off := false
	mk := func(cfg Config) *Plugin { return loadFixture(t, cfg) }
	set := &Set{plugins: []runner{
		mk(Config{Name: "advisory-broken", Enforced: &off, Hooks: []string{"safety-rule", "mask"}}),
		mk(Config{Name: "main", Hooks: []string{"safety-rule", "mask"}}),
		mk(Config{Name: "mask-only", Hooks: []string{"mask"}}),
	}}
	if set.Len() != 3 {
		t.Error("Len")
	}
	// Strictest wins; advisory EXIT3 text also breaks main (enforced)
	// so use keyword only advisory sees? Both see same text: EXIT3
	// breaks enforced too -> block. Verify that first.
	if d, reason, err := set.EvaluateAll(ctx, Input{Text: "EXIT3"}); d != Block || err == nil || !strings.Contains(reason, "failed") {
		t.Errorf("enforced failure in set = %s,%q,%v", d, reason, err)
	}
	if d, _, err := set.EvaluateAll(ctx, Input{Text: "HOLDME"}); d != Hold || err != nil {
		t.Errorf("hold = %s,%v", d, err)
	}
	if d, _, err := set.EvaluateAll(ctx, Input{Text: "BLOCKME"}); d != Block || err != nil {
		t.Errorf("block = %s,%v", d, err)
	}
	if d, _, err := set.EvaluateAll(ctx, Input{Text: "ls"}); d != Allow || err != nil {
		t.Errorf("allow = %s,%v", d, err)
	}
	// Advisory-only failure: set with only advisory plugin.
	advSet := &Set{plugins: []runner{mk(Config{Name: "adv", Enforced: &off})}}
	if d, _, err := advSet.EvaluateAll(ctx, Input{Text: "EXIT3"}); d != Allow || err == nil {
		t.Errorf("advisory failure = %s,%v want allow+err", d, err)
	}
	// Mask pipeline: two mask plugins uppercase twice (idempotent),
	// enforced failure errors, advisory failure skips.
	if s, err := set.MaskAll(ctx, Input{Text: "abc"}); err != nil || s != "ABC" {
		t.Errorf("MaskAll = %q,%v", s, err)
	}
	if _, err := set.MaskAll(ctx, Input{Text: "EXIT3"}); err == nil {
		t.Error("enforced mask failure must error")
	}
	advMask := &Set{plugins: []runner{mk(Config{Name: "adv", Enforced: &off, Hooks: []string{"mask"}})}}
	if s, err := advMask.MaskAll(ctx, Input{Text: "EXIT3"}); s != "EXIT3" || err == nil {
		t.Errorf("advisory mask failure = %q,%v", s, err)
	}
	if !set.HasSafetyRule() || !set.HasMask() {
		t.Error("set must report safety-rule+mask hooks")
	}
	if advSet.HasMask() || !advSet.HasSafetyRule() {
		t.Error("safety-rule-only set hook report")
	}
	if advMask.HasSafetyRule() || !advMask.HasMask() {
		t.Error("mask-only set hook report")
	}
	if nilSet.HasSafetyRule() || nilSet.HasMask() {
		t.Error("nil set hook report")
	}
	set.Close(ctx)
	advSet.Close(ctx)
	advMask.Close(ctx)
}

func TestLoadSet(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "fixture.wasm")
	if err := os.WriteFile(path, fixtureWasm, 0o600); err != nil {
		t.Fatal(err)
	}
	set, err := LoadSet(ctx, []Config{{Name: "a", Path: path, SHA256: moduleIntegrityDigest(fixtureWasm)}, {Name: "b", Path: path, SHA256: moduleIntegrityDigest(fixtureWasm)}})
	if err != nil {
		t.Fatal(err)
	}
	if set.Len() != 2 {
		t.Error("LoadSet Len")
	}
	set.Close(ctx)
	if _, err := LoadSet(ctx, []Config{{Name: "a", Path: path, SHA256: moduleIntegrityDigest(fixtureWasm)}, {Name: "b", Path: filepath.Join(dir, "nope.wasm"), SHA256: moduleIntegrityDigest(fixtureWasm)}}); err == nil {
		t.Error("LoadSet with broken plugin must error")
	}
	empty, err := LoadSet(ctx, nil)
	if err != nil || empty.Len() != 0 {
		t.Errorf("empty LoadSet = %v,%v", empty, err)
	}
	empty.Close(ctx)
}

func TestExamplePlugin(t *testing.T) {
	ctx := context.Background()
	p, err := Compile(ctx, Config{Name: "example", Path: "example.wasm", Hooks: []string{"safety-rule", "mask"}, Timeout: "5s"}, exampleWasm)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close(ctx)
	if out, err := p.Evaluate(ctx, Input{Protocol: "ssh", Text: "rm -rf /srv"}); err != nil || out.Decision != Block {
		t.Errorf("example block = %+v,%v", out, err)
	}
	if out, err := p.Evaluate(ctx, Input{Protocol: "ssh", Text: "sudo reboot"}); err != nil || out.Decision != Hold {
		t.Errorf("example hold = %+v,%v", out, err)
	}
	if out, err := p.Evaluate(ctx, Input{Protocol: "ssh", Text: "ls"}); err != nil || out.Decision != Allow {
		t.Errorf("example allow = %+v,%v", out, err)
	}
	masked, err := p.Mask(ctx, Input{Text: "mail a@example.com now"})
	if err != nil || masked != "mail ***@*** now" {
		t.Errorf("example mask = %q,%v", masked, err)
	}
}

func TestCappedBuffer(t *testing.T) {
	b := &cappedBuffer{max: 4}
	if n, err := b.Write([]byte("ab")); n != 2 || err != nil || b.overflow {
		t.Errorf("write1 = %d,%v overflow=%v", n, err, b.overflow)
	}
	if n, err := b.Write([]byte("cdef")); n != 4 || err != nil || !b.overflow {
		t.Errorf("write2 = %d,%v overflow=%v", n, err, b.overflow)
	}
	if b.buf.String() != "abcd" {
		t.Errorf("buf = %q", b.buf.String())
	}
	if n, _ := b.Write([]byte("x")); n != 1 || b.buf.String() != "abcd" {
		t.Errorf("write3 = %d buf=%q", n, b.buf.String())
	}
}

func TestMaxOutputCustomAndWasiError(t *testing.T) {
	if got := (Config{MaxOutputBytes: 123}).maxOutput(); got != 123 {
		t.Errorf("maxOutput = %d", got)
	}
	orig := wasiInstantiate
	defer func() { wasiInstantiate = orig }()
	wasiInstantiate = func(context.Context, wazero.Runtime) (api.Closer, error) {
		return nil, errors.New("wasi boom")
	}
	if _, err := Compile(context.Background(), Config{Name: "a", Path: "x"}, fixtureWasm); err == nil ||
		!strings.Contains(err.Error(), "wasi boom") {
		t.Errorf("wasi error = %v", err)
	}
	wasiInstantiate = orig
	// MaskAll skips safety-rule-only plugins.
	set := &Set{plugins: []runner{
		loadFixture(t, Config{Name: "guard-only"}),
		loadFixture(t, Config{Name: "masker", Hooks: []string{"mask"}}),
	}}
	if out, err := set.MaskAll(context.Background(), Input{Text: "abc"}); err != nil || out != "ABC" {
		t.Errorf("MaskAll skip = %q,%v", out, err)
	}
	set.Close(context.Background())
}

func TestEvaluateAfterClose(t *testing.T) {
	p := loadFixture(t, Config{Timeout: "5s"})
	p.Close(context.Background())
	if _, err := p.Evaluate(context.Background(), Input{Text: "ls"}); err == nil {
		t.Error("evaluate after close must error")
	}
}

func TestExitZeroIsSuccessPath(t *testing.T) {
	// Some WASI runtimes surface proc_exit(0) as an ExitError; it
	// must fall through to output parsing, not fail the call. The
	// seam returns exit 0 with no stdout, so parsing then fails on
	// empty output — proving the fallthrough.
	orig := instantiateModule
	defer func() { instantiateModule = orig }()
	instantiateModule = func(context.Context, *Plugin, wazero.ModuleConfig) (api.Module, error) {
		return nil, sys.NewExitError(0)
	}
	p := loadFixture(t, Config{})
	if _, err := p.Evaluate(context.Background(), Input{Text: "ls"}); err == nil ||
		!strings.Contains(err.Error(), "output") {
		t.Errorf("exit-0 fallthrough = %v", err)
	}
}
