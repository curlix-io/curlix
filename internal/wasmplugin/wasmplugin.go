// Package wasmplugin runs operator-supplied WebAssembly plugins as
// safety rule and masking hooks inside the agent.
//
// A plugin is a WASI (snapshot preview 1) module: the host writes one
// JSON Input to its stdin and reads one JSON Output from its stdout,
// then the instance is discarded. Plugins get no filesystem, no
// network, no environment, and no arguments; memory is capped and
// every call runs under a deadline. A fresh instance per call means
// a plugin cannot keep state between decisions.
//
// Failure handling is fail-closed for enforced rules: a plugin that
// traps, times out, exits non-zero, or returns malformed output
// produces an error, and callers configured with Enforced=true must
// block the governed call instead of proceeding unjudged (see
// Decide). Advisory plugins (Enforced=false) may log and continue.
package wasmplugin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
	"github.com/tetratelabs/wazero/imports/wasi_snapshot_preview1"
	"github.com/tetratelabs/wazero/sys"
)

// Kind selects the hook a plugin invocation serves.
type Kind string

const (
	KindSafetyRule Kind = "safety-rule"
	KindMask       Kind = "mask"
)

// Decision is a safety rule verdict.
type Decision string

const (
	Allow Decision = "allow"
	Hold  Decision = "hold"
	Block Decision = "block"
)

// Config is one agent.plugins[] entry (JSON in
// CURLIX_AGENT_PLUGINS).
type Config struct {
	Name string `json:"name"`
	// Path is the .wasm file on the agent host.
	Path string `json:"path"`
	// Hooks lists the hook kinds this plugin serves:
	// "safety-rule" and/or "mask". Empty means safety rule only.
	Hooks []string `json:"hooks,omitempty"`
	// Enforced makes plugin failure fail closed (block). Default
	// true when omitted from YAML; JSON carries the resolved value.
	Enforced *bool `json:"enforced,omitempty"`
	// Timeout bounds one invocation (Go duration, default 250ms,
	// max 10s).
	Timeout string `json:"timeout,omitempty"`
	// MemoryPages caps plugin memory in 64KiB pages (default 256 =
	// 16MiB, max 4096 = 256MiB).
	MemoryPages uint32 `json:"memoryPages,omitempty"`
	// MaxOutputBytes caps stdout (default 64KiB, max 1MiB).
	MaxOutputBytes int `json:"maxOutputBytes,omitempty"`
}

const (
	defaultTimeout    = 250 * time.Millisecond
	maxTimeout        = 10 * time.Second
	defaultMemPages   = 256
	maxMemPages       = 4096
	defaultMaxOutput  = 64 << 10
	maxMaxOutput      = 1 << 20
	maxPluginFileSize = 64 << 20
)

// EnforcedOrDefault resolves the enforced flag (default true).
func (c Config) EnforcedOrDefault() bool {
	return c.Enforced == nil || *c.Enforced
}

// Serves reports whether the plugin is configured for a hook kind.
func (c Config) Serves(kind Kind) bool {
	if len(c.Hooks) == 0 {
		return kind == KindSafetyRule
	}
	for _, h := range c.Hooks {
		if Kind(h) == kind {
			return true
		}
	}
	return false
}

func (c Config) timeout() (time.Duration, error) {
	if strings.TrimSpace(c.Timeout) == "" {
		return defaultTimeout, nil
	}
	d, err := time.ParseDuration(c.Timeout)
	if err != nil {
		return 0, fmt.Errorf("plugin %q timeout: %w", c.Name, err)
	}
	if d <= 0 || d > maxTimeout {
		return 0, fmt.Errorf("plugin %q timeout must be in (0,%s]", c.Name, maxTimeout)
	}
	return d, nil
}

func (c Config) memoryPages() uint32 {
	if c.MemoryPages == 0 {
		return defaultMemPages
	}
	return c.MemoryPages
}

func (c Config) maxOutput() int {
	if c.MaxOutputBytes == 0 {
		return defaultMaxOutput
	}
	return c.MaxOutputBytes
}

// Validate checks one plugin config; problems are startup errors.
func (c Config) Validate() error {
	if strings.TrimSpace(c.Name) == "" {
		return errors.New("plugin name is required")
	}
	if strings.TrimSpace(c.Path) == "" {
		return fmt.Errorf("plugin %q path is required", c.Name)
	}
	for _, h := range c.Hooks {
		if Kind(h) != KindSafetyRule && Kind(h) != KindMask {
			return fmt.Errorf("plugin %q hook %q must be safety rule or mask", c.Name, h)
		}
	}
	if _, err := c.timeout(); err != nil {
		return err
	}
	if c.MemoryPages > maxMemPages {
		return fmt.Errorf("plugin %q memoryPages must be <= %d", c.Name, maxMemPages)
	}
	if c.MaxOutputBytes < 0 || c.MaxOutputBytes > maxMaxOutput {
		return fmt.Errorf("plugin %q maxOutputBytes must be 0..%d", c.Name, maxMaxOutput)
	}
	return nil
}

// ParseConfigs decodes CURLIX_AGENT_PLUGINS JSON (empty = none).
func ParseConfigs(raw string) ([]Config, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var cfgs []Config
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfgs); err != nil {
		return nil, fmt.Errorf("plugins config: %w", err)
	}
	seen := map[string]bool{}
	for _, c := range cfgs {
		if err := c.Validate(); err != nil {
			return nil, err
		}
		if seen[c.Name] {
			return nil, fmt.Errorf("plugin name %q is duplicated", c.Name)
		}
		seen[c.Name] = true
	}
	return cfgs, nil
}

// Input is the JSON document written to plugin stdin. Text carries
// the governed payload (command, statement, or value to mask); it
// stays inside the agent host and the sandbox.
type Input struct {
	Kind     Kind   `json:"kind"`
	Protocol string `json:"protocol"`
	Actor    string `json:"actor,omitempty"`
	Resource string `json:"resource,omitempty"`
	Action   string `json:"action,omitempty"`
	Text     string `json:"text"`
}

// Output is the JSON document read from plugin stdout. For
// safety rule hooks Decision is required; for mask hooks Text is the
// transformed value.
type Output struct {
	Decision Decision `json:"decision,omitempty"`
	Reason   string   `json:"reason,omitempty"`
	Text     string   `json:"text,omitempty"`
}

// Plugin is a compiled, ready-to-run module.
type Plugin struct {
	cfg      Config
	timeout  time.Duration
	runtime  wazero.Runtime
	compiled wazero.CompiledModule
}

// Name returns the configured plugin name.
func (p *Plugin) Name() string { return p.cfg.Name }

// Enforced reports the fail-closed setting.
func (p *Plugin) Enforced() bool { return p.cfg.EnforcedOrDefault() }

// Serves reports whether the plugin serves a hook kind.
func (p *Plugin) Serves(kind Kind) bool { return p.cfg.Serves(kind) }

// Seams for fault-injection tests.
var (
	osReadFile        = os.ReadFile
	osStat            = os.Stat
	wasiInstantiate   = wasi_snapshot_preview1.Instantiate
	instantiateModule = func(ctx context.Context, p *Plugin, cfg wazero.ModuleConfig) (api.Module, error) {
		return p.runtime.InstantiateModule(ctx, p.compiled, cfg)
	}
)

// Load reads and compiles one plugin. Compilation happens once at
// startup so a malformed module is a startup error, not a runtime
// surprise on the first governed call.
func Load(ctx context.Context, cfg Config) (*Plugin, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	info, err := osStat(cfg.Path)
	if err != nil {
		return nil, fmt.Errorf("plugin %q: %w", cfg.Name, err)
	}
	if info.Size() > maxPluginFileSize {
		return nil, fmt.Errorf("plugin %q file exceeds %d bytes", cfg.Name, maxPluginFileSize)
	}
	wasm, err := osReadFile(cfg.Path)
	if err != nil {
		return nil, fmt.Errorf("plugin %q: %w", cfg.Name, err)
	}
	return Compile(ctx, cfg, wasm)
}

// Compile builds a Plugin from module bytes (used by Load and tests).
func Compile(ctx context.Context, cfg Config, wasm []byte) (*Plugin, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	timeout, _ := cfg.timeout() // validated above
	rtCfg := wazero.NewRuntimeConfig().
		WithMemoryLimitPages(cfg.memoryPages()).
		WithCloseOnContextDone(true)
	rt := wazero.NewRuntimeWithConfig(ctx, rtCfg)
	if _, err := wasiInstantiate(ctx, rt); err != nil {
		rt.Close(ctx)
		return nil, fmt.Errorf("plugin %q wasi: %w", cfg.Name, err)
	}
	compiled, err := rt.CompileModule(ctx, wasm)
	if err != nil {
		rt.Close(ctx)
		return nil, fmt.Errorf("plugin %q compile: %w", cfg.Name, err)
	}
	return &Plugin{cfg: cfg, timeout: timeout, runtime: rt, compiled: compiled}, nil
}

// Close releases the runtime.
func (p *Plugin) Close(ctx context.Context) error {
	return p.runtime.Close(ctx)
}

// cappedBuffer discards writes beyond the cap and remembers overflow
// so oversized plugin output is an error, not silent truncation.
type cappedBuffer struct {
	buf      bytes.Buffer
	max      int
	overflow bool
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	if b.buf.Len()+len(p) > b.max {
		b.overflow = true
		room := b.max - b.buf.Len()
		if room > 0 {
			b.buf.Write(p[:room])
		}
		return len(p), nil
	}
	return b.buf.Write(p)
}

// run executes one invocation in a fresh sandbox instance.
func (p *Plugin) run(ctx context.Context, in Input) (Output, error) {
	payload, _ := json.Marshal(in) // plain data, cannot fail
	ctx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()
	stdout := &cappedBuffer{max: p.cfg.maxOutput()}
	stderr := &cappedBuffer{max: 4096}
	modCfg := wazero.NewModuleConfig().
		WithName("").
		WithStdin(bytes.NewReader(payload)).
		WithStdout(stdout).
		WithStderr(stderr).
		WithArgs(p.cfg.Name).
		WithStartFunctions("_start")
	mod, err := instantiateModule(ctx, p, modCfg)
	if mod != nil {
		defer mod.Close(ctx)
	}
	if err != nil {
		if exitErr, ok := err.(*sys.ExitError); ok {
			if exitErr.ExitCode() == 0 {
				// proc_exit(0) after writing output is success.
				goto parse
			}
			return Output{}, fmt.Errorf("plugin %q exited %d: %s", p.cfg.Name, exitErr.ExitCode(), strings.TrimSpace(stderr.buf.String()))
		}
		return Output{}, fmt.Errorf("plugin %q run: %w", p.cfg.Name, err)
	}
parse:
	if stdout.overflow {
		return Output{}, fmt.Errorf("plugin %q output exceeds %d bytes", p.cfg.Name, p.cfg.maxOutput())
	}
	var out Output
	dec := json.NewDecoder(&stdout.buf)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&out); err != nil {
		return Output{}, fmt.Errorf("plugin %q output: %w", p.cfg.Name, err)
	}
	return out, nil
}

// Evaluate runs the safety rule hook. Any plugin failure is an error;
// use Decide to map errors to the fail-closed verdict.
func (p *Plugin) Evaluate(ctx context.Context, in Input) (Output, error) {
	in.Kind = KindSafetyRule
	out, err := p.run(ctx, in)
	if err != nil {
		return Output{}, err
	}
	switch out.Decision {
	case Allow, Hold, Block:
		return out, nil
	default:
		return Output{}, fmt.Errorf("plugin %q returned invalid decision %q", p.cfg.Name, out.Decision)
	}
}

// Mask runs the masking hook and returns the transformed text.
func (p *Plugin) Mask(ctx context.Context, in Input) (string, error) {
	in.Kind = KindMask
	out, err := p.run(ctx, in)
	if err != nil {
		return "", err
	}
	return out.Text, nil
}

// Decide maps an Evaluate result to the effective decision. An
// enforced plugin that errors blocks (fail closed); an advisory
// plugin that errors allows and reports the error for audit.
func Decide(p *Plugin, out Output, err error) (Decision, error) {
	if err == nil {
		return out.Decision, nil
	}
	if p.Enforced() {
		return Block, err
	}
	return Allow, err
}

// ErrEnforcedPlugin marks a failure of an enforced plugin, as
// opposed to an advisory failure the caller may log and continue
// past. MaskAll wraps enforced failures with it so mask-path
// callers can fail closed on exactly those.
var ErrEnforcedPlugin = errors.New("enforced plugin failed")

// Set is the loaded plugin collection for one agent.
type Set struct {
	plugins []*Plugin
}

// LoadSet compiles every configured plugin; the first failure is a
// startup error (a configured-but-broken enforced plugin must never
// silently drop out of the policy path).
func LoadSet(ctx context.Context, cfgs []Config) (*Set, error) {
	s := &Set{}
	for _, cfg := range cfgs {
		p, err := Load(ctx, cfg)
		if err != nil {
			s.Close(ctx)
			return nil, err
		}
		s.plugins = append(s.plugins, p)
	}
	return s, nil
}

// Close releases every plugin runtime.
func (s *Set) Close(ctx context.Context) {
	if s == nil {
		return
	}
	for _, p := range s.plugins {
		p.Close(ctx)
	}
}

// HasSafetyRule reports whether any loaded plugin serves the
// safety rule hook. Callers use it to decide whether a governed path
// needs a gate at all: a configured safety rule plugin must never be
// silently skipped because no other policy was configured.
func (s *Set) HasSafetyRule() bool { return s.has(KindSafetyRule) }

// HasMask reports whether any loaded plugin serves the mask hook.
func (s *Set) HasMask() bool { return s.has(KindMask) }

func (s *Set) has(kind Kind) bool {
	if s == nil {
		return false
	}
	for _, p := range s.plugins {
		if p.Serves(kind) {
			return true
		}
	}
	return false
}

// Len reports how many plugins are loaded.
func (s *Set) Len() int {
	if s == nil {
		return 0
	}
	return len(s.plugins)
}

// EvaluateAll runs every safety rule plugin in config order and
// returns the strictest decision (block > hold > allow). The first
// enforced failure blocks immediately; advisory failures are
// collected into the returned error but do not change the verdict.
func (s *Set) EvaluateAll(ctx context.Context, in Input) (Decision, string, error) {
	if s == nil {
		return Allow, "", nil
	}
	decision := Allow
	reason := ""
	var advisoryErr error
	for _, p := range s.plugins {
		if !p.Serves(KindSafetyRule) {
			continue
		}
		out, err := p.Evaluate(ctx, in)
		d, derr := Decide(p, out, err)
		if derr != nil {
			if p.Enforced() {
				return Block, "plugin " + p.Name() + " failed", derr
			}
			advisoryErr = derr
			continue
		}
		if stricter(d, decision) {
			decision, reason = d, out.Reason
		}
	}
	return decision, reason, advisoryErr
}

// MaskAll pipes text through every masking plugin in config order.
// An enforced failure returns ErrEnforcedPlugin (caller must fail
// closed); an advisory failure skips that plugin, returns the text
// piped through the remaining plugins, and reports the error.
func (s *Set) MaskAll(ctx context.Context, in Input) (string, error) {
	if s == nil {
		return in.Text, nil
	}
	text := in.Text
	var advisoryErr error
	for _, p := range s.plugins {
		if !p.Serves(KindMask) {
			continue
		}
		step := in
		step.Text = text
		out, err := p.Mask(ctx, step)
		if err != nil {
			if p.Enforced() {
				return "", fmt.Errorf("%w: %v", ErrEnforcedPlugin, err)
			}
			advisoryErr = err
			continue
		}
		text = out
	}
	return text, advisoryErr
}

func stricter(a, b Decision) bool {
	rank := map[Decision]int{Allow: 0, Hold: 1, Block: 2}
	return rank[a] > rank[b]
}
