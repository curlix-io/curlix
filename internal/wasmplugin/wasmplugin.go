// Package wasmplugin runs operator-supplied plugins as safety rule,
// masking, and judge hooks inside the agent: sandboxed WebAssembly
// modules, plus HTTP/gRPC judge endpoints (remote.go) that only ever
// receive redacted statement metadata.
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
	"crypto/sha256"
	"encoding/hex"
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
	// KindJudge is a safety evaluation by an external judge; it
	// runs in the same path as KindSafetyRule and can only tighten.
	KindJudge Kind = "judge"
)

// Plugin protocols.
const (
	ProtocolWASM = "wasm"
	ProtocolHTTP = "http"
	ProtocolGRPC = "grpc"
)

// Decision is a safety rule verdict.
type Decision string

const (
	Allow Decision = "allow"
	Hold  Decision = "hold"
	Block Decision = "block"
)

// Config is one plugins[] / agent.plugins[] entry (JSON in
// CURLIX_AGENT_PLUGINS).
type Config struct {
	Name string `json:"name"`
	// Protocol is wasm (default), http, or grpc. HTTP/gRPC plugins
	// are judge endpoints: they receive redacted metadata only and
	// cannot serve the mask hook (masking needs the raw value,
	// which never leaves the agent host).
	Protocol string `json:"protocol,omitempty"`
	// Path / Module is the .wasm file on the agent host (wasm only;
	// module is the canonical name, path the legacy spelling).
	Path   string `json:"path,omitempty"`
	Module string `json:"module,omitempty"`
	// URL is the judge endpoint (http/grpc only): https://… or
	// grpcs://host:port; plaintext http/grpc only on loopback.
	// This exact endpoint is the egress allowlist.
	URL string `json:"url,omitempty"`
	// SHA256 is the expected hex digest of the wasm file. Required
	// for file-loaded wasm plugins; verified before compilation.
	SHA256 string `json:"sha256,omitempty"`
	// Hooks lists the hook kinds this plugin serves:
	// "safety_rule"/"safety-rule", "mask", and/or "judge". Empty
	// means safety rule only.
	Hooks []string `json:"hooks,omitempty"`
	// Enforced makes plugin failure fail closed (block). Default
	// true when omitted from YAML; JSON carries the resolved value.
	Enforced *bool `json:"enforced,omitempty"`
	// OnError maps a plugin error/timeout to deny (block) or hold
	// (approval). When set it wins over Enforced; empty keeps the
	// Enforced behavior (enforced=deny, advisory=allow+log).
	OnError string `json:"onError,omitempty"`
	// Token is an optional bearer token for http/grpc judges,
	// resolved from a YAML secret ref; the env value carrying it is
	// treated as secret and redacted from config print.
	Token string `json:"token,omitempty"`
	// Timeout bounds one invocation (Go duration, default 250ms,
	// max 10s).
	Timeout string `json:"timeout,omitempty"`
	// MemoryPages caps plugin memory in 64KiB pages (default 256 =
	// 16MiB, max 4096 = 256MiB). Wasm only.
	MemoryPages uint32 `json:"memoryPages,omitempty"`
	// MaxOutputBytes caps stdout / judge response (default 64KiB,
	// max 1MiB).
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

// ProtocolOrDefault resolves the protocol (default wasm).
func (c Config) ProtocolOrDefault() string {
	if p := strings.ToLower(strings.TrimSpace(c.Protocol)); p != "" {
		return p
	}
	return ProtocolWASM
}

// ModulePath resolves module/path.
func (c Config) ModulePath() string {
	if strings.TrimSpace(c.Module) != "" {
		return c.Module
	}
	return c.Path
}

func normalizeHook(h string) (Kind, bool) {
	switch strings.ToLower(strings.TrimSpace(h)) {
	case "safety-rule", "safety_rule":
		return KindSafetyRule, true
	case "mask":
		return KindMask, true
	case "judge":
		return KindJudge, true
	}
	return "", false
}

func (c Config) servesExplicit(kind Kind) bool {
	for _, h := range c.Hooks {
		if k, ok := normalizeHook(h); ok && k == kind {
			return true
		}
	}
	return false
}

// Serves reports whether the plugin is configured for a hook kind.
// A judge plugin serves the safety rule path (same evaluation,
// redacted input for remote judges).
func (c Config) Serves(kind Kind) bool {
	if len(c.Hooks) == 0 {
		return kind == KindSafetyRule
	}
	if c.servesExplicit(kind) {
		return true
	}
	return kind == KindSafetyRule && c.servesExplicit(KindJudge)
}

// OnErrorDecision resolves on_error: deny=block, hold=hold.
func (c Config) OnErrorDecision() (Decision, bool) {
	switch strings.ToLower(strings.TrimSpace(c.OnError)) {
	case "deny":
		return Block, true
	case "hold":
		return Hold, true
	}
	return "", false
}

// FailClosed reports whether a plugin failure must not allow:
// on_error set, or enforced (the default).
func (c Config) FailClosed() bool {
	_, hasOnError := c.OnErrorDecision()
	return hasOnError || c.EnforcedOrDefault()
}

// evalKind is the kind stamped on the plugin input.
func (c Config) evalKind() Kind {
	if c.servesExplicit(KindJudge) && !c.servesExplicit(KindSafetyRule) {
		return KindJudge
	}
	return KindSafetyRule
}

// moduleIntegrityDigest is the hex SHA-256 integrity digest of a
// wasm module's bytes. It verifies the operator-pinned module
// before load; it is not credential hashing and never receives
// passwords or other secrets.
func moduleIntegrityDigest(moduleBytes []byte) string {
	sum := sha256.Sum256(moduleBytes)
	return hex.EncodeToString(sum[:])
}

// ModuleFileDigest is the hex SHA-256 integrity digest of a wasm
// module file (operator helper for pinning plugins[].sha256).
func ModuleFileDigest(modulePath string) (string, error) {
	moduleBytes, err := os.ReadFile(modulePath)
	if err != nil {
		return "", err
	}
	return moduleIntegrityDigest(moduleBytes), nil
}

func (c Config) expectedSHA256() (string, bool) {
	v := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(c.SHA256), "sha256:")))
	return v, v != ""
}

func (c Config) verifySHA256(wasm []byte) error {
	want, ok := c.expectedSHA256()
	if !ok {
		return nil
	}
	if got := moduleIntegrityDigest(wasm); got != want {
		return fmt.Errorf("plugin %q sha256 mismatch: file hashes to %s, config pins %s; refusing to load", c.Name, got, want)
	}
	return nil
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
	proto := c.ProtocolOrDefault()
	if proto != ProtocolWASM && proto != ProtocolHTTP && proto != ProtocolGRPC {
		return fmt.Errorf("plugin %q protocol %q must be wasm, http, or grpc", c.Name, c.Protocol)
	}
	for _, h := range c.Hooks {
		if _, ok := normalizeHook(h); !ok {
			return fmt.Errorf("plugin %q hook %q must be safety_rule, mask, or judge", c.Name, h)
		}
	}
	if oe := strings.ToLower(strings.TrimSpace(c.OnError)); oe != "" && oe != "deny" && oe != "hold" {
		return fmt.Errorf("plugin %q on_error %q must be deny or hold", c.Name, c.OnError)
	}
	if want, ok := c.expectedSHA256(); ok {
		if len(want) != 64 {
			return fmt.Errorf("plugin %q sha256 must be 64 hex characters", c.Name)
		}
		if _, err := hex.DecodeString(want); err != nil {
			return fmt.Errorf("plugin %q sha256 must be hex: %w", c.Name, err)
		}
	}
	switch proto {
	case ProtocolWASM:
		if strings.TrimSpace(c.ModulePath()) == "" {
			return fmt.Errorf("plugin %q module is required for protocol wasm", c.Name)
		}
		if c.Module != "" && c.Path != "" && c.Module != c.Path {
			return fmt.Errorf("plugin %q module and path disagree; keep one", c.Name)
		}
		if strings.TrimSpace(c.URL) != "" || c.Token != "" {
			return fmt.Errorf("plugin %q url/token apply to http/grpc judges, not wasm", c.Name)
		}
	default: // http, grpc judge
		if strings.TrimSpace(c.URL) == "" {
			return fmt.Errorf("plugin %q url is required for protocol %s", c.Name, proto)
		}
		if c.ModulePath() != "" || c.SHA256 != "" || c.MemoryPages != 0 {
			return fmt.Errorf("plugin %q module/sha256/memoryPages apply to wasm, not %s", c.Name, proto)
		}
		if c.servesExplicit(KindMask) {
			return fmt.Errorf("plugin %q: %s judges cannot serve mask (raw values never leave the agent host)", c.Name, proto)
		}
		if err := validateJudgeURL(proto, c.URL); err != nil {
			return fmt.Errorf("plugin %q: %w", c.Name, err)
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
		if c.ProtocolOrDefault() == ProtocolWASM {
			if _, ok := c.expectedSHA256(); !ok {
				return nil, fmt.Errorf("plugin %q sha256 is required for wasm file %q (pin the module digest; see docs/ssh-rdp-wasm.md)", c.Name, c.ModulePath())
			}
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

// Load reads and compiles one wasm plugin from disk. The pinned
// sha256 is required and verified before compilation, so a swapped
// or corrupted module is a startup error, never a silent policy
// change. Compilation happens once at startup so a malformed module
// is a startup error, not a runtime surprise on the first governed
// call.
func Load(ctx context.Context, cfg Config) (*Plugin, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if cfg.ProtocolOrDefault() != ProtocolWASM {
		return nil, fmt.Errorf("plugin %q protocol %s loads via LoadSet, not Load", cfg.Name, cfg.ProtocolOrDefault())
	}
	if _, ok := cfg.expectedSHA256(); !ok {
		return nil, fmt.Errorf("plugin %q sha256 is required for wasm file %q (pin the module digest; see docs/ssh-rdp-wasm.md)", cfg.Name, cfg.ModulePath())
	}
	info, err := osStat(cfg.ModulePath())
	if err != nil {
		return nil, fmt.Errorf("plugin %q: %w", cfg.Name, err)
	}
	if info.Size() > maxPluginFileSize {
		return nil, fmt.Errorf("plugin %q file exceeds %d bytes", cfg.Name, maxPluginFileSize)
	}
	wasm, err := osReadFile(cfg.ModulePath())
	if err != nil {
		return nil, fmt.Errorf("plugin %q: %w", cfg.Name, err)
	}
	if len(wasm) > maxPluginFileSize {
		return nil, fmt.Errorf("plugin %q file exceeds %d bytes", cfg.Name, maxPluginFileSize)
	}
	if err := cfg.verifySHA256(wasm); err != nil {
		return nil, err
	}
	return Compile(ctx, cfg, wasm)
}

// Compile builds a Plugin from module bytes (used by Load and tests).
func Compile(ctx context.Context, cfg Config, wasm []byte) (*Plugin, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if err := cfg.verifySHA256(wasm); err != nil {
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
	in.Kind = p.cfg.evalKind()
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

// Decide maps an Evaluate result to the effective decision. A
// plugin that errors follows on_error (deny/hold) when set, else
// enforced blocks and advisory allows; the error is always
// reported for audit. An error never silently allows a fail-closed
// plugin.
func Decide(p *Plugin, out Output, err error) (Decision, error) {
	return decide(p.cfg, out, err)
}

func decide(cfg Config, out Output, err error) (Decision, error) {
	if err == nil {
		return out.Decision, nil
	}
	if d, ok := cfg.OnErrorDecision(); ok {
		return d, err
	}
	if cfg.EnforcedOrDefault() {
		return Block, err
	}
	return Allow, err
}

// ErrEnforcedPlugin marks a failure of a fail-closed plugin, as
// opposed to an advisory failure the caller may log and continue
// past. MaskAll wraps fail-closed failures with it so mask-path
// callers can fail closed on exactly those.
var ErrEnforcedPlugin = errors.New("enforced plugin failed")

// runner is one loaded plugin of any protocol.
type runner interface {
	Name() string
	Enforced() bool
	Serves(Kind) bool
	Evaluate(context.Context, Input) (Output, error)
	Mask(context.Context, Input) (string, error)
	Close(context.Context) error
	config() Config
}

func (p *Plugin) config() Config { return p.cfg }

// Set is the loaded plugin collection for one agent.
type Set struct {
	plugins []runner
}

// LoadSet loads every configured plugin; the first failure is a
// startup error (a configured-but-broken plugin must never
// silently drop out of the policy path). Wasm modules are
// hash-verified and compiled; http/grpc judges are constructed
// with their endpoint as the only egress allowlist (connection
// failures at call time follow on_error).
func LoadSet(ctx context.Context, cfgs []Config) (*Set, error) {
	s := &Set{}
	for _, cfg := range cfgs {
		var (
			r   runner
			err error
		)
		switch cfg.ProtocolOrDefault() {
		case ProtocolHTTP:
			r, err = newHTTPJudge(cfg)
		case ProtocolGRPC:
			r, err = newGRPCJudge(cfg)
		default:
			r, err = Load(ctx, cfg)
		}
		if err != nil {
			s.Close(ctx)
			return nil, err
		}
		s.plugins = append(s.plugins, r)
	}
	return s, nil
}

// Close releases every plugin runtime/connection.
func (s *Set) Close(ctx context.Context) {
	if s == nil {
		return
	}
	for _, p := range s.plugins {
		p.Close(ctx)
	}
}

// HasSafetyRule reports whether any loaded plugin serves the
// safety rule hook (judge plugins included). Callers use it to
// decide whether a governed path needs a gate at all: a configured
// safety rule plugin must never be silently skipped because no
// other policy was configured.
func (s *Set) HasSafetyRule() bool { return s.has(KindSafetyRule) }

// HasMask reports whether any loaded plugin serves the mask hook.
func (s *Set) HasMask() bool { return s.has(KindMask) }

// HasJudge reports whether any loaded plugin serves the judge hook.
func (s *Set) HasJudge() bool { return s.has(KindJudge) }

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

// EvaluateAll runs every safety rule/judge plugin in config order
// and returns the strictest decision (block > hold > allow). A
// fail-closed failure contributes its on_error decision (deny
// blocks immediately; hold still lets a later block win);
// advisory failures are collected into the returned error but do
// not change the verdict.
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
		d, derr := decide(p.config(), out, err)
		if derr != nil {
			if p.config().FailClosed() {
				if d == Block {
					return Block, "plugin " + p.Name() + " failed", derr
				}
				if stricter(d, decision) {
					decision, reason = d, "plugin "+p.Name()+" failed"
				}
				advisoryErr = derr
				continue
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
// A fail-closed failure returns ErrEnforcedPlugin (caller must
// fail closed; a mask cell cannot be held for approval, so
// on_error hold also aborts); an advisory failure skips that
// plugin, returns the text piped through the remaining plugins,
// and reports the error.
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
			if p.config().FailClosed() {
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
