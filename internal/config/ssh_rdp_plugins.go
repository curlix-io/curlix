package config

import (
	"encoding/json"
	"fmt"

	"github.com/curlix-io/curlix/internal/listeneropts"
	"github.com/curlix-io/curlix/internal/safetyrules"
	"github.com/curlix-io/curlix/internal/wasmplugin"
)

// Marshal helpers for agent.sshListeners / agent.rdpListeners /
// agent.plugins: resolve secret refs and encode JSON for the agent
// env (parsed and validated by internal/sshproxy, internal/rdpproxy,
// and internal/wasmplugin at startup). SSH listener JSON carries
// caller/upstream passwords, so its env key is treated as secret.

func resolveSecret(ref *secretRef, source string) (string, error) {
	if ref == nil {
		return "", nil
	}
	v, err := ref.resolve()
	if err != nil {
		return "", fmt.Errorf("%s: %w", source, err)
	}
	return v, nil
}

func boolOr(p *bool, def bool) bool {
	if p == nil {
		return def
	}
	return *p
}

func intOr(p *int) int {
	if p == nil {
		return 0
	}
	return *p
}

func marshalSSHListeners(cfg nestedConfig) (string, error) {
	type caller struct {
		Name           string   `json:"name"`
		AuthorizedKeys []string `json:"authorizedKeys,omitempty"`
		Password       string   `json:"password,omitempty"`
	}
	type listener struct {
		Name   string `json:"name"`
		Listen string `json:"listen"`
		listeneropts.Options
		Upstream                   string              `json:"upstream"`
		UpstreamUser               string              `json:"upstreamUser"`
		UpstreamPassword           string              `json:"upstreamPassword,omitempty"`
		UpstreamKeyFile            string              `json:"upstreamKeyFile,omitempty"`
		UpstreamHostKey            string              `json:"upstreamHostKey,omitempty"`
		UpstreamInsecureSkipVerify bool                `json:"upstreamInsecureSkipVerify,omitempty"`
		HostKeyFile                string              `json:"hostKeyFile,omitempty"`
		Callers                    []caller            `json:"callers"`
		BlockedPatterns            []string            `json:"blockedPatterns,omitempty"`
		HoldPatterns               []string            `json:"holdPatterns,omitempty"`
		RulePolicy                 *safetyrules.Policy `json:"rulePolicy,omitempty"`
		HoldAt                     int                 `json:"holdAt,omitempty"`
		BlockAt                    int                 `json:"blockAt,omitempty"`
		ApproverToken              string              `json:"approverToken,omitempty"`
		ApproverListen             string              `json:"approverListen,omitempty"`
		ApprovalTTL                string              `json:"approvalTtl,omitempty"`
		MaxPending                 int                 `json:"maxPending,omitempty"`
		AllowedSubsystems          []string            `json:"allowedSubsystems,omitempty"`
		AllowPortForward           bool                `json:"allowPortForward,omitempty"`
		DialTimeout                string              `json:"dialTimeout,omitempty"`
		MaxSessions                int                 `json:"maxSessions,omitempty"`
	}
	out := make([]listener, 0, len(cfg.Agent.SSHListeners))
	for i, l := range cfg.Agent.SSHListeners {
		src := fmt.Sprintf("agent.sshListeners[%d]", i)
		upstreamPassword, err := resolveSecret(l.UpstreamPassword, src+".upstreamPassword")
		if err != nil {
			return "", err
		}
		approverToken, err := resolveSecret(l.ApproverToken, src+".approverToken")
		if err != nil {
			return "", err
		}
		callers := make([]caller, 0, len(l.Callers))
		for j, c := range l.Callers {
			password, err := resolveSecret(c.Password, fmt.Sprintf("%s.callers[%d].password", src, j))
			if err != nil {
				return "", err
			}
			callers = append(callers, caller{Name: c.Name, AuthorizedKeys: c.AuthorizedKeys, Password: password})
		}
		opts, err := resolveAdvancedOpts(l.listenerOptsYAMLAdvanced, l.Listen, src, "ssh")
		if err != nil {
			return "", err
		}
		if opts.DownstreamTLS != nil {
			return "", fmt.Errorf("%s: downstreamTls does not apply to ssh listeners (SSH is already encrypted)", src)
		}
		entry := listener{
			Name: l.Name, Listen: l.Listen, Upstream: l.Upstream,
			UpstreamUser: l.UpstreamUser, UpstreamPassword: upstreamPassword,
			UpstreamKeyFile: l.UpstreamKeyFile, UpstreamHostKey: l.UpstreamHostKey,
			UpstreamInsecureSkipVerify: boolOr(l.UpstreamInsecureSkipVerify, false),
			HostKeyFile:                l.HostKeyFile, Callers: callers,
			BlockedPatterns: l.BlockedPatterns, HoldPatterns: l.HoldPatterns,
			HoldAt: intOr(l.Analyzer.HoldAt), BlockAt: intOr(l.Analyzer.BlockAt),
			ApproverToken: approverToken, ApproverListen: l.ApproverListen,
			ApprovalTTL: l.ApprovalTTL, MaxPending: intOr(l.MaxPending),
			AllowedSubsystems: l.AllowedSubsystems,
			AllowPortForward:  boolOr(l.AllowPortForward, false),
			DialTimeout:       l.DialTimeout, MaxSessions: intOr(l.MaxSessions),
		}
		entry.Options = opts
		if l.RulePolicy != nil {
			pol, err := rulePolicyYAML(l.RulePolicy.Mode, l.RulePolicy.Rules, src+".rulePolicy")
			if err != nil {
				return "", err
			}
			entry.RulePolicy = &pol
		}
		out = append(out, entry)
	}
	b, _ := json.Marshal(out) // plain data, cannot fail
	return string(b), nil
}

func marshalRDPListeners(cfg nestedConfig) string {
	type listener struct {
		Name               string   `json:"name"`
		Listen             string   `json:"listen"`
		Upstream           string   `json:"upstream"`
		AllowedUsers       []string `json:"allowedUsers,omitempty"`
		BlockedUsers       []string `json:"blockedUsers,omitempty"`
		RequireNLA         bool     `json:"requireNla,omitempty"`
		Strict             bool     `json:"strict"`
		HandshakeTimeout   string   `json:"handshakeTimeout,omitempty"`
		DialTimeout        string   `json:"dialTimeout,omitempty"`
		IdleTimeout        string   `json:"idleTimeout,omitempty"`
		MaxSessionDuration string   `json:"maxSessionDuration,omitempty"`
		MaxSessions        int      `json:"maxSessions,omitempty"`
	}
	out := make([]listener, 0, len(cfg.Agent.RDPListeners))
	for _, l := range cfg.Agent.RDPListeners {
		out = append(out, listener{
			Name: l.Name, Listen: l.Listen, Upstream: l.Upstream,
			AllowedUsers: l.AllowedUsers, BlockedUsers: l.BlockedUsers,
			RequireNLA: boolOr(l.RequireNLA, false),
			// Strict defaults on; the resolved value always ships.
			Strict:             boolOr(l.Strict, true),
			HandshakeTimeout:   l.HandshakeTimeout,
			DialTimeout:        l.DialTimeout,
			IdleTimeout:        l.IdleTimeout,
			MaxSessionDuration: l.MaxSessionDuration,
			MaxSessions:        intOr(l.MaxSessions),
		})
	}
	b, _ := json.Marshal(out) // plain data, cannot fail
	return string(b)
}

// pluginYAML is one plugins[] / agent.plugins[] entry. Canonical
// simple-schema spellings (module, on_error) and advanced spellings
// (path, onError) are both accepted; disagreeing duplicates error.
type pluginYAML struct {
	Name           string     `yaml:"name"`
	Protocol       string     `yaml:"protocol"` // wasm (default) | http | grpc
	Module         string     `yaml:"module"`   // wasm file
	Path           string     `yaml:"path"`     // legacy spelling of module
	URL            string     `yaml:"url"`      // http/grpc judge endpoint
	SHA256         string     `yaml:"sha256"`   // required for wasm
	Hooks          []string   `yaml:"hooks"`    // safety_rule | mask | judge
	Enforced       *bool      `yaml:"enforced"`
	OnError        string     `yaml:"on_error"` // deny | hold
	OnErrorCamel   string     `yaml:"onError"`
	Timeout        string     `yaml:"timeout"`
	MemoryPages    *uint32    `yaml:"memoryPages"`
	MaxOutputBytes *int       `yaml:"maxOutputBytes"`
	Token          *secretRef `yaml:"token"` // http/grpc judge bearer
}

// marshalPlugins merges top-level plugins: and agent.plugins: into
// the CURLIX_AGENT_PLUGINS JSON the agent loads. Validation is
// fail-closed at config load: unknown protocol/hook, a wasm entry
// without a pinned sha256, a remote judge with a mask hook or a
// plaintext non-loopback URL, and duplicate names are all startup
// errors here, not surprises at first governed call.
func marshalPlugins(cfg nestedConfig) (string, error) {
	type sourced struct {
		p   pluginYAML
		src string
	}
	var all []sourced
	for i, p := range cfg.Plugins {
		all = append(all, sourced{p, fmt.Sprintf("plugins[%d]", i)})
	}
	for i, p := range cfg.Agent.Plugins {
		all = append(all, sourced{p, fmt.Sprintf("agent.plugins[%d]", i)})
	}
	out := make([]wasmplugin.Config, 0, len(all))
	seen := map[string]bool{}
	for _, entry := range all {
		p, src := entry.p, entry.src
		module := p.Module
		if p.Path != "" {
			if module != "" && module != p.Path {
				return "", fmt.Errorf("%s: module and path disagree; keep one", src)
			}
			module = p.Path
		}
		onError := p.OnError
		if p.OnErrorCamel != "" {
			if onError != "" && onError != p.OnErrorCamel {
				return "", fmt.Errorf("%s: on_error and onError disagree; keep one", src)
			}
			onError = p.OnErrorCamel
		}
		token, err := resolveSecret(p.Token, src+".token")
		if err != nil {
			return "", err
		}
		var pages uint32
		if p.MemoryPages != nil {
			pages = *p.MemoryPages
		}
		enforced := boolOr(p.Enforced, true)
		plugin := wasmplugin.Config{
			Name: p.Name, Protocol: p.Protocol, Module: module,
			URL: p.URL, SHA256: p.SHA256, Hooks: p.Hooks,
			// Enforced defaults on; the resolved value always ships.
			Enforced: &enforced, OnError: onError, Token: token,
			Timeout: p.Timeout, MemoryPages: pages,
			MaxOutputBytes: intOr(p.MaxOutputBytes),
		}
		if err := plugin.Validate(); err != nil {
			return "", fmt.Errorf("%s: %w", src, err)
		}
		if plugin.ProtocolOrDefault() == wasmplugin.ProtocolWASM && p.SHA256 == "" {
			return "", fmt.Errorf("%s: sha256 is required for wasm plugin %q (pin the module digest; shasum -a 256 %s)", src, p.Name, module)
		}
		if seen[p.Name] {
			return "", fmt.Errorf("%s: plugin name %q is duplicated", src, p.Name)
		}
		seen[p.Name] = true
		out = append(out, plugin)
	}
	b, _ := json.Marshal(out) // plain data, cannot fail
	return string(b), nil
}
