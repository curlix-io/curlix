package config

import (
	"encoding/json"
	"fmt"

	"github.com/curlix-io/curlix/internal/listeneropts"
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
		Upstream                   string   `json:"upstream"`
		UpstreamUser               string   `json:"upstreamUser"`
		UpstreamPassword           string   `json:"upstreamPassword,omitempty"`
		UpstreamKeyFile            string   `json:"upstreamKeyFile,omitempty"`
		UpstreamHostKey            string   `json:"upstreamHostKey,omitempty"`
		UpstreamInsecureSkipVerify bool     `json:"upstreamInsecureSkipVerify,omitempty"`
		HostKeyFile                string   `json:"hostKeyFile,omitempty"`
		Callers                    []caller `json:"callers"`
		BlockedPatterns            []string `json:"blockedPatterns,omitempty"`
		HoldPatterns               []string `json:"holdPatterns,omitempty"`
		HoldAt                     int      `json:"holdAt,omitempty"`
		BlockAt                    int      `json:"blockAt,omitempty"`
		ApproverToken              string   `json:"approverToken,omitempty"`
		ApproverListen             string   `json:"approverListen,omitempty"`
		ApprovalTTL                string   `json:"approvalTtl,omitempty"`
		MaxPending                 int      `json:"maxPending,omitempty"`
		AllowedSubsystems          []string `json:"allowedSubsystems,omitempty"`
		AllowPortForward           bool     `json:"allowPortForward,omitempty"`
		DialTimeout                string   `json:"dialTimeout,omitempty"`
		MaxSessions                int      `json:"maxSessions,omitempty"`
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
		opts, err := resolveAdvancedOpts(l.listenerOptsYAMLAdvanced, l.Listen, src, false)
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

func marshalPlugins(cfg nestedConfig) string {
	type plugin struct {
		Name           string   `json:"name"`
		Path           string   `json:"path"`
		Hooks          []string `json:"hooks,omitempty"`
		Enforced       bool     `json:"enforced"`
		Timeout        string   `json:"timeout,omitempty"`
		MemoryPages    uint32   `json:"memoryPages,omitempty"`
		MaxOutputBytes int      `json:"maxOutputBytes,omitempty"`
	}
	out := make([]plugin, 0, len(cfg.Agent.Plugins))
	for _, p := range cfg.Agent.Plugins {
		var pages uint32
		if p.MemoryPages != nil {
			pages = *p.MemoryPages
		}
		out = append(out, plugin{
			Name: p.Name, Path: p.Path, Hooks: p.Hooks,
			// Enforced defaults on; the resolved value always ships.
			Enforced:       boolOr(p.Enforced, true),
			Timeout:        p.Timeout,
			MemoryPages:    pages,
			MaxOutputBytes: intOr(p.MaxOutputBytes),
		})
	}
	b, _ := json.Marshal(out) // plain data, cannot fail
	return string(b)
}
