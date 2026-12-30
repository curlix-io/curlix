package config

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/curlix-io/curlix/internal/identity"
	"github.com/curlix-io/curlix/internal/listeneropts"
	"github.com/curlix-io/curlix/internal/safetyrules"
	"gopkg.in/yaml.v3"
)

// safetyrulesPolicy aliases safetyrules.Policy for the override
// resolver signature.
type safetyrulesPolicy = safetyrules.Policy

// ListenerOptionsEnvKey carries per-listener options for the native
// database and Kubernetes listeners as JSON keyed by listener name
// (CURLIX_AGENT_LISTENER_OPTIONS). It may contain downstream TLS key
// PEM resolved from a secret reference, so it is treated as a secret
// everywhere (redacted in config print). HTTP/MCP/SSH listeners carry
// the same options inside their own listener JSON instead.
const ListenerOptionsEnvKey = "CURLIX_AGENT_LISTENER_OPTIONS"

// downstreamTLSYAML is the simple-schema downstream_tls block. Cert
// and key each take a secret reference ({env:}/{file:}) or a plain
// file path (cert_file/key_file); exactly one source each.
type downstreamTLSYAML struct {
	Cert     *secretRef `yaml:"cert"`
	Key      *secretRef `yaml:"key"`
	CertFile string     `yaml:"cert_file"`
	KeyFile  string     `yaml:"key_file"`
}

// downstreamTLSYAMLAdvanced is the advanced-schema spelling
// (agent.httpListeners[].downstreamTls, camelCase).
type downstreamTLSYAMLAdvanced struct {
	Cert     *secretRef `yaml:"cert"`
	Key      *secretRef `yaml:"key"`
	CertFile string     `yaml:"certFile"`
	KeyFile  string     `yaml:"keyFile"`
}

func resolveDownstreamTLS(cert, key *secretRef, certFile, keyFile, source string) (*listeneropts.TLS, error) {
	if cert == nil && key == nil && certFile == "" && keyFile == "" {
		return nil, nil
	}
	out := &listeneropts.TLS{CertFile: certFile, KeyFile: keyFile}
	var err error
	if out.CertPEM, err = resolveRef(cert, source+".cert"); err != nil {
		return nil, err
	}
	if out.KeyPEM, err = resolveRef(key, source+".key"); err != nil {
		return nil, err
	}
	return out, nil
}

// callerTokenRef is the generalized caller_token: a secret reference
// plus the header the token arrives in.
//
//	caller_token: {env: NAME}                          # default headers
//	caller_token: {header: X-Api-Key, env: NAME}       # custom header
//	caller_token: {header: X-Api-Key, secret: {file: /path}}
//
// Inline token values are rejected, as with every secret reference.
type callerTokenRef struct {
	Header string
	secret *secretRef
}

func (c *callerTokenRef) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.MappingNode {
		return fmt.Errorf("caller_token must be a reference ({env: NAME}, {file: /path}, optionally with header: X-Name), not an inline value")
	}
	var raw struct {
		Header string     `yaml:"header"`
		Env    string     `yaml:"env"`
		File   string     `yaml:"file"`
		Secret *secretRef `yaml:"secret"`
	}
	dec := yaml.NewDecoder(strings.NewReader(string(mustMarshalNode(node))))
	dec.KnownFields(true)
	if err := dec.Decode(&raw); err != nil {
		return err
	}
	c.Header = strings.TrimSpace(raw.Header)
	switch {
	case raw.Secret != nil && (raw.Env != "" || raw.File != ""):
		return fmt.Errorf("caller_token: set either secret: {env:}/{file:} or a bare env:/file:, not both")
	case raw.Secret != nil:
		c.secret = raw.Secret
	case (raw.Env == "") != (raw.File == ""):
		c.secret = &secretRef{Env: raw.Env, File: raw.File}
	default:
		return fmt.Errorf("caller_token must set exactly one of env/file (or secret: {env:}/{file:})")
	}
	return nil
}

func (c *callerTokenRef) resolve(source string) (string, error) {
	if c == nil {
		return "", nil
	}
	return resolveRef(c.secret, source)
}

// listenerOptsYAMLAdvanced is the advanced-schema (camelCase) spelling
// of the per-listener knobs, shared by agent.httpListeners,
// agent.mcpListeners, and agent.sshListeners.
type listenerOptsYAMLAdvanced struct {
	MaxConns          *int                        `yaml:"maxConns"`
	IdleTimeout       string                      `yaml:"idleTimeout"`
	Network           string                      `yaml:"network"`
	DownstreamTLS     *downstreamTLSYAMLAdvanced  `yaml:"downstreamTls"`
	IdentityHeader    string                      `yaml:"identityHeader"`
	CallerTokenHeader string                      `yaml:"callerTokenHeader"`
	PassthroughUsers  []string                    `yaml:"passthroughUsers"`
	Labels            map[string]string           `yaml:"labels"`
	CredentialPool    *credentialPoolYAML         `yaml:"credentialPool"`
	GoogleIdentity    *googleIdentityYAMLAdvanced `yaml:"googleIdentity"`
	PolicyOverride    *policyOverrideYAML         `yaml:"policyOverride"`
	MaskOverride      *maskOverrideYAML           `yaml:"maskOverride"`
}

func (a listenerOptsYAMLAdvanced) resolve(source string) (listeneropts.Options, error) {
	opts := listeneropts.Options{
		MaxConns: a.MaxConns, IdleTimeout: a.IdleTimeout, Network: a.Network,
		IdentityHeader: a.IdentityHeader, CallerTokenHeader: a.CallerTokenHeader,
		PassthroughUsers: a.PassthroughUsers, Labels: a.Labels,
		MaskOverride: a.MaskOverride.resolve(),
	}
	pool, err := a.CredentialPool.resolve(source + ".credentialPool")
	if err != nil {
		return opts, err
	}
	opts.CredentialPool = pool
	if a.GoogleIdentity != nil {
		opts.GoogleIdentity = &identity.GoogleConfig{
			Audience: a.GoogleIdentity.Audience, AllowedDomains: a.GoogleIdentity.AllowedDomains,
			Caller: a.GoogleIdentity.Caller, JWKSURL: a.GoogleIdentity.JWKSURL,
		}
	}
	pol, err := a.PolicyOverride.resolve(source + ".policyOverride")
	if err != nil {
		return opts, err
	}
	opts.PolicyOverride = pol
	if a.DownstreamTLS != nil {
		tls, err := resolveDownstreamTLS(a.DownstreamTLS.Cert, a.DownstreamTLS.Key,
			a.DownstreamTLS.CertFile, a.DownstreamTLS.KeyFile, source+".downstreamTls")
		if err != nil {
			return opts, err
		}
		opts.DownstreamTLS = tls
	}
	return opts, nil
}

// parseListenerOptions decodes CURLIX_AGENT_LISTENER_OPTIONS. A
// malformed value is an error the caller must surface (fail closed),
// never a silently dropped cap/TLS config.
func parseListenerOptions(raw string) (map[string]listeneropts.Options, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	var out map[string]listeneropts.Options
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&out); err != nil {
		return nil, fmt.Errorf("%s: %w", ListenerOptionsEnvKey, err)
	}
	for name, opts := range out {
		if strings.TrimSpace(name) == "" {
			return nil, fmt.Errorf("%s: listener name must not be empty", ListenerOptionsEnvKey)
		}
		// Listen-address checks happen per listener at bind time;
		// validate the address-independent knobs now.
		probe := opts
		if probe.NetworkOrDefault() == "unix" {
			// Address validated against the real socket path later.
			if err := probe.Validate("/tmp/curlix-probe.sock"); err != nil {
				return nil, fmt.Errorf("%s[%q]: %w", ListenerOptionsEnvKey, name, err)
			}
		} else if err := probe.Validate("127.0.0.1:1"); err != nil {
			return nil, fmt.Errorf("%s[%q]: %w", ListenerOptionsEnvKey, name, err)
		}
	}
	return out, nil
}

// resolveAdvancedOpts resolves and validates advanced-schema listener
// knobs for one listener kind ("http", "mcp", "ssh", or "native"
// for database/Kubernetes targets). Identity/google/mask knobs are
// HTTP-shaped only; credential pools are http/mcp/ssh only.
func resolveAdvancedOpts(a listenerOptsYAMLAdvanced, listen, src, kind string) (listeneropts.Options, error) {
	opts, err := a.resolve(src)
	if err != nil {
		return opts, err
	}
	httpShaped := kind == "http" || kind == "mcp"
	if !httpShaped && (opts.IdentityHeader != "" || opts.CallerTokenHeader != "" || len(opts.PassthroughUsers) > 0) {
		return opts, fmt.Errorf("%s: identityHeader/callerTokenHeader/passthroughUsers apply to http/mcp listeners only", src)
	}
	if !httpShaped && opts.GoogleIdentity != nil {
		return opts, fmt.Errorf("%s: googleIdentity applies to http/mcp listeners only", src)
	}
	if !httpShaped && opts.MaskOverride != nil {
		return opts, fmt.Errorf("%s: maskOverride applies to http/mcp listeners only", src)
	}
	if kind == "native" && opts.CredentialPool != nil {
		return opts, fmt.Errorf("%s: credentialPool applies to http/mcp/ssh listeners only (database/Kubernetes upstream identity is per-session, never pooled)", src)
	}
	if err := opts.Validate(listen); err != nil {
		return opts, fmt.Errorf("%s: %w", src, err)
	}
	return opts, nil
}

func (a listenerOptsYAMLAdvanced) anySet() bool {
	return a.MaxConns != nil || a.IdleTimeout != "" || a.Network != "" ||
		a.DownstreamTLS != nil || a.IdentityHeader != "" ||
		a.CallerTokenHeader != "" || len(a.PassthroughUsers) > 0 ||
		len(a.Labels) > 0 || a.CredentialPool != nil || a.GoogleIdentity != nil ||
		a.PolicyOverride != nil || a.MaskOverride != nil
}

// --- Per-listener extensions: labels, credential pools, Google
// identity, policy/mask overrides. Simple schema is snake_case,
// advanced camelCase; both resolve to listeneropts.Options.
// Secrets are secret references only, never inline values.

type poolCredentialYAML struct {
	Name     string     `yaml:"name"`
	Token    *secretRef `yaml:"token"`
	Username string     `yaml:"username"`
	Password *secretRef `yaml:"password"`
}

type credentialPoolYAML struct {
	Strategy    string               `yaml:"strategy"`
	Cooldown    string               `yaml:"cooldown"`
	Credentials []poolCredentialYAML `yaml:"credentials"`
}

func (p *credentialPoolYAML) resolve(source string) (*listeneropts.PoolConfig, error) {
	if p == nil {
		return nil, nil
	}
	out := &listeneropts.PoolConfig{Strategy: p.Strategy, Cooldown: p.Cooldown}
	for i, c := range p.Credentials {
		token, err := resolveRef(c.Token, fmt.Sprintf("%s.credentials[%d].token", source, i))
		if err != nil {
			return nil, err
		}
		password, err := resolveRef(c.Password, fmt.Sprintf("%s.credentials[%d].password", source, i))
		if err != nil {
			return nil, err
		}
		out.Credentials = append(out.Credentials, listeneropts.PoolCredential{
			Name: c.Name, Token: token, Username: c.Username, Password: password,
		})
	}
	if err := out.Validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", source, err)
	}
	return out, nil
}

type googleIdentityYAML struct {
	Audience       string   `yaml:"audience"`
	AllowedDomains []string `yaml:"allowed_domains"`
	Caller         string   `yaml:"caller"`
	JWKSURL        string   `yaml:"jwks_url"`
}

type googleIdentityYAMLAdvanced struct {
	Audience       string   `yaml:"audience"`
	AllowedDomains []string `yaml:"allowedDomains"`
	Caller         string   `yaml:"caller"`
	JWKSURL        string   `yaml:"jwksUrl"`
}

type policyOverrideYAML struct {
	Mode  string           `yaml:"mode"`
	Rules []policyRuleYAML `yaml:"rules"`
}

func (p *policyOverrideYAML) resolve(source string) (*safetyrulesPolicy, error) {
	if p == nil {
		return nil, nil
	}
	pol, err := rulePolicyYAML(p.Mode, p.Rules, source)
	if err != nil {
		return nil, err
	}
	return &pol, nil
}

type maskOverrideYAML struct {
	Enabled  *bool    `yaml:"enabled"`
	Entities []string `yaml:"entities"`
	Fields   []string `yaml:"fields"`
}

func (m *maskOverrideYAML) resolve() *listeneropts.MaskOverride {
	if m == nil {
		return nil
	}
	return &listeneropts.MaskOverride{Enabled: m.Enabled, Entities: m.Entities, Fields: m.Fields}
}
