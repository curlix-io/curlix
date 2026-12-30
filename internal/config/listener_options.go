package config

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/curlix-io/curlix/internal/listeneropts"
	"gopkg.in/yaml.v3"
)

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
	MaxConns          *int                       `yaml:"maxConns"`
	IdleTimeout       string                     `yaml:"idleTimeout"`
	Network           string                     `yaml:"network"`
	DownstreamTLS     *downstreamTLSYAMLAdvanced `yaml:"downstreamTls"`
	IdentityHeader    string                     `yaml:"identityHeader"`
	CallerTokenHeader string                     `yaml:"callerTokenHeader"`
	PassthroughUsers  []string                   `yaml:"passthroughUsers"`
}

func (a listenerOptsYAMLAdvanced) resolve(source string) (listeneropts.Options, error) {
	opts := listeneropts.Options{
		MaxConns: a.MaxConns, IdleTimeout: a.IdleTimeout, Network: a.Network,
		IdentityHeader: a.IdentityHeader, CallerTokenHeader: a.CallerTokenHeader,
		PassthroughUsers: a.PassthroughUsers,
	}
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
// knobs. Identity knobs are HTTP-shaped only; downstream TLS does not
// apply to SSH (already encrypted).
func resolveAdvancedOpts(a listenerOptsYAMLAdvanced, listen, src string, httpShaped bool) (listeneropts.Options, error) {
	opts, err := a.resolve(src)
	if err != nil {
		return opts, err
	}
	if !httpShaped && (opts.IdentityHeader != "" || opts.CallerTokenHeader != "" || len(opts.PassthroughUsers) > 0) {
		return opts, fmt.Errorf("%s: identityHeader/callerTokenHeader/passthroughUsers apply to http/mcp listeners only", src)
	}
	if err := opts.Validate(listen); err != nil {
		return opts, fmt.Errorf("%s: %w", src, err)
	}
	return opts, nil
}

func (a listenerOptsYAMLAdvanced) anySet() bool {
	return a.MaxConns != nil || a.IdleTimeout != "" || a.Network != "" ||
		a.DownstreamTLS != nil || a.IdentityHeader != "" ||
		a.CallerTokenHeader != "" || len(a.PassthroughUsers) > 0
}
