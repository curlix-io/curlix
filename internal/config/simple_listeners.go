package config

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"github.com/curlix-io/curlix/internal/identity"
	"github.com/curlix-io/curlix/internal/listeneropts"
	"github.com/curlix-io/curlix/internal/safetyrules"
)

// simpleListener is one entry of the unified simple listeners: list.
// Every popular resource is one entry in the same list and one
// Sidecar process binds them all: PostgreSQL, MySQL, MongoDB and
// SQL Server (native wire proxy), HTTP APIs, MCP tools, SSH, and
// Kubernetes. Shared mask:/policy: sections supply masking entities,
// hold/block thresholds, and the approver to every listener that
// supports them. Protocol-specific fields are rejected on protocols
// they do not belong to (fail closed, no silent ignore). The
// advanced agent.*Listeners form remains for full per-listener
// options; mixing the simple and advanced form of one protocol is
// rejected so there is exactly one source per listener type.
type simpleListener struct {
	Name     string `yaml:"name"`
	Protocol string `yaml:"protocol"` // postgres | mysql | mongodb | mssql | snowflake | http | mcp | ssh | kubernetes
	Listen   string `yaml:"listen"`
	Upstream string `yaml:"upstream"`

	// http + mcp
	CallerName    string          `yaml:"caller_name"`
	CallerToken   *callerTokenRef `yaml:"caller_token"`
	UpstreamToken *secretRef      `yaml:"upstream_token"`
	// http
	ReadOnly     *bool    `yaml:"read_only"`
	WriteAction  string   `yaml:"write_action"` // block (default) | hold | allow
	AllowedPaths []string `yaml:"allowed_paths"`
	BlockedPaths []string `yaml:"blocked_paths"`
	DenyWords    []string `yaml:"deny_words"`
	// mcp (unlisted tools are blocked by default)
	AllowTools []string `yaml:"allow_tools"`
	HoldTools  []string `yaml:"hold_tools"`
	BlockTools []string `yaml:"block_tools"`
	// ssh
	UpstreamUser     string     `yaml:"upstream_user"`
	UpstreamPassword *secretRef `yaml:"upstream_password"`
	UpstreamKeyFile  string     `yaml:"upstream_key_file"`
	UpstreamHostKey  string     `yaml:"upstream_host_key"`
	HostKeyFile      string     `yaml:"host_key_file"`
	CallerPassword   *secretRef `yaml:"caller_password"`
	AuthorizedKeys   []string   `yaml:"authorized_keys"`
	BlockedPatterns  []string   `yaml:"blocked_patterns"`
	HoldPatterns     []string   `yaml:"hold_patterns"`
	ApproverListen   string     `yaml:"approver_listen"`
	// kubernetes
	CredentialExchangeURL string `yaml:"credential_exchange_url"`
	ClientTLSSelfSigned   *bool  `yaml:"client_tls_self_signed"`
	ClientTLSCertFile     string `yaml:"client_tls_cert_file"`
	ClientTLSKeyFile      string `yaml:"client_tls_key_file"`
	// analyzer_trigger overrides analyzer.trigger for this listener
	// (any protocol); requires an enabled analyzer: block.
	AnalyzerTrigger *analyzerTriggerYAML `yaml:"analyzer_trigger"`

	// Shared per-listener knobs (every protocol; see
	// docs/configuration.md listener table). identity_header and
	// passthrough_users apply to http/mcp only.
	MaxConns         *int               `yaml:"max_conns"` // default 200, -1 unlimited
	IdleTimeout      string             `yaml:"idle_timeout"`
	Network          string             `yaml:"network"` // tcp (default) | unix
	DownstreamTLS    *downstreamTLSYAML `yaml:"downstream_tls"`
	IdentityHeader   string             `yaml:"identity_header"`
	PassthroughUsers []string           `yaml:"passthrough_users"`
	// Labels is the listener context map (audit + metadata rules).
	Labels map[string]string `yaml:"labels"`
	// CredentialPool rotates upstream credentials (http/mcp/ssh).
	CredentialPool *credentialPoolYAML `yaml:"credential_pool"`
	// GoogleIdentity enables Google ID-token caller auth (http/mcp).
	GoogleIdentity *googleIdentityYAML `yaml:"google_identity"`
	// PolicyOverride adds tighten-only Safety Rules for this listener.
	PolicyOverride *policyOverrideYAML `yaml:"policy_override"`
	// MaskOverride adds tighten-only masking (http/mcp).
	MaskOverride *maskOverrideYAML `yaml:"mask_override"`
}

// simpleShared is the mask:/policy: state every simple listener shares.
type simpleShared struct {
	rulePolicy     safetyrules.Policy
	entities       []string
	anonymizers    map[string]any
	maskOff        bool
	holdAt         *int
	blockAt        *int
	approverToken  string
	approverListen string
	approvalTTL    string
	maxPending     *int
}

func sharedSimple(cfg nestedConfig) (simpleShared, error) {
	var sh simpleShared
	compiled, err := topLevelMaskRules(cfg)
	if err != nil {
		return sh, err
	}
	sh.anonymizers = compiled.anonymizers
	if cfg.Mask != nil {
		sh.entities = append(sh.entities, cfg.Mask.Entities...)
		sh.maskOff = cfg.Mask.Mode == ModeOff || (cfg.Mask.Enabled != nil && !*cfg.Mask.Enabled)
	} else {
		sh.entities = append(sh.entities, cfg.Masking.Entities...)
	}
	sh.entities = append(sh.entities, compiled.entities...)
	if cfg.Policy != nil {
		// marshalPolicy already validated mode/rules before
		// listeners translate; normalize for the HTTP entries.
		sh.rulePolicy, _ = rulePolicyYAML(cfg.Policy.Mode, cfg.Policy.Rules, "policy")
		sh.holdAt, sh.blockAt = cfg.Policy.HoldAt, cfg.Policy.BlockAt
		sh.approverListen, sh.approvalTTL, sh.maxPending = cfg.Policy.ApproverListen, cfg.Policy.ApprovalTTL, cfg.Policy.MaxPending
		if cfg.Policy.ApproverToken != nil {
			sh.approverToken, _ = cfg.Policy.ApproverToken.resolve()
		}
	}
	return sh, nil
}

// fieldSet names every protocol-specific field that is set, so a
// field on the wrong protocol is a clear error, never ignored.
func (l simpleListener) fieldSet() map[string]bool {
	return map[string]bool{
		"caller_name": l.CallerName != "", "caller_token": l.CallerToken != nil,
		"upstream_token": l.UpstreamToken != nil, "read_only": l.ReadOnly != nil,
		"write_action": l.WriteAction != "", "allowed_paths": len(l.AllowedPaths) > 0,
		"blocked_paths": len(l.BlockedPaths) > 0, "deny_words": len(l.DenyWords) > 0,
		"allow_tools": len(l.AllowTools) > 0, "hold_tools": len(l.HoldTools) > 0,
		"block_tools": len(l.BlockTools) > 0, "upstream_user": l.UpstreamUser != "",
		"upstream_password": l.UpstreamPassword != nil, "upstream_key_file": l.UpstreamKeyFile != "",
		"upstream_host_key": l.UpstreamHostKey != "", "host_key_file": l.HostKeyFile != "",
		"caller_password": l.CallerPassword != nil, "authorized_keys": len(l.AuthorizedKeys) > 0,
		"blocked_patterns": len(l.BlockedPatterns) > 0, "hold_patterns": len(l.HoldPatterns) > 0,
		"approver_listen": l.ApproverListen != "", "credential_exchange_url": l.CredentialExchangeURL != "",
		"client_tls_self_signed": l.ClientTLSSelfSigned != nil,
		"client_tls_cert_file":   l.ClientTLSCertFile != "", "client_tls_key_file": l.ClientTLSKeyFile != "",
		"identity_header": l.IdentityHeader != "", "passthrough_users": len(l.PassthroughUsers) > 0,
		"credential_pool": l.CredentialPool != nil, "google_identity": l.GoogleIdentity != nil,
		"mask_override": l.MaskOverride != nil,
	}
}

var simpleAllowedFields = map[string][]string{
	"http":       {"caller_name", "caller_token", "upstream_token", "read_only", "write_action", "allowed_paths", "blocked_paths", "deny_words", "identity_header", "passthrough_users", "credential_pool", "google_identity", "mask_override"},
	"mcp":        {"caller_name", "caller_token", "upstream_token", "allow_tools", "hold_tools", "block_tools", "identity_header", "passthrough_users", "credential_pool", "google_identity", "mask_override"},
	"ssh":        {"caller_name", "upstream_user", "upstream_password", "upstream_key_file", "upstream_host_key", "host_key_file", "caller_password", "authorized_keys", "blocked_patterns", "hold_patterns", "approver_listen", "credential_pool"},
	"kubernetes": {"credential_exchange_url", "client_tls_self_signed", "client_tls_cert_file", "client_tls_key_file"},
}

func (l simpleListener) rejectForeignFields(i int, protocol string) error {
	allowed := map[string]bool{}
	for _, f := range simpleAllowedFields[protocol] {
		allowed[f] = true
	}
	for field, set := range l.fieldSet() {
		if set && !allowed[field] {
			return fmt.Errorf("listeners[%d]: %s does not apply to protocol %s; remove it (see docs/sidecar.md)", i, field, protocol)
		}
	}
	return nil
}

func resolveRef(ref *secretRef, source string) (string, error) {
	if ref == nil {
		return "", nil
	}
	v, err := ref.resolve()
	if err != nil {
		return "", fmt.Errorf("%s: %w", source, err)
	}
	return v, nil
}

func (sh simpleShared) masking() map[string]any {
	m := map[string]any{}
	if sh.maskOff {
		m["enabled"] = false
	}
	if len(sh.entities) > 0 {
		m["entities"] = sh.entities
	}
	if len(sh.anonymizers) > 0 {
		m["anonymizers"] = sh.anonymizers
	}
	return m
}

func (sh simpleShared) analyzer() map[string]any {
	a := map[string]any{}
	if sh.holdAt != nil {
		a["holdAt"] = *sh.holdAt
	}
	if sh.blockAt != nil {
		a["blockAt"] = *sh.blockAt
	}
	return a
}

// listenerOptions resolves this entry's shared knobs, failing closed
// on any invalid cap/timeout/network/TLS/header combination.
func (l simpleListener) listenerOptions(src, protocol string) (listeneropts.Options, error) {
	opts := listeneropts.Options{
		MaxConns: l.MaxConns, IdleTimeout: l.IdleTimeout, Network: l.Network,
		IdentityHeader: l.IdentityHeader, PassthroughUsers: l.PassthroughUsers,
		Labels: l.Labels, MaskOverride: l.MaskOverride.resolve(),
	}
	pool, err := l.CredentialPool.resolve(src + ".credential_pool")
	if err != nil {
		return opts, err
	}
	opts.CredentialPool = pool
	if l.GoogleIdentity != nil {
		opts.GoogleIdentity = &identity.GoogleConfig{
			Audience: l.GoogleIdentity.Audience, AllowedDomains: l.GoogleIdentity.AllowedDomains,
			Caller: l.GoogleIdentity.Caller, JWKSURL: l.GoogleIdentity.JWKSURL,
		}
		// The simple schema has one caller entry; Google subjects
		// map to it unless google_identity.caller names it.
		if opts.GoogleIdentity.Caller == "" {
			opts.GoogleIdentity.Caller = l.CallerName
			if opts.GoogleIdentity.Caller == "" {
				opts.GoogleIdentity.Caller = "caller"
			}
		}
	}
	pol, err := l.PolicyOverride.resolve(src + ".policy_override")
	if err != nil {
		return opts, err
	}
	opts.PolicyOverride = pol
	if l.CallerToken != nil {
		opts.CallerTokenHeader = l.CallerToken.Header
	}
	if l.DownstreamTLS != nil {
		if protocol == "kubernetes" && ((l.ClientTLSSelfSigned != nil && *l.ClientTLSSelfSigned) ||
			l.ClientTLSCertFile != "" || l.ClientTLSKeyFile != "") {
			return opts, fmt.Errorf("%s: set only one of downstream_tls or client_tls_* for protocol kubernetes", src)
		}
		if protocol == "ssh" {
			return opts, fmt.Errorf("%s: downstream_tls does not apply to protocol ssh (SSH is already encrypted; remove it)", src)
		}
		tls, err := resolveDownstreamTLS(l.DownstreamTLS.Cert, l.DownstreamTLS.Key,
			l.DownstreamTLS.CertFile, l.DownstreamTLS.KeyFile, src+".downstream_tls")
		if err != nil {
			return opts, err
		}
		opts.DownstreamTLS = tls
	}
	if err := opts.Validate(l.Listen); err != nil {
		return opts, fmt.Errorf("%s: %w", src, err)
	}
	return opts, nil
}

// optsSet reports whether any shared knob was configured, so default
// listeners do not grow a listener-options entry.
func optsSet(o listeneropts.Options) bool {
	return o.MaxConns != nil || o.IdleTimeout != "" || o.Network != "" ||
		o.DownstreamTLS != nil || o.IdentityHeader != "" ||
		o.CallerTokenHeader != "" || len(o.PassthroughUsers) > 0 ||
		len(o.Labels) > 0 || o.CredentialPool != nil || o.GoogleIdentity != nil ||
		o.PolicyOverride != nil || o.MaskOverride != nil
}

// mergeOpts flattens opts into a listener JSON entry (maxConns,
// idleTimeout, network, downstreamTls, identityHeader,
// callerTokenHeader, passthroughUsers).
func mergeOpts(entry map[string]any, opts listeneropts.Options) {
	if !optsSet(opts) {
		return
	}
	b, _ := json.Marshal(opts)
	var flat map[string]any
	_ = json.Unmarshal(b, &flat)
	for k, v := range flat {
		entry[k] = v
	}
}

// translateSimpleListeners resolves the unified listeners: list onto
// the same env values the advanced sections produce, so one Sidecar
// process binds databases, HTTP, MCP, SSH, and Kubernetes together.
func translateSimpleListeners(cfg nestedConfig, set func(key, value, source string) error) error {
	if len(cfg.Targets) > 0 {
		return fmt.Errorf("listeners and targets both set; keep one")
	}
	// One source per protocol: simple listeners: or advanced
	// agent.*Listeners, never both for the same protocol.
	for _, l := range cfg.Listeners {
		switch strings.ToLower(strings.TrimSpace(l.Protocol)) {
		case "http":
			if len(cfg.Agent.HTTPListeners) > 0 {
				return fmt.Errorf("listeners protocol http and agent.httpListeners both set; keep one")
			}
		case "mcp":
			if len(cfg.Agent.MCPListeners) > 0 {
				return fmt.Errorf("listeners protocol mcp and agent.mcpListeners both set; keep one")
			}
		case "ssh":
			if len(cfg.Agent.SSHListeners) > 0 {
				return fmt.Errorf("listeners protocol ssh and agent.sshListeners both set; keep one")
			}
		case "kubernetes", "k8s":
			if cfg.Agent.K8s.APIListenAddr != "" {
				return fmt.Errorf("listeners protocol kubernetes and agent.k8s.apiListenAddr both set; keep one")
			}
		}
	}
	sh, err := sharedSimple(cfg)
	if err != nil {
		return err
	}
	seenListen := map[string]string{}
	if sh.approverListen != "" {
		seenListen[sh.approverListen] = "policy.approver_listen"
	}
	seenName := map[string]int{}
	var targets []map[string]string
	var httpList, mcpList, sshList []map[string]any
	listenerOptions := map[string]listeneropts.Options{}
	dbSeeded, k8sSeen := false, false
	for i, l := range cfg.Listeners {
		protocol := strings.ToLower(strings.TrimSpace(l.Protocol))
		if protocol == "k8s" {
			protocol = "kubernetes"
		}
		switch protocol {
		case "postgres", "mysql", "mongodb", "mongo", "mssql", "snowflake", "http", "mcp", "ssh", "kubernetes":
		default:
			return fmt.Errorf("listeners[%d]: unsupported protocol %q (want postgres, mysql, mongodb, mssql, http, mcp, ssh, or kubernetes)", i, l.Protocol)
		}
		if l.Listen == "" || l.Upstream == "" {
			return fmt.Errorf("listeners[%d]: listen and upstream are required", i)
		}
		name := l.Name
		if name == "" {
			name = protocol
		}
		if prev, dup := seenListen[l.Listen]; dup {
			return fmt.Errorf("listeners[%d]: listen %q already used by %s; each listener needs its own listen address", i, l.Listen, prev)
		}
		seenListen[l.Listen] = fmt.Sprintf("listeners[%d]", i)
		if prev, dup := seenName[name]; dup {
			return fmt.Errorf("listeners[%d]: name %q already used by listeners[%d]; give each listener a unique name", i, name, prev)
		}
		seenName[name] = i
		if err := l.rejectForeignFields(i, protocol); err != nil {
			return err
		}
		src := fmt.Sprintf("listeners[%d]", i)
		opts, err := l.listenerOptions(src, protocol)
		if err != nil {
			return err
		}
		// Tighten-only overrides, checked against the global
		// policy/mask at config time (and again at runtime merge).
		effectivePolicy := sh.rulePolicy
		if opts.PolicyOverride != nil {
			merged, err := safetyrules.MergeTighten(sh.rulePolicy, *opts.PolicyOverride)
			if err != nil {
				return fmt.Errorf("%s.policy_override: %w", src, err)
			}
			effectivePolicy = merged
		}
		if opts.MaskOverride != nil {
			if err := listeneropts.CheckMaskTighten(sh.entities, opts.MaskOverride.Entities); err != nil {
				return fmt.Errorf("%s: %w", src, err)
			}
		}
		callerName := l.CallerName
		if callerName == "" {
			callerName = "caller"
		}
		switch protocol {
		case "postgres", "mysql", "mongodb", "mongo", "mssql", "snowflake":
			targets = append(targets, map[string]string{"name": name, "addr": l.Upstream, "db_type": protocol, "listen": l.Listen})
			if optsSet(opts) {
				listenerOptions[name] = opts
			}
			if !dbSeeded {
				dbSeeded = true
				for _, pair := range [][2]string{
					{"CURLIX_AGENT_UPSTREAM", l.Upstream},
					{"CURLIX_AGENT_DB_TYPE", protocol},
					{"CURLIX_AGENT_LISTEN", l.Listen},
				} {
					if err := set(pair[0], pair[1], src); err != nil {
						return err
					}
				}
			}
		case "http", "mcp":
			if l.CallerToken == nil && l.GoogleIdentity == nil {
				return fmt.Errorf("%s: protocol %s needs caller_token ({env: NAME} or {file: /path}) or google_identity; no anonymous access", src, protocol)
			}
			if l.CredentialPool != nil && l.UpstreamToken != nil {
				return fmt.Errorf("%s: set only one of upstream_token or credential_pool", src)
			}
			if u, err := url.Parse(l.Upstream); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
				return fmt.Errorf("%s: upstream %q must be an http(s) URL without embedded credentials", src, l.Upstream)
			}
			callerToken := ""
			if l.CallerToken != nil {
				var err error
				callerToken, err = l.CallerToken.resolve(src + ".caller_token")
				if err != nil {
					return err
				}
			}
			upstreamToken, err := resolveRef(l.UpstreamToken, src+".upstream_token")
			if err != nil {
				return err
			}
			entry := map[string]any{
				"name": name, "listen": l.Listen, "upstream": l.Upstream,
				"callers": []map[string]any{{"name": callerName, "token": callerToken}},
				"masking": sh.masking(), "analyzer": sh.analyzer(),
			}
			mergeOpts(entry, opts)
			if upstreamToken != "" {
				entry["upstreamToken"] = upstreamToken
			}
			if sh.approverToken != "" {
				entry["approverToken"] = sh.approverToken
			}
			if sh.approvalTTL != "" {
				entry["approvalTtl"] = sh.approvalTTL
			}
			if sh.maxPending != nil {
				entry["maxPending"] = *sh.maxPending
			}
			if protocol == "http" {
				if len(sh.rulePolicy.Rules) > 0 || sh.rulePolicy.Mode == safetyrules.ModeObserve {
					if effectivePolicy.HasHoldFor(safetyrules.TypeHTTPResource, safetyrules.TypeHTTPStatus,
						safetyrules.TypeHTTPHeader, safetyrules.TypePII, safetyrules.TypeMetadata) &&
						sh.approverToken == "" {
						return fmt.Errorf("%s: a hold Safety Rule in policy.rules/policy_override needs policy.approver_token so a human can decide", src)
					}
					entry["rulePolicy"] = sh.rulePolicy
				} else if effectivePolicy.HasHoldFor(safetyrules.TypeHTTPResource, safetyrules.TypeHTTPStatus,
					safetyrules.TypeHTTPHeader, safetyrules.TypePII, safetyrules.TypeMetadata) && sh.approverToken == "" {
					return fmt.Errorf("%s: a hold Safety Rule in policy_override needs policy.approver_token so a human can decide", src)
				}
				rules := map[string]any{}
				if l.ReadOnly != nil {
					rules["readOnly"] = *l.ReadOnly
				}
				if l.WriteAction != "" {
					rules["writeAction"] = l.WriteAction
				}
				if len(l.AllowedPaths) > 0 {
					rules["allowedPaths"] = l.AllowedPaths
				}
				if len(l.BlockedPaths) > 0 {
					rules["blockedPaths"] = l.BlockedPaths
				}
				if len(l.DenyWords) > 0 {
					rules["denyWords"] = l.DenyWords
				}
				entry["callers"].([]map[string]any)[0]["safetyRules"] = rules
				httpList = append(httpList, entry)
			} else {
				var tools []map[string]any
				for _, group := range []struct {
					names  []string
					action string
				}{{l.AllowTools, "allow"}, {l.HoldTools, "hold"}, {l.BlockTools, "block"}} {
					for _, tool := range group.names {
						tools = append(tools, map[string]any{"name": tool, "action": group.action})
					}
				}
				if len(sh.rulePolicy.Rules) > 0 || sh.rulePolicy.Mode == safetyrules.ModeObserve {
					entry["rulePolicy"] = sh.rulePolicy
				}
				if effectivePolicy.HasHoldFor(safetyrules.TypeMCPTool, safetyrules.TypeMetadata, safetyrules.TypePII) &&
					sh.approverToken == "" {
					return fmt.Errorf("%s: a hold Safety Rule in policy.rules/policy_override needs policy.approver_token so a human can decide", src)
				}
				entry["tools"] = tools
				entry["defaultAction"] = "block"
				mcpList = append(mcpList, entry)
			}
		case "ssh":
			if l.CredentialPool != nil && (l.UpstreamUser != "" || l.UpstreamPassword != nil) {
				return fmt.Errorf("%s: set only one of upstream_user/upstream_password or credential_pool", src)
			}
			if l.CredentialPool == nil && l.UpstreamUser == "" {
				return fmt.Errorf("%s: protocol ssh needs upstream_user (or credential_pool)", src)
			}
			if l.CredentialPool == nil && l.UpstreamPassword == nil && l.UpstreamKeyFile == "" {
				return fmt.Errorf("%s: protocol ssh needs upstream_password ({env:}/{file:}), upstream_key_file, or credential_pool", src)
			}
			if l.UpstreamHostKey == "" {
				return fmt.Errorf("%s: protocol ssh needs upstream_host_key (pinned OpenSSH host key line); no unverified upstream", src)
			}
			if l.CallerPassword == nil && len(l.AuthorizedKeys) == 0 {
				return fmt.Errorf("%s: protocol ssh needs caller_password ({env:}/{file:}) or authorized_keys; no anonymous access", src)
			}
			needsGate := len(l.HoldPatterns) > 0 || sh.holdAt != nil ||
				effectivePolicy.HasHoldFor(safetyrules.TypeSSHCommand, safetyrules.TypeMetadata, safetyrules.TypePII)
			if needsGate && (sh.approverToken == "" || l.ApproverListen == "") {
				return fmt.Errorf("%s: held SSH commands need policy.approver_token and this listener's approver_listen (its own port, e.g. 127.0.0.1:18092)", src)
			}
			if l.ApproverListen != "" {
				if prev, dup := seenListen[l.ApproverListen]; dup {
					return fmt.Errorf("%s: approver_listen %q already used by %s; each approver needs its own listen address", src, l.ApproverListen, prev)
				}
				seenListen[l.ApproverListen] = src + ".approver_listen"
			}
			upstreamPassword, err := resolveRef(l.UpstreamPassword, src+".upstream_password")
			if err != nil {
				return err
			}
			callerPassword, err := resolveRef(l.CallerPassword, src+".caller_password")
			if err != nil {
				return err
			}
			caller := map[string]any{"name": callerName}
			if len(l.AuthorizedKeys) > 0 {
				caller["authorizedKeys"] = l.AuthorizedKeys
			}
			if callerPassword != "" {
				caller["password"] = callerPassword
			}
			entry := map[string]any{
				"name": name, "listen": l.Listen, "upstream": l.Upstream,
				"upstreamUser": l.UpstreamUser, "upstreamHostKey": l.UpstreamHostKey,
				"callers": []map[string]any{caller},
			}
			mergeOpts(entry, opts)
			if upstreamPassword != "" {
				entry["upstreamPassword"] = upstreamPassword
			}
			if l.UpstreamKeyFile != "" {
				entry["upstreamKeyFile"] = l.UpstreamKeyFile
			}
			if l.HostKeyFile != "" {
				entry["hostKeyFile"] = l.HostKeyFile
			}
			if len(sh.rulePolicy.Rules) > 0 || sh.rulePolicy.Mode == safetyrules.ModeObserve {
				entry["rulePolicy"] = sh.rulePolicy
			}
			if len(l.BlockedPatterns) > 0 {
				entry["blockedPatterns"] = l.BlockedPatterns
			}
			if len(l.HoldPatterns) > 0 {
				entry["holdPatterns"] = l.HoldPatterns
			}
			if sh.holdAt != nil {
				entry["holdAt"] = *sh.holdAt
			}
			if sh.blockAt != nil {
				entry["blockAt"] = *sh.blockAt
			}
			if sh.approverToken != "" {
				entry["approverToken"] = sh.approverToken
			}
			if l.ApproverListen != "" {
				entry["approverListen"] = l.ApproverListen
			}
			if sh.approvalTTL != "" {
				entry["approvalTtl"] = sh.approvalTTL
			}
			if sh.maxPending != nil {
				entry["maxPending"] = *sh.maxPending
			}
			sshList = append(sshList, entry)
		case "kubernetes":
			if k8sSeen {
				return fmt.Errorf("%s: only one kubernetes listener per Sidecar; remove the extra entry", src)
			}
			k8sSeen = true
			if l.CredentialExchangeURL == "" {
				return fmt.Errorf("%s: protocol kubernetes needs credential_exchange_url (session token exchange; no unauthenticated API access)", src)
			}
			selfSigned := l.ClientTLSSelfSigned != nil && *l.ClientTLSSelfSigned
			// downstream_tls + client_tls_* together was already
			// rejected in listenerOptions above.
			if opts.DownstreamTLS == nil && !selfSigned && (l.ClientTLSCertFile == "" || l.ClientTLSKeyFile == "") {
				return fmt.Errorf("%s: protocol kubernetes needs downstream_tls, client_tls_cert_file + client_tls_key_file, or client_tls_self_signed: true", src)
			}
			if optsSet(opts) {
				// The k8s engine terminates downstream TLS itself;
				// opts carry cap/idle/network plus the TLS pair it
				// must use (see RunK8sAPIListener).
				listenerOptions[name] = opts
			}
			for _, pair := range [][2]string{
				{"CURLIX_AGENT_K8S_API_LISTEN_ADDR", l.Listen},
				{"CURLIX_AGENT_K8S_LISTENER_NAME", name},
				{"CURLIX_AGENT_K8S_API_UPSTREAM_ADDR", l.Upstream},
				{"CURLIX_AGENT_K8S_CREDENTIAL_EXCHANGE_URL", l.CredentialExchangeURL},
				{"CURLIX_AGENT_K8S_CLIENT_TLS_CERT_FILE", l.ClientTLSCertFile},
				{"CURLIX_AGENT_K8S_CLIENT_TLS_KEY_FILE", l.ClientTLSKeyFile},
			} {
				if err := set(pair[0], pair[1], src); err != nil {
					return err
				}
			}
			if selfSigned {
				// First writer: a conflicting env: value errors later.
				_ = set("CURLIX_AGENT_K8S_CLIENT_TLS_SELF_SIGNED", "true", src)
			}
		}
	}
	if len(targets) > 0 {
		b, _ := json.Marshal(targets)
		_ = set("CURLIX_AGENT_TARGETS", string(b), "listeners")
	}
	if len(listenerOptions) > 0 {
		b, _ := json.Marshal(listenerOptions)
		_ = set(ListenerOptionsEnvKey, string(b), "listeners")
	}
	for _, group := range []struct {
		key  string
		list []map[string]any
	}{
		{"CURLIX_AGENT_HTTP_LISTENERS", httpList},
		{"CURLIX_AGENT_MCP_LISTENERS", mcpList},
		{"CURLIX_AGENT_SSH_LISTENERS", sshList},
	} {
		if len(group.list) > 0 {
			b, _ := json.Marshal(group.list)
			_ = set(group.key, string(b), "listeners")
		}
	}
	return nil
}
