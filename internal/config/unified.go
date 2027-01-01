package config

// Curlix: one binary (curlix) with roles sidecar (Curlix Sidecar, the
// default: one process next to the resource, local listeners only, no
// Gateway or control plane), agent (Curlix Agent, customer network,
// dials out), and gateway (Curlix Gateway, central). Curlix Cloud is the
// separate managed service the Gateway talks to; it is not a role of
// this binary.
//
// Configuration precedence, highest first:
//
//	CLI flags > CURLIX_AGENT_*/CURLIX_GATEWAY_* env
//	          > YAML config file (curlix.yaml, simple schema)
//	          > built-in defaults
//
// Canonical names only: no aliases for the binary, roles, env,
// YAML, DSN scheme (curlix://?agent_id=), or image.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"context"
	"github.com/curlix-io/curlix/internal/listeneropts"
	"github.com/curlix-io/curlix/internal/mask"
	"github.com/curlix-io/curlix/internal/safetyrules"
	"github.com/curlix-io/curlix/internal/secretref"
	"gopkg.in/yaml.v3"
)

// Canonical roles.
const (
	RoleSidecar = "sidecar"
	RoleAgent   = "agent"
	RoleGateway = "gateway"
)

// NormalizeRole validates a role argument: sidecar, agent, or gateway
// only. ok=false for anything else.
func NormalizeRole(role string) (canonical string, ok bool) {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case "sidecar":
		return RoleSidecar, true
	case "agent":
		return RoleAgent, true
	case "gateway":
		return RoleGateway, true
	}
	return "", false
}

// CanonicalEnvName reports whether name is a canonical
// CURLIX_AGENT_*/CURLIX_GATEWAY_* env name.
func CanonicalEnvName(name string) (string, bool) {
	name = strings.TrimSpace(name)
	if strings.HasPrefix(name, "CURLIX_AGENT_") || strings.HasPrefix(name, "CURLIX_GATEWAY_") {
		return name, true
	}
	return "", false
}

// --- resolution state -------------------------------------------------------

type sourcedValue struct {
	value  string
	source string // human-readable origin, e.g. "yaml identity.orgId"
}

var (
	resolveMu    sync.Mutex
	cliOverrides = map[string]sourcedValue{}
	yamlValues   = map[string]sourcedValue{}
	yamlRole     string
	yamlPath     string
	yamlHash     string
	yamlWarnings []string
	resolvedSrc  = map[string]string{}
)

// SetCLIOverrides installs CLI-flag values (highest precedence). Keys are
// env names; sources describe the flag, e.g. "cli --org-id".
func SetCLIOverrides(values map[string]string, sources map[string]string) {
	resolveMu.Lock()
	defer resolveMu.Unlock()
	for k, v := range values {
		if strings.TrimSpace(v) == "" {
			continue
		}
		src := sources[k]
		if src == "" {
			src = "cli"
		}
		cliOverrides[k] = sourcedValue{value: v, source: src}
	}
}

// ResetResolutionForTest clears CLI/YAML resolution state. Test helper.
func ResetResolutionForTest() {
	resolveMu.Lock()
	defer resolveMu.Unlock()
	cliOverrides = map[string]sourcedValue{}
	yamlValues = map[string]sourcedValue{}
	yamlRole, yamlPath, yamlHash = "", "", ""
	yamlWarnings = nil
	resolvedSrc = map[string]string{}
}

// ConfigFileFromEnv returns the config path named by env, if any:
// CURLIX_AGENT_CONFIG, then
// CURLIX_GATEWAY_CONFIG.
func ConfigFileFromEnv() string {
	for _, n := range []string{"CURLIX_AGENT_CONFIG", "CURLIX_GATEWAY_CONFIG"} {
		if v := strings.TrimSpace(os.Getenv(n)); v != "" {
			return v
		}
	}
	return ""
}

// ConfigWarnings returns operator warnings collected so far (secrets in YAML, ...).
func ConfigWarnings() []string {
	resolveMu.Lock()
	defer resolveMu.Unlock()
	return append([]string(nil), yamlWarnings...)
}

// resolveEnv is the single lookup behind env()/pemFromEnv()/LookupEnv.
func resolveEnv(key string) (string, string, bool) {
	resolveMu.Lock()
	defer resolveMu.Unlock()
	if v, ok := cliOverrides[key]; ok {
		resolvedSrc[key] = v.source
		return v.value, v.source, true
	}
	for _, name := range []string{key} {
		if raw, ok := os.LookupEnv(name); ok && strings.TrimSpace(raw) != "" {
			src := "env " + name
			resolvedSrc[key] = src
			return strings.TrimSpace(raw), src, true
		}
	}
	if v, ok := yamlValues[key]; ok {
		resolvedSrc[key] = v.source
		return v.value, v.source, true
	}
	return "", "", false
}

// LookupEnv resolves a env key through CLI > agent env > env >
// YAML. Exported for internal/dispatch, which reads its own env names.
func LookupEnv(key string) string {
	v, _, _ := resolveEnv(key)
	return v
}

// YAMLRole returns the role inferred from the loaded YAML file, if any.
func YAMLRole() string {
	resolveMu.Lock()
	defer resolveMu.Unlock()
	return yamlRole
}

// --- YAML loading -----------------------------------------------------------

// secretRef is a YAML secret reference: exactly one of env/file/ssm/
// secretsManager/vault. Inline secret strings are rejected. Store
// references carry a path only ({ssm: /curlix/prod/llm-key},
// {secretsManager: curlix/prod/llm#api_key},
// {vault: secret/data/curlix/llm#api_key}); this customer-side
// process resolves them with the customer's own identity.
type secretRef struct {
	Env            string `yaml:"env"`
	File           string `yaml:"file"`
	SSM            string `yaml:"ssm"`
	SecretsManager string `yaml:"secretsManager"`
	Vault          string `yaml:"vault"`
}

func (s *secretRef) kindRef() (string, string) {
	switch {
	case s.Env != "":
		return "env", s.Env
	case s.File != "":
		return "file", s.File
	case s.SSM != "":
		return "ssm", s.SSM
	case s.SecretsManager != "":
		return "secretsManager", s.SecretsManager
	case s.Vault != "":
		return "vault", s.Vault
	}
	return "", ""
}

func (s *secretRef) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.MappingNode {
		return fmt.Errorf("secrets must be a reference ({env: NAME}, {file: /path}, {ssm: /path}, {secretsManager: name#key}, or {vault: path#key}), not an inline value")
	}
	var raw map[string]string
	dec := yaml.NewDecoder(bytes.NewReader(mustMarshalNode(node)))
	if err := dec.Decode(&raw); err != nil {
		return err
	}
	for k, v := range raw {
		switch k {
		case "env":
			s.Env = v
		case "file":
			s.File = v
		case "ssm":
			s.SSM = v
		case "secretsManager", "secrets_manager":
			s.SecretsManager = v
		case "vault":
			s.Vault = v
		default:
			return fmt.Errorf("unknown secret reference kind %q (use env, file, ssm, secretsManager, or vault)", k)
		}
	}
	set := 0
	for _, v := range []string{s.Env, s.File, s.SSM, s.SecretsManager, s.Vault} {
		if v != "" {
			set++
		}
	}
	if set != 1 {
		return fmt.Errorf("secret reference must set exactly one of env/file/ssm/secretsManager/vault")
	}
	kind, ref := s.kindRef()
	return secretref.Validate(kind, ref)
}

func mustMarshalNode(node *yaml.Node) []byte {
	b, err := yaml.Marshal(node)
	if err != nil {
		return nil
	}
	return b
}

func (s *secretRef) resolve() (string, error) {
	if s == nil {
		return "", nil
	}
	kind, ref := s.kindRef()
	return secretref.Resolve(context.Background(), kind, ref)
}

// oidcYAML is the YAML shape of an OIDC caller/approver trust.
type oidcYAML struct {
	Issuer            string   `yaml:"issuer"`
	Audience          string   `yaml:"audience"`
	JWKSURL           string   `yaml:"jwksUrl"`
	Groups            []string `yaml:"groups"`
	GroupClaim        string   `yaml:"groupClaim"`
	AllowInsecureHTTP bool     `yaml:"allowInsecureHttp"`
}

// samlYAML is the YAML shape of a SAML login trust (agent.auth.saml).
// Certificates are public files; there is no inline PEM in YAML.
type samlYAML struct {
	EntityID          string   `yaml:"entityId"`
	ACSURL            string   `yaml:"acsUrl"`
	IdPEntityID       string   `yaml:"idpEntityId"`
	IdPSSOURL         string   `yaml:"idpSsoUrl"`
	IdPCertFile       string   `yaml:"idpCertFile"`
	SPCertFile        string   `yaml:"spCertFile"`
	Groups            []string `yaml:"groups"`
	GroupAttribute    string   `yaml:"groupAttribute"`
	AllowInsecureHTTP bool     `yaml:"allowInsecureHttp"`
}

// slackYAML is the simple-schema Slack approval block
// (policy.slack, snake_case). Secrets are refs only.
type slackYAML struct {
	BotToken        *secretRef `yaml:"bot_token"`
	SigningSecret   *secretRef `yaml:"signing_secret"`
	Channel         string     `yaml:"channel"`
	ApproverUserIDs []string   `yaml:"approver_user_ids"`
	APIBaseURL      string     `yaml:"api_base_url"`
}

// slackGateYAML is the advanced-schema Slack approval block
// (agent.statementGate.slack, camelCase). Secrets are refs only.
type slackGateYAML struct {
	BotToken        *secretRef `yaml:"botToken"`
	SigningSecret   *secretRef `yaml:"signingSecret"`
	Channel         string     `yaml:"channel"`
	ApproverUserIDs []string   `yaml:"approverUserIds"`
	APIBaseURL      string     `yaml:"apiBaseUrl"`
}

// llmYAML is the first-class LLM/NER labeller block (masking.llm,
// camelCase like the rest of the advanced masking section). Opt-in:
// absent means no LLM labelling and no behavior change; writing the
// block enables it unless enabled: false. The model only proposes
// labels (SourceProposed) — proposals never redact on their own and
// the deterministic masking/policy floor is unchanged. The API key
// is a secret reference only; inline values are rejected by
// secretRef. Endpoint is operator-configured (a private/customer
// endpoint is the intended deployment, like masking.analyzeUrl);
// cloud-metadata hosts are rejected, URL credentials/fragments too.
type llmYAML struct {
	Enabled       *bool      `yaml:"enabled"`
	Endpoint      string     `yaml:"endpoint"`
	Model         string     `yaml:"model"`
	Categories    []string   `yaml:"categories"`
	APIKey        *secretRef `yaml:"apiKey"`
	MinConfidence *float64   `yaml:"minConfidence"`
	Timeout       string     `yaml:"timeout"`
}

// policyRuleYAML is one typed Safety Rule (policy.rules[] in the
// simple schema; the same entry shape under
// agent.statementGate.rules and agent.httpListeners[].rulePolicy.rules
// in the advanced form). Exactly the fields for its type may be set;
// validation is internal/safetyrules, shared with the gate and the
// HTTP listener so YAML, JSON, and runtime agree.
type policyRuleYAML struct {
	Name      string   `yaml:"name"`
	Type      string   `yaml:"type"` // table | http_resource | http_status | http_header | pii | metadata
	Message   string   `yaml:"message"`
	Action    string   `yaml:"action"` // deny (default) | hold
	Table     string   `yaml:"table"`
	Access    string   `yaml:"access"` // read | write (empty: both)
	Resource  string   `yaml:"resource"`
	Method    string   `yaml:"method"`
	Status    *int     `yaml:"status"`
	Statuses  []int    `yaml:"statuses"`
	Header    string   `yaml:"header"`
	Value     string   `yaml:"value"`
	Phase     string   `yaml:"phase"` // request | response (http_header; empty: both)
	Entities  []string `yaml:"entities"`
	Key       string   `yaml:"key"`
	Tool      string   `yaml:"tool"`      // mcp_tool pattern
	Command   string   `yaml:"command"`   // ssh_command pattern
	Verb      string   `yaml:"verb"`      // kubernetes verb
	Namespace string   `yaml:"namespace"` // kubernetes namespace pattern
}

func (r policyRuleYAML) rule() safetyrules.Rule {
	out := safetyrules.Rule{
		Name: r.Name, Type: r.Type, Message: r.Message, Action: r.Action,
		Table: r.Table, Access: r.Access, Resource: r.Resource,
		Method: r.Method, Statuses: r.Statuses, Header: r.Header,
		Value: r.Value, Phase: r.Phase, Entities: r.Entities, Key: r.Key,
		Tool: r.Tool, Command: r.Command, Verb: r.Verb, Namespace: r.Namespace,
	}
	if r.Status != nil {
		out.Status = *r.Status
	}
	return out
}

// rulePolicyYAML validates mode+rules from YAML and returns the
// normalized policy. Invalid rules fail config parsing (and
// --validate) closed, before any listener starts.
func rulePolicyYAML(mode string, rules []policyRuleYAML, source string) (safetyrules.Policy, error) {
	pol := safetyrules.Policy{Mode: mode}
	for _, r := range rules {
		pol.Rules = append(pol.Rules, r.rule())
	}
	if err := pol.Validate(); err != nil {
		return safetyrules.Policy{}, fmt.Errorf("%s: %w", source, err)
	}
	return pol.Normalized(), nil
}

type nestedConfig struct {
	// Simple schema (canonical user-facing form): log_level, mask,
	// policy, listeners. No apiVersion/kind/role/mode boilerplate:
	// the CLI subcommand picks the role and the sections present
	// imply listener vs tunnel. Advanced sections below stay
	// optional for gateway/identity/protocol listeners.
	LogLevel string `yaml:"log_level"`
	Mask     *struct {
		Enabled  *bool    `yaml:"enabled"`
		Mode     string   `yaml:"mode"` // strict (default) | best-effort | off
		Entities []string `yaml:"entities"`
		Ignored  []string `yaml:"ignored"` // subtracted from entities/default set
		NER      *struct {
			Enabled   *bool  `yaml:"enabled"`
			ModelsDir string `yaml:"models_dir"`
			Threads   *int   `yaml:"threads"` // explicit value must be >= 1
		} `yaml:"ner"`
		Rules []simpleMaskRule `yaml:"rules"`
		// Columns declares any column/path sensitive for this
		// customer (unlimited): {match, entity, derived}.
		Columns []mask.ColumnRule `yaml:"columns"`
	} `yaml:"mask"`
	Policy *struct {
		Mode           string           `yaml:"mode"` // enforce (default) | observe (rules only; thresholds still enforce)
		Rules          []policyRuleYAML `yaml:"rules"`
		HoldAt         *int             `yaml:"hold_at"`
		BlockAt        *int             `yaml:"block_at"`
		ApproverToken  *secretRef       `yaml:"approver_token"`
		ApproverListen string           `yaml:"approver_listen"`
		ApprovalTTL    string           `yaml:"approval_ttl"`
		MaxPending     *int             `yaml:"max_pending"`
		Slack          *slackYAML       `yaml:"slack"`
	} `yaml:"policy"`
	// Listeners is the unified simple form: every popular resource
	// (databases, HTTP APIs, MCP, SSH, Kubernetes) as one list, all
	// bound by one Sidecar process. See simple_listeners.go.
	Listeners []simpleListener `yaml:"listeners"`
	// Plugins are safety rule / mask / judge hooks (wasm, http,
	// grpc); merged with agent.plugins. See docs/ssh-rdp-wasm.md.
	Plugins   []pluginYAML   `yaml:"plugins"`
	Analyzer  *analyzerYAML  `yaml:"analyzer"`
	Approvers *approversYAML `yaml:"approvers"`
	// Admin/Audit are the simple-schema local admin surface and
	// audit sink knobs (see admin_audit.go). Absent = off / stdout.
	Admin             *adminYAML     `yaml:"admin"`
	Audit             *auditYAML     `yaml:"audit"`
	Trust             *trustYAML     `yaml:"trust"`
	Telemetry         *telemetryYAML `yaml:"telemetry"`
	Reload            *reloadYAML    `yaml:"reload"`
	ControlPlaneFleet *fleetYAML     `yaml:"control_plane"`
	Identity          struct {
		OrgID       string     `yaml:"orgId"`
		AgentID     string     `yaml:"agentId"`
		Key         *secretRef `yaml:"key"`
		Token       *secretRef `yaml:"token"`
		TrustDomain string     `yaml:"trustDomain"`
		TLSDir      string     `yaml:"tlsDir"`
	} `yaml:"identity"`
	ControlPlane struct {
		URL   string     `yaml:"url"`
		Token *secretRef `yaml:"token"`
	} `yaml:"controlPlane"`
	Gateway struct {
		Addr         string     `yaml:"addr"`         // Agent call-home (enroll) endpoint
		EnrollAddr   string     `yaml:"enrollAddr"`   // enroll endpoint override
		DispatchAddr string     `yaml:"dispatchAddr"` // Gateway dispatch endpoint
		NativeAddr   string     `yaml:"nativeAddr"`   // native tunnel endpoint
		CABundleFile string     `yaml:"caBundleFile"`
		CABundle     *secretRef `yaml:"caBundle"` // public CA cert; ref form for consistency
		Insecure     *bool      `yaml:"insecure"`

		AgentListen      string `yaml:"agentListen"`
		RequireOrgID     *bool  `yaml:"requireOrgId"`
		SNIOrgResolution *bool  `yaml:"sniOrgResolution"`
		SNIOrgSuffix     string `yaml:"sniOrgSuffix"`
		MuxListen        string `yaml:"muxListen"`
		MuxRoutes        string `yaml:"muxRoutes"`
		Clients          []struct {
			Addr   string `yaml:"addr"`
			OrgID  string `yaml:"orgId"`
			Target string `yaml:"target"`
		} `yaml:"clients"`
		RateLimits struct {
			ClientConnPerMin *int `yaml:"clientConnPerMin"`
			OrgConnPerMin    *int `yaml:"orgConnPerMin"`
			OrgMaxConcurrent *int `yaml:"orgMaxConcurrentClients"`
			AgentConnPerMin  *int `yaml:"agentConnPerMin"`
		} `yaml:"rateLimits"`
		RedisURL *secretRef `yaml:"redisUrl"`
	} `yaml:"gateway"`
	Agent struct {
		Listen   string `yaml:"listen"`
		Upstream string `yaml:"upstream"`
		DBType   string `yaml:"dbType"`
		Inject   *bool  `yaml:"injectCredentials"`
		Exchange string `yaml:"credentialExchangeUrl"`
		K8s      struct {
			Kubeconfig      string `yaml:"kubeconfig"`
			Context         string `yaml:"context"`
			Binary          string `yaml:"binary"`
			APIListenAddr   string `yaml:"apiListenAddr"`
			APIUpstreamAddr string `yaml:"apiUpstreamAddr"`
		} `yaml:"k8s"`
		Dispatch struct {
			TargetsJSON string     `yaml:"targetsJson"`
			MaxSessions *int       `yaml:"maxSessions"`
			DBUser      string     `yaml:"dbUser"`
			DBPassword  *secretRef `yaml:"dbPassword"`
		} `yaml:"dispatch"`
		// HTTPListeners are managed-agent HTTP listeners (agent REST
		// proxy with caller identity, safety rules, response masking, and
		// local write approvals). See docs/http-listener.md.
		HTTPListeners []struct {
			Name                     string `yaml:"name"`
			Listen                   string `yaml:"listen"`
			listenerOptsYAMLAdvanced `yaml:",inline"`
			Upstream                 string     `yaml:"upstream"`
			UpstreamToken            *secretRef `yaml:"upstreamToken"`
			Callers                  []struct {
				Name         string     `yaml:"name"`
				Token        *secretRef `yaml:"token"`
				OIDC         *oidcYAML  `yaml:"oidc"`
				RequireGrant *bool      `yaml:"requireGrant"`
				SafetyRules  struct {
					ReadOnly       *bool    `yaml:"readOnly"`
					WriteAction    string   `yaml:"writeAction"` // block (default) | hold | allow
					AllowedPaths   []string `yaml:"allowedPaths"`
					BlockedPaths   []string `yaml:"blockedPaths"`
					AllowedMethods []string `yaml:"allowedMethods"`
					DenyWords      []string `yaml:"denyWords"`
				} `yaml:"safetyRules"`
			} `yaml:"callers"`
			Masking struct {
				Enabled  *bool              `yaml:"enabled"`
				Entities []string           `yaml:"entities"`
				Fields   []string           `yaml:"fields"`
				Rules    []advancedMaskRule `yaml:"rules"`
			} `yaml:"masking"`
			// Analyzer: local risk-score thresholds (1..100). Scoring
			// always runs into the audit record; holdAt/blockAt only
			// tighten safetyRules. See docs/http-listener.md.
			Analyzer struct {
				HoldAt  *int `yaml:"holdAt"`
				BlockAt *int `yaml:"blockAt"`
			} `yaml:"analyzer"`
			// RulePolicy: typed Safety Rules for this listener
			// (http_resource/http_status/http_header/pii/metadata).
			RulePolicy *struct {
				Mode  string           `yaml:"mode"`
				Rules []policyRuleYAML `yaml:"rules"`
			} `yaml:"rulePolicy"`
			ApproverToken              *secretRef `yaml:"approverToken"`
			ApproverOIDC               *oidcYAML  `yaml:"approverOidc"`
			ApprovalTTL                string     `yaml:"approvalTtl"`
			MaxPending                 *int       `yaml:"maxPending"`
			MaxRequestBytes            *int64     `yaml:"maxRequestBytes"`
			MaxResponseBytes           *int64     `yaml:"maxResponseBytes"`
			UpstreamTimeout            string     `yaml:"upstreamTimeout"`
			UpstreamInsecureSkipVerify *bool      `yaml:"upstreamInsecureSkipVerify"`
		} `yaml:"httpListeners"`
		// MCPListeners are governed MCP listeners (tool policy
		// allow/block/hold, exact-call approvals, response masking,
		// optional Slack/Teams approvals). See docs/mcp-listener.md.
		MCPListeners []struct {
			Name                     string `yaml:"name"`
			Listen                   string `yaml:"listen"`
			listenerOptsYAMLAdvanced `yaml:",inline"`
			Upstream                 string     `yaml:"upstream"`
			UpstreamToken            *secretRef `yaml:"upstreamToken"`
			Callers                  []struct {
				Name         string     `yaml:"name"`
				Token        *secretRef `yaml:"token"`
				RequireGrant *bool      `yaml:"requireGrant"`
			} `yaml:"callers"`
			Tools []struct {
				Name   string `yaml:"name"`
				Action string `yaml:"action"` // allow | block | hold
			} `yaml:"tools"`
			DefaultAction string `yaml:"defaultAction"` // block (default) | hold | allow
			RulePolicy    *struct {
				Mode  string           `yaml:"mode"`
				Rules []policyRuleYAML `yaml:"rules"`
			} `yaml:"rulePolicy"`
			// Analyzer: risk-score thresholds (1..100) tightening
			// tool policy; holdAt holds an allowed call for
			// exact-call approval, blockAt blocks it.
			Analyzer struct {
				HoldAt  *int `yaml:"holdAt"`
				BlockAt *int `yaml:"blockAt"`
			} `yaml:"analyzer"`
			Masking struct {
				Enabled  *bool              `yaml:"enabled"`
				Entities []string           `yaml:"entities"`
				Fields   []string           `yaml:"fields"`
				Rules    []advancedMaskRule `yaml:"rules"`
			} `yaml:"masking"`
			ApproverToken *secretRef `yaml:"approverToken"`
			Slack         *struct {
				BotToken        *secretRef `yaml:"botToken"`
				SigningSecret   *secretRef `yaml:"signingSecret"`
				Channel         string     `yaml:"channel"`
				ApproverUserIDs []string   `yaml:"approverUserIds"`
				APIBaseURL      string     `yaml:"apiBaseUrl"`
			} `yaml:"slack"`
			Teams *struct {
				AppID          string     `yaml:"appId"`
				AppPassword    *secretRef `yaml:"appPassword"`
				ServiceURL     string     `yaml:"serviceUrl"`
				ConversationID string     `yaml:"conversationId"`
				ApproverIDs    []string   `yaml:"approverIds"`
				TokenURL       string     `yaml:"tokenUrl"`
				Issuer         string     `yaml:"issuer"`
				JWKSURL        string     `yaml:"jwksUrl"`
			} `yaml:"teams"`
			ApprovalTTL                string `yaml:"approvalTtl"`
			MaxPending                 *int   `yaml:"maxPending"`
			MaxRequestBytes            *int64 `yaml:"maxRequestBytes"`
			MaxResponseBytes           *int64 `yaml:"maxResponseBytes"`
			UpstreamTimeout            string `yaml:"upstreamTimeout"`
			UpstreamInsecureSkipVerify *bool  `yaml:"upstreamInsecureSkipVerify"`
		} `yaml:"mcpListeners"`
		// GRPCListeners are generic gRPC proxy listeners (agent
		// proxy for any gRPC service: caller identity, method
		// safety rules, response masking, local write approvals).
		// See docs/grpc-listener.md.
		GRPCListeners []struct {
			Name          string     `yaml:"name"`
			Listen        string     `yaml:"listen"`
			Upstream      string     `yaml:"upstream"`
			UpstreamToken *secretRef `yaml:"upstreamToken"`
			Callers       []struct {
				Name         string     `yaml:"name"`
				Token        *secretRef `yaml:"token"`
				RequireGrant *bool      `yaml:"requireGrant"`
				SafetyRules  struct {
					ReadOnly       *bool    `yaml:"readOnly"`
					WriteAction    string   `yaml:"writeAction"` // block (default) | hold | allow
					AllowedMethods []string `yaml:"allowedMethods"`
					BlockedMethods []string `yaml:"blockedMethods"`
				} `yaml:"safetyRules"`
			} `yaml:"callers"`
			Masking struct {
				Enabled  *bool              `yaml:"enabled"`
				Entities []string           `yaml:"entities"`
				Fields   []int              `yaml:"fields"` // protobuf field numbers, any depth
				Strict   *bool              `yaml:"strict"`
				Rules    []advancedMaskRule `yaml:"rules"`
			} `yaml:"masking"`
			Analyzer struct {
				HoldAt  *int `yaml:"holdAt"`
				BlockAt *int `yaml:"blockAt"`
			} `yaml:"analyzer"`
			ApproverToken              *secretRef `yaml:"approverToken"`
			ApproverListen             string     `yaml:"approverListen"`
			ApprovalTTL                string     `yaml:"approvalTtl"`
			MaxPending                 *int       `yaml:"maxPending"`
			MaxMessageBytes            *int       `yaml:"maxMessageBytes"`
			UpstreamTLS                *bool      `yaml:"upstreamTls"`
			UpstreamCAFile             string     `yaml:"upstreamCaFile"`
			UpstreamServerName         string     `yaml:"upstreamServerName"`
			UpstreamInsecureSkipVerify *bool      `yaml:"upstreamInsecureSkipVerify"`
			ListenCertFile             string     `yaml:"listenCertFile"`
			ListenKeyFile              string     `yaml:"listenKeyFile"`
		} `yaml:"grpcListeners"`
		// SQLListeners are statement-gated SQL listeners for engines
		// reached over HTTP/REST statement interfaces (clickhouse,
		// oracle, spanner). See docs/sql-listeners.md.
		SQLListeners []struct {
			Name             string     `yaml:"name"`
			Dialect          string     `yaml:"dialect"` // clickhouse | oracle | spanner
			Listen           string     `yaml:"listen"`
			Upstream         string     `yaml:"upstream"`
			ClientToken      *secretRef `yaml:"clientToken"`
			UpstreamUser     string     `yaml:"upstreamUser"`
			UpstreamPassword *secretRef `yaml:"upstreamPassword"`
			UpstreamToken    *secretRef `yaml:"upstreamToken"`
			UpstreamDatabase string     `yaml:"upstreamDatabase"`
			WriteAction      string     `yaml:"writeAction"` // block (default) | hold | allow
			Masking          struct {
				Enabled  *bool              `yaml:"enabled"`
				Entities []string           `yaml:"entities"`
				Fields   []string           `yaml:"fields"`
				Rules    []advancedMaskRule `yaml:"rules"`
			} `yaml:"masking"`
			StatementGate *struct {
				Mode           string           `yaml:"mode"`
				Rules          []policyRuleYAML `yaml:"rules"`
				HoldAt         *int             `yaml:"holdAt"`
				BlockAt        *int             `yaml:"blockAt"`
				ApproverToken  *secretRef       `yaml:"approverToken"`
				ApproverListen string           `yaml:"approverListen"`
				ApprovalTTL    string           `yaml:"approvalTtl"`
				MaxPending     *int             `yaml:"maxPending"`
			} `yaml:"statementGate"`
			MaxRequestBytes            *int64 `yaml:"maxRequestBytes"`
			MaxResponseBytes           *int64 `yaml:"maxResponseBytes"`
			UpstreamTimeout            string `yaml:"upstreamTimeout"`
			UpstreamInsecureSkipVerify *bool  `yaml:"upstreamInsecureSkipVerify"`
		} `yaml:"sqlListeners"`
		// SSHListeners are governed SSH proxy listeners (caller
		// auth, command safety rules/holds, session recording).
		// See docs/ssh-rdp-wasm.md.
		SSHListeners []struct {
			Name                       string `yaml:"name"`
			Listen                     string `yaml:"listen"`
			listenerOptsYAMLAdvanced   `yaml:",inline"`
			Upstream                   string     `yaml:"upstream"`
			UpstreamUser               string     `yaml:"upstreamUser"`
			UpstreamPassword           *secretRef `yaml:"upstreamPassword"`
			UpstreamKeyFile            string     `yaml:"upstreamKeyFile"`
			UpstreamHostKey            string     `yaml:"upstreamHostKey"`
			UpstreamInsecureSkipVerify *bool      `yaml:"upstreamInsecureSkipVerify"`
			HostKeyFile                string     `yaml:"hostKeyFile"`
			Callers                    []struct {
				Name           string     `yaml:"name"`
				AuthorizedKeys []string   `yaml:"authorizedKeys"`
				Password       *secretRef `yaml:"password"`
			} `yaml:"callers"`
			BlockedPatterns []string `yaml:"blockedPatterns"`
			HoldPatterns    []string `yaml:"holdPatterns"`
			RulePolicy      *struct {
				Mode  string           `yaml:"mode"`
				Rules []policyRuleYAML `yaml:"rules"`
			} `yaml:"rulePolicy"`
			Analyzer struct {
				HoldAt  *int `yaml:"holdAt"`
				BlockAt *int `yaml:"blockAt"`
			} `yaml:"analyzer"`
			ApproverToken     *secretRef `yaml:"approverToken"`
			ApproverListen    string     `yaml:"approverListen"`
			ApprovalTTL       string     `yaml:"approvalTtl"`
			MaxPending        *int       `yaml:"maxPending"`
			AllowedSubsystems []string   `yaml:"allowedSubsystems"`
			AllowPortForward  *bool      `yaml:"allowPortForward"`
			DialTimeout       string     `yaml:"dialTimeout"`
			MaxSessions       *int       `yaml:"maxSessions"`
		} `yaml:"sshListeners"`
		// RDPListeners are governed RDP TCP proxy listeners
		// (connection-request policy, session metadata recording).
		// See docs/ssh-rdp-wasm.md.
		RDPListeners []struct {
			Name               string   `yaml:"name"`
			Listen             string   `yaml:"listen"`
			Upstream           string   `yaml:"upstream"`
			AllowedUsers       []string `yaml:"allowedUsers"`
			BlockedUsers       []string `yaml:"blockedUsers"`
			RequireNLA         *bool    `yaml:"requireNla"`
			Strict             *bool    `yaml:"strict"`
			HandshakeTimeout   string   `yaml:"handshakeTimeout"`
			DialTimeout        string   `yaml:"dialTimeout"`
			IdleTimeout        string   `yaml:"idleTimeout"`
			MaxSessionDuration string   `yaml:"maxSessionDuration"`
			MaxSessions        *int     `yaml:"maxSessions"`
		} `yaml:"rdpListeners"`
		// Plugins are safety rule/masking/judge hooks loaded by the
		// agent (see docs/ssh-rdp-wasm.md); merged with top-level
		// plugins:.
		Plugins []pluginYAML `yaml:"plugins"`
		// StatementGate holds risky native DB statements for local
		// approval (see docs/native-protocols.md).
		StatementGate *struct {
			Mode           string           `yaml:"mode"` // enforce (default) | observe
			Rules          []policyRuleYAML `yaml:"rules"`
			HoldAt         *int             `yaml:"holdAt"`
			BlockAt        *int             `yaml:"blockAt"`
			ApproverToken  *secretRef       `yaml:"approverToken"`
			ApproverListen string           `yaml:"approverListen"`
			ApprovalTTL    string           `yaml:"approvalTtl"`
			MaxPending     *int             `yaml:"maxPending"`
			StoreDir       string           `yaml:"storeDir"`
			Slack          *slackGateYAML   `yaml:"slack"`
		} `yaml:"statementGate"`
		// Recording captures governed calls to a local hash-chained
		// session log (see docs/recording-and-grants.md).
		Recording *struct {
			Enabled         *bool  `yaml:"enabled"`
			Dir             string `yaml:"dir"`
			Retention       string `yaml:"retention"`
			MaxSummaryBytes *int   `yaml:"maxSummaryBytes"`
		} `yaml:"recording"`
		// AccessGrants is the time-bound grant service: request,
		// approve/reject, expiry/revoke, fail-closed enforcement.
		AccessGrants *struct {
			Enabled        *bool      `yaml:"enabled"`
			Listen         string     `yaml:"listen"`
			Dir            string     `yaml:"dir"`
			ApproverToken  *secretRef `yaml:"approverToken"`
			RequesterToken *secretRef `yaml:"requesterToken"`
			ApproverOIDC   *oidcYAML  `yaml:"approverOidc"`
			MaxTTL         string     `yaml:"maxTtl"`
			DefaultTTL     string     `yaml:"defaultTtl"`
			RequestTTL     string     `yaml:"requestTtl"`
			Resources      []string   `yaml:"resources"`
		} `yaml:"accessGrants"`
		// Auth serves SAML login and SCIM provisioning on one listener
		// (see docs/identity.md). The SCIM token is a secret ref only.
		Auth *struct {
			Listen string    `yaml:"listen"`
			SAML   *samlYAML `yaml:"saml"`
			SCIM   *struct {
				Token *secretRef `yaml:"token"`
			} `yaml:"scim"`
		} `yaml:"auth"`
	} `yaml:"agent"`
	Targets []struct {
		Name                     string `yaml:"name"`
		Addr                     string `yaml:"addr"`
		Type                     string `yaml:"type"`
		DBType                   string `yaml:"dbType"`
		Listen                   string `yaml:"listen"`
		listenerOptsYAMLAdvanced `yaml:",inline"`
	} `yaml:"targets"`
	TLS struct {
		CABundleFile       string `yaml:"caBundleFile"`
		CertFile           string `yaml:"certFile"`
		KeyFile            string `yaml:"keyFile"`
		InsecureSkipVerify *bool  `yaml:"insecureSkipVerify"`
		UpstreamMode       string `yaml:"upstreamMode"`
		UpstreamCAFile     string `yaml:"upstreamCaFile"`
		UpstreamServerName string `yaml:"upstreamServerName"`
	} `yaml:"tls"`
	Masking struct {
		Mode         string             `yaml:"mode"`
		AnalyzeURL   string             `yaml:"analyzeUrl"`
		AnonymizeURL string             `yaml:"anonymizeUrl"`
		Language     string             `yaml:"language"`
		Entities     []string           `yaml:"entities"`
		Rules        []advancedMaskRule `yaml:"rules"`
		Columns      []mask.ColumnRule  `yaml:"columns"`
		Ignored      []string           `yaml:"ignored"` // subtracted from entities/default set
		NER          *struct {
			Enabled   *bool  `yaml:"enabled"`
			ModelsDir string `yaml:"modelsDir"`
			Threads   *int   `yaml:"threads"` // explicit value must be >= 1
		} `yaml:"ner"`
		AllowList []string `yaml:"allowList"`
		// AggregateCountPolicy is the floor for predicate-tainted
		// counts: allow | mask | withhold (empty = mask, fail closed).
		AggregateCountPolicy string `yaml:"aggregateCountPolicy"`
		// Bounds are admin-set inference/aggregate limits. YAML is
		// never machine-edited; learned state lives in the overlay.
		Bounds *struct {
			SmallGroupK         *int  `yaml:"smallGroupK"`
			AggregateBudget     *int  `yaml:"aggregateBudget"`
			ShadowEnabled       *bool `yaml:"shadowEnabled"`
			AllowModelLoosening *bool `yaml:"allowModelLoosening"`
		} `yaml:"bounds"`
		OverlayFile     string   `yaml:"overlayFile"`
		RecognizersFile string   `yaml:"recognizersFile"`
		LLM             *llmYAML `yaml:"llm"`
	} `yaml:"masking"`
	Observability struct {
		LogLevel              string `yaml:"logLevel"`
		SessionReplayEnabled  *bool  `yaml:"sessionReplayEnabled"`
		SessionReplayMaxBytes *int   `yaml:"sessionReplayMaxBytes"`
	} `yaml:"observability"`
	// Env is the escape hatch: env-name map inside the nested schema.
	Env map[string]string `yaml:"env"`
}

// yamlUnmarshal is a test seam: normalized config is machine-
// marshaled, so re-parsing it cannot fail in practice.
var yamlUnmarshal = yaml.Unmarshal

var nestedTopKeys = map[string]bool{
	"log_level": true, "mask": true, "policy": true, "listeners": true, "plugins": true, "analyzer": true, "approvers": true, "control_plane": true,
	"admin": true, "audit": true, "trust": true, "telemetry": true, "reload": true,
	"identity": true, "controlPlane": true, "gateway": true, "agent": true,
	"targets": true, "tls": true, "masking": true, "observability": true,
	"env": true,
}

// LoadConfigFile reads a curlix.yaml config file (simple schema)
// and installs it below env vars in precedence. A specified
// file that cannot be read or parsed is a startup error.
func LoadConfigFile(path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read config file: %w", err)
	}
	values, role, warnings, err := ParseConfigFile(raw, path)
	if err != nil {
		return fmt.Errorf("config file %s: %w", path, err)
	}
	if info, err := os.Stat(path); err == nil && info.Mode().Perm()&0o077 != 0 {
		for _, w := range warnings {
			if strings.Contains(w, "secret") {
				warnings = append(warnings, fmt.Sprintf(
					"config file %s is group/world-readable and contains secret values; chmod 600 it", path))
				break
			}
		}
	}
	resolveMu.Lock()
	defer resolveMu.Unlock()
	yamlValues = values
	yamlRole = role
	yamlPath = path
	yamlHash = configFileHash(raw)
	yamlWarnings = warnings
	return nil
}

// ParseConfigYAML parses curlix.yaml (simple schema) into env-key values
// with sources. Exported for tests and --validate.
func ParseConfigYAML(raw []byte) (map[string]sourcedValue, string, []string, error) {
	return ParseConfigFile(raw, "")
}

// ParseConfigFile parses a config file in YAML or JSON (same schema;
// JSON when path ends in .json or the content is a JSON object).
// x- extension keys are allowed and ignored at any schema mapping in
// both formats; every other unknown field is rejected.
func ParseConfigFile(raw []byte, path string) (map[string]sourcedValue, string, []string, error) {
	normalized, err := normalizeConfigRaw(raw, path)
	if err != nil {
		return nil, "", nil, err
	}
	if len(normalized) == 0 {
		return map[string]sourcedValue{}, "", nil, nil
	}
	var top map[string]yaml.Node
	if err := yamlUnmarshal(normalized, &top); err != nil {
		return nil, "", nil, err
	}
	if len(top) == 0 {
		return map[string]sourcedValue{}, "", nil, nil
	}
	for k := range top {
		if !nestedTopKeys[k] {
			return nil, "", nil, fmt.Errorf("unknown top-level field %q (fields: log_level, mask, policy, listeners, plugins, analyzer, approvers, control_plane, admin, audit, trust, telemetry, reload, identity, controlPlane, gateway, agent, targets, tls, masking, observability, env; x- extension keys are allowed and ignored)", k)
		}
	}
	return parseNestedYAML(normalized)
}

func isSecretKey(key string) bool {
	for _, frag := range []string{"_KEY", "_TOKEN", "_PASSWORD", "_SECRET", "_API_KEY", "ENROLLMENT_TOKENS", "_DSN", "_HTTP_LISTENERS", "_MCP_LISTENERS", "_GRPC_LISTENERS", "_SQL_LISTENERS", "_SSH_LISTENERS", "_RDP_LISTENERS", "_PLUGINS", "_STATEMENT_GATE", "_ACCESS_GRANTS", "_FLEET", "_MASK_ANONYMIZERS", "_ADMIN_AUDIT", "_LISTENER_OPTIONS", "_TELEMETRY_OTLP_HEADERS", "_TRUST_CA_PEM"} {
		if strings.Contains(key, frag) {
			return true
		}
	}
	return strings.HasSuffix(key, "_KEY_PEM") || key == "CURLIX_AGENT_AUTH"
}

func parseNestedYAML(raw []byte) (map[string]sourcedValue, string, []string, error) {
	var cfg nestedConfig
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		return nil, "", nil, err
	}
	// Role is inferred, never declared: listener sections with no
	// Gateway/control-plane identity mean sidecar (the default);
	// identity or a Gateway dial address means agent;
	// gateway/control-plane sections mean gateway. The CLI
	// subcommand remains authoritative.
	role := ""
	hasListener := len(cfg.Listeners) > 0 || cfg.Agent.Listen != "" ||
		cfg.Agent.Upstream != "" || cfg.Agent.K8s.APIListenAddr != "" ||
		len(cfg.Agent.HTTPListeners) > 0 || len(cfg.Agent.MCPListeners) > 0 ||
		len(cfg.Agent.GRPCListeners) > 0 || len(cfg.Agent.SQLListeners) > 0 ||
		len(cfg.Agent.SSHListeners) > 0 || len(cfg.Agent.RDPListeners) > 0
	hasGatewayIdentity := cfg.Identity.OrgID != "" || cfg.Identity.AgentID != "" ||
		cfg.Identity.Key != nil || cfg.Identity.Token != nil ||
		cfg.Gateway.Addr != "" || cfg.Gateway.EnrollAddr != "" ||
		cfg.Gateway.DispatchAddr != "" || cfg.Gateway.NativeAddr != ""
	// Fallback-only features also infer agent: recording/replay,
	// access grants, SAML/SCIM identity, and RDP are not Sidecar.
	hasGatewayIdentity = hasGatewayIdentity || cfg.Agent.Recording != nil ||
		cfg.Agent.AccessGrants != nil || cfg.Agent.Auth != nil ||
		len(cfg.Agent.RDPListeners) > 0
	switch {
	case cfg.Gateway.AgentListen != "" || len(cfg.Gateway.Clients) > 0 ||
		cfg.ControlPlane.URL != "":
		role = RoleGateway
	case hasGatewayIdentity:
		role = RoleAgent
	case hasListener || cfg.Mask != nil || cfg.Policy != nil || cfg.Admin != nil || cfg.Audit != nil || cfg.ControlPlaneFleet != nil ||
		len(cfg.Targets) > 0 || cfg.Masking.Mode != "" ||
		len(cfg.Masking.Entities) > 0 || len(cfg.Masking.Rules) > 0 || len(cfg.Masking.Ignored) > 0 ||
		cfg.Masking.NER != nil || cfg.Masking.LLM != nil || cfg.Analyzer != nil || cfg.Trust != nil || cfg.Telemetry != nil || cfg.Reload != nil:
		role = RoleSidecar
	}
	values := map[string]sourcedValue{}
	var warnings []string
	set := func(key, value, source string) error {
		value = strings.TrimSpace(value)
		if value == "" {
			return nil
		}
		if prev, dup := values[key]; dup && prev.value != value {
			return fmt.Errorf("conflicting YAML values for %s (%s and %s)", key, prev.source, source)
		}
		values[key] = sourcedValue{value: value, source: "yaml " + source}
		return nil
	}
	setBool := func(key string, v *bool, source string) error {
		if v == nil {
			return nil
		}
		return set(key, strconv.FormatBool(*v), source)
	}
	setInt := func(key string, v *int, source string) error {
		if v == nil {
			return nil
		}
		return set(key, strconv.Itoa(*v), source)
	}
	setSecret := func(key string, ref *secretRef, source string) error {
		if ref == nil {
			return nil
		}
		v, err := ref.resolve()
		if err != nil {
			return fmt.Errorf("%s: %w", source, err)
		}
		return set(key, v, source+" (secret ref)")
	}
	steps := []func() error{
		func() error { return set("CURLIX_AGENT_ORG_ID", cfg.Identity.OrgID, "identity.orgId") },
		func() error {
			id := cfg.Identity.AgentID
			_ = set("CURLIX_AGENT_ID", id, "identity.agentId") // first writer: cannot conflict
			return set("CURLIX_AGENT_AGENT_ID", id, "identity.agentId")
		},
		func() error { return setSecret("CURLIX_AGENT_KEY", cfg.Identity.Key, "identity.key") },
		func() error { return setSecret("CURLIX_AGENT_TOKEN", cfg.Identity.Token, "identity.token") },
		func() error {
			return set("CURLIX_AGENT_TRUST_DOMAIN", cfg.Identity.TrustDomain, "identity.trustDomain")
		},
		func() error { return set("CURLIX_AGENT_TLS_DIR", cfg.Identity.TLSDir, "identity.tlsDir") },
		func() error { return set("CURLIX_GATEWAY_CONTROL_PLANE_URL", cfg.ControlPlane.URL, "controlPlane.url") },
		func() error {
			return setSecret("CURLIX_GATEWAY_CONTROL_PLANE_TOKEN", cfg.ControlPlane.Token, "controlPlane.token")
		},
		func() error { return set("CURLIX_AGENT_GATEWAY", cfg.Gateway.Addr, "gateway.addr") },
		func() error {
			return set("CURLIX_AGENT_ENROLL_GATEWAY", cfg.Gateway.EnrollAddr, "gateway.enrollAddr")
		},
		func() error {
			return set("CURLIX_AGENT_GATEWAY_ADDR", cfg.Gateway.DispatchAddr, "gateway.dispatchAddr")
		},
		func() error {
			return set("CURLIX_AGENT_NATIVE_GATEWAY", cfg.Gateway.NativeAddr, "gateway.nativeAddr")
		},
		func() error {
			return set("CURLIX_AGENT_CA_BUNDLE_FILE", cfg.Gateway.CABundleFile, "gateway.caBundleFile")
		},
		func() error {
			return setSecret("CURLIX_AGENT_CA_BUNDLE_PEM", cfg.Gateway.CABundle, "gateway.caBundle")
		},
		func() error { return setBool("CURLIX_AGENT_INSECURE", cfg.Gateway.Insecure, "gateway.insecure") },
		func() error { return set("CURLIX_AGENT_LISTEN", cfg.Agent.Listen, "agent.listen") },
		func() error { return set("CURLIX_AGENT_UPSTREAM", cfg.Agent.Upstream, "agent.upstream") },
		func() error { return set("CURLIX_AGENT_DB_TYPE", cfg.Agent.DBType, "agent.dbType") },
		func() error {
			return setBool("CURLIX_AGENT_INJECT_CREDENTIALS", cfg.Agent.Inject, "agent.injectCredentials")
		},
		func() error {
			return set("CURLIX_AGENT_CREDENTIAL_EXCHANGE_URL", cfg.Agent.Exchange, "agent.credentialExchangeUrl")
		},
		func() error {
			return set("CURLIX_AGENT_K8S_KUBECONFIG", cfg.Agent.K8s.Kubeconfig, "agent.k8s.kubeconfig")
		},
		func() error { return set("CURLIX_AGENT_K8S_CONTEXT", cfg.Agent.K8s.Context, "agent.k8s.context") },
		func() error { return set("CURLIX_AGENT_K8S_BINARY", cfg.Agent.K8s.Binary, "agent.k8s.binary") },
		func() error {
			return set("CURLIX_AGENT_K8S_API_LISTEN_ADDR", cfg.Agent.K8s.APIListenAddr, "agent.k8s.apiListenAddr")
		},
		func() error {
			return set("CURLIX_AGENT_K8S_API_UPSTREAM_ADDR", cfg.Agent.K8s.APIUpstreamAddr, "agent.k8s.apiUpstreamAddr")
		},
		func() error {
			return set("CURLIX_AGENT_GATEWAY_TARGETS", cfg.Agent.Dispatch.TargetsJSON, "agent.dispatch.targetsJson")
		},
		func() error {
			return setInt("CURLIX_AGENT_GATEWAY_MAX_SESSIONS", cfg.Agent.Dispatch.MaxSessions, "agent.dispatch.maxSessions")
		},
		func() error {
			return set("CURLIX_AGENT_GATEWAY_DB_USER", cfg.Agent.Dispatch.DBUser, "agent.dispatch.dbUser")
		},
		func() error {
			return setSecret("CURLIX_AGENT_GATEWAY_DB_PASSWORD", cfg.Agent.Dispatch.DBPassword, "agent.dispatch.dbPassword")
		},
		func() error {
			return set("CURLIX_GATEWAY_AGENT_LISTEN", cfg.Gateway.AgentListen, "gateway.agentListen")
		},
		func() error {
			return setBool("CURLIX_GATEWAY_REQUIRE_ORG_ID", cfg.Gateway.RequireOrgID, "gateway.requireOrgId")
		},
		func() error {
			return setBool("CURLIX_GATEWAY_SNI_ORG_RESOLUTION", cfg.Gateway.SNIOrgResolution, "gateway.sniOrgResolution")
		},
		func() error {
			return set("CURLIX_GATEWAY_SNI_ORG_SUFFIX", cfg.Gateway.SNIOrgSuffix, "gateway.sniOrgSuffix")
		},
		func() error {
			return set("CURLIX_GATEWAY_MUX_LISTEN", cfg.Gateway.MuxListen, "gateway.muxListen")
		},
		func() error {
			return set("CURLIX_GATEWAY_MUX_ROUTES", cfg.Gateway.MuxRoutes, "gateway.muxRoutes")
		},
		func() error {
			return setInt("CURLIX_GATEWAY_CLIENT_CONN_PER_MIN", cfg.Gateway.RateLimits.ClientConnPerMin, "gateway.rateLimits.clientConnPerMin")
		},
		func() error {
			return setInt("CURLIX_GATEWAY_ORG_CONN_PER_MIN", cfg.Gateway.RateLimits.OrgConnPerMin, "gateway.rateLimits.orgConnPerMin")
		},
		func() error {
			return setInt("CURLIX_GATEWAY_ORG_MAX_CONCURRENT_CLIENTS", cfg.Gateway.RateLimits.OrgMaxConcurrent, "gateway.rateLimits.orgMaxConcurrentClients")
		},
		func() error {
			return setInt("CURLIX_GATEWAY_AGENT_CONN_PER_MIN", cfg.Gateway.RateLimits.AgentConnPerMin, "gateway.rateLimits.agentConnPerMin")
		},
		func() error { return setSecret("CURLIX_GATEWAY_REDIS_URL", cfg.Gateway.RedisURL, "gateway.redisUrl") },
		func() error {
			return set("CURLIX_GATEWAY_MTLS_CA_BUNDLE_FILE", cfg.TLS.CABundleFile, "tls.caBundleFile")
		},
		func() error { return set("CURLIX_GATEWAY_MTLS_SERVER_CERT_FILE", cfg.TLS.CertFile, "tls.certFile") },
		func() error { return set("CURLIX_GATEWAY_MTLS_SERVER_KEY_FILE", cfg.TLS.KeyFile, "tls.keyFile") },
		func() error {
			return setBool("CURLIX_AGENT_INSECURE_TLS", cfg.TLS.InsecureSkipVerify, "tls.insecureSkipVerify")
		},
		func() error { return set("CURLIX_AGENT_UPSTREAM_TLS", cfg.TLS.UpstreamMode, "tls.upstreamMode") },
		func() error {
			return set("CURLIX_AGENT_UPSTREAM_TLS_CA_FILE", cfg.TLS.UpstreamCAFile, "tls.upstreamCaFile")
		},
		func() error {
			return set("CURLIX_AGENT_UPSTREAM_TLS_SERVER_NAME", cfg.TLS.UpstreamServerName, "tls.upstreamServerName")
		},
		func() error { return set("CURLIX_AGENT_MASK_MODE", cfg.Masking.Mode, "masking.mode") },
		func() error {
			return set("CURLIX_AGENT_MASK_ANALYZE_URL", cfg.Masking.AnalyzeURL, "masking.analyzeUrl")
		},
		func() error {
			return set("CURLIX_AGENT_MASK_ANONYMIZE_URL", cfg.Masking.AnonymizeURL, "masking.anonymizeUrl")
		},
		func() error { return set("CURLIX_AGENT_MASK_LANGUAGE", cfg.Masking.Language, "masking.language") },
		func() error {
			return set("CURLIX_AGENT_MASK_ALLOW_LIST", strings.Join(cfg.Masking.AllowList, ","), "masking.allowList")
		},
		func() error {
			return set("CURLIX_AGENT_PII_OVERLAY_FILE", cfg.Masking.OverlayFile, "masking.overlayFile")
		},
		func() error {
			return set("CURLIX_AGENT_MASK_RECOGNIZERS_FILE", cfg.Masking.RecognizersFile, "masking.recognizersFile")
		},
		func() error {
			return set("CURLIX_AGENT_LOG_LEVEL", cfg.Observability.LogLevel, "observability.logLevel")
		},
		func() error {
			return setBool("CURLIX_AGENT_SESSION_REPLAY_ENABLED", cfg.Observability.SessionReplayEnabled, "observability.sessionReplayEnabled")
		},
		func() error {
			return setInt("CURLIX_AGENT_SESSION_REPLAY_MAX_BYTES", cfg.Observability.SessionReplayMaxBytes, "observability.sessionReplayMaxBytes")
		},
	}
	for _, step := range steps {
		if err := step(); err != nil {
			return nil, "", nil, err
		}
	}
	if err := translateMaskingLLM(cfg.Masking.LLM, set, setSecret); err != nil {
		return nil, "", nil, err
	}
	if err := translateAnalyzer(cfg, set, setSecret); err != nil {
		return nil, "", nil, err
	}
	if err := translateApprovers(cfg, set); err != nil {
		return nil, "", nil, err
	}
	if len(cfg.Gateway.Clients) > 0 {
		clients := make([]map[string]string, 0, len(cfg.Gateway.Clients))
		for _, c := range cfg.Gateway.Clients {
			clients = append(clients, map[string]string{"addr": c.Addr, "org_id": c.OrgID, "target": c.Target})
		}
		b, _ := json.Marshal(clients)
		_ = set("CURLIX_GATEWAY_CLIENTS", string(b), "gateway.clients") // first writer

	}
	if len(cfg.Targets) > 0 {
		targets := make([]map[string]string, 0, len(cfg.Targets))
		targetOpts := map[string]listeneropts.Options{}
		for i, t := range cfg.Targets {
			dbType := t.DBType
			if dbType == "" {
				dbType = t.Type
			}
			if t.DBType != "" && t.Type != "" && t.DBType != t.Type {
				return nil, "", nil, fmt.Errorf("targets[%d]: type and dbType differ", i)
			}
			targets = append(targets, map[string]string{"name": t.Name, "addr": t.Addr, "db_type": dbType, "listen": t.Listen})
			name := t.Name
			if name == "" {
				name = dbType
			}
			if t.listenerOptsYAMLAdvanced.anySet() {
				opts, err := resolveAdvancedOpts(t.listenerOptsYAMLAdvanced, t.Listen, fmt.Sprintf("targets[%d]", i), "native")
				if err != nil {
					return nil, "", nil, err
				}
				targetOpts[name] = opts
			}
			if i == 0 {
				// First target also seeds the single-target listener settings.
				for _, pair := range [][2]string{
					{"CURLIX_AGENT_UPSTREAM", t.Addr},
					{"CURLIX_AGENT_DB_TYPE", dbType},
					{"CURLIX_AGENT_LISTEN", t.Listen},
				} {
					if err := set(pair[0], pair[1], "targets[0]"); err != nil {
						return nil, "", nil, err
					}
				}
			}
		}
		b, _ := json.Marshal(targets)
		_ = set("CURLIX_AGENT_TARGETS", string(b), "targets") // first writer
		if len(targetOpts) > 0 {
			b, _ := json.Marshal(targetOpts)
			_ = set(ListenerOptionsEnvKey, string(b), "targets")
		}

	}
	// Simple schema: log_level / mask / policy / listeners translate
	// onto the same resolved values as the advanced sections.
	if err := set("CURLIX_AGENT_LOG_LEVEL", cfg.LogLevel, "log_level"); err != nil {
		return nil, "", nil, err
	}
	if cfg.Mask != nil {
		mode := cfg.Mask.Mode
		if cfg.Mask.Enabled != nil && !*cfg.Mask.Enabled {
			mode = ModeOff
		}
		if err := set("CURLIX_AGENT_MASK_MODE", mode, "mask.mode"); err != nil {
			return nil, "", nil, err
		}
	}
	// Column classification (simple mask.columns + advanced
	// masking.columns merge; same match with different entity or
	// derived is a contradiction). Unlimited rules: any column a
	// customer declares sensitive, any entity label.
	{
		var cols []mask.ColumnRule
		if cfg.Mask != nil {
			cols = append(cols, cfg.Mask.Columns...)
		}
		cols = append(cols, cfg.Masking.Columns...)
		if err := mask.ValidateColumnRules(cols); err != nil {
			return nil, "", nil, fmt.Errorf("mask.columns/masking.columns: %w", err)
		}
		seen := map[string]mask.ColumnRule{}
		merged := cols[:0]
		for _, c := range cols {
			key := strings.ToLower(strings.TrimSpace(c.Match))
			if prev, dup := seen[key]; dup {
				if prev.Entity != c.Entity || prev.Derived != c.Derived {
					return nil, "", nil, fmt.Errorf("mask.columns/masking.columns: conflicting rules for match %q", c.Match)
				}
				continue
			}
			seen[key] = c
			merged = append(merged, c)
		}
		if len(merged) > 0 {
			b, _ := json.Marshal(merged)
			// First writer of this key: set cannot conflict here
			// (a later env: entry still can, and fails there).
			_ = set("CURLIX_AGENT_MASK_COLUMNS", string(b), "mask.columns/masking.columns")
		}
	}
	// Mask strategies (simple mask.rules + advanced masking.rules)
	// compile to anonymizers for every governed path. Explicit
	// entity lists in both schemas must agree; rule entities merge.
	{
		compiled, err := topLevelMaskRules(cfg)
		if err != nil {
			return nil, "", nil, err
		}
		var simpleEntities []string
		if cfg.Mask != nil {
			simpleEntities = cfg.Mask.Entities
		}
		advancedEntities := cfg.Masking.Entities
		if len(simpleEntities) > 0 && len(advancedEntities) > 0 &&
			strings.Join(simpleEntities, ",") != strings.Join(advancedEntities, ",") {
			return nil, "", nil, fmt.Errorf("conflicting YAML values for CURLIX_AGENT_MASK_ENTITIES (yaml mask.entities and yaml masking.entities)")
		}
		entities := append([]string{}, simpleEntities...)
		if len(entities) == 0 {
			entities = append(entities, advancedEntities...)
		}
		entities = append(entities, compiled.entities...)
		// First writers of both keys in this fresh values map:
		// set cannot conflict here (a later env: entry still can).
		_ = set("CURLIX_AGENT_MASK_ENTITIES", strings.Join(entities, ","), "mask.entities")
		_ = set("CURLIX_AGENT_MASK_ANONYMIZERS", anonymizersJSON(compiled.anonymizers), "mask.rules")
	}
	if cfg.Policy != nil {
		if cfg.Agent.StatementGate != nil {
			return nil, "", nil, fmt.Errorf("policy and agent.statementGate both set; keep one")
		}
		gate, err := marshalPolicy(cfg)
		if err != nil {
			return nil, "", nil, err
		}
		_ = set("CURLIX_AGENT_STATEMENT_GATE", gate, "policy")
	}
	if len(cfg.Listeners) > 0 {
		if err := translateSimpleListeners(cfg, set); err != nil {
			return nil, "", nil, err
		}
	}
	if cfg.ControlPlaneFleet != nil {
		encoded, err := marshalFleet(cfg.ControlPlaneFleet)
		if err != nil {
			return nil, "", nil, err
		}
		_ = set(FleetEnvKey, encoded, "control_plane")
	}
	if cfg.Admin != nil || cfg.Audit != nil {
		encoded, adminWarnings, err := marshalAdminAudit(cfg)
		if err != nil {
			return nil, "", nil, err
		}
		warnings = append(warnings, adminWarnings...)
		_ = set(AdminAuditEnvKey, encoded, "admin/audit")
	}
	// Mode is inferred, never declared: a gateway address or identity
	// with no local listener/upstream means tunnel; anything else is
	// the listener default.
	if len(cfg.Listeners) == 0 && cfg.Agent.Listen == "" && cfg.Agent.Upstream == "" &&
		len(cfg.Agent.HTTPListeners) == 0 && len(cfg.Agent.MCPListeners) == 0 &&
		len(cfg.Agent.GRPCListeners) == 0 && len(cfg.Agent.SQLListeners) == 0 &&
		len(cfg.Agent.SSHListeners) == 0 && len(cfg.Agent.RDPListeners) == 0 &&
		(cfg.Gateway.Addr != "" || cfg.Identity.Key != nil || cfg.Identity.Token != nil) {
		_ = set("CURLIX_AGENT_MODE", ModeTunnel, "inferred from gateway/identity")
	}
	if cfg.Agent.StatementGate != nil {
		gate, err := marshalStatementGate(cfg)
		if err != nil {
			return nil, "", nil, err
		}
		_ = set("CURLIX_AGENT_STATEMENT_GATE", gate, "agent.statementGate")
	}
	if cfg.Agent.Recording != nil {
		_ = set("CURLIX_AGENT_RECORDING", marshalRecording(cfg), "agent.recording")
	}
	if cfg.Agent.AccessGrants != nil {
		grants, err := marshalAccessGrants(cfg)
		if err != nil {
			return nil, "", nil, err
		}
		_ = set("CURLIX_AGENT_ACCESS_GRANTS", grants, "agent.accessGrants")
	}
	if len(cfg.Agent.HTTPListeners) > 0 {
		listeners, err := marshalHTTPListeners(cfg)
		if err != nil {
			return nil, "", nil, err
		}
		_ = set("CURLIX_AGENT_HTTP_LISTENERS", listeners, "agent.httpListeners") // first writer
	}
	if len(cfg.Agent.MCPListeners) > 0 {
		listeners, err := marshalMCPListeners(cfg)
		if err != nil {
			return nil, "", nil, err
		}
		_ = set("CURLIX_AGENT_MCP_LISTENERS", listeners, "agent.mcpListeners") // first writer
	}
	if len(cfg.Agent.GRPCListeners) > 0 {
		listeners, err := marshalGRPCListeners(cfg)
		if err != nil {
			return nil, "", nil, err
		}
		_ = set("CURLIX_AGENT_GRPC_LISTENERS", listeners, "agent.grpcListeners") // first writer
	}
	if len(cfg.Agent.SQLListeners) > 0 {
		listeners, err := marshalSQLListeners(cfg)
		if err != nil {
			return nil, "", nil, err
		}
		_ = set("CURLIX_AGENT_SQL_LISTENERS", listeners, "agent.sqlListeners") // first writer
	}
	if len(cfg.Agent.SSHListeners) > 0 {
		listeners, err := marshalSSHListeners(cfg)
		if err != nil {
			return nil, "", nil, err
		}
		_ = set("CURLIX_AGENT_SSH_LISTENERS", listeners, "agent.sshListeners") // first writer
	}
	if len(cfg.Agent.RDPListeners) > 0 {
		_ = set("CURLIX_AGENT_RDP_LISTENERS", marshalRDPListeners(cfg), "agent.rdpListeners") // first writer
	}
	if len(cfg.Plugins)+len(cfg.Agent.Plugins) > 0 {
		encoded, err := marshalPlugins(cfg)
		if err != nil {
			return nil, "", nil, err
		}
		_ = set("CURLIX_AGENT_PLUGINS", encoded, "plugins") // first writer
	}
	if cfg.Agent.Auth != nil {
		auth, err := marshalAuth(cfg)
		if err != nil {
			return nil, "", nil, err
		}
		_ = set("CURLIX_AGENT_AUTH", auth, "agent.auth") // first writer
	}
	// mask/masking entity + NER validation: unknown entity, a type in
	// both entities and ignored, ner.threads < 1, or ner settings
	// without ner.enabled are startup errors, never silently dropped.
	if err := validateMaskYAML(cfg, set); err != nil {
		return nil, "", nil, err
	}
	if err := translateTrustTelemetryReload(cfg, values, set); err != nil {
		return nil, "", nil, err
	}
	// env: escape hatch (env-name map inside nested schema).
	envKeys := make([]string, 0, len(cfg.Env))
	for k := range cfg.Env {
		envKeys = append(envKeys, k)
	}
	sort.Strings(envKeys)
	for _, k := range envKeys {
		key, ok := CanonicalEnvName(k)
		if !ok {
			return nil, "", nil, fmt.Errorf("env.%s: not a recognized CURLIX_AGENT_*/CURLIX_GATEWAY_* name", k)
		}
		if _, known := knownEnvKeySet[key]; !known {
			return nil, "", nil, fmt.Errorf("env.%s: unknown environment variable", k)
		}
		if err := set(key, cfg.Env[k], "env."+k); err != nil {
			return nil, "", nil, err
		}
		if isSecretKey(key) && strings.TrimSpace(cfg.Env[k]) != "" {
			warnings = append(warnings, fmt.Sprintf(
				"secret value for %s is stored inline under env: in the YAML config; prefer an {env:}/{file:} reference", k))
		}
	}
	if w := onePlaceWarning(cfg); w != "" {
		warnings = append(warnings, w)
	}
	return values, role, warnings, nil
}

// validateMaskYAML validates mask.entities/ignored/ner and
// masking.entities/ignored/ner together (the two spellings feed the
// same resolved values, so contradictions across them are errors)
// and installs ignored/NER into the resolved env values.
func validateMaskYAML(cfg nestedConfig, set func(string, string, string) error) error {
	var entities, ignored []string
	entities = append(entities, cfg.Masking.Entities...)
	ignored = append(ignored, cfg.Masking.Ignored...)
	if cfg.Mask != nil {
		entities = append(entities, cfg.Mask.Entities...)
		ignored = append(ignored, cfg.Mask.Ignored...)
		for _, r := range cfg.Mask.Rules {
			if r.Entity != "" {
				entities = append(entities, r.Entity)
			}
			entities = append(entities, r.Entities...)
		}
	}
	if err := mask.ValidateEntities(entities, ignored); err != nil {
		return err
	}
	if err := set("CURLIX_AGENT_MASK_IGNORED_ENTITIES", strings.Join(ignored, ","), "masking.ignored/mask.ignored"); err != nil {
		return err
	}
	bounds := mask.Bounds{AggregatePolicy: cfg.Masking.AggregateCountPolicy}
	if cfg.Masking.Bounds != nil {
		if cfg.Masking.Bounds.SmallGroupK != nil {
			bounds.SmallGroupK = *cfg.Masking.Bounds.SmallGroupK
		}
		if cfg.Masking.Bounds.AggregateBudget != nil {
			bounds.AggregateBudget = *cfg.Masking.Bounds.AggregateBudget
		}
		if cfg.Masking.Bounds.ShadowEnabled != nil {
			bounds.ShadowEnabled = *cfg.Masking.Bounds.ShadowEnabled
		}
		if cfg.Masking.Bounds.AllowModelLoosening != nil {
			bounds.AllowModelLoosening = *cfg.Masking.Bounds.AllowModelLoosening
		}
	}
	if err := bounds.Validate(); err != nil {
		return err
	}
	for _, kv := range [][3]string{
		{"CURLIX_AGENT_MASK_AGGREGATE_POLICY", bounds.AggregatePolicy, "masking.aggregateCountPolicy"},
		{"CURLIX_AGENT_MASK_SMALL_GROUP_K", strconv.Itoa(bounds.SmallGroupK), "masking.bounds.smallGroupK"},
		{"CURLIX_AGENT_MASK_AGGREGATE_BUDGET", strconv.Itoa(bounds.AggregateBudget), "masking.bounds.aggregateBudget"},
		{"CURLIX_AGENT_MASK_SHADOW_ENABLED", strconv.FormatBool(bounds.ShadowEnabled), "masking.bounds.shadowEnabled"},
	} {
		if kv[1] == "" || kv[1] == "0" || kv[1] == "false" {
			continue
		}
		if err := set(kv[0], kv[1], kv[2]); err != nil {
			return err
		}
	}
	type nerCfg struct {
		enabled   *bool
		modelsDir string
		threads   *int
		source    string
	}
	var ners []nerCfg
	if cfg.Masking.NER != nil {
		ners = append(ners, nerCfg{cfg.Masking.NER.Enabled, cfg.Masking.NER.ModelsDir, cfg.Masking.NER.Threads, "masking.ner"})
	}
	if cfg.Mask != nil && cfg.Mask.NER != nil {
		ners = append(ners, nerCfg{cfg.Mask.NER.Enabled, cfg.Mask.NER.ModelsDir, cfg.Mask.NER.Threads, "mask.ner"})
	}
	for _, n := range ners {
		if n.threads != nil && *n.threads < 1 {
			return fmt.Errorf("%s.threads must be >= 1, got %d", n.source, *n.threads)
		}
		if n.enabled == nil && (n.modelsDir != "" || n.threads != nil) {
			return fmt.Errorf("%s: models_dir/modelsDir and threads require enabled: true", n.source)
		}
		if n.enabled != nil {
			if err := set("CURLIX_AGENT_MASK_NER_ENABLED", strconv.FormatBool(*n.enabled), n.source+".enabled"); err != nil {
				return err
			}
			if !*n.enabled {
				for _, e := range entities {
					switch strings.ToUpper(strings.TrimSpace(e)) {
					case "PERSON", "LOCATION", "ORGANIZATION":
						return fmt.Errorf("%s.enabled is false but %s is in entities; remove one", n.source, strings.ToUpper(strings.TrimSpace(e)))
					}
				}
			}
		}
		if err := set("CURLIX_AGENT_MASK_NER_MODELS_DIR", n.modelsDir, n.source+".models_dir"); err != nil {
			return err
		}
		if n.threads != nil {
			if err := set("CURLIX_AGENT_MASK_NER_THREADS", strconv.Itoa(*n.threads), n.source+".threads"); err != nil {
				return err
			}
		}
	}
	return nil
}

// translateMaskingLLM validates masking.llm and wires it onto the
// existing labeller env path (CURLIX_AGENT_LABELLER_LLM_*), so YAML
// and env configure the same job and env still wins by precedence.
// Absent or enabled: false wires nothing. Every error names the fix.
func translateMaskingLLM(llm *llmYAML, set func(string, string, string) error, setSecret func(string, *secretRef, string) error) error {
	if llm == nil || (llm.Enabled != nil && !*llm.Enabled) {
		return nil
	}
	endpoint := strings.TrimSpace(llm.Endpoint)
	if endpoint == "" {
		return fmt.Errorf("masking.llm.endpoint is required when masking.llm is set (point it at your model completion endpoint, or remove masking.llm)")
	}
	u, err := url.Parse(endpoint)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("masking.llm.endpoint %q must be an http(s) URL with a host", endpoint)
	}
	if u.User != nil {
		return fmt.Errorf("masking.llm.endpoint must not embed credentials; use masking.llm.apiKey: {env: NAME}, {file: /path}, {ssm: /path}, {secretsManager: name#key}, or {vault: path#key}")
	}
	if u.Fragment != "" {
		return fmt.Errorf("masking.llm.endpoint must not contain a fragment")
	}
	host := strings.ToLower(u.Hostname())
	if host == "metadata.google.internal" || host == "169.254.169.254" || host == "fd00:ec2::254" {
		return fmt.Errorf("masking.llm.endpoint must not point at a cloud-metadata address")
	}
	categories := make([]string, 0, len(llm.Categories))
	for _, c := range llm.Categories {
		if c = strings.TrimSpace(c); c != "" {
			categories = append(categories, c)
		}
	}
	if len(categories) == 0 {
		return fmt.Errorf("masking.llm.categories is required when masking.llm is set (the label taxonomy the model must pick from, e.g. [pii, secret, financial])")
	}
	minConfidence := 0.5
	if llm.MinConfidence != nil {
		minConfidence = *llm.MinConfidence
	}
	if minConfidence < 0 || minConfidence > 1 {
		return fmt.Errorf("masking.llm.minConfidence %v must be between 0 and 1 (default 0.5)", minConfidence)
	}
	timeout := strings.TrimSpace(llm.Timeout)
	if timeout != "" {
		d, err := time.ParseDuration(timeout)
		if err != nil || d <= 0 || d > 5*time.Minute {
			return fmt.Errorf("masking.llm.timeout %q must be a duration over 0 and at most 5m (e.g. 10s)", timeout)
		}
	}
	for _, pair := range [][3]string{
		{"CURLIX_AGENT_LABELLER_LLM_ENDPOINT", endpoint, "masking.llm.endpoint"},
		{"CURLIX_AGENT_LABELLER_LLM_MODEL", strings.TrimSpace(llm.Model), "masking.llm.model"},
		{"CURLIX_AGENT_LABELLER_LLM_CATEGORIES", strings.Join(categories, ","), "masking.llm.categories"},
		{"CURLIX_AGENT_LABELLER_LLM_MIN_CONFIDENCE", strconv.FormatFloat(minConfidence, 'f', -1, 64), "masking.llm.minConfidence"},
		{"CURLIX_AGENT_LABELLER_LLM_TIMEOUT", timeout, "masking.llm.timeout"},
	} {
		if err := set(pair[0], pair[1], pair[2]); err != nil {
			return err
		}
	}
	return setSecret("CURLIX_AGENT_LABELLER_LLM_API_KEY", llm.APIKey, "masking.llm.apiKey")
}

// marshalHTTPListeners resolves agent.httpListeners secret refs and encodes
// the listeners as JSON for CURLIX_AGENT_HTTP_LISTENERS (parsed and
// validated by internal/httplistener at startup). The value contains caller
// tokens, so the key is treated as secret everywhere (redacted in
// `config print`, inline-secret warnings in YAML).
func marshalHTTPListeners(cfg nestedConfig) (string, error) {
	resolve := func(ref *secretRef, source string) (string, error) {
		if ref == nil {
			return "", nil
		}
		v, err := ref.resolve()
		if err != nil {
			return "", fmt.Errorf("%s: %w", source, err)
		}
		return v, nil
	}
	type safetyRules struct {
		ReadOnly       bool     `json:"readOnly,omitempty"`
		WriteAction    string   `json:"writeAction,omitempty"`
		AllowedPaths   []string `json:"allowedPaths,omitempty"`
		BlockedPaths   []string `json:"blockedPaths,omitempty"`
		AllowedMethods []string `json:"allowedMethods,omitempty"`
		DenyWords      []string `json:"denyWords,omitempty"`
	}
	type caller struct {
		Name         string      `json:"name"`
		Token        string      `json:"token,omitempty"`
		OIDC         *oidcJSON   `json:"oidc,omitempty"`
		RequireGrant bool        `json:"requireGrant,omitempty"`
		SafetyRules  safetyRules `json:"safetyRules,omitempty"`
	}
	type analyzer struct {
		HoldAt  int `json:"holdAt,omitempty"`
		BlockAt int `json:"blockAt,omitempty"`
	}
	type masking struct {
		Enabled     *bool          `json:"enabled,omitempty"`
		Entities    []string       `json:"entities,omitempty"`
		Fields      []string       `json:"fields,omitempty"`
		Anonymizers map[string]any `json:"anonymizers,omitempty"`
	}
	type listener struct {
		Name   string `json:"name"`
		Listen string `json:"listen"`
		listeneropts.Options
		Upstream                   string              `json:"upstream"`
		UpstreamToken              string              `json:"upstreamToken,omitempty"`
		Callers                    []caller            `json:"callers"`
		Masking                    masking             `json:"masking,omitempty"`
		Analyzer                   analyzer            `json:"analyzer,omitempty"`
		RulePolicy                 *safetyrules.Policy `json:"rulePolicy,omitempty"`
		ApproverToken              string              `json:"approverToken,omitempty"`
		ApproverOIDC               *oidcJSON           `json:"approverOidc,omitempty"`
		ApprovalTTL                string              `json:"approvalTtl,omitempty"`
		MaxPending                 int                 `json:"maxPending,omitempty"`
		MaxRequestBytes            int64               `json:"maxRequestBytes,omitempty"`
		MaxResponseBytes           int64               `json:"maxResponseBytes,omitempty"`
		UpstreamTimeout            string              `json:"upstreamTimeout,omitempty"`
		UpstreamInsecureSkipVerify bool                `json:"upstreamInsecureSkipVerify,omitempty"`
	}
	out := make([]listener, 0, len(cfg.Agent.HTTPListeners))
	for i, l := range cfg.Agent.HTTPListeners {
		src := fmt.Sprintf("agent.httpListeners[%d]", i)
		upstreamToken, err := resolve(l.UpstreamToken, src+".upstreamToken")
		if err != nil {
			return "", err
		}
		approverToken, err := resolve(l.ApproverToken, src+".approverToken")
		if err != nil {
			return "", err
		}
		maskEntities, anonymizers, err := listenerMasking(cfg, l.Masking.Entities, l.Masking.Rules, src+".masking.rules")
		if err != nil {
			return "", err
		}
		opts, err := resolveAdvancedOpts(l.listenerOptsYAMLAdvanced, l.Listen, src, "http")
		if err != nil {
			return "", err
		}
		entry := listener{
			Options: opts,
			Name:    l.Name, Listen: l.Listen, Upstream: l.Upstream,
			UpstreamToken: upstreamToken, ApproverToken: approverToken,
			ApproverOIDC: convertOIDC(l.ApproverOIDC),
			ApprovalTTL:  l.ApprovalTTL, UpstreamTimeout: l.UpstreamTimeout,
			Masking: masking{Enabled: l.Masking.Enabled, Entities: maskEntities, Fields: l.Masking.Fields, Anonymizers: anonymizers},
		}
		if l.Analyzer.HoldAt != nil {
			entry.Analyzer.HoldAt = *l.Analyzer.HoldAt
		}
		if l.Analyzer.BlockAt != nil {
			entry.Analyzer.BlockAt = *l.Analyzer.BlockAt
		}
		if l.RulePolicy != nil {
			pol, err := rulePolicyYAML(l.RulePolicy.Mode, l.RulePolicy.Rules, src+".rulePolicy")
			if err != nil {
				return "", err
			}
			if pol.HasHoldFor(safetyrules.TypeHTTPResource, safetyrules.TypeHTTPStatus,
				safetyrules.TypeHTTPHeader, safetyrules.TypePII, safetyrules.TypeMetadata) &&
				approverToken == "" && l.ApproverOIDC == nil {
				return "", fmt.Errorf("%s.rulePolicy.rules: a hold Safety Rule needs approverToken or approverOidc so a human can decide", src)
			}
			entry.RulePolicy = &pol
		}
		if l.MaxPending != nil {
			entry.MaxPending = *l.MaxPending
		}
		if l.MaxRequestBytes != nil {
			entry.MaxRequestBytes = *l.MaxRequestBytes
		}
		if l.MaxResponseBytes != nil {
			entry.MaxResponseBytes = *l.MaxResponseBytes
		}
		if l.UpstreamInsecureSkipVerify != nil {
			entry.UpstreamInsecureSkipVerify = *l.UpstreamInsecureSkipVerify
		}
		for j, c := range l.Callers {
			token, err := resolve(c.Token, fmt.Sprintf("%s.callers[%d].token", src, j))
			if err != nil {
				return "", err
			}
			g := safetyRules{
				WriteAction:    c.SafetyRules.WriteAction,
				AllowedPaths:   c.SafetyRules.AllowedPaths,
				BlockedPaths:   c.SafetyRules.BlockedPaths,
				AllowedMethods: c.SafetyRules.AllowedMethods,
				DenyWords:      c.SafetyRules.DenyWords,
			}
			if c.SafetyRules.ReadOnly != nil {
				g.ReadOnly = *c.SafetyRules.ReadOnly
			}
			entry.Callers = append(entry.Callers, caller{
				Name: c.Name, Token: token, OIDC: convertOIDC(c.OIDC),
				RequireGrant: c.RequireGrant != nil && *c.RequireGrant, SafetyRules: g,
			})
		}
		out = append(out, entry)
	}
	b, _ := json.Marshal(out) // plain strings/numbers/bools: cannot fail
	return string(b), nil
}

// marshalGRPCListeners resolves agent.grpcListeners secret refs and
// encodes the listeners as JSON for CURLIX_AGENT_GRPC_LISTENERS
// (parsed and validated by internal/grpclistener at startup). The
// value contains caller tokens, so the key is treated as secret
// everywhere (redacted in `config print`, inline-secret warnings).
func marshalGRPCListeners(cfg nestedConfig) (string, error) {
	resolve := func(ref *secretRef, source string) (string, error) {
		if ref == nil {
			return "", nil
		}
		v, err := ref.resolve()
		if err != nil {
			return "", fmt.Errorf("%s: %w", source, err)
		}
		return v, nil
	}
	type safetyRules struct {
		ReadOnly       bool     `json:"readOnly,omitempty"`
		WriteAction    string   `json:"writeAction,omitempty"`
		AllowedMethods []string `json:"allowedMethods,omitempty"`
		BlockedMethods []string `json:"blockedMethods,omitempty"`
	}
	type caller struct {
		Name         string      `json:"name"`
		Token        string      `json:"token"`
		SafetyRules  safetyRules `json:"safetyRules,omitempty"`
		RequireGrant bool        `json:"requireGrant,omitempty"`
	}
	type masking struct {
		Enabled     *bool          `json:"enabled,omitempty"`
		Entities    []string       `json:"entities,omitempty"`
		Fields      []int          `json:"fields,omitempty"`
		Strict      bool           `json:"strict,omitempty"`
		Anonymizers map[string]any `json:"anonymizers,omitempty"`
	}
	type analyzer struct {
		HoldAt  int `json:"holdAt,omitempty"`
		BlockAt int `json:"blockAt,omitempty"`
	}
	type listener struct {
		Name                       string   `json:"name"`
		Listen                     string   `json:"listen"`
		Upstream                   string   `json:"upstream"`
		UpstreamToken              string   `json:"upstreamToken,omitempty"`
		Callers                    []caller `json:"callers"`
		Masking                    masking  `json:"masking,omitempty"`
		Analyzer                   analyzer `json:"analyzer,omitempty"`
		ApproverToken              string   `json:"approverToken,omitempty"`
		ApproverListen             string   `json:"approverListen,omitempty"`
		ApprovalTTL                string   `json:"approvalTtl,omitempty"`
		MaxPending                 int      `json:"maxPending,omitempty"`
		MaxMessageBytes            int      `json:"maxMessageBytes,omitempty"`
		UpstreamTLS                bool     `json:"upstreamTls,omitempty"`
		UpstreamCAFile             string   `json:"upstreamCaFile,omitempty"`
		UpstreamServerName         string   `json:"upstreamServerName,omitempty"`
		UpstreamInsecureSkipVerify bool     `json:"upstreamInsecureSkipVerify,omitempty"`
		ListenCertFile             string   `json:"listenCertFile,omitempty"`
		ListenKeyFile              string   `json:"listenKeyFile,omitempty"`
	}
	out := make([]listener, 0, len(cfg.Agent.GRPCListeners))
	for i, l := range cfg.Agent.GRPCListeners {
		src := fmt.Sprintf("agent.grpcListeners[%d]", i)
		upstreamToken, err := resolve(l.UpstreamToken, src+".upstreamToken")
		if err != nil {
			return "", err
		}
		approverToken, err := resolve(l.ApproverToken, src+".approverToken")
		if err != nil {
			return "", err
		}
		maskEntities, anonymizers, err := listenerMasking(cfg, l.Masking.Entities, l.Masking.Rules, src+".masking.rules")
		if err != nil {
			return "", err
		}
		entry := listener{
			Name: l.Name, Listen: l.Listen, Upstream: l.Upstream,
			UpstreamToken: upstreamToken, ApproverToken: approverToken,
			ApproverListen: l.ApproverListen, ApprovalTTL: l.ApprovalTTL,
			UpstreamCAFile: l.UpstreamCAFile, UpstreamServerName: l.UpstreamServerName,
			ListenCertFile: l.ListenCertFile, ListenKeyFile: l.ListenKeyFile,
			Masking: masking{Enabled: l.Masking.Enabled, Entities: maskEntities, Fields: l.Masking.Fields, Anonymizers: anonymizers},
		}
		if l.Masking.Strict != nil {
			entry.Masking.Strict = *l.Masking.Strict
		}
		if l.Analyzer.HoldAt != nil {
			entry.Analyzer.HoldAt = *l.Analyzer.HoldAt
		}
		if l.Analyzer.BlockAt != nil {
			entry.Analyzer.BlockAt = *l.Analyzer.BlockAt
		}
		if l.MaxPending != nil {
			entry.MaxPending = *l.MaxPending
		}
		if l.MaxMessageBytes != nil {
			entry.MaxMessageBytes = *l.MaxMessageBytes
		}
		if l.UpstreamTLS != nil {
			entry.UpstreamTLS = *l.UpstreamTLS
		}
		if l.UpstreamInsecureSkipVerify != nil {
			entry.UpstreamInsecureSkipVerify = *l.UpstreamInsecureSkipVerify
		}
		for j, c := range l.Callers {
			token, err := resolve(c.Token, fmt.Sprintf("%s.callers[%d].token", src, j))
			if err != nil {
				return "", err
			}
			g := safetyRules{
				WriteAction:    c.SafetyRules.WriteAction,
				AllowedMethods: c.SafetyRules.AllowedMethods,
				BlockedMethods: c.SafetyRules.BlockedMethods,
			}
			if c.SafetyRules.ReadOnly != nil {
				g.ReadOnly = *c.SafetyRules.ReadOnly
			}
			entry.Callers = append(entry.Callers, caller{
				Name: c.Name, Token: token, SafetyRules: g,
				RequireGrant: c.RequireGrant != nil && *c.RequireGrant,
			})
		}
		out = append(out, entry)
	}
	b, _ := json.Marshal(out) // plain strings/numbers/bools: cannot fail
	return string(b), nil
}

// marshalMCPListeners resolves agent.mcpListeners secret refs and encodes
// the listeners as JSON for CURLIX_AGENT_MCP_LISTENERS (parsed and
// validated by internal/mcplistener at startup). The value contains caller
// tokens and Slack/Teams secrets, so the key is treated as secret everywhere
// (redacted in `config print`, inline-secret warnings in YAML).
// Secrets only ever arrive through {env:}/{file:} references here.
func marshalMCPListeners(cfg nestedConfig) (string, error) {
	resolve := func(ref *secretRef, source string) (string, error) {
		if ref == nil {
			return "", nil
		}
		v, err := ref.resolve()
		if err != nil {
			return "", fmt.Errorf("%s: %w", source, err)
		}
		return v, nil
	}
	type caller struct {
		Name         string `json:"name"`
		Token        string `json:"token"`
		RequireGrant bool   `json:"requireGrant,omitempty"`
	}
	type tool struct {
		Name   string `json:"name"`
		Action string `json:"action"`
	}
	type masking struct {
		Enabled     *bool          `json:"enabled,omitempty"`
		Entities    []string       `json:"entities,omitempty"`
		Fields      []string       `json:"fields,omitempty"`
		Anonymizers map[string]any `json:"anonymizers,omitempty"`
	}
	type analyzer struct {
		HoldAt  int `json:"holdAt,omitempty"`
		BlockAt int `json:"blockAt,omitempty"`
	}
	type slack struct {
		BotToken        string   `json:"botToken"`
		SigningSecret   string   `json:"signingSecret"`
		Channel         string   `json:"channel"`
		ApproverUserIDs []string `json:"approverUserIds"`
		APIBaseURL      string   `json:"apiBaseUrl,omitempty"`
	}
	type teams struct {
		AppID          string   `json:"appId"`
		AppPassword    string   `json:"appPassword"`
		ServiceURL     string   `json:"serviceUrl"`
		ConversationID string   `json:"conversationId"`
		ApproverIDs    []string `json:"approverIds"`
		TokenURL       string   `json:"tokenUrl,omitempty"`
		Issuer         string   `json:"issuer,omitempty"`
		JWKSURL        string   `json:"jwksUrl,omitempty"`
	}
	type listener struct {
		Name   string `json:"name"`
		Listen string `json:"listen"`
		listeneropts.Options
		Upstream                   string              `json:"upstream"`
		UpstreamToken              string              `json:"upstreamToken,omitempty"`
		Callers                    []caller            `json:"callers"`
		Tools                      []tool              `json:"tools,omitempty"`
		DefaultAction              string              `json:"defaultAction,omitempty"`
		RulePolicy                 *safetyrules.Policy `json:"rulePolicy,omitempty"`
		Analyzer                   analyzer            `json:"analyzer,omitempty"`
		Masking                    masking             `json:"masking,omitempty"`
		ApproverToken              string              `json:"approverToken,omitempty"`
		Slack                      *slack              `json:"slack,omitempty"`
		Teams                      *teams              `json:"teams,omitempty"`
		ApprovalTTL                string              `json:"approvalTtl,omitempty"`
		MaxPending                 int                 `json:"maxPending,omitempty"`
		MaxRequestBytes            int64               `json:"maxRequestBytes,omitempty"`
		MaxResponseBytes           int64               `json:"maxResponseBytes,omitempty"`
		UpstreamTimeout            string              `json:"upstreamTimeout,omitempty"`
		UpstreamInsecureSkipVerify bool                `json:"upstreamInsecureSkipVerify,omitempty"`
	}
	out := make([]listener, 0, len(cfg.Agent.MCPListeners))
	for i, l := range cfg.Agent.MCPListeners {
		src := fmt.Sprintf("agent.mcpListeners[%d]", i)
		upstreamToken, err := resolve(l.UpstreamToken, src+".upstreamToken")
		if err != nil {
			return "", err
		}
		approverToken, err := resolve(l.ApproverToken, src+".approverToken")
		if err != nil {
			return "", err
		}
		maskEntities, anonymizers, err := listenerMasking(cfg, l.Masking.Entities, l.Masking.Rules, src+".masking.rules")
		if err != nil {
			return "", err
		}
		opts, err := resolveAdvancedOpts(l.listenerOptsYAMLAdvanced, l.Listen, src, "mcp")
		if err != nil {
			return "", err
		}
		entry := listener{
			Options: opts,
			Name:    l.Name, Listen: l.Listen, Upstream: l.Upstream,
			UpstreamToken: upstreamToken, ApproverToken: approverToken,
			DefaultAction: l.DefaultAction,
			ApprovalTTL:   l.ApprovalTTL, UpstreamTimeout: l.UpstreamTimeout,
			Masking: masking{Enabled: l.Masking.Enabled, Entities: maskEntities, Fields: l.Masking.Fields, Anonymizers: anonymizers},
		}
		if l.Analyzer.HoldAt != nil {
			entry.Analyzer.HoldAt = *l.Analyzer.HoldAt
		}
		if l.Analyzer.BlockAt != nil {
			entry.Analyzer.BlockAt = *l.Analyzer.BlockAt
		}
		if l.MaxPending != nil {
			entry.MaxPending = *l.MaxPending
		}
		if l.MaxRequestBytes != nil {
			entry.MaxRequestBytes = *l.MaxRequestBytes
		}
		if l.MaxResponseBytes != nil {
			entry.MaxResponseBytes = *l.MaxResponseBytes
		}
		if l.UpstreamInsecureSkipVerify != nil {
			entry.UpstreamInsecureSkipVerify = *l.UpstreamInsecureSkipVerify
		}
		for j, c := range l.Callers {
			token, err := resolve(c.Token, fmt.Sprintf("%s.callers[%d].token", src, j))
			if err != nil {
				return "", err
			}
			entry.Callers = append(entry.Callers, caller{
				Name: c.Name, Token: token,
				RequireGrant: c.RequireGrant != nil && *c.RequireGrant,
			})
		}
		for _, t := range l.Tools {
			entry.Tools = append(entry.Tools, tool{Name: t.Name, Action: t.Action})
		}
		if l.RulePolicy != nil {
			pol, err := rulePolicyYAML(l.RulePolicy.Mode, l.RulePolicy.Rules, src+".rulePolicy")
			if err != nil {
				return "", err
			}
			entry.RulePolicy = &pol
		}
		if l.Slack != nil {
			botToken, err := resolve(l.Slack.BotToken, src+".slack.botToken")
			if err != nil {
				return "", err
			}
			signingSecret, err := resolve(l.Slack.SigningSecret, src+".slack.signingSecret")
			if err != nil {
				return "", err
			}
			entry.Slack = &slack{
				BotToken: botToken, SigningSecret: signingSecret,
				Channel: l.Slack.Channel, ApproverUserIDs: l.Slack.ApproverUserIDs,
				APIBaseURL: l.Slack.APIBaseURL,
			}
		}
		if l.Teams != nil {
			appPassword, err := resolve(l.Teams.AppPassword, src+".teams.appPassword")
			if err != nil {
				return "", err
			}
			entry.Teams = &teams{
				AppID: l.Teams.AppID, AppPassword: appPassword,
				ServiceURL: l.Teams.ServiceURL, ConversationID: l.Teams.ConversationID,
				ApproverIDs: l.Teams.ApproverIDs, TokenURL: l.Teams.TokenURL,
				Issuer: l.Teams.Issuer, JWKSURL: l.Teams.JWKSURL,
			}
		}
		out = append(out, entry)
	}
	b, _ := json.Marshal(out) // plain strings/numbers/bools: cannot fail
	return string(b), nil
}

// oidcJSON is the JSON shape internal/identity.Config decodes.
type oidcJSON struct {
	Issuer            string   `json:"issuer"`
	Audience          string   `json:"audience,omitempty"`
	JWKSURL           string   `json:"jwksUrl,omitempty"`
	Groups            []string `json:"groups,omitempty"`
	GroupClaim        string   `json:"groupClaim,omitempty"`
	AllowInsecureHTTP bool     `json:"allowInsecureHttp,omitempty"`
}

func convertOIDC(in *oidcYAML) *oidcJSON {
	if in == nil {
		return nil
	}
	return &oidcJSON{
		Issuer: in.Issuer, Audience: in.Audience, JWKSURL: in.JWKSURL,
		Groups: in.Groups, GroupClaim: in.GroupClaim,
		AllowInsecureHTTP: in.AllowInsecureHTTP,
	}
}

// marshalAuth resolves agent.auth secret refs and encodes it as JSON
// for CURLIX_AGENT_AUTH (parsed and validated by internal/identity at
// startup). The value contains the SCIM token, so the key is treated
// as secret everywhere.
func marshalAuth(cfg nestedConfig) (string, error) {
	a := cfg.Agent.Auth
	out := map[string]any{"listen": a.Listen}
	if a.SAML != nil {
		out["saml"] = map[string]any{
			"entityId": a.SAML.EntityID, "acsUrl": a.SAML.ACSURL,
			"idpEntityId": a.SAML.IdPEntityID, "idpSsoUrl": a.SAML.IdPSSOURL,
			"idpCertFile": a.SAML.IdPCertFile, "spCertFile": a.SAML.SPCertFile,
			"groups": a.SAML.Groups, "groupAttribute": a.SAML.GroupAttribute,
			"allowInsecureHttp": a.SAML.AllowInsecureHTTP,
		}
	}
	if a.SCIM != nil {
		token, err := a.SCIM.Token.resolve()
		if err != nil {
			return "", fmt.Errorf("agent.auth.scim.token: %w", err)
		}
		out["scim"] = map[string]any{"token": token}
	}
	b, _ := json.Marshal(out) // plain strings/bools: cannot fail
	return string(b), nil
}

// resolveSlackGate resolves Slack secret refs into the statement-gate
// JSON shape. source names the YAML path for error messages; secret
// values are never included in errors.
func resolveSlackGate(botToken, signingSecret *secretRef, channel string, approverUserIDs []string, apiBaseURL, source string) (map[string]any, error) {
	out := map[string]any{"channel": channel, "approverUserIds": approverUserIDs}
	if botToken != nil {
		v, err := botToken.resolve()
		if err != nil {
			return nil, fmt.Errorf("%s.botToken: %w", source, err)
		}
		out["botToken"] = v
	}
	if signingSecret != nil {
		v, err := signingSecret.resolve()
		if err != nil {
			return nil, fmt.Errorf("%s.signingSecret: %w", source, err)
		}
		out["signingSecret"] = v
	}
	if apiBaseURL != "" {
		out["apiBaseUrl"] = apiBaseURL
	}
	return out, nil
}

// marshalPolicy encodes the simple policy section as the same JSON
// statement-gate value agent.statementGate produces.
func marshalPolicy(cfg nestedConfig) (string, error) {
	g := cfg.Policy
	pol, err := rulePolicyYAML(g.Mode, g.Rules, "policy")
	if err != nil {
		return "", err
	}
	if pol.HasHoldFor(safetyrules.TypeTable, safetyrules.TypePII, safetyrules.TypeMetadata,
		safetyrules.TypeMCPTool, safetyrules.TypeSSHCommand, safetyrules.TypeKubernetes) &&
		((g.ApproverToken == nil && g.Slack == nil) || g.ApproverListen == "") {
		return "", fmt.Errorf("policy.rules: a hold Safety Rule needs policy.approver_token (or policy.slack) and policy.approver_listen so a human can decide")
	}
	out := map[string]any{}
	if g.Mode != "" {
		out["mode"] = pol.Mode
	}
	if len(pol.Rules) > 0 {
		out["rules"] = pol.Rules
	}
	if g.HoldAt != nil {
		out["holdAt"] = *g.HoldAt
	}
	if g.BlockAt != nil {
		out["blockAt"] = *g.BlockAt
	}
	if g.ApproverToken != nil {
		v, err := g.ApproverToken.resolve()
		if err != nil {
			return "", fmt.Errorf("policy.approver_token: %w", err)
		}
		out["approverToken"] = v
	}
	if g.ApproverListen != "" {
		out["approverListen"] = g.ApproverListen
	}
	if g.ApprovalTTL != "" {
		out["approvalTtl"] = g.ApprovalTTL
	}
	if g.MaxPending != nil {
		out["maxPending"] = *g.MaxPending
	}
	if g.Slack != nil {
		slack, err := resolveSlackGate(g.Slack.BotToken, g.Slack.SigningSecret,
			g.Slack.Channel, g.Slack.ApproverUserIDs, g.Slack.APIBaseURL, "policy.slack")
		if err != nil {
			return "", err
		}
		out["slack"] = slack
	}
	b, _ := json.Marshal(out) // plain strings/numbers: cannot fail
	return string(b), nil
}

// marshalStatementGate encodes agent.statementGate as JSON for
// CURLIX_AGENT_STATEMENT_GATE (parsed by internal/statementgate).
func marshalStatementGate(cfg nestedConfig) (string, error) {
	g := cfg.Agent.StatementGate
	pol, err := rulePolicyYAML(g.Mode, g.Rules, "agent.statementGate")
	if err != nil {
		return "", err
	}
	if pol.HasHoldFor(safetyrules.TypeTable, safetyrules.TypePII, safetyrules.TypeMetadata,
		safetyrules.TypeMCPTool, safetyrules.TypeSSHCommand, safetyrules.TypeKubernetes) &&
		((g.ApproverToken == nil && g.Slack == nil) || g.ApproverListen == "") {
		return "", fmt.Errorf("agent.statementGate.rules: a hold Safety Rule needs approverToken (or slack) and approverListen so a human can decide")
	}
	out := map[string]any{}
	if g.Mode != "" {
		out["mode"] = pol.Mode
	}
	if len(pol.Rules) > 0 {
		out["rules"] = pol.Rules
	}
	if g.HoldAt != nil {
		out["holdAt"] = *g.HoldAt
	}
	if g.BlockAt != nil {
		out["blockAt"] = *g.BlockAt
	}
	if g.ApproverToken != nil {
		v, err := g.ApproverToken.resolve()
		if err != nil {
			return "", fmt.Errorf("agent.statementGate.approverToken: %w", err)
		}
		out["approverToken"] = v
	}
	if g.ApproverListen != "" {
		out["approverListen"] = g.ApproverListen
	}
	if g.ApprovalTTL != "" {
		out["approvalTtl"] = g.ApprovalTTL
	}
	if g.MaxPending != nil {
		out["maxPending"] = *g.MaxPending
	}
	if g.StoreDir != "" {
		out["storeDir"] = g.StoreDir
	}
	if g.Slack != nil {
		slack, err := resolveSlackGate(g.Slack.BotToken, g.Slack.SigningSecret,
			g.Slack.Channel, g.Slack.ApproverUserIDs, g.Slack.APIBaseURL, "agent.statementGate.slack")
		if err != nil {
			return "", err
		}
		out["slack"] = slack
	}
	b, _ := json.Marshal(out) // plain strings/numbers: cannot fail
	return string(b), nil
}

// marshalRecording encodes agent.recording as JSON for
// CURLIX_AGENT_RECORDING (parsed by internal/recording). Presence of
// the block enables recording unless enabled: false is explicit.
func marshalRecording(cfg nestedConfig) string {
	r := cfg.Agent.Recording
	out := map[string]any{"enabled": r.Enabled == nil || *r.Enabled}
	if r.Dir != "" {
		out["dir"] = r.Dir
	}
	if r.Retention != "" {
		out["retention"] = r.Retention
	}
	if r.MaxSummaryBytes != nil {
		out["maxSummaryBytes"] = *r.MaxSummaryBytes
	}
	b, _ := json.Marshal(out)
	return string(b)
}

// marshalAccessGrants encodes agent.accessGrants as JSON for
// CURLIX_AGENT_ACCESS_GRANTS (parsed by internal/accessgrant). The
// value contains approver/requester tokens, so the key is treated
// as secret everywhere.
func marshalAccessGrants(cfg nestedConfig) (string, error) {
	g := cfg.Agent.AccessGrants
	out := map[string]any{"enabled": g.Enabled == nil || *g.Enabled}
	if g.Listen != "" {
		out["listen"] = g.Listen
	}
	if g.Dir != "" {
		out["dir"] = g.Dir
	}
	if g.ApproverToken != nil {
		v, err := g.ApproverToken.resolve()
		if err != nil {
			return "", fmt.Errorf("agent.accessGrants.approverToken: %w", err)
		}
		out["approverToken"] = v
	}
	if g.RequesterToken != nil {
		v, err := g.RequesterToken.resolve()
		if err != nil {
			return "", fmt.Errorf("agent.accessGrants.requesterToken: %w", err)
		}
		out["requesterToken"] = v
	}
	if g.ApproverOIDC != nil {
		out["approverOidc"] = convertOIDC(g.ApproverOIDC)
	}
	if g.MaxTTL != "" {
		out["maxTtl"] = g.MaxTTL
	}
	if g.DefaultTTL != "" {
		out["defaultTtl"] = g.DefaultTTL
	}
	if g.RequestTTL != "" {
		out["requestTtl"] = g.RequestTTL
	}
	if len(g.Resources) > 0 {
		out["resources"] = g.Resources
	}
	b, _ := json.Marshal(out)
	return string(b), nil
}

// --- print / doctor ---------------------------------------------------------

// ResolvedField is one row of `config print --redacted`.
type ResolvedField struct {
	Name   string // canonical env name
	Value  string // redacted for secrets
	Source string
}

// curatedDefaults are shown by config print even when unset.
var curatedDefaults = []struct{ key, def string }{
	{"CURLIX_AGENT_LOG_LEVEL", "(info)"},
	{"CURLIX_AGENT_MODE", ModeListener},
	{"CURLIX_AGENT_DB_TYPE", "postgres"},
	{"CURLIX_AGENT_MASK_MODE", ModeStrict},
	{"CURLIX_GATEWAY_AGENT_LISTEN", ":8010"},
	{"CURLIX_GATEWAY_SNI_ORG_SUFFIX", "gateway.curlix.io"},
}

// ResolvedFields returns every configured field with its source, secrets
// redacted, plus curated defaults. Sorted by canonical name.
func ResolvedFields() []ResolvedField {
	var out []ResolvedField
	add := func(key string) {
		name := key
		if v, src, ok := resolveEnv(key); ok {
			if isSecretKey(key) || strings.Contains(key, "_PEM") {
				v = "<redacted>"
			}
			out = append(out, ResolvedField{Name: name, Value: v, Source: src})
			return
		}
		for _, d := range curatedDefaults {
			if d.key == key {
				out = append(out, ResolvedField{Name: name, Value: d.def, Source: "default"})
			}
		}
	}
	for _, key := range knownEnvKeys {
		add(key)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Check is one doctor/preflight result.
type Check struct {
	Name   string
	Status string // ok | warn | error
	Detail string
}

// Doctor runs offline preflight checks for a role: config conflicts, DSN
// shape, required identity/addresses, enum values, address syntax, and
// referenced files. It opens no network connections.
func Doctor(role string) []Check {
	var checks []Check
	add := func(name, status, detail string) {
		checks = append(checks, Check{Name: name, Status: status, Detail: detail})
	}
	resolveMu.Lock()
	path, warnings := yamlPath, append([]string(nil), yamlWarnings...)
	resolveMu.Unlock()
	if path != "" {
		add("config file", "ok", path)
	} else {
		add("config file", "ok", "none (env/CLI only)")
	}
	for _, w := range warnings {
		add("config warning", "warn", w)
	}

	checkAddr := func(name, addr string) {
		if addr == "" {
			return
		}
		if _, _, err := net.SplitHostPort(addr); err != nil {
			// Bare host (port added later) is acceptable for dial targets.
			if strings.Contains(addr, " ") {
				add(name, "error", fmt.Sprintf("%q is not a valid host:port", addr))
			}
		}
	}
	checkFile := func(name, key string) {
		if p := LookupEnv(key); p != "" {
			if _, err := os.Stat(p); err != nil {
				add(name, "error", fmt.Sprintf("%s=%s: %v", key, p, err))
			} else {
				add(name, "ok", p)
			}
		}
	}

	switch role {
	case RoleSidecar, RoleAgent:
		key := LookupEnv("CURLIX_AGENT_KEY")
		orgID := LookupEnv("CURLIX_AGENT_ORG_ID")
		gatewayAddr := LookupEnv("CURLIX_AGENT_GATEWAY")
		if key != "" {
			dsn, err := parseAgentKey(key)
			if err != nil {
				add("identity key", "error", err.Error())
			} else {
				add("identity key", "ok", "DSN parses (org/agent/host derived; secret redacted)")
				if orgID == "" {
					orgID = dsn.OrgID
				}
				if gatewayAddr == "" {
					gatewayAddr = muxAddr(dsn.GatewayHost, "enroll")
				}
			}
		} else if LookupEnv("CURLIX_AGENT_TOKEN") != "" || LookupEnv("CURLIX_AGENT_ENROLLMENT_TOKEN") != "" {
			add("identity key", "ok", "token-based identity configured")
		} else if role == RoleSidecar && LookupEnv(FleetEnvKey) != "" {
			add("identity key", "ok", "none (fleet enrollment via control_plane; no Gateway identity)")
		} else if role == RoleSidecar {
			add("identity key", "ok", "none (sidecar needs no Gateway identity or control plane)")
		} else {
			add("identity key", "warn", "no CURLIX_AGENT_KEY/token set; standalone listener-only mode only")
		}
		if role == RoleSidecar {
			// Fail closed: Sidecar is local listeners only. Gateway /
			// control-plane identity, tunnel/query dispatch, RDP,
			// recording/replay, access grants, and SAML/SCIM identity
			// belong to the Agent+Gateway fallback; never silently
			// change mode because they are present in the config.
			for _, item := range []struct{ name, key, hint string }{
				{"gateway identity", "CURLIX_AGENT_KEY", "remove identity.key / CURLIX_AGENT_KEY, or run curlix agent"},
				{"gateway identity", "CURLIX_AGENT_TOKEN", "remove identity.token / CURLIX_AGENT_TOKEN, or run curlix agent"},
				{"gateway identity", "CURLIX_AGENT_ENROLLMENT_TOKEN", "remove the enrollment token, or run curlix agent"},
				{"gateway address", "CURLIX_AGENT_GATEWAY", "remove gateway.addr / CURLIX_AGENT_GATEWAY, or run curlix agent"},
				{"gateway address", "CURLIX_AGENT_ENROLL_GATEWAY", "remove gateway.enrollAddr, or run curlix agent"},
				{"gateway address", "CURLIX_AGENT_GATEWAY_ADDR", "remove gateway.dispatchAddr / CURLIX_AGENT_GATEWAY_ADDR, or run curlix agent"},
				{"gateway address", "CURLIX_AGENT_NATIVE_GATEWAY", "remove gateway.nativeAddr / CURLIX_AGENT_NATIVE_GATEWAY, or run curlix agent"},
				{"control plane", "CURLIX_GATEWAY_CONTROL_PLANE_URL", "remove controlPlane.url, or run curlix gateway"},
				{"gateway identity", "CURLIX_AGENT_ORG_ID", "remove identity.orgId / CURLIX_AGENT_ORG_ID, or run curlix agent"},
				{"gateway identity", "CURLIX_AGENT_ID", "remove identity.agentId / CURLIX_AGENT_ID, or run curlix agent"},
				{"gateway identity", "CURLIX_AGENT_AGENT_ID", "remove identity.agentId / CURLIX_AGENT_AGENT_ID, or run curlix agent"},
				{"control plane", "CURLIX_AGENT_PATH_LABEL_URL", "path labelling reports to a control plane; remove it, or run curlix agent"},
				{"rdp listeners", "CURLIX_AGENT_RDP_LISTENERS", "RDP needs curlix agent + curlix gateway"},
				{"grpc listeners", "CURLIX_AGENT_GRPC_LISTENERS", "gRPC listeners need curlix agent + curlix gateway"},
				{"sql listeners", "CURLIX_AGENT_SQL_LISTENERS", "SQL listeners need curlix agent + curlix gateway"},
				{"recording", "CURLIX_AGENT_RECORDING", "session recording/replay needs curlix agent + curlix gateway"},
				{"access grants", "CURLIX_AGENT_ACCESS_GRANTS", "access grants need curlix agent + curlix gateway"},
				{"identity auth", "CURLIX_AGENT_AUTH", "SAML/SCIM identity needs curlix agent + curlix gateway"},
			} {
				if LookupEnv(item.key) != "" {
					add(item.name, "error", "sidecar is local listeners only: "+item.hint)
				}
			}
			if raw := LookupEnv("CURLIX_AGENT_TARGETS"); raw != "" {
				var targets []struct {
					Name   string `json:"name"`
					Addr   string `json:"addr"`
					DBType string `json:"db_type"`
					Listen string `json:"listen"`
				}
				if err := json.Unmarshal([]byte(raw), &targets); err != nil {
					add("listeners", "error", "listeners/targets do not parse: "+err.Error())
				} else if len(targets) > 1 {
					seen := map[string]string{}
					names := make([]string, 0, len(targets))
					for i, t := range targets {
						listen := t.Listen
						if listen == "" && i == 0 {
							listen = LookupEnv("CURLIX_AGENT_LISTEN")
						}
						switch {
						case t.Addr == "" || t.DBType == "":
							add("listeners", "error", fmt.Sprintf("listener %q needs addr and db_type", t.Name))
						case listen == "":
							add("listeners", "error", fmt.Sprintf("listener %q needs a listen address; each database listener in one sidecar binds its own port (listeners: - {name: %s, protocol: %s, listen: 127.0.0.1:<port>, upstream: %s})", t.Name, t.Name, t.DBType, t.Addr))
						case seen[listen] != "":
							add("listeners", "error", fmt.Sprintf("listeners %q and %q share listen address %q; each listener needs its own listen address", seen[listen], t.Name, listen))
						default:
							seen[listen] = t.Name
							names = append(names, t.Name+" on "+listen)
						}
					}
					if len(names) == len(targets) {
						add("listeners", "ok", strings.Join(names, ", ")+" (one sidecar, shared masking and approver)")
					}
				}
			}
		}
		if raw := LookupEnv(FleetEnvKey); raw != "" {
			if role == RoleSidecar {
				if settings, err := FleetSettings(); err != nil {
					add("fleet", "error", err.Error())
				} else {
					add("fleet", "ok", "control_plane "+settings.URL+" (outbound enroll/heartbeat; standalone if unreachable)")
				}
			} else {
				add("fleet", "error", "control_plane fleet enrollment is Sidecar-only; remove it, or run curlix sidecar")
			}
		}
		mode := strings.ToLower(LookupEnv("CURLIX_AGENT_MODE"))
		if mode == "" {
			mode = ModeListener
		}
		if role == RoleSidecar && mode == ModeTunnel {
			add("agent mode", "error", "tunnel mode needs curlix agent + curlix gateway; sidecar is listener-only")
		} else if mode != ModeListener && mode != ModeTunnel {
			add("agent mode", "error", fmt.Sprintf("mode %q (want listener or tunnel)", mode))
		} else {
			add("agent mode", "ok", mode)
		}
		if mode == ModeTunnel && gatewayAddr == "" && LookupEnv("CURLIX_AGENT_NATIVE_GATEWAY") == "" {
			add("gateway address", "error", "tunnel mode needs gateway.addr / CURLIX_AGENT_GATEWAY / a key DSN")
		} else if gatewayAddr != "" {
			add("gateway address", "ok", gatewayAddr)
			checkAddr("gateway address", gatewayAddr)
		}
		if mode == ModeListener && LookupEnv("CURLIX_AGENT_UPSTREAM") == "" && LookupEnv("CURLIX_AGENT_TARGETS") == "" && LookupEnv("CURLIX_AGENT_HTTP_LISTENERS") == "" && LookupEnv("CURLIX_AGENT_MCP_LISTENERS") == "" && LookupEnv("CURLIX_AGENT_GRPC_LISTENERS") == "" && LookupEnv("CURLIX_AGENT_SQL_LISTENERS") == "" && LookupEnv("CURLIX_AGENT_SSH_LISTENERS") == "" && LookupEnv("CURLIX_AGENT_RDP_LISTENERS") == "" && LookupEnv("CURLIX_AGENT_K8S_API_LISTEN_ADDR") == "" && key == "" {
			if role == RoleSidecar {
				add("upstream", "error", "sidecar needs at least one listener (add a listeners: entry in curlix.yaml: postgres, mysql, mongodb, mssql, http, mcp, ssh, or kubernetes)")
			} else {
				add("upstream", "warn", "listener mode with no upstream/targets configured")
			}
		}
		if orgID == "" && key != "" {
			add("org id", "warn", "org id not set and not derivable from key")
		}
		dbType := strings.ToLower(LookupEnv("CURLIX_AGENT_DB_TYPE"))
		switch dbType {
		case "", "postgres", "mysql", "mongodb", "mongo", "snowflake", "mssql":
		default:
			add("db type", "error", fmt.Sprintf("dbType %q", dbType))
		}
		maskMode := strings.ToLower(LookupEnv("CURLIX_AGENT_MASK_MODE"))
		switch maskMode {
		case "", ModeStrict, ModeBestEffort, ModeOff:
			if maskMode == ModeOff {
				add("masking", "warn", "masking mode off (explicit opt-out)")
			}
		default:
			add("masking", "error", fmt.Sprintf("masking mode %q (want strict, best-effort, or off)", maskMode))
		}
		if truthy(LookupEnv("CURLIX_AGENT_INSECURE")) || truthy(LookupEnv("CURLIX_AGENT_INSECURE_TLS")) {
			add("tls", "warn", "insecure TLS/plaintext enabled (development only)")
		}
		checkAddr("listen", LookupEnv("CURLIX_AGENT_LISTEN"))
		checkAddr("upstream", LookupEnv("CURLIX_AGENT_UPSTREAM"))
		if raw := LookupEnv("CURLIX_AGENT_HTTP_LISTENERS"); raw != "" {
			var listeners []struct {
				Name   string `json:"name"`
				Listen string `json:"listen"`
			}
			if err := json.Unmarshal([]byte(raw), &listeners); err != nil {
				add("http listeners", "error", "agent.httpListeners does not parse: "+err.Error())
			} else {
				names := make([]string, 0, len(listeners))
				for _, l := range listeners {
					names = append(names, l.Name+" on "+l.Listen)
				}
				add("http listeners", "ok", strings.Join(names, ", ")+" (full validation at agent startup)")
			}
		}
		for _, item := range []struct{ label, key, yaml string }{
			{"mcp listeners", "CURLIX_AGENT_MCP_LISTENERS", "agent.mcpListeners"},
			{"grpc listeners", "CURLIX_AGENT_GRPC_LISTENERS", "agent.grpcListeners"},
			{"ssh listeners", "CURLIX_AGENT_SSH_LISTENERS", "agent.sshListeners"},
			{"rdp listeners", "CURLIX_AGENT_RDP_LISTENERS", "agent.rdpListeners"},
			{"plugins", "CURLIX_AGENT_PLUGINS", "plugins"},
		} {
			raw := LookupEnv(item.key)
			if raw == "" {
				continue
			}
			var listeners []struct {
				Name   string `json:"name"`
				Listen string `json:"listen"`
				Path   string `json:"path"`
				Module string `json:"module"`
				URL    string `json:"url"`
			}
			if err := json.Unmarshal([]byte(raw), &listeners); err != nil {
				add(item.label, "error", item.yaml+" does not parse: "+err.Error())
				continue
			}
			names := make([]string, 0, len(listeners))
			for _, l := range listeners {
				where := l.Listen
				if where == "" {
					where = l.Path
				}
				if where == "" {
					where = l.Module
				}
				if where == "" {
					where = l.URL
				}
				names = append(names, l.Name+" on "+where)
			}
			add(item.label, "ok", strings.Join(names, ", ")+" (full validation at agent startup)")
		}
		for _, item := range []struct{ name, key string }{
			{"recording", "CURLIX_AGENT_RECORDING"},
			{"access grants", "CURLIX_AGENT_ACCESS_GRANTS"},
		} {
			if raw := LookupEnv(item.key); raw != "" {
				var parsed struct {
					Enabled bool   `json:"enabled"`
					Dir     string `json:"dir"`
					Listen  string `json:"listen"`
				}
				if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
					add(item.name, "error", item.key+" does not parse: "+err.Error())
				} else if parsed.Enabled && parsed.Dir == "" {
					add(item.name, "error", item.name+" enabled but dir is empty")
				} else if parsed.Enabled {
					add(item.name, "ok", "dir "+parsed.Dir+" (full validation at agent startup)")
				} else {
					add(item.name, "ok", "disabled")
				}
			}
		}
		if raw := LookupEnv("CURLIX_AGENT_AUTH"); raw != "" {
			var auth struct {
				Listen string          `json:"listen"`
				SAML   json.RawMessage `json:"saml"`
				SCIM   json.RawMessage `json:"scim"`
			}
			if err := json.Unmarshal([]byte(raw), &auth); err != nil {
				add("identity auth", "error", "agent.auth does not parse: "+err.Error())
			} else {
				protocols := []string{}
				if auth.SAML != nil {
					protocols = append(protocols, "saml")
				}
				if auth.SCIM != nil {
					protocols = append(protocols, "scim")
				}
				add("identity auth", "ok", strings.Join(protocols, "+")+" on "+auth.Listen+" (full validation at agent startup)")
			}
		}
		if raw := LookupEnv("CURLIX_AGENT_SQL_LISTENERS"); raw != "" {
			var listeners []struct {
				Name    string `json:"name"`
				Dialect string `json:"dialect"`
				Listen  string `json:"listen"`
			}
			if err := json.Unmarshal([]byte(raw), &listeners); err != nil {
				add("sql listeners", "error", "agent.sqlListeners does not parse: "+err.Error())
			} else {
				names := make([]string, 0, len(listeners))
				for _, l := range listeners {
					names = append(names, l.Name+" ("+l.Dialect+") on "+l.Listen)
				}
				add("sql listeners", "ok", strings.Join(names, ", ")+" (full validation at agent startup)")
			}
		}
		checkFile("ca bundle file", "CURLIX_AGENT_CA_BUNDLE_FILE")
		checkFile("masking overlay file", "CURLIX_AGENT_PII_OVERLAY_FILE")
		checkFile("recognizers file", "CURLIX_AGENT_MASK_RECOGNIZERS_FILE")
		checkFile("kubeconfig", "CURLIX_AGENT_K8S_KUBECONFIG")
	case RoleGateway:
		if LookupEnv(FleetEnvKey) != "" {
			add("fleet", "error", "control_plane fleet enrollment is Sidecar-only; remove it, or run curlix sidecar")
		}
		listen := LookupEnv("CURLIX_GATEWAY_AGENT_LISTEN")
		if listen == "" {
			listen = ":8010"
		}
		if _, _, err := net.SplitHostPort(listen); err != nil {
			add("agent listen", "error", fmt.Sprintf("%q is not a valid listen address", listen))
		} else {
			add("agent listen", "ok", listen)
		}
		cpURL := LookupEnv("CURLIX_GATEWAY_CONTROL_PLANE_URL")
		cpToken := LookupEnv("CURLIX_GATEWAY_CONTROL_PLANE_TOKEN")
		switch {
		case cpURL != "" && cpToken == "":
			add("control plane", "error", "controlPlane.url set but no token (controlPlane.token / CURLIX_GATEWAY_CONTROL_PLANE_TOKEN)")
		case cpURL != "":
			add("control plane", "ok", cpURL)
		default:
			add("control plane", "warn", "no Cloud Control Plane URL; client connections fail closed")
		}
		if LookupEnv("CURLIX_GATEWAY_MTLS_CA_BUNDLE_PEM") == "" && LookupEnv("CURLIX_GATEWAY_MTLS_CA_BUNDLE_FILE") == "" &&
			LookupEnv("CURLIX_AGENT_CA_CERT_PEM") == "" && LookupEnv("CURLIX_AGENT_CA_CERT_FILE") == "" {
			add("agent mTLS CA", "warn", "no CA bundle configured; agent listener may refuse to start")
		} else {
			add("agent mTLS CA", "ok", "CA bundle configured")
		}
		if raw := LookupEnv("CURLIX_GATEWAY_CLIENTS"); raw != "" {
			var clients []ClientListener
			if err := json.Unmarshal([]byte(raw), &clients); err != nil {
				add("clients", "error", "gateway.clients does not parse: "+err.Error())
			} else {
				add("clients", "ok", fmt.Sprintf("%d client listener(s)", len(clients)))
			}
		}
		checkAddr("mux listen", LookupEnv("CURLIX_GATEWAY_MUX_LISTEN"))
		checkFile("mtls ca bundle file", "CURLIX_GATEWAY_MTLS_CA_BUNDLE_FILE")
		checkFile("mtls server cert file", "CURLIX_GATEWAY_MTLS_SERVER_CERT_FILE")
		checkFile("mtls server key file", "CURLIX_GATEWAY_MTLS_SERVER_KEY_FILE")
	default:
		add("role", "error", fmt.Sprintf("unknown role %q (want sidecar, agent, or gateway)", role))
	}
	return checks
}
