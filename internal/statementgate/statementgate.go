// Package statementgate holds one database statement, MongoDB
// command, or gRPC call for local human approval before it reaches
// an upstream. Requests are scored by the local rules analyzer;
// safety rule-style thresholds (plus caller-forced hold/block for
// writes, plus WASM safety rule plugins when wired with SetPlugins)
// decide allow / hold / block. Plugins can only tighten the
// threshold decision, never loosen it; an enforced plugin failure
// blocks. A held request never reaches
// the upstream until an approver (separate token) approves it via
// the approver HTTP handler; rejection, expiry, or a full pending
// queue fails closed. Audit records carry score, rules, protocol,
// and a request hash — never payload text. The approver-visible
// summary is kept in memory only and dropped on decision or expiry;
// for MongoDB and gRPC it is value-free (command/method and shape,
// no document or message contents). With StoreDir set, approval
// records (id, protocol, hash, risk, status, expiry — never the
// statement) persist in the embedded store and survive restart: a
// recovered pending approval stays decidable until its original
// expiry, but no execution resumes for it — the statement must be
// resubmitted, so a restart can never release a held call. Typed
// Safety Rules (policy.mode/rules: table, pii, metadata on this
// path) tighten the threshold decision the same way: deny blocks,
// hold waits for the approver, and observe mode only audits
// would-deny/would-hold and forwards. Score thresholds keep
// enforcing in observe mode.
package statementgate

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/curlix-io/curlix/internal/analyzer"
	"github.com/curlix-io/curlix/internal/approver"
	"github.com/curlix-io/curlix/internal/fleet"
	"github.com/curlix-io/curlix/internal/persiststore"
	"github.com/curlix-io/curlix/internal/recording"
	"github.com/curlix-io/curlix/internal/safetyrules"
	"github.com/curlix-io/curlix/internal/wasmplugin"
)

// Config configures a Gate. HoldAt/BlockAt are analyzer score
// thresholds (1..100); zero disables that action. At least one must be
// set, and a hold requires ApproverToken + ApproverListen so a human
// can actually decide (otherwise held statements could only expire).
type Config struct {
	HoldAt         int          `json:"holdAt,omitempty"`
	BlockAt        int          `json:"blockAt,omitempty"`
	ApproverToken  string       `json:"approverToken,omitempty"`
	ApproverListen string       `json:"approverListen,omitempty"` // e.g. 127.0.0.1:18090
	Slack          *SlackConfig `json:"slack,omitempty"`
	ApprovalTTL    string       `json:"approvalTtl,omitempty"` // Go duration, default 15m
	MaxPending     int          `json:"maxPending,omitempty"`
	// StoreDir, when set, persists approval records (never statement
	// text) in the embedded store under this directory so pending
	// approvals and decisions survive restart.
	StoreDir string `json:"storeDir,omitempty"`
	// Mode/Rules are the typed Safety Rule policy (policy.mode /
	// policy.rules in the simple YAML, agent.statementGate.mode /
	// .rules in the advanced form). Mode enforce (default) or
	// observe; rules of type table, pii, and metadata apply on this
	// path (http_* rules apply on the HTTP listener). A rule set
	// alone, with no score thresholds, is a valid gate.
	Mode  string             `json:"mode,omitempty"`
	Rules []safetyrules.Rule `json:"rules,omitempty"`
	// AllowForceOnly permits a gate with no score thresholds, where
	// only caller-forced hold/block decisions apply (gRPC listener
	// safety rules). Not settable from statementGate JSON/YAML.
	AllowForceOnly bool `json:"-"`
	// ForceOnlyNoApprover permits an AllowForceOnly gate with no
	// approver configured (plugin-only database safety rules): a hold
	// then fails closed immediately instead of waiting for a human
	// who cannot be reached. It never permits HoldAt without an
	// approver. Not settable from statementGate JSON/YAML.
	ForceOnlyNoApprover bool `json:"-"`
	// RecordOnly makes the gate observe without governing: every
	// scored request is recorded/audited as allow and forwarded,
	// whatever its score or forced action, and unscorable native
	// messages are recorded by hash (RecordUnscorable) instead of
	// refused. It exists so enabling session recording alone records
	// native database decisions without silently turning on holds,
	// blocks, or stricter wire parsing. The one failure that still
	// blocks is the recording write itself: a call that cannot be
	// recorded does not execute unrecorded. Requires AllowForceOnly
	// and no thresholds. Not settable from statementGate JSON/YAML.
	RecordOnly bool `json:"-"`
}

// Validate checks the config; problems are startup errors.
// policy is the normalized typed Safety Rule policy.
func (c Config) policy() safetyrules.Policy {
	return safetyrules.Policy{Mode: c.Mode, Rules: c.Rules}.Normalized()
}

func (c Config) Validate() error {
	if !(analyzer.Thresholds{HoldAt: c.HoldAt, BlockAt: c.BlockAt}).Validate() {
		return errors.New("statementGate holdAt/blockAt must be 1..100 with holdAt below blockAt")
	}
	if err := (safetyrules.Policy{Mode: c.Mode, Rules: c.Rules}).Validate(); err != nil {
		return fmt.Errorf("statementGate %w", err)
	}
	if c.RecordOnly && (!c.AllowForceOnly || c.HoldAt != 0 || c.BlockAt != 0 || len(c.Rules) > 0) {
		return errors.New("statementGate recordOnly requires allowForceOnly and no holdAt/blockAt/rules")
	}
	if c.HoldAt == 0 && c.BlockAt == 0 && len(c.Rules) == 0 && !c.AllowForceOnly {
		return errors.New("statementGate needs holdAt and/or blockAt and/or rules")
	}
	if c.Slack != nil {
		if err := c.Slack.validate(); err != nil {
			return err
		}
	}
	holdRule := c.policy().HasHoldFor(safetyrules.TypeTable, safetyrules.TypePII, safetyrules.TypeMetadata,
		safetyrules.TypeMCPTool, safetyrules.TypeSSHCommand, safetyrules.TypeKubernetes)
	if c.HoldAt > 0 || holdRule || (c.AllowForceOnly && !c.ForceOnlyNoApprover) {
		if len(c.ApproverToken) < 16 && c.Slack == nil {
			return errors.New("statementGate approverToken must be at least 16 characters when holdAt or a hold Safety Rule is set (or configure slack)")
		}
		if c.ApproverToken != "" && len(c.ApproverToken) < 16 {
			return errors.New("statementGate approverToken must be at least 16 characters")
		}
		if strings.TrimSpace(c.ApproverListen) == "" {
			return errors.New("statementGate approverListen is required when holdAt or a hold Safety Rule is set")
		}
	}
	if c.ApprovalTTL != "" {
		if _, err := time.ParseDuration(c.ApprovalTTL); err != nil {
			return fmt.Errorf("statementGate approvalTtl: %w", err)
		}
	}
	return nil
}

// ParseConfig decodes gate config JSON (empty = disabled, nil gate).
func ParseConfig(raw string) (*Config, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var c Config
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("statement gate config: %w", err)
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

func (c Config) ttl() time.Duration {
	if d, err := time.ParseDuration(c.ApprovalTTL); err == nil && d > 0 {
		return d
	}
	return 15 * time.Minute
}

// ErrBlocked is returned when a statement must not execute (score at
// or above blockAt, rejected, expired, or queue full). Engines treat
// it as fail-closed: the statement is not forwarded.
var ErrBlocked = errors.New("statementgate: statement blocked")

type pending struct {
	id        string
	protocol  string
	statement string
	hash      string
	risk      analyzer.Result
	createdAt time.Time
	expiresAt time.Time
	status    string // pending | approved | rejected | expired
	done      chan struct{}
	route     approver.Decision // approver routing for this hold
}

// Gate scores statements and holds risky ones for approval.
// Safe for concurrent use.
type Gate struct {
	cfg      Config
	audit    *slog.Logger
	now      func() time.Time
	recorder *recording.Store
	plugins  *wasmplugin.Set
	model    *analyzer.Runtime
	routing  *approver.Config
	store    approvalStore
	slackDo  func(req *http.Request) (*http.Response, error)

	// mu/pending are shared with per-listener clones
	// (WithListener) so one approver API decides holds from every
	// listener; the clone differs only in policy and labels.
	mu      *sync.Mutex
	pending map[string]*pending
	labels  map[string]string
}

// approvalStore is the embedded persistence surface for approval
// records (internal/persiststore in production).
type approvalStore interface {
	Load(name string, v any) (bool, error)
	Save(name string, v any) error
}

var openStore = func(dir string) (approvalStore, error) {
	return persiststore.Open(dir)
}

// approvalRecord is the persisted form of a pending/decided
// approval. It deliberately has no statement/summary field.
type approvalRecord struct {
	ID        string          `json:"id"`
	Protocol  string          `json:"protocol"`
	Hash      string          `json:"hash"`
	Risk      analyzer.Result `json:"risk"`
	CreatedAt string          `json:"createdAt"`
	ExpiresAt string          `json:"expiresAt"`
	Status    string          `json:"status"`
}

// New builds a Gate. audit/now may be nil. With StoreDir set,
// approval records are recovered from the embedded store; a corrupt
// store is a startup error (fail closed).
func New(cfg Config, audit *slog.Logger, now func() time.Time) (*Gate, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	pol := cfg.policy()
	cfg.Mode, cfg.Rules = pol.Mode, pol.Rules
	if audit == nil {
		audit = slog.Default()
	}
	if now == nil {
		now = time.Now
	}
	g := &Gate{cfg: cfg, audit: audit, now: now, mu: &sync.Mutex{}, pending: map[string]*pending{}, slackDo: (&http.Client{Timeout: 10 * time.Second}).Do}
	if strings.TrimSpace(cfg.StoreDir) != "" {
		store, err := openStore(cfg.StoreDir)
		if err != nil {
			return nil, fmt.Errorf("statementGate storeDir: %w", err)
		}
		g.store = store
		var records []approvalRecord
		if _, err := store.Load("approvals", &records); err != nil {
			return nil, fmt.Errorf("statementGate approvals: %w", err)
		}
		for _, rec := range records {
			created, _ := time.Parse(time.RFC3339Nano, rec.CreatedAt)
			expires, _ := time.Parse(time.RFC3339Nano, rec.ExpiresAt)
			p := &pending{
				id: rec.ID, protocol: rec.Protocol, hash: rec.Hash, risk: rec.Risk,
				createdAt: created, expiresAt: expires, status: rec.Status,
				done: make(chan struct{}),
			}
			if p.status != "pending" || now().After(expires) {
				if p.status == "pending" {
					p.status = "expired"
				}
				close(p.done)
			}
			g.pending[p.id] = p
		}
	}
	return g, nil
}

// persistLocked writes all approval records to the embedded store.
// Caller holds g.mu. Decided records are capped to the most recent
// 1000 so the file cannot grow without bound.
func (g *Gate) persistLocked() error {
	if g.store == nil {
		return nil
	}
	records := make([]approvalRecord, 0, len(g.pending))
	for _, p := range g.pending {
		records = append(records, approvalRecord{
			ID: p.id, Protocol: p.protocol, Hash: p.hash, Risk: p.risk,
			CreatedAt: p.createdAt.UTC().Format(time.RFC3339Nano),
			ExpiresAt: p.expiresAt.UTC().Format(time.RFC3339Nano),
			Status:    p.status,
		})
	}
	sort.Slice(records, func(i, j int) bool {
		if records[i].CreatedAt != records[j].CreatedAt {
			return records[i].CreatedAt < records[j].CreatedAt
		}
		return records[i].ID < records[j].ID
	})
	if len(records) > 1000 {
		records = records[len(records)-1000:]
	}
	return g.store.Save("approvals", records)
}

// Request is one scored unit of work for CheckRequest. Summary is
// what the approver sees; callers outside SQL must keep it free of
// payload values. Hash binds the approval to the exact request
// (hex, truncated by the caller); audit records carry it, never the
// payload. Force, when set, tightens the threshold decision:
// ActionBlock always blocks, ActionHold holds even below holdAt
// (a score at/above blockAt still blocks). Force never loosens.
type Request struct {
	Protocol string
	Summary  string
	Hash     string
	Risk     analyzer.Result
	Force    analyzer.Action
	// PluginText is what safety rule plugins judge. Empty falls back
	// to Summary. SQL callers pass the statement (via Check);
	// MongoDB/gRPC callers leave it empty so plugins see only the
	// value-free summary, never document or message contents.
	PluginText string
	// Tables, when set, is the table/collection access list typed
	// Safety Rules judge (MongoDB passes its collection). Empty on
	// a SQL protocol means the gate extracts tables from the
	// statement text itself.
	Tables []safetyrules.TableRef
	// PIIText is scanned by pii Safety Rules. Empty on a SQL
	// protocol means the statement text; value-free summaries
	// (MongoDB, gRPC, SSH) leave it empty and are not scanned, so
	// document/message contents never enter the rule engine.
	PIIText string
	// Metadata feeds metadata Safety Rules; the gate always adds
	// protocol=<protocol>.
	Metadata map[string]string
	// Resource is the listener/resource label approver routing and
	// the model trigger match on. Empty means the protocol name.
	Resource string
	// Operation is the operation label (select/delete/tool name)
	// the model trigger matches on. Empty on a SQL protocol means
	// the statement's first word.
	Operation string
	// RuleContext carries the non-statement rule inputs (MCP tool,
	// SSH command, Kubernetes verb/resource/namespace). Tables,
	// PIIText, and Metadata above win over the same fields here.
	RuleContext safetyrules.Context
	// Labels is the listener context map for this call; merged
	// into rule metadata (below Metadata) and audit. A gate clone
	// from WithListener supplies its own when this is empty.
	Labels map[string]string
	// PolicyOverride adds per-listener rules for this call,
	// tighten-only against the gate policy. Prefer WithListener
	// at startup; this is for callers that already hold a gate.
	PolicyOverride *safetyrules.Policy
}

// HashBytes returns the truncated hex hash used in audit records.
func HashBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:8])
}

// Check scores one SQL statement and returns nil when it may execute
// SetRecorder attaches the session recorder: every gate decision is
// captured (statement hash + score + rules, never statement text).
// When recording fails on an allow/approved path the statement is
// blocked instead of executing unrecorded (fail closed).
func (g *Gate) SetRecorder(recorder *recording.Store) {
	g.recorder = recorder
}

// SetPlugins attaches WASM safety rule plugins: every request that is
// not already blocked by score/force is judged by the plugins, and
// their strictest decision can only tighten the outcome
// (allow -> hold/block, hold -> block). An enforced plugin failure
// blocks; an advisory failure is audited and the threshold decision
// stands. Plugin text stays inside the agent host and the sandbox;
// audit/recording carry only the plugin decision, never the text or
// the plugin's raw reason/error output.
func (g *Gate) SetPlugins(plugins *wasmplugin.Set) {
	g.plugins = plugins
}

// SetModel attaches the model risk analyzer (analyzer: block). On
// triggered calls the model score folds into the deterministic
// floor and the configured high/medium/low action tightens the
// floor decision; it can never lower a hold or block, and a model
// error blocks unless fail_open was configured. Only label fields
// leave the process (see analyzer.ResourceCheck).
func (g *Gate) SetModel(model *analyzer.Runtime) {
	g.model = model
}

// SetApproverRouting attaches approver routing (approvers: block):
// held calls route to groups by risk level and resource, and the
// approver API then only accepts decisions from a routed human
// candidate (X-Curlix-Approver-Id). AI groups advise only.
func (g *Gate) SetApproverRouting(routing *approver.Config) {
	g.routing = routing
}

// WithListener returns a per-listener clone: same approver,
// pending queue, recorder, and plugins, with the listener's
// policy override merged tighten-only into the gate policy and
// its context labels attached to rule metadata and audit. A
// hold rule with no approver is a startup error here, not a
// runtime surprise. A nil gate with an override builds a
// block/hold gate from the override alone (approver fields
// come from base); nil with no override stays nil.
func (g *Gate) WithListener(override *safetyrules.Policy, labels map[string]string, base Config) (*Gate, error) {
	if g == nil {
		if override == nil || len(override.Rules) == 0 {
			return nil, nil
		}
		merged, err := safetyrules.MergeTighten(base.policy(), *override)
		if err != nil {
			return nil, err
		}
		cfg := base
		cfg.Mode, cfg.Rules = merged.Mode, merged.Rules
		cfg.AllowForceOnly = true
		if cfg.ApproverToken == "" && cfg.Slack == nil {
			// Deny/observe-only override: no approver exists, and
			// Validate still rejects a hold rule in this state.
			cfg.ForceOnlyNoApprover = true
		}
		built, err := New(cfg, nil, nil)
		if err != nil {
			return nil, err
		}
		built.labels = labels
		return built, nil
	}
	clone := *g
	clone.labels = labels
	if override != nil && len(override.Rules) > 0 {
		merged, err := safetyrules.MergeTighten(g.cfg.policy(), *override)
		if err != nil {
			return nil, err
		}
		clone.cfg.Mode, clone.cfg.Rules = merged.Mode, merged.Rules
		if merged.HasHoldFor(safetyrules.TypeTable, safetyrules.TypePII, safetyrules.TypeMetadata,
			safetyrules.TypeMCPTool, safetyrules.TypeSSHCommand, safetyrules.TypeKubernetes) &&
			!clone.HasApprover() && !clone.cfg.ForceOnlyNoApprover {
			return nil, errors.New("statementGate: a hold Safety Rule in policy_override needs an approver (policy.approver_token + approver_listen, or slack)")
		}
	}
	return &clone, nil
}

// Labels returns the listener context labels attached to this gate.
func (g *Gate) Labels() map[string]string {
	if g == nil {
		return nil
	}
	return g.labels
}

// RecordOnly reports whether this gate only records decisions and
// never holds or blocks by score, force, or plugin. Native engines
// use it to forward (recorded by hash) messages they cannot score,
// instead of refusing them as a governing gate would.
func (g *Gate) RecordOnly() bool {
	return g != nil && g.cfg.RecordOnly
}

// RecordUnscorable records one native message the engine could not
// score (malformed or unsupported wire shape) by hash only, for a
// record-only gate. A governing gate refuses such messages, so this
// fails closed for any other gate; a recording write failure also
// fails closed, matching CheckRequest.
func (g *Gate) RecordUnscorable(protocol string, raw []byte) error {
	if !g.RecordOnly() {
		return fmt.Errorf("%w: unscorable %s message refused by governing gate", ErrBlocked, protocol)
	}
	if err := g.log(protocol, HashBytes(raw), analyzer.Result{}, "allow_unscorable", "", "", nil); err != nil {
		return fmt.Errorf("%w: recording unavailable: %v", ErrBlocked, err)
	}
	return nil
}

// HasApprover reports whether a human can decide held requests
// (approver token and listen address both configured). Callers use
// it to decide whether to serve the approver API: a plugin or
// forced hold needs it even when HoldAt is unset.
func (g *Gate) HasApprover() bool {
	return g != nil && strings.TrimSpace(g.cfg.ApproverListen) != "" &&
		(len(g.cfg.ApproverToken) >= 16 || g.cfg.Slack != nil)
}

// Check scores one SQL statement and returns nil when it may execute
// (below thresholds, or held and then approved). It blocks while a
// statement is held, bounded by the approval TTL and ctx.
func (g *Gate) Check(ctx context.Context, protocol, statement string) error {
	if g == nil {
		return nil
	}
	return g.CheckRequest(ctx, Request{
		Protocol: protocol, Summary: statement,
		Hash: HashBytes([]byte(statement)), Risk: analyzer.AnalyzeSQL(statement),
		PIIText: statement,
	})
}

// CheckRequest applies thresholds plus any forced action to an
// already-scored request (MongoDB command, gRPC call). A nil gate
// allows everything, matching Check.
func (g *Gate) CheckRequest(ctx context.Context, req Request) error {
	if g == nil {
		return nil
	}
	protocol, hash, risk := req.Protocol, req.Hash, req.Risk
	// Fleet overlay: central config applied live, tighten-only
	// against this gate's local thresholds. Deny words block on
	// statement text (PluginText, else Summary; value-free summaries
	// simply never match). No overlay = local config only.
	holdAt, blockAt := g.cfg.HoldAt, g.cfg.BlockAt
	eff, _, fleetApplied := fleet.Current()
	if fleetApplied {
		holdAt = fleet.TightenThreshold(holdAt, eff.HoldAt)
		blockAt = fleet.TightenThreshold(blockAt, eff.BlockAt)
		text := req.PluginText
		if text == "" {
			text = req.Summary
		}
		lower := strings.ToLower(text)
		for _, w := range eff.DenyWords {
			if strings.Contains(lower, w) {
				g.log(protocol, hash, risk, "block", "", "", nil)
				return fmt.Errorf("%w: blocked by fleet deny word", ErrBlocked)
			}
		}
	}
	// Typed Safety Rules: table/pii/metadata on statements, plus
	// mcp_tool / ssh_command / kubernetes when the caller supplies
	// that context. Deny blocks before thresholds are consulted;
	// hold tightens an allow to a hold below; observe audits
	// would-deny/would-hold and forwards, with thresholds still
	// enforcing exactly as before. A per-listener override merges
	// tighten-only; a loosening override fails closed here too.
	pol := g.cfg.policy()
	if req.PolicyOverride != nil {
		merged, merr := safetyrules.MergeTighten(pol, *req.PolicyOverride)
		if merr != nil {
			g.log(protocol, hash, risk, "block", "", "", nil)
			return fmt.Errorf("%w: %v", ErrBlocked, merr)
		}
		pol = merged
	}
	var match *safetyrules.Match
	if !pol.Empty() {
		text := req.PluginText
		if text == "" {
			text = req.Summary
		}
		ruleCtx := req.RuleContext
		if req.Tables != nil {
			ruleCtx.Tables = req.Tables
		}
		if req.PIIText != "" {
			ruleCtx.PIIText = req.PIIText
		}
		if isSQLProtocol(protocol) {
			if ruleCtx.Tables == nil {
				ruleCtx.Tables = safetyrules.SQLTables(text)
			}
			if ruleCtx.PIIText == "" {
				ruleCtx.PIIText = text
			}
		}
		metadata := map[string]string{}
		for k, v := range g.labels {
			metadata[k] = v
		}
		for k, v := range req.Labels {
			metadata[strings.ToLower(k)] = v
		}
		for k, v := range ruleCtx.Metadata {
			metadata[strings.ToLower(k)] = v
		}
		for k, v := range req.Metadata {
			metadata[strings.ToLower(k)] = v
		}
		metadata["protocol"] = protocol
		ruleCtx.Metadata = metadata
		m, merr := pol.MatchContext(ruleCtx)
		if merr != nil {
			g.log(protocol, hash, risk, "block", "", "", nil)
			return fmt.Errorf("%w: %v", ErrBlocked, merr)
		}
		match = m
		if match != nil && pol.Observe() {
			decision := "would_deny"
			if match.Rule.Action == safetyrules.ActionHold {
				decision = "would_hold"
			}
			if err := g.log(protocol, hash, risk, decision, "", "", match); err != nil {
				return fmt.Errorf("%w: recording unavailable: %v", ErrBlocked, err)
			}
			match = nil // observed only; thresholds decide below
		} else if match != nil && match.Rule.Action == safetyrules.ActionDeny {
			g.log(protocol, hash, risk, "block", "", "", match)
			return fmt.Errorf("%w: %s", ErrBlocked, match.Message())
		}
	}
	if g.cfg.RecordOnly && !fleetApplied {
		if err := g.log(protocol, hash, risk, "allow", "", "", nil); err != nil {
			return fmt.Errorf("%w: recording unavailable: %v", ErrBlocked, err)
		}
		return nil
	}
	action := (analyzer.Thresholds{HoldAt: holdAt, BlockAt: blockAt}).Decide(risk.Score)
	if req.Force == analyzer.ActionBlock {
		action = analyzer.ActionBlock
	} else if req.Force == analyzer.ActionHold && action == analyzer.ActionAllow {
		action = analyzer.ActionHold
	}
	if match != nil && match.Rule.Action == safetyrules.ActionHold && action == analyzer.ActionAllow {
		action = analyzer.ActionHold
	}
	pluginDecision := ""
	if action != analyzer.ActionBlock && g.plugins.HasSafetyRule() {
		text := req.PluginText
		if text == "" {
			text = req.Summary
		}
		decision, _, perr := g.plugins.EvaluateAll(ctx, wasmplugin.Input{
			Protocol: protocol, Action: "statement", Text: text,
		})
		pluginDecision = string(decision)
		if perr != nil {
			// Never log the plugin error text: a plugin's stderr
			// could echo the governed payload back into the audit
			// log. The decision (block for enforced, allow for
			// advisory) is the auditable fact.
			g.audit.Warn("statement gate plugin evaluation failed",
				"event", "statement_gate", "protocol", protocol,
				"statement_hash", hash, "plugin_decision", pluginDecision)
		}
		switch decision {
		case wasmplugin.Block:
			action = analyzer.ActionBlock
		case wasmplugin.Hold:
			if action == analyzer.ActionAllow {
				action = analyzer.ActionHold
			}
		}
	}
	resource := req.Resource
	if resource == "" {
		resource = protocol
	}
	if action != analyzer.ActionBlock && g.model != nil {
		operation := strings.ToLower(strings.TrimSpace(req.Operation))
		if operation == "" && isSQLProtocol(protocol) {
			text := req.PluginText
			if text == "" {
				text = req.Summary
			}
			if fields := strings.Fields(strings.ToLower(text)); len(fields) > 0 {
				operation = strings.Trim(fields[0], "();")
			}
		}
		var tables []string
		for _, t := range req.Tables {
			tables = append(tables, t.Name)
		}
		if tables == nil && isSQLProtocol(protocol) {
			text := req.PluginText
			if text == "" {
				text = req.Summary
			}
			for _, t := range safetyrules.SQLTables(text) {
				tables = append(tables, t.Name)
			}
		}
		risk, action = g.model.Evaluate(ctx, action, analyzer.ModelInput{
			Kind: "statement", Name: operation, Resource: resource,
			Operation: operation, Tables: tables, Floor: risk,
		})
	}
	switch action {
	case analyzer.ActionAllow, analyzer.ActionWarn:
		decision := "allow"
		if action == analyzer.ActionWarn {
			decision = "warn"
		}
		if err := g.log(protocol, hash, risk, decision, "", pluginDecision, match); err != nil {
			return fmt.Errorf("%w: recording unavailable: %v", ErrBlocked, err)
		}
		return nil
	case analyzer.ActionBlock:
		g.log(protocol, hash, risk, "block", "", pluginDecision, match)
		if pluginDecision == string(wasmplugin.Block) {
			return fmt.Errorf("%w: blocked by safety rule plugin", ErrBlocked)
		}
		return fmt.Errorf("%w: risk score %d blocked by gate policy", ErrBlocked, risk.Score)
	}
	if g.cfg.ApproverToken == "" && g.cfg.Slack == nil {
		// A hold with no approver configured could only expire;
		// fail closed immediately instead of stalling the session.
		g.log(protocol, hash, risk, "deny_hold_unavailable", "", pluginDecision, match)
		return fmt.Errorf("%w: hold requires an approver token or slack", ErrBlocked)
	}
	route := g.routing.Route(risk.Level, resource)
	if g.routing != nil && !route.Matched {
		route = g.routing.Route(risk.Level, protocol)
	}
	p, err := g.hold(protocol, req.Summary, hash, risk, route)
	if err != nil {
		_ = g.log(protocol, hash, risk, "deny_hold_unavailable", "", pluginDecision, match)
		return fmt.Errorf("%w: %v", ErrBlocked, err)
	}
	_ = g.log(protocol, hash, risk, "hold", p.id, pluginDecision, match, p.route)
	if g.cfg.Slack != nil {
		if err := g.postSlackApproval(ctx, p); err != nil {
			g.decide(p.id, "rejected")
			g.audit.Warn("statement gate slack approval request failed",
				"event", "statement_gate", "protocol", protocol,
				"statement_hash", hash, "approval_id", p.id,
				"decision", "deny_slack_post")
			return fmt.Errorf("%w: slack approval request failed", ErrBlocked)
		}
	}
	timer := time.NewTimer(time.Until(p.expiresAt))
	defer timer.Stop()
	select {
	case <-p.done:
	case <-timer.C:
		g.decide(p.id, "expired")
		<-p.done
	case <-ctx.Done():
		g.decide(p.id, "rejected")
		return fmt.Errorf("%w: session ended while held", ErrBlocked)
	}
	g.mu.Lock()
	status := p.status
	g.mu.Unlock()
	recordErr := g.log(protocol, hash, risk, status, p.id, pluginDecision, match, p.route)
	if status == "approved" {
		if recordErr != nil {
			return fmt.Errorf("%w: recording unavailable: %v", ErrBlocked, recordErr)
		}
		return nil
	}
	return fmt.Errorf("%w: held request %s", ErrBlocked, status)
}

// isSQLProtocol reports whether the gate may parse the summary as
// SQL for table extraction and pii scanning. MongoDB/gRPC/SSH
// summaries are value-free shapes, never SQL.
func isSQLProtocol(protocol string) bool {
	switch strings.ToLower(protocol) {
	case "postgres", "mysql", "mssql", "clickhouse", "oracle",
		"spanner", "snowflake", "sql":
		return true
	}
	return false
}

// log writes one audit record. match, when set, is the typed Safety
// Rule that fired (name/type/action/detail only, never payload or
// the operator message); decision would_deny/would_hold marks an
// observe-mode match that was forwarded anyway.
func (g *Gate) log(protocol, hash string, risk analyzer.Result, decision, id, pluginDecision string, match *safetyrules.Match, routes ...approver.Decision) error {
	approverGroups, approverCandidates := "", ""
	if len(routes) > 0 {
		approverGroups = strings.Join(routes[0].Groups, ",")
		approverCandidates = strings.Join(routes[0].Candidates, ",")
	}
	ruleName, ruleType, ruleAction, ruleDetail := "", "", "", ""
	if match != nil {
		ruleName, ruleType = match.Rule.Name, match.Rule.Type
		ruleAction, ruleDetail = match.Rule.Action, match.Detail
	}
	g.audit.Info("statement gate audit",
		"event", "statement_gate", "protocol", protocol,
		"statement_hash", hash, "risk_score", risk.Score,
		"risk_level", risk.Level, "risk_rules", risk.Rules(),
		"decision", decision, "approval_id", id,
		"plugin_decision", pluginDecision,
		"approver_groups", approverGroups, "approver_candidates", approverCandidates,
		"policy_mode", g.cfg.Mode, "labels", g.labels, "safety_rule", ruleName,
		"safety_rule_type", ruleType, "safety_rule_action", ruleAction,
		"safety_rule_detail", ruleDetail)
	if g.recorder == nil {
		return nil
	}
	_, err := g.recorder.Record(recording.Input{
		SessionID: "statement-gate-" + protocol,
		Actor:     "statement-gate",
		Resource:  protocol,
		Protocol:  protocol,
		Action:    "statement",
		Decision:  decision,
		RiskScore: risk.Score,
		Summary: "statement_hash=" + hash + " rules=" + strings.Join(risk.Rules(), ",") +
			" approval_id=" + id + " plugin_decision=" + pluginDecision +
			" policy_mode=" + g.cfg.Mode + " safety_rule=" + ruleName +
			" safety_rule_action=" + ruleAction + " safety_rule_detail=" + ruleDetail,
	})
	return err
}

// randRead is a seam for tests: crypto/rand failure is otherwise
// unreachable, and hold must fail closed when it happens.
var randRead = rand.Read

func (g *Gate) hold(protocol, statement, hash string, risk analyzer.Result, route approver.Decision) (*pending, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.expireLocked()
	maxPending := g.cfg.MaxPending
	if maxPending <= 0 {
		maxPending = 256
	}
	active := 0
	for _, p := range g.pending {
		if p.status == "pending" {
			active++
		}
	}
	if active >= maxPending {
		return nil, fmt.Errorf("too many pending approvals (%d)", maxPending)
	}
	var b [16]byte
	if _, err := randRead(b[:]); err != nil {
		return nil, err
	}
	now := g.now()
	p := &pending{
		id: "stmt_" + hex.EncodeToString(b[:]), protocol: protocol,
		statement: statement, hash: hash, risk: risk,
		createdAt: now, expiresAt: now.Add(g.cfg.ttl()),
		status: "pending", done: make(chan struct{}), route: route,
	}
	g.pending[p.id] = p
	if err := g.persistLocked(); err != nil {
		delete(g.pending, p.id)
		return nil, fmt.Errorf("persist approval: %w", err)
	}
	return p, nil
}

func (g *Gate) expireLocked() {
	now := g.now()
	changed := false
	for _, p := range g.pending {
		if p.status == "pending" && now.After(p.expiresAt) {
			p.status = "expired"
			p.statement = ""
			close(p.done)
			changed = true
		}
	}
	if changed {
		if err := g.persistLocked(); err != nil {
			g.audit.Error("statement gate approval persist failed", "error", err)
		}
	}
}

// decide records an approver decision; false when unknown/not pending.
func (g *Gate) decide(id, status string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	p, ok := g.pending[id]
	if !ok || p.status != "pending" {
		return false
	}
	p.status = status
	p.statement = ""
	close(p.done)
	if err := g.persistLocked(); err != nil {
		g.audit.Error("statement gate approval persist failed", "error", err)
	}
	return true
}

// PendingCount reports currently held statements (tests/metrics).
func (g *Gate) PendingCount() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.expireLocked()
	n := 0
	for _, p := range g.pending {
		if p.status == "pending" {
			n++
		}
	}
	return n
}

// Handler serves the local approver API:
//
//	GET  /_curlix/statements           list pending (statement shown to approver)
//	POST /_curlix/statements/{id}/approve|reject
//
// Every route requires the approver token (Bearer or
// X-Curlix-Approver-Token). Bind it to a trusted interface only.
func (g *Gate) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/_curlix/slack/callback" {
			g.serveSlackCallback(w, r)
			return
		}
		if !g.authorized(r) {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
			return
		}
		if r.URL.Path == "/_curlix/statements" && r.Method == http.MethodGet {
			g.mu.Lock()
			g.expireLocked()
			var out []map[string]any
			for _, p := range g.pending {
				if p.status != "pending" {
					continue
				}
				out = append(out, map[string]any{
					"approval_id": p.id, "protocol": p.protocol,
					"statement": p.statement, "summary": p.statement,
					"summary_available": p.statement != "",
					"statement_hash":    p.hash,
					"risk_score":        p.risk.Score, "risk_level": p.risk.Level,
					"risk_rules":      p.risk.Rules(),
					"expires_at":      p.expiresAt.UTC().Format(time.RFC3339),
					"approver_groups": p.route.Groups, "approver_candidates": p.route.Candidates,
					"advisory_groups": p.route.AdvisoryGroups,
				})
			}
			g.mu.Unlock()
			sort.Slice(out, func(i, j int) bool { return out[i]["approval_id"].(string) < out[j]["approval_id"].(string) })
			if out == nil {
				out = []map[string]any{}
			}
			writeJSON(w, http.StatusOK, map[string]any{"pending": out})
			return
		}
		rest := strings.TrimPrefix(r.URL.Path, "/_curlix/statements/")
		parts := strings.Split(rest, "/")
		if r.Method == http.MethodPost && len(parts) == 2 && (parts[1] == "approve" || parts[1] == "reject") {
			if g.routing != nil && !g.routeCanDecide(parts[0], r.Header.Get("X-Curlix-Approver-Id")) {
				writeJSON(w, http.StatusForbidden, map[string]any{"error": "approver_not_routed", "detail": "approver routing is configured; send X-Curlix-Approver-Id naming a routed human candidate"})
				return
			}
			status := "approved"
			if parts[1] == "reject" {
				status = "rejected"
			}
			if !g.decide(parts[0], status) {
				writeJSON(w, http.StatusConflict, map[string]any{"error": "approval_not_pending"})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"approval_id": parts[0], "status": status})
			return
		}
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "not_found"})
	})
}

// routeCanDecide reports whether approverID is a routed human
// candidate for one pending hold. Unknown ids and unrouted holds
// decide nobody while routing is configured (fail closed).
func (g *Gate) routeCanDecide(id, approverID string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.expireLocked()
	p, ok := g.pending[id]
	return ok && p.status == "pending" && p.route.CanDecide(approverID)
}

// ServeApprover runs the approver API until ctx ends.
func (g *Gate) ServeApprover(ctx context.Context) error {
	srv := &http.Server{
		Addr: g.cfg.ApproverListen, Handler: g.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	errCh := make(chan error, 1)
	go func() { errCh <- srv.ListenAndServe() }()
	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
		return nil
	case err := <-errCh:
		return err
	}
}

func (g *Gate) authorized(r *http.Request) bool {
	token := ""
	if h := r.Header.Get("Authorization"); len(h) > 7 && strings.EqualFold(h[:7], "Bearer ") {
		token = strings.TrimSpace(h[7:])
	}
	if token == "" {
		token = r.Header.Get("X-Curlix-Approver-Token")
	}
	if token == "" || g.cfg.ApproverToken == "" {
		return false
	}
	ha := sha256.Sum256([]byte(token))
	hb := sha256.Sum256([]byte(g.cfg.ApproverToken))
	return subtle.ConstantTimeCompare(ha[:], hb[:]) == 1
}

func writeJSON(w http.ResponseWriter, status int, v map[string]any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
