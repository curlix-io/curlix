// Package safetyrules is the typed Safety Rule policy shared by the
// statement gate (database statements) and the HTTP listener: named
// rules of type table, http_resource, http_status, http_header, pii,
// metadata, mcp_tool, ssh_command, or kubernetes, each with action
// deny or hold, under a policy mode of
// enforce (default) or observe. Observe never blocks or holds: the
// caller audits a would-deny / would-hold decision and forwards the
// request, so an operator can measure a rule before enforcing it.
//
// Rules only tighten. Existing risk-score thresholds, caller safety
// rules, and write actions keep their behavior in both modes; a rule
// match can turn an allow into a hold or a deny, never the reverse.
// When several rules match, deny wins over hold; within one action
// the first rule in config order is reported.
//
// Audit details never carry payload values: a match reports the rule
// name/type/action plus a fixed detail (access, status code, entity
// type, header name, or metadata key), never a statement, body,
// header value, or detected entity text.
package safetyrules

import (
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/curlix-io/curlix/internal/mask"
)

// Policy modes.
const (
	ModeEnforce = "enforce" // default: deny blocks, hold waits for approval
	ModeObserve = "observe" // audit would-deny/would-hold, forward anyway
)

// Rule types.
const (
	TypeTable        = "table"
	TypeHTTPResource = "http_resource"
	TypeHTTPStatus   = "http_status"
	TypeHTTPHeader   = "http_header"
	TypePII          = "pii"
	TypeMetadata     = "metadata"
	TypeMCPTool      = "mcp_tool"
	TypeSSHCommand   = "ssh_command"
	TypeKubernetes   = "kubernetes"
)

// Rule actions.
const (
	ActionDeny = "deny" // default
	ActionHold = "hold"
)

// Access kinds for table and http_resource rules.
const (
	AccessRead  = "read"
	AccessWrite = "write"
)

// KnownEntities are the detector entity types a pii rule may name:
// the pattern/checksum set plus the bundled in-process NER set.
func KnownEntities() []string {
	return mask.LocalEntities()
}

func knownEntity(e string) bool {
	for _, k := range KnownEntities() {
		if e == k {
			return true
		}
	}
	return false
}

// Rule is one typed Safety Rule. Only the fields for its Type may be
// set; a field belonging to another type is a startup error, never
// silently ignored.
type Rule struct {
	Name    string `json:"name"`
	Type    string `json:"type"`
	Message string `json:"message,omitempty"`
	Action  string `json:"action,omitempty"` // deny (default) | hold

	// table: Table is a name pattern (glob: * and ?), matched
	// case-insensitively against the qualified and bare table (or
	// MongoDB collection) name. Access read|write; empty matches both.
	Table  string `json:"table,omitempty"`
	Access string `json:"access,omitempty"`

	// http_resource: Resource is a path pattern (glob: * crosses /),
	// e.g. /admin/* or /customers/*/export. Access read|write maps
	// GET/HEAD/OPTIONS to read and everything else to write; Method,
	// when set, must also match exactly.
	Resource string `json:"resource,omitempty"`
	Method   string `json:"method,omitempty"`

	// http_status: response status code(s) that match.
	Status   int   `json:"status,omitempty"`
	Statuses []int `json:"statuses,omitempty"`

	// http_header: Header name (case-insensitive); Value is a glob
	// pattern for the header value, empty means "header present".
	// Phase request|response; empty checks both.
	Header string `json:"header,omitempty"`
	Value  string `json:"value,omitempty"`
	Phase  string `json:"phase,omitempty"`

	// pii: Entities detected in the request (SQL statement text, or
	// HTTP path/query/body/header values) by the in-process detector.
	Entities []string `json:"entities,omitempty"`

	// metadata: Key names a metadata entry (protocol, caller,
	// listener, method, a listener label, or an
	// X-Curlix-Metadata-<key> request header); Value is a glob
	// pattern, empty means "key present".
	Key string `json:"key,omitempty"`

	// mcp_tool: Tool is a glob pattern for the MCP tool name
	// (case-sensitive: tool names are identifiers).
	Tool string `json:"tool,omitempty"`

	// ssh_command: Command is a glob pattern matched against the
	// whole command line (case-sensitive). The command text itself
	// never lands in audit; only "ssh command matched".
	Command string `json:"command,omitempty"`

	// kubernetes: Verb (get|list|watch|create|update|patch|delete,
	// glob), Resource (API resource plural glob, reuses the
	// resource field), and Namespace (glob; empty matches any,
	// including cluster-scoped). At least one must be set; every
	// set field must match.
	Verb      string `json:"verb,omitempty"`
	Namespace string `json:"namespace,omitempty"`
}

// Policy is a mode plus its rules.
type Policy struct {
	Mode  string `json:"mode,omitempty"` // enforce (default) | observe
	Rules []Rule `json:"rules,omitempty"`
}

// Observe reports whether matches are audited as would-deny /
// would-hold and forwarded instead of enforced.
func (p Policy) Observe() bool {
	return strings.EqualFold(strings.TrimSpace(p.Mode), ModeObserve)
}

// Empty reports whether no rule can match.
func (p Policy) Empty() bool { return len(p.Rules) == 0 }

// HasHoldFor reports whether an enforced hold rule of one of the
// given types exists (so the caller must have an approver). Observe
// mode never needs an approver.
func (p Policy) HasHoldFor(types ...string) bool {
	if p.Observe() {
		return false
	}
	for _, r := range p.Rules {
		if !strings.EqualFold(r.Action, ActionHold) {
			continue
		}
		for _, t := range types {
			if strings.EqualFold(r.Type, t) {
				return true
			}
		}
	}
	return false
}

// Normalized returns a copy with mode/action/access/phase/method/
// entity casing canonicalized and defaults filled. Call Validate
// first; Normalized does not re-check.
func (p Policy) Normalized() Policy {
	out := Policy{Mode: strings.ToLower(strings.TrimSpace(p.Mode))}
	if out.Mode == "" {
		out.Mode = ModeEnforce
	}
	for _, r := range p.Rules {
		r.Name = strings.TrimSpace(r.Name)
		r.Type = strings.ToLower(strings.TrimSpace(r.Type))
		r.Action = strings.ToLower(strings.TrimSpace(r.Action))
		if r.Action == "" {
			r.Action = ActionDeny
		}
		r.Access = strings.ToLower(strings.TrimSpace(r.Access))
		r.Method = strings.ToUpper(strings.TrimSpace(r.Method))
		r.Phase = strings.ToLower(strings.TrimSpace(r.Phase))
		r.Header = http.CanonicalHeaderKey(strings.TrimSpace(r.Header))
		r.Key = strings.ToLower(strings.TrimSpace(r.Key))
		r.Tool = strings.TrimSpace(r.Tool)
		r.Command = strings.TrimSpace(r.Command)
		r.Verb = strings.ToLower(strings.TrimSpace(r.Verb))
		r.Namespace = strings.ToLower(strings.TrimSpace(r.Namespace))
		if r.Entities != nil {
			// Copy: Normalized runs per request on some paths, and
			// mutating the shared slice would race concurrent calls.
			entities := make([]string, len(r.Entities))
			for i, e := range r.Entities {
				entities[i] = strings.ToUpper(strings.TrimSpace(e))
			}
			r.Entities = entities
		}
		out.Rules = append(out.Rules, r)
	}
	return out
}

var ruleNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// Validate checks the policy; every problem is a startup error (fail
// closed rather than running a half-understood rule set).
func (p Policy) Validate() error {
	switch strings.ToLower(strings.TrimSpace(p.Mode)) {
	case "", ModeEnforce, ModeObserve:
	default:
		return fmt.Errorf("policy mode %q (want enforce or observe)", p.Mode)
	}
	seen := map[string]bool{}
	for i, r := range p.Rules {
		if err := r.validate(); err != nil {
			return fmt.Errorf("policy rules[%d]: %w", i, err)
		}
		if seen[r.Name] {
			return fmt.Errorf("policy rules[%d]: duplicate rule name %q", i, r.Name)
		}
		seen[r.Name] = true
	}
	return nil
}

func (r Rule) validate() error {
	if !ruleNameRe.MatchString(strings.TrimSpace(r.Name)) {
		return fmt.Errorf("name %q is required (letters, digits, '.', '_', '-')", r.Name)
	}
	switch strings.ToLower(strings.TrimSpace(r.Action)) {
	case "", ActionDeny, ActionHold:
	default:
		return fmt.Errorf("rule %q: action %q (want deny or hold)", r.Name, r.Action)
	}
	typ := strings.ToLower(strings.TrimSpace(r.Type))
	// Fields set on this rule, so a field belonging to another type
	// is named in the error instead of silently ignored.
	set := map[string]bool{
		"table": r.Table != "", "access": r.Access != "",
		"resource": r.Resource != "", "method": r.Method != "",
		"status": r.Status != 0, "statuses": len(r.Statuses) > 0,
		"header": r.Header != "", "value": r.Value != "",
		"phase": r.Phase != "", "entities": len(r.Entities) > 0,
		"key": r.Key != "", "tool": r.Tool != "",
		"command": r.Command != "", "verb": r.Verb != "",
		"namespace": r.Namespace != "",
	}
	allowed := map[string][]string{
		TypeTable:        {"table", "access"},
		TypeHTTPResource: {"resource", "access", "method"},
		TypeHTTPStatus:   {"status", "statuses"},
		TypeHTTPHeader:   {"header", "value", "phase"},
		TypePII:          {"entities"},
		TypeMetadata:     {"key", "value"},
		TypeMCPTool:      {"tool"},
		TypeSSHCommand:   {"command"},
		TypeKubernetes:   {"verb", "resource", "namespace"},
	}
	fields, ok := allowed[typ]
	if !ok {
		return fmt.Errorf("rule %q: type %q (want table, http_resource, http_status, http_header, pii, metadata, mcp_tool, ssh_command, or kubernetes)", r.Name, r.Type)
	}
	for field, isSet := range set {
		if !isSet {
			continue
		}
		okField := false
		for _, f := range fields {
			if f == field {
				okField = true
			}
		}
		if !okField {
			return fmt.Errorf("rule %q: field %q does not apply to type %s; remove it", r.Name, field, typ)
		}
	}
	switch strings.ToLower(strings.TrimSpace(r.Access)) {
	case "", AccessRead, AccessWrite:
	default:
		return fmt.Errorf("rule %q: access %q (want read or write)", r.Name, r.Access)
	}
	switch typ {
	case TypeTable:
		if strings.TrimSpace(r.Table) == "" {
			return fmt.Errorf("rule %q: table name pattern is required", r.Name)
		}
		return checkPattern(r.Name, "table", r.Table)
	case TypeHTTPResource:
		if !strings.HasPrefix(r.Resource, "/") {
			return fmt.Errorf("rule %q: resource %q must be a path pattern starting with /", r.Name, r.Resource)
		}
		if err := checkPattern(r.Name, "resource", r.Resource); err != nil {
			return err
		}
		if m := strings.ToUpper(strings.TrimSpace(r.Method)); m != "" && !regexp.MustCompile(`^[A-Z]+$`).MatchString(m) {
			return fmt.Errorf("rule %q: method %q is not an HTTP method name", r.Name, r.Method)
		}
	case TypeHTTPStatus:
		if r.Status == 0 && len(r.Statuses) == 0 {
			return fmt.Errorf("rule %q: status or statuses is required", r.Name)
		}
		for _, s := range append([]int{r.Status}, r.Statuses...) {
			if s != 0 && (s < 100 || s > 599) {
				return fmt.Errorf("rule %q: status %d is not an HTTP status code (100..599)", r.Name, s)
			}
		}
	case TypeHTTPHeader:
		if strings.TrimSpace(r.Header) == "" {
			return fmt.Errorf("rule %q: header name is required", r.Name)
		}
		if strings.ContainsAny(r.Header, " \t:") {
			return fmt.Errorf("rule %q: header %q is not a header name", r.Name, r.Header)
		}
		switch strings.ToLower(strings.TrimSpace(r.Phase)) {
		case "", "request", "response":
		default:
			return fmt.Errorf("rule %q: phase %q (want request or response)", r.Name, r.Phase)
		}
		return checkPattern(r.Name, "value", r.Value)
	case TypePII:
		if len(r.Entities) == 0 {
			return fmt.Errorf("rule %q: entities is required (e.g. [EMAIL_ADDRESS, US_SSN])", r.Name)
		}
		for _, e := range r.Entities {
			if !knownEntity(strings.ToUpper(strings.TrimSpace(e))) {
				return fmt.Errorf("rule %q: entity %q is not a detector entity (want one of %s)", r.Name, e, strings.Join(KnownEntities(), ", "))
			}
		}
	case TypeMetadata:
		if strings.TrimSpace(r.Key) == "" {
			return fmt.Errorf("rule %q: metadata key is required", r.Name)
		}
		return checkPattern(r.Name, "value", r.Value)
	case TypeMCPTool:
		if strings.TrimSpace(r.Tool) == "" {
			return fmt.Errorf("rule %q: tool name pattern is required", r.Name)
		}
		return checkPattern(r.Name, "tool", r.Tool)
	case TypeSSHCommand:
		if strings.TrimSpace(r.Command) == "" {
			return fmt.Errorf("rule %q: command pattern is required", r.Name)
		}
		return checkPattern(r.Name, "command", r.Command)
	case TypeKubernetes:
		if strings.TrimSpace(r.Verb) == "" && strings.TrimSpace(r.Resource) == "" &&
			strings.TrimSpace(r.Namespace) == "" {
			return fmt.Errorf("rule %q: kubernetes rule needs at least one of verb, resource, or namespace", r.Name)
		}
		for _, f := range []struct{ name, pattern string }{
			{"verb", r.Verb}, {"resource", r.Resource}, {"namespace", r.Namespace},
		} {
			if err := checkPattern(r.Name, f.name, f.pattern); err != nil {
				return err
			}
		}
		if v := strings.ToLower(strings.TrimSpace(r.Verb)); v != "" && !strings.ContainsAny(v, "*?") {
			switch v {
			case "get", "list", "watch", "create", "update", "patch", "delete":
			default:
				return fmt.Errorf("rule %q: verb %q (want get, list, watch, create, update, patch, or delete, or a glob)", r.Name, r.Verb)
			}
		}
	}
	return nil
}

// checkPattern rejects glob syntax this package does not implement,
// so a pattern never silently means something else.
func checkPattern(rule, field, pattern string) error {
	if strings.ContainsAny(pattern, `[]\`) {
		return fmt.Errorf("rule %q: %s pattern %q: only * and ? wildcards are supported", rule, field, pattern)
	}
	return nil
}

// globMatch matches pattern against s: * matches any run (including
// '/' and '.'), ? matches one character. Case-insensitive when fold.
func globMatch(pattern, s string, fold bool) bool {
	if fold {
		pattern, s = strings.ToLower(pattern), strings.ToLower(s)
	}
	px, sx, starP, starS := 0, 0, -1, 0
	for sx < len(s) {
		switch {
		case px < len(pattern) && (pattern[px] == '?' || pattern[px] == s[sx]):
			px, sx = px+1, sx+1
		case px < len(pattern) && pattern[px] == '*':
			starP, starS, px = px, sx, px+1
		case starP >= 0:
			px, starS = starP+1, starS+1
			sx = starS
		default:
			return false
		}
	}
	for px < len(pattern) && pattern[px] == '*' {
		px++
	}
	return px == len(pattern)
}

// Match is one rule that fired. Detail is audit-safe (no payload).
type Match struct {
	Rule   Rule
	Detail string
}

// Message returns the operator message, or a fixed default naming
// the rule. Safe to show the caller: it is config, never payload.
func (m *Match) Message() string {
	if m.Rule.Message != "" {
		return m.Rule.Message
	}
	return "blocked by Safety Rule " + m.Rule.Name
}

// pick returns the strictest match: deny over hold, first in config
// order within one action. Nil when nothing matched. An action
// other than hold (deny, or an unvalidated value that slipped past
// startup validation) is treated as deny, never as allow.
func pick(matches []*Match) *Match {
	var first *Match
	for _, m := range matches {
		if m == nil {
			continue
		}
		if m.Rule.Action != ActionHold {
			return m
		}
		if first == nil {
			first = m
		}
	}
	return first
}

// TableRef is one table/collection a statement touches.
type TableRef struct {
	Name   string // qualified or bare, e.g. public.payments
	Access string // read | write
}

func (r Rule) matchTable(tables []TableRef) *Match {
	for _, t := range tables {
		if r.Access != "" && r.Access != t.Access {
			continue
		}
		bare := t.Name
		if i := strings.LastIndex(bare, "."); i >= 0 {
			bare = bare[i+1:]
		}
		// "*" is the extractor's all-tables marker (GRANT ON ALL
		// TABLES): it matches every table rule, fail closed.
		if t.Name == "*" || globMatch(r.Table, t.Name, true) || globMatch(r.Table, bare, true) {
			return &Match{Rule: r, Detail: "table access " + t.Access}
		}
	}
	return nil
}

func (r Rule) matchMetadata(metadata map[string]string) *Match {
	v, ok := metadata[r.Key]
	if !ok {
		return nil
	}
	if r.Value != "" && !globMatch(r.Value, v, true) {
		return nil
	}
	return &Match{Rule: r, Detail: "metadata key " + r.Key}
}

type entityDetector interface {
	DetectEntities(text string) ([]string, error)
}

// newEntityDetector is a seam for fault-injection tests: the
// bundled detector does not error on its own, and the fail-closed
// path when it does must stay proven.
var newEntityDetector = func(entities []string, nerFailClosed bool) entityDetector {
	return mask.NewLocal(mask.LocalConfig{Entities: entities, NERFailClosed: nerFailClosed})
}

func (r Rule) matchPII(text string) (*Match, error) {
	if text == "" {
		return nil, nil
	}
	// An empty or unknown entity set cannot scan: fail closed
	// instead of silently matching nothing (startup validation
	// rejects these, but a rule must never fail open if one
	// reaches matching anyway).
	want := map[string]bool{}
	ner := false
	for _, e := range r.Entities {
		e = strings.ToUpper(strings.TrimSpace(e))
		if !knownEntity(e) {
			return nil, fmt.Errorf("safety rule %q: pii scan unavailable: entity %q is not a detector entity", r.Name, e)
		}
		want[e] = true
		if e == "PERSON" || e == "LOCATION" || e == "ORGANIZATION" {
			ner = true
		}
	}
	if len(want) == 0 {
		return nil, fmt.Errorf("safety rule %q: pii scan unavailable: no entities configured", r.Name)
	}
	entities := make([]string, 0, len(want))
	for e := range want {
		entities = append(entities, e)
	}
	// NERFailClosed only when the rule names a bundled-NER entity:
	// its detector failing must block, while a pattern-only rule
	// must not depend on the NER detector at all.
	detector := newEntityDetector(entities, ner)
	found, err := detector.DetectEntities(text)
	if err != nil {
		// Detector unavailable: the caller fails closed rather
		// than forwarding a request it could not scan.
		return nil, fmt.Errorf("safety rule %q: pii scan unavailable: %w", r.Name, err)
	}
	for _, e := range found {
		if want[e] {
			return &Match{Rule: r, Detail: "pii entity " + e + " in request"}, nil
		}
	}
	return nil, nil
}

// checkMatchable fails closed on a rule whose type or action this
// package does not know. Known types for the other path (http_* on
// a statement, table on HTTP) are skipped by the matchers, not
// errors: one shared policy feeds both listeners.
func checkMatchable(r Rule) error {
	switch r.Type {
	case TypeTable, TypeHTTPResource, TypeHTTPStatus, TypeHTTPHeader, TypePII, TypeMetadata,
		TypeMCPTool, TypeSSHCommand, TypeKubernetes:
	default:
		return fmt.Errorf("safety rule %q: unknown type %q", r.Name, r.Type)
	}
	if r.Action != ActionDeny && r.Action != ActionHold {
		return fmt.Errorf("safety rule %q: unknown action %q", r.Name, r.Action)
	}
	return nil
}

// Context is everything one governed call exposes to typed Safety
// Rules. Only the fields for the call's protocol are set: a rule
// type whose context is absent (an mcp_tool rule on a SQL statement)
// is skipped, never matched, so one shared policy can feed every
// listener. Metadata carries protocol/caller/listener plus listener
// labels (see listeneropts) and any caller-supplied entries.
type Context struct {
	Tables    []TableRef
	PIIText   string
	Metadata  map[string]string
	Tool      string // MCP tool name (tools/call only)
	Command   string // SSH command line; judged, never audited
	Verb      string // Kubernetes verb (get|list|watch|create|update|patch|delete)
	Resource  string // Kubernetes API resource plural
	Namespace string // Kubernetes namespace ("" = cluster-scoped)
	// Kubernetes marks Verb/Resource/Namespace as a real Kubernetes
	// call, so a kubernetes rule never fires on another protocol
	// that happens to leave those fields empty.
	Kubernetes bool
}

func (r Rule) matchTool(tool string) *Match {
	if tool == "" || !globMatch(r.Tool, tool, false) {
		return nil
	}
	return &Match{Rule: r, Detail: "mcp tool matched"}
}

func (r Rule) matchCommand(command string) *Match {
	if command == "" || !globMatch(r.Command, command, false) {
		return nil
	}
	// Detail never carries the command text.
	return &Match{Rule: r, Detail: "ssh command matched"}
}

func (r Rule) matchKubernetes(c Context) *Match {
	if !c.Kubernetes {
		return nil
	}
	if r.Verb != "" && !globMatch(r.Verb, strings.ToLower(c.Verb), true) {
		return nil
	}
	if r.Resource != "" && !globMatch(r.Resource, c.Resource, true) {
		return nil
	}
	if r.Namespace != "" && !globMatch(r.Namespace, c.Namespace, true) {
		return nil
	}
	// Verb/resource/namespace are API coordinates, not payload.
	detail := "kubernetes " + strings.ToLower(c.Verb) + " " + c.Resource
	if c.Namespace != "" {
		detail += " in namespace " + c.Namespace
	}
	return &Match{Rule: r, Detail: detail}
}

// MatchContext evaluates every rule type the context supports:
// table, pii, metadata, mcp_tool, ssh_command, and kubernetes.
// http_* rules judge through MatchHTTPRequest/MatchHTTPResponse.
func (p Policy) MatchContext(c Context) (*Match, error) {
	p = p.Normalized()
	var matches []*Match
	for _, r := range p.Rules {
		if err := checkMatchable(r); err != nil {
			return nil, err
		}
		switch r.Type {
		case TypeTable:
			matches = append(matches, r.matchTable(c.Tables))
		case TypeMetadata:
			matches = append(matches, r.matchMetadata(c.Metadata))
		case TypePII:
			m, err := r.matchPII(c.PIIText)
			if err != nil {
				return nil, err
			}
			matches = append(matches, m)
		case TypeMCPTool:
			matches = append(matches, r.matchTool(c.Tool))
		case TypeSSHCommand:
			matches = append(matches, r.matchCommand(c.Command))
		case TypeKubernetes:
			matches = append(matches, r.matchKubernetes(c))
		}
	}
	return pick(matches), nil
}

// MatchStatement evaluates table, pii, and metadata rules against
// one database statement. tables is the extracted table access list
// (see SQLTables); piiText is the statement text scanned for
// entities (empty skips the scan, e.g. value-free MongoDB summaries
// where only the collection is known); metadata carries protocol
// and any caller-supplied entries.
func (p Policy) MatchStatement(tables []TableRef, piiText string, metadata map[string]string) (*Match, error) {
	return p.MatchContext(Context{Tables: tables, PIIText: piiText, Metadata: metadata})
}

// MergeTighten folds a per-listener policy override into the global
// policy. Overrides only tighten: rules are additive, an override
// may turn observe into enforce but never enforce into observe, and
// a rule name already used globally is rejected (redefining a global
// rule per listener could silently weaken it, e.g. deny -> hold).
// The merged policy is normalized and validated.
func MergeTighten(global, override Policy) (Policy, error) {
	if err := global.Validate(); err != nil {
		return Policy{}, fmt.Errorf("global policy: %w", err)
	}
	if err := override.Validate(); err != nil {
		return Policy{}, fmt.Errorf("policy override: %w", err)
	}
	g, o := global.Normalized(), override.Normalized()
	// The global floor is its rules under its mode. An observe
	// override loosens only when global rules actually enforce; with
	// no global rules (or a global observe), observe stays observe.
	if len(g.Rules) > 0 && g.Mode == ModeEnforce && o.Mode == ModeObserve && len(o.Rules) > 0 {
		return Policy{}, fmt.Errorf("policy override mode observe would loosen the global enforce mode; overrides only tighten")
	}
	seen := map[string]bool{}
	for _, r := range g.Rules {
		seen[r.Name] = true
	}
	for _, r := range o.Rules {
		if seen[r.Name] {
			return Policy{}, fmt.Errorf("policy override rule %q redefines a global rule; rename it (overrides add rules, they never replace global ones)", r.Name)
		}
		seen[r.Name] = true
	}
	mode := g.Mode
	if o.Mode == ModeEnforce && len(o.Rules) > 0 {
		mode = ModeEnforce
	}
	if len(g.Rules) == 0 {
		// No global floor: the override mode decides (observe
		// override on an empty global stays observe).
		mode = o.Mode
		if len(o.Rules) == 0 {
			mode = g.Mode
		}
	}
	out := Policy{Mode: mode, Rules: append(append([]Rule{}, g.Rules...), o.Rules...)}
	return out, nil
}

// sensitiveHeaders are never scanned for pii entities: credentials
// must not decide (or appear in) a rule outcome.
var sensitiveHeaders = map[string]bool{
	"Authorization": true, "Cookie": true, "Proxy-Authorization": true,
	"X-Curlix-Caller-Token": true, "X-Curlix-Approver-Token": true,
}

// MatchHTTPRequest evaluates http_resource, http_header (request
// phase), pii, and metadata rules before the upstream is called.
func (p Policy) MatchHTTPRequest(method, path, rawQuery string, headers http.Header, body []byte, metadata map[string]string) (*Match, error) {
	p = p.Normalized()
	access := AccessWrite
	switch strings.ToUpper(method) {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		access = AccessRead
	}
	var matches []*Match
	for _, r := range p.Rules {
		if err := checkMatchable(r); err != nil {
			return nil, err
		}
		switch r.Type {
		case TypeHTTPResource:
			if r.Access != "" && r.Access != access {
				continue
			}
			if r.Method != "" && r.Method != strings.ToUpper(method) {
				continue
			}
			if globMatch(r.Resource, path, false) {
				matches = append(matches, &Match{Rule: r, Detail: "http resource access " + access})
			}
		case TypeHTTPHeader:
			if r.Phase == "" || r.Phase == "request" {
				matches = append(matches, r.matchHeader(headers, "request"))
			}
		case TypeMetadata:
			matches = append(matches, r.matchMetadata(metadata))
		case TypePII:
			var b strings.Builder
			b.WriteString(path)
			b.WriteByte(' ')
			b.WriteString(rawQuery)
			b.WriteByte(' ')
			b.Write(body)
			keys := make([]string, 0, len(headers))
			for k := range headers {
				if !sensitiveHeaders[http.CanonicalHeaderKey(k)] {
					keys = append(keys, k)
				}
			}
			sort.Strings(keys)
			for _, k := range keys {
				for _, v := range headers[k] {
					b.WriteByte(' ')
					b.WriteString(v)
				}
			}
			m, err := r.matchPII(b.String())
			if err != nil {
				return nil, err
			}
			matches = append(matches, m)
		}
	}
	return pick(matches), nil
}

// MatchHTTPResponse evaluates http_status and http_header (response
// phase) rules against the upstream response, before it reaches the
// caller. A deny withholds the response; a hold stores it for
// approval (the upstream call already ran, so the audit record says
// so) instead of releasing it.
func (p Policy) MatchHTTPResponse(status int, headers http.Header) *Match {
	p = p.Normalized()
	var matches []*Match
	for _, r := range p.Rules {
		switch r.Type {
		case TypeHTTPStatus:
			if r.Status == status {
				matches = append(matches, &Match{Rule: r, Detail: "http status " + strconv.Itoa(status)})
				continue
			}
			for _, s := range r.Statuses {
				if s == status {
					matches = append(matches, &Match{Rule: r, Detail: "http status " + strconv.Itoa(status)})
					break
				}
			}
		case TypeHTTPHeader:
			if r.Phase == "" || r.Phase == "response" {
				matches = append(matches, r.matchHeader(headers, "response"))
			}
		}
	}
	return pick(matches)
}

func (r Rule) matchHeader(headers http.Header, phase string) *Match {
	values, ok := headers[http.CanonicalHeaderKey(r.Header)]
	if !ok || len(values) == 0 {
		return nil
	}
	if r.Value == "" {
		return &Match{Rule: r, Detail: phase + " header " + r.Header + " present"}
	}
	for _, v := range values {
		if globMatch(r.Value, v, true) {
			return &Match{Rule: r, Detail: phase + " header " + r.Header + " matched"}
		}
	}
	return nil
}

var (
	sqlLiteralRe = regexp.MustCompile(`'(?:[^']|'')*'`)
	sqlCommentRe = regexp.MustCompile(`(?s)/\*.*?\*/|--[^\n]*|#[^\n]*`)
	sqlTokenRe   = regexp.MustCompile(`("[^"]+"(?:\."[^"]+")*)|(` + "`[^`]+`(?:\\.`[^`]+`)*" + `)|(\[[^\]]+\](?:\.\[[^\]]+\])*)|([A-Za-z_][A-Za-z0-9_$]*(?:\.[A-Za-z_][A-Za-z0-9_$]*)*)|(\()|(,)|(;)|(\))`)
)

// SQLTables extracts the tables one SQL statement touches, with
// read/write access per table. It is a conservative lexical scan,
// not a full parser: string literals and comments are blanked first
// so data values cannot name (or hide) a table; CTE names and
// function calls are excluded; an unrecognized statement verb counts
// every table it names as both read and written, so an access rule
// still fires. Schema-qualified names keep their qualifier. Each
// ;-separated segment is judged by its own verb, so a write hiding
// behind a leading read still counts as a write. GRANT/REVOKE ON
// ALL TABLES yields the "*" all-tables marker, which matches every
// table rule.
func SQLTables(statement string) []TableRef {
	s := sqlCommentRe.ReplaceAllString(sqlLiteralRe.ReplaceAllString(statement, "''"), " ")
	type token struct {
		text  string // lowercased identifier/keyword, "(", "," or ";"
		paren bool
		comma bool
		semi  bool
		depth int // parenthesis depth before this token
		seg   int // ;-separated segment index
	}
	var tokens []token
	depth, seg := 0, 0
	for _, m := range sqlTokenRe.FindAllStringSubmatch(s, -1) {
		switch {
		case m[5] == "(":
			tokens = append(tokens, token{text: "(", paren: true, depth: depth, seg: seg})
			depth++
		case m[6] == ",":
			tokens = append(tokens, token{text: ",", comma: true, depth: depth, seg: seg})
		case m[8] == ")":
			depth--
			if depth < 0 {
				depth = 0
			}
			tokens = append(tokens, token{text: ")", depth: depth, seg: seg})
		case m[7] == ";":
			tokens = append(tokens, token{text: ";", semi: true, depth: depth, seg: seg})
			seg++
		default:
			name := strings.NewReplacer(`"`, "", "`", "", "[", "", "]", "").Replace(m[1] + m[2] + m[3] + m[4])
			tokens = append(tokens, token{text: strings.ToLower(name), depth: depth, seg: seg})
		}
	}
	if len(tokens) == 0 {
		return nil
	}
	// Segment starts, effective verb per segment, and CTE names per
	// segment. WITH ... <verb> and EXPLAIN [ANALYZE] <verb> resolve
	// to the inner verb: EXPLAIN ANALYZE DELETE really deletes, and
	// a data-modifying CTE really writes.
	segStart := map[int]int{}
	for i, tok := range tokens {
		if _, ok := segStart[tok.seg]; !ok && !tok.semi {
			segStart[tok.seg] = i
		}
	}
	verbs := map[int]string{}
	ctes := map[int]map[string]bool{}
	for sg, start := range segStart {
		verb := tokens[start].text
		ctes[sg] = map[string]bool{}
		if verb == "with" {
			for i := start + 1; i < len(tokens) && tokens[i].seg == sg; i++ {
				if i+1 < len(tokens) && tokens[i+1].text == "as" && tokens[i].depth == 0 {
					ctes[sg][tokens[i].text] = true
				}
				switch tokens[i].text {
				case "select", "insert", "update", "delete", "merge", "replace":
					verb = tokens[i].text
				}
				if verb != "with" {
					break
				}
			}
		}
		if verb == "explain" {
			for i := start + 1; i < len(tokens) && tokens[i].seg == sg; i++ {
				switch tokens[i].text {
				case "select", "insert", "update", "delete", "merge", "replace", "copy":
					verb = tokens[i].text
				}
				if verb != "explain" {
					break
				}
			}
		}
		verbs[sg] = verb
	}
	keywords := map[string]bool{
		"select": true, "from": true, "join": true, "into": true,
		"update": true, "delete": true, "insert": true, "where": true,
		"on": true, "as": true, "table": true, "if": true, "exists": true,
		"only": true, "values": true, "set": true, "returning": true,
		"group": true, "order": true, "limit": true, "union": true,
		"inner": true, "left": true, "right": true, "full": true,
		"cross": true, "outer": true, "lateral": true, "using": true,
	}
	var out []TableRef
	seen := map[string]bool{}
	type segRef struct {
		ref TableRef
		seg int
	}
	var added []segRef
	add := func(name, access string, sg int) {
		if name == "" || ctes[sg][name] || keywords[name] {
			return
		}
		key := name + "|" + access
		if seen[key] {
			return
		}
		seen[key] = true
		ref := TableRef{Name: name, Access: access}
		out = append(out, ref)
		added = append(added, segRef{ref, sg})
	}
	// nextIdent returns the identifier after index i, skipping
	// if/not/exists/only plus any context words in skip, or "" when
	// the next token is a subquery, keyword, or (unless allowParen)
	// a function call. allowParen is for write targets, where a
	// following "(" is a column list, never a call: INSERT INTO
	// payments (id) ..., CREATE TABLE t (id int), COPY t (id) ...
	nextIdent := func(i int, allowParen bool, skip ...string) (string, int) {
		j := i + 1
		for j < len(tokens) {
			w := tokens[j].text
			if w == "if" || w == "not" || w == "exists" || w == "only" {
				j++
				continue
			}
			skipped := false
			for _, x := range skip {
				if w == x {
					skipped = true
				}
			}
			if !skipped {
				break
			}
			j++
		}
		if j >= len(tokens) || tokens[j].paren || tokens[j].comma || tokens[j].semi || keywords[tokens[j].text] {
			return "", j
		}
		if !allowParen && j+1 < len(tokens) && tokens[j+1].paren {
			return "", j // function call, not a table
		}
		return tokens[j].text, j
	}
	// addCommaList adds name at j, then any ", name" continuation at
	// the same depth (FROM a, b / DROP TABLE a, b / TRUNCATE a, b).
	addCommaList := func(name string, j int, access string, sg int, allowParen bool) {
		add(name, access, sg)
		for j+1 < len(tokens) && tokens[j+1].comma && tokens[j+1].depth == tokens[j].depth {
			var next string
			next, j = nextIdent(j+1, allowParen)
			if next == "" {
				break
			}
			add(next, access, sg)
		}
	}
	for i, tok := range tokens {
		verb := verbs[tok.seg]
		atStart := segStart[tok.seg] == i
		switch tok.text {
		case "from", "join", "using":
			// COPY t FROM STDIN / FROM 'file' / FROM PROGRAM ...:
			// the top-level FROM names the source, not a table.
			// A FROM inside COPY (SELECT ... FROM a) is a read.
			if verb == "copy" && tok.depth == 0 {
				continue
			}
			// REVOKE ... ON t FROM app: FROM names the grantee.
			if verb == "grant" || verb == "revoke" {
				continue
			}
			name, j := nextIdent(i, false)
			access := AccessRead
			if verb == "delete" && tok.text == "from" {
				access = AccessWrite
			}
			if tok.text == "from" {
				addCommaList(name, j, access, tok.seg, false)
			} else {
				add(name, access, tok.seg)
			}
		case "into":
			// insert/replace/merge into t, select ... into t,
			// load data into table t: all write t. INTO OUTFILE /
			// DUMPFILE names a file, not a table.
			name, _ := nextIdent(i, true, "table", "temp", "temporary", "unlogged")
			if name != "outfile" && name != "dumpfile" {
				add(name, AccessWrite, tok.seg)
			}
		case "insert", "replace", "merge":
			// MySQL/SQL Server allow omitting INTO: INSERT t (id)
			// VALUES ..., MERGE t USING ... . When INTO follows,
			// the into case above handles the target.
			if atStart || verb == tok.text {
				name, _ := nextIdent(i, true, "ignore", "low_priority", "high_priority", "delayed")
				if name != "" {
					add(name, AccessWrite, tok.seg)
				}
			}
		case "update":
			// Statement-leading UPDATE (a FOR UPDATE lock clause in
			// a SELECT is not a write target).
			if atStart || verb == "update" {
				name, _ := nextIdent(i, true, "ignore", "low_priority")
				add(name, AccessWrite, tok.seg)
			}
		case "table":
			// drop/alter/truncate/create/lock/reindex table t; a
			// bare "table" elsewhere (e.g. a column named table)
			// is skipped by requiring a DDL verb in the segment.
			switch verb {
			case "drop", "alter", "truncate", "create", "lock", "reindex":
				name, j := nextIdent(i, true)
				if verb == "drop" || verb == "truncate" {
					addCommaList(name, j, AccessWrite, tok.seg, true)
				} else {
					add(name, AccessWrite, tok.seg)
				}
			}
			// TABLE t is the SELECT shorthand in some dialects.
			if atStart {
				name, _ := nextIdent(i, false)
				add(name, AccessRead, tok.seg)
			}
		case "truncate":
			name, j := nextIdent(i, true, "table")
			addCommaList(name, j, AccessWrite, tok.seg, true)
		case "copy":
			if atStart {
				name, j := nextIdent(i, true)
				access := AccessRead // copy t to ... exports (read)
				// The direction keyword follows the table and its
				// optional column list, at depth 0.
				for k := j + 1; k < len(tokens) && tokens[k].seg == tok.seg; k++ {
					if tokens[k].depth != 0 {
						continue // column list
					}
					if tokens[k].text == "from" {
						access = AccessWrite // copy t from ... loads
						break
					}
					if tokens[k].text == "to" {
						break
					}
				}
				add(name, access, tok.seg)
			}
		case "references":
			// Foreign-key target: REFERENCES b (id) reads b.
			name, _ := nextIdent(i, true)
			add(name, AccessRead, tok.seg)
		case "on":
			switch {
			case verb == "grant" || verb == "revoke":
				// GRANT ... ON [TABLE] t, ON SEQUENCE s, and
				// ON ALL TABLES (the "*" marker) all touch the
				// named objects with either access.
				if i+2 < len(tokens) && tokens[i+1].text == "all" &&
					(tokens[i+2].text == "tables" || tokens[i+2].text == "sequences") {
					add("*", AccessRead, tok.seg)
					add("*", AccessWrite, tok.seg)
					break
				}
				name, _ := nextIdent(i, false, "table", "sequence", "view", "materialized")
				add(name, AccessRead, tok.seg)
				add(name, AccessWrite, tok.seg)
			case verb == "create" || verb == "drop":
				// CREATE INDEX i ON t / CREATE TRIGGER .. ON t /
				// CREATE POLICY .. ON t write t. A JOIN .. ON in a
				// CREATE TABLE .. AS SELECT does not: require an
				// index/trigger/policy/rule before ON and no query
				// verb before it.
				ddl, query := false, false
				for k := segStart[tok.seg]; k < i; k++ {
					switch tokens[k].text {
					case "index", "trigger", "policy", "rule":
						ddl = true
					case "select", "insert", "update", "delete":
						query = true
					}
				}
				if ddl && !query {
					name, _ := nextIdent(i, true)
					add(name, AccessWrite, tok.seg)
				}
			}
		case "vacuum", "analyze", "cluster", "refresh", "lock", "reindex":
			// Maintenance verbs name their table directly:
			// VACUUM [FULL] [ANALYZE] t, ANALYZE t, CLUSTER t,
			// REFRESH MATERIALIZED VIEW t, LOCK t, REINDEX t.
			// LOCK/REINDEX TABLE t is handled by the table case.
			if atStart {
				j := i
				// Skip a parenthesized option list: VACUUM (FULL) t.
				if j+1 < len(tokens) && tokens[j+1].paren {
					for j+1 < len(tokens) {
						j++
						if tokens[j].text == ")" && tokens[j].depth == tokens[i].depth {
							break
						}
					}
				}
				name, k := nextIdent(j, true,
					"analyze", "verbose", "full", "freeze", "materialized",
					"view", "table", "index", "concurrently")
				addCommaList(name, k, AccessWrite, tok.seg, true)
			}
		}
	}
	// Unrecognized verb: count every table it names as read and
	// write so an access-scoped rule cannot be dodged by an odd
	// verb. Known verbs keep their extracted access only.
	known := map[string]bool{
		"select": true, "insert": true, "update": true, "delete": true,
		"merge": true, "replace": true, "drop": true, "alter": true,
		"truncate": true, "create": true, "with": true, "show": true,
		"describe": true, "explain": true, "copy": true, "grant": true,
		"revoke": true, "table": true, "vacuum": true, "analyze": true,
		"cluster": true, "refresh": true, "lock": true, "reindex": true,
		"values": true,
	}
	for _, a := range added {
		if known[verbs[a.seg]] {
			continue
		}
		other := AccessRead
		if a.ref.Access == AccessRead {
			other = AccessWrite
		}
		add(a.ref.Name, other, a.seg)
	}
	return out
}
