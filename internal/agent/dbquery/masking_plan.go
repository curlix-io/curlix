package dbquery

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/curlix-io/curlix/internal/mask"
)

// MaskingPlanCapability is advertised on Register (both call-home streams) so the control plane
// only sends a masking plan to an agent that enforces it in-process.
const MaskingPlanCapability = "masking_plan_v1"

// MaskingPlanCapabilityV2 additionally enforces unknown_outputs/unknown_paths
// (container leaf-masking + free-text entity scrub). Plans carrying those
// fields must only dispatch to an agent advertising v2; a v1-only
// agent would silently ignore them.
const MaskingPlanCapabilityV2 = "masking_plan_v2"

// SupportedMaskingPlanVersion is the only plan version this agent enforces. A plan carrying
// any other version fails closed (see validateMaskingPlan) rather than being partially applied.
const SupportedMaskingPlanVersion = 1

// defaultPlanToken replaces a whole cell when a plan rule carries no token of its own. It matches
// the entity detector's generic replacement (internal/mask) so plan-masked and detector-masked
// cells read the same downstream.
const defaultPlanToken = "[MASKED]"

// MaskingPlan is the control plane's per-query lineage/masking decision, enforced here in the
// agent process on the response before it leaves the customer network. The request/statement
// is never rewritten. Outputs names result columns (aliases included — e.g. salary AS s arrives as
// an output named "s" sourced from "salary"); Paths names nested document paths (Mongo renames /
// subdocuments). Transform outputs (substr/base64/…) are masked whole-cell like any other output:
// a transformed classified value is still classified.
type MaskingPlan struct {
	Version           PlanVersion     `json:"version"`
	Strict            bool            `json:"strict"`
	Outputs           []MaskingOutput `json:"outputs,omitempty"`
	Paths             []MaskingPath   `json:"paths,omitempty"`
	UnknownLineage    bool            `json:"unknown_lineage"`
	ClassifiedSources []string        `json:"classified_sources,omitempty"`
	// UnknownOutputs/UnknownPaths name explicit selections with no classified
	// source: contents unproven while classified columns exist (free text,
	// nested document, array, stringified JSON). Container contents
	// leaf-mask fail-closed; scalar free text entity-scrubs for
	// EntityTokens classes; explicit scalar values pass through.
	UnknownOutputs []string `json:"unknown_outputs,omitempty"`
	UnknownPaths   []string `json:"unknown_paths,omitempty"`
	EntityTokens   []string `json:"entity_tokens,omitempty"`
}

// MaskingOutput is one classified result column. Name is the output/alias name as it appears in
// the result set; Source is the classified source column it derives from (informational here —
// enforcement keys on Name, since that is what the response actually carries).
type MaskingOutput struct {
	Name      string        `json:"name"`
	Token     string        `json:"token,omitempty"`
	Source    string        `json:"source,omitempty"`
	Transform PlanTransform `json:"transform,omitempty"`
}

// MaskingPath is one classified nested document path, dot-separated and index-erased
// (e.g. "profile.contact.email"; array indices in the plan are also honoured).
type MaskingPath struct {
	Path   string `json:"path"`
	Token  string `json:"token,omitempty"`
	Source string `json:"source,omitempty"`
}

// PlanVersion accepts 1, "1", "v1" or "masking_plan_v1" on the wire.
type PlanVersion int

func (v *PlanVersion) UnmarshalJSON(b []byte) error {
	s := strings.Trim(strings.TrimSpace(string(b)), `"`)
	s = strings.TrimPrefix(strings.ToLower(s), "masking_plan_")
	s = strings.TrimPrefix(s, "v")
	if s == "" || s == "null" {
		*v = 0
		return nil
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return fmt.Errorf("masking_plan: invalid version %q", string(b))
	}
	*v = PlanVersion(n)
	return nil
}

// PlanTransform accepts a transform name ("substr", "base64", …) or a bare boolean.
type PlanTransform string

func (t *PlanTransform) UnmarshalJSON(b []byte) error {
	s := strings.TrimSpace(string(b))
	if s == "true" {
		*t = "true"
		return nil
	}
	if s == "false" || s == "null" {
		*t = ""
		return nil
	}
	var str string
	if err := json.Unmarshal(b, &str); err != nil {
		return fmt.Errorf("masking_plan: invalid transform %q", s)
	}
	*t = PlanTransform(str)
	return nil
}

// ParseMaskingPlan decodes a plan from a tool-args value (map), a JSON string/bytes (Query
// masking_plan_json), or an already-decoded *MaskingPlan. Absent/nil/empty yields (nil, nil):
// no plan, no plan enforcement. A present-but-unparseable plan is an error — never ignored.
func ParseMaskingPlan(v any) (*MaskingPlan, error) {
	switch x := v.(type) {
	case nil:
		return nil, nil
	case *MaskingPlan:
		return x, nil
	case MaskingPlan:
		return &x, nil
	case string:
		if strings.TrimSpace(x) == "" {
			return nil, nil
		}
		return decodeMaskingPlan([]byte(x))
	case []byte:
		if len(strings.TrimSpace(string(x))) == 0 {
			return nil, nil
		}
		return decodeMaskingPlan(x)
	default:
		raw, err := json.Marshal(v)
		if err != nil {
			return nil, fmt.Errorf("masking_plan: %w", err)
		}
		return decodeMaskingPlan(raw)
	}
}

func decodeMaskingPlan(raw []byte) (*MaskingPlan, error) {
	// classified_sources may arrive as a single string; normalise before decoding.
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(raw, &probe); err != nil {
		return nil, fmt.Errorf("masking_plan: %w", err)
	}
	if cs, ok := probe["classified_sources"]; ok && len(cs) > 0 && cs[0] == '"' {
		var one string
		if err := json.Unmarshal(cs, &one); err == nil {
			probe["classified_sources"], _ = json.Marshal([]string{one})
			raw, _ = json.Marshal(probe)
		}
	}
	var plan MaskingPlan
	if err := json.Unmarshal(raw, &plan); err != nil {
		return nil, fmt.Errorf("masking_plan: %w", err)
	}
	return &plan, nil
}

// validateMaskingPlan fails closed before execution when a plan cannot be enforced as sent:
// unsupported version, plan with PII redaction switched off, or (strict plans) no live masking
// chain (nil/Noop — which is also what MaskOff builds) or unknown lineage over classified
// sources. Returning an error here means the statement never runs and no unmasked rows exist.
func validateMaskingPlan(plan *MaskingPlan, applyPII bool, masker mask.Masker) error {
	if plan == nil {
		return nil
	}
	if int(plan.Version) != SupportedMaskingPlanVersion {
		return fmt.Errorf("masking_plan: unsupported version %d (this agent enforces version %d)", int(plan.Version), SupportedMaskingPlanVersion)
	}
	if !applyPII {
		return fmt.Errorf("masking_plan: plan present but apply_pii_redaction is off")
	}
	if plan.Strict {
		if mask.IsNoop(masker) {
			return fmt.Errorf("masking_plan: strict plan but no masking chain is configured (masking off)")
		}
		if plan.UnknownLineage && len(plan.ClassifiedSources) > 0 {
			return fmt.Errorf("masking_plan: strict plan with unknown lineage over classified sources %v", plan.ClassifiedSources)
		}
		for _, o := range plan.Outputs {
			if strings.TrimSpace(o.Name) == "" {
				return fmt.Errorf("masking_plan: strict plan output with empty name")
			}
		}
		for _, p := range plan.Paths {
			if strings.TrimSpace(p.Path) == "" {
				return fmt.Errorf("masking_plan: strict plan path with empty path")
			}
		}
	}
	return nil
}

// maskingStats is reported back in the result as masking_stats — counts only, never raw values.
type maskingStats struct {
	PlanApplied    bool `json:"plan_applied"`
	OutputsMasked  int  `json:"outputs_masked"`
	CellsMasked    int  `json:"cells_masked"`
	UnknownLineage bool `json:"unknown_lineage"`
}

func (s maskingStats) asMap() map[string]any {
	return map[string]any{
		"plan_applied":    s.PlanApplied,
		"outputs_masked":  s.OutputsMasked,
		"cells_masked":    s.CellsMasked,
		"unknown_lineage": s.UnknownLineage,
	}
}

// applyMaskingPlan rewrites the result's data in memory, whole-cell, after the existing masking
// chain has run: any cell whose column/output name matches a plan output (case-insensitive, at
// any nesting depth, including inside JSON-string cells) or whose document path matches a plan
// path is replaced by that rule's token. Non-classified cells are untouched.
func applyMaskingPlan(plan *MaskingPlan, result map[string]any) maskingStats {
	stats := maskingStats{PlanApplied: true, UnknownLineage: plan.UnknownLineage}
	a := &planApplier{
		outputs:      make(map[string]string, len(plan.Outputs)),
		paths:        make(map[string]string, len(plan.Paths)),
		unknownNames: make(map[string]bool, len(plan.UnknownOutputs)),
		unknownPaths: make(map[string]bool, len(plan.UnknownPaths)),
		entityTokens: make(map[string]bool, len(plan.EntityTokens)),
		hit:          map[string]bool{},
		stats:        &stats,
	}
	for _, name := range plan.UnknownOutputs {
		if n := strings.ToLower(strings.TrimSpace(name)); n != "" {
			a.unknownNames[n] = true
		}
	}
	for _, path := range plan.UnknownPaths {
		if p := strings.ToLower(strings.Trim(strings.TrimSpace(path), ".")); p != "" {
			a.unknownPaths[p] = true
		}
	}
	for _, token := range plan.EntityTokens {
		// Accept old lowercase ([name]) and new ([NAME]) alike.
		a.entityTokens[strings.ToUpper(strings.TrimSpace(token))] = true
	}
	for _, o := range plan.Outputs {
		if name := strings.ToLower(strings.TrimSpace(o.Name)); name != "" {
			a.outputs[name] = tokenOrDefault(o.Token)
		}
	}
	for _, p := range plan.Paths {
		if path := strings.ToLower(strings.Trim(strings.TrimSpace(p.Path), ".")); path != "" {
			a.paths[path] = tokenOrDefault(p.Token)
		}
	}
	if data, ok := resultData(result); ok {
		a.walk(data, "", "")
	}
	stats.OutputsMasked = len(a.hit)
	return stats
}

func tokenOrDefault(token string) string {
	if strings.TrimSpace(token) == "" {
		return defaultPlanToken
	}
	// Transition: a plan still carrying an old-format token
	// ([REDACTED:SALARY], [salary]) renders the new label.
	if normalized, ok := mask.NormalizeToken(token); ok {
		return normalized
	}
	return token
}

// resultData locates the row/document payload across tabular, Mongo and write-returning shapes.
func resultData(result map[string]any) (any, bool) {
	if res, ok := result["results"].(map[string]any); ok {
		if data, ok := res["data"]; ok {
			return data, true
		}
	}
	if data, ok := result["data"]; ok {
		return data, true
	}
	return nil, false
}

type planApplier struct {
	outputs      map[string]string // lower(output name) -> token
	paths        map[string]string // lower(dot path) -> token
	unknownNames map[string]bool   // lower(unknown output name)
	unknownPaths map[string]bool   // lower(dot path)
	entityTokens map[string]bool   // classified token classes for entity scrub
	hit          map[string]bool   // distinct rules that masked >= 1 cell
	stats        *maskingStats
}

// walk rewrites v in place where it is a map/slice and returns the (possibly replaced) value.
// erasedPath drops array indices; indexedPath keeps them, so plan paths match either form.
func (a *planApplier) walk(v any, erasedPath, indexedPath string) any {
	switch x := v.(type) {
	case map[string]any:
		if a.walkTabular(x) {
			return x
		}
		for k, cell := range x {
			childErased := joinPath(erasedPath, k)
			childIndexed := joinPath(indexedPath, k)
			if token, rule, ok := a.ruleFor(k, childErased, childIndexed); ok {
				if cell != nil && cell != token {
					x[k] = token
					a.stats.CellsMasked++
					a.hit[rule] = true
				}
				continue
			}
			if a.isUnknown(k, childErased, childIndexed) {
				masked, cells := a.maskUnknownValue(cell)
				if cells > 0 {
					a.stats.CellsMasked += cells
					a.hit["unknown:"+strings.ToLower(k)] = true
				}
				x[k] = masked
				continue
			}
			x[k] = a.walk(cell, childErased, childIndexed)
		}
		return x
	case []map[string]any:
		for i, row := range x {
			x[i] = a.walk(row, erasedPath, joinPath(indexedPath, strconv.Itoa(i))).(map[string]any)
		}
		return x
	case []any:
		for i, cell := range x {
			x[i] = a.walk(cell, erasedPath, joinPath(indexedPath, strconv.Itoa(i)))
		}
		return x
	case string:
		// Nested JSON-string cell (jsonb/text): mask classified keys inside it, re-encode only
		// when something changed so untouched cells stay byte-identical.
		trimmed := strings.TrimSpace(x)
		if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
			var parsed any
			if err := json.Unmarshal([]byte(trimmed), &parsed); err == nil {
				before := a.stats.CellsMasked
				parsed = a.walk(parsed, erasedPath, indexedPath)
				if a.stats.CellsMasked > before {
					if raw, err := json.Marshal(parsed); err == nil {
						return string(raw)
					}
				}
			}
		}
		return x
	default:
		return v
	}
}

// ruleFor resolves the token for one cell: a plan path match wins over a bare output-name match.
func (a *planApplier) ruleFor(key, erasedPath, indexedPath string) (token, rule string, ok bool) {
	for _, p := range []string{strings.ToLower(erasedPath), strings.ToLower(indexedPath)} {
		if tok, hit := a.paths[p]; hit {
			return tok, "path:" + p, true
		}
		// Suffix match: a plan path rooted at the document still applies when the row wraps the
		// document one level deep. Over-masking is the safe direction here.
		for planPath, tok := range a.paths {
			if strings.HasSuffix(p, "."+planPath) {
				return tok, "path:" + planPath, true
			}
		}
	}
	if tok, hit := a.outputs[strings.ToLower(key)]; hit {
		return tok, "output:" + strings.ToLower(key), true
	}
	return "", "", false
}

func joinPath(parent, segment string) string {
	if parent == "" {
		return segment
	}
	return parent + "." + segment
}

// isUnknown reports whether a cell is an unknown output/path selection.
func (a *planApplier) isUnknown(key, erasedPath, indexedPath string) bool {
	if a.unknownNames[strings.ToLower(key)] {
		return true
	}
	for _, p := range []string{strings.ToLower(erasedPath), strings.ToLower(indexedPath)} {
		if a.unknownPaths[p] {
			return true
		}
		for unknownPath := range a.unknownPaths {
			if strings.HasSuffix(p, "."+unknownPath) {
				return true
			}
		}
	}
	return false
}

// walkTabular applies output/unknown rules by header position for
// {columns|headers: [...], rows|data|records: [[...]]} shapes, where row
// cells are positional and carry no key. Returns false when not tabular.
func (a *planApplier) walkTabular(x map[string]any) bool {
	var headers []any
	for _, key := range []string{"columns", "headers"} {
		if list, ok := x[key].([]any); ok && len(list) > 0 {
			headers = list
			break
		}
	}
	if headers == nil {
		return false
	}
	names := make([]string, len(headers))
	for i, h := range headers {
		name, ok := h.(string)
		if !ok {
			return false
		}
		names[i] = strings.ToLower(name)
	}
	matched := false
	for _, key := range []string{"rows", "data", "records"} {
		rows, ok := x[key].([]any)
		if !ok {
			continue
		}
		matched = true
		for _, rowAny := range rows {
			row, ok := rowAny.([]any)
			if !ok {
				continue
			}
			for i, cell := range row {
				if i >= len(names) || cell == nil {
					continue
				}
				if token, ok := a.outputs[names[i]]; ok {
					if cell != token {
						row[i] = token
						a.stats.CellsMasked++
						a.hit["output:"+names[i]] = true
					}
				} else if a.unknownNames[names[i]] {
					masked, cells := a.maskUnknownValue(cell)
					if cells > 0 {
						a.stats.CellsMasked += cells
						a.hit["unknown:"+names[i]] = true
					}
					row[i] = masked
				}
			}
		}
	}
	return matched
}

// maskUnknownValue enforces one unknown output/path cell: container
// contents leaf-mask, stringified JSON parses and leaf-masks, scalar free
// text entity-scrubs, scalar number/bool/nil pass through (explicit
// order_total/city controls stay usable). Returns masked cells count.
func (a *planApplier) maskUnknownValue(v any) (any, int) {
	switch x := v.(type) {
	case map[string]any, []any, []map[string]any:
		return a.maskUnknownContainer(v, 0)
	case string:
		trimmed := strings.TrimSpace(x)
		if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
			var parsed any
			if err := json.Unmarshal([]byte(trimmed), &parsed); err == nil {
				switch parsed.(type) {
				case map[string]any, []any:
					masked, cells := a.maskUnknownContainer(parsed, 0)
					if raw, err := json.Marshal(masked); err == nil {
						return string(raw), cells
					}
				}
			}
		}
		scrubbed := a.entityScrub(x)
		if scrubbed != x {
			return scrubbed, 1
		}
		return x, 0
	default:
		return v, 0
	}
}

func (a *planApplier) maskUnknownContainer(v any, depth int) (any, int) {
	if depth > 10 {
		return defaultPlanToken, 1
	}
	switch x := v.(type) {
	case map[string]any:
		cells := 0
		for k, cell := range x {
			masked, n := a.maskUnknownContainer(cell, depth+1)
			x[k] = masked
			cells += n
		}
		return x, cells
	case []map[string]any:
		cells := 0
		for i, row := range x {
			masked, n := a.maskUnknownContainer(row, depth+1)
			x[i] = masked.(map[string]any)
			cells += n
		}
		return x, cells
	case []any:
		cells := 0
		for i, cell := range x {
			masked, n := a.maskUnknownContainer(cell, depth+1)
			x[i] = masked
			cells += n
		}
		return x, cells
	default:
		if v == nil {
			return nil, 0
		}
		return defaultPlanToken, 1
	}
}

// Free-text entity detection, scoped to token classes the org classified
// and to scalar free text under unknown outputs/paths. Deterministic
// shapes only (mirror of backend overlay._entity_scrub): street address,
// IBAN (mod-97), ISO calendar date, bare salary-range number, person-name
// heuristic. Each can false-positive inside free text; that is the scoped
// fail-closed tradeoff, not a general detector claim.
var (
	entityStreetRe = regexp.MustCompile(`\b\d{1,6}\s+[A-Z][a-z]+(?:\s+[A-Z][a-z]+)?\s+(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Lane|Ln|Drive|Dr|Court|Ct|Place|Pl)\b(?:\s*,\s*[A-Z][a-z]+(?:\s+[A-Z][a-z]+)?)?`)
	entityIBANRe   = regexp.MustCompile(`\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b`)
	entityDateRe   = regexp.MustCompile(`\b(\d{4})-(\d{2})-(\d{2})\b`)
	entitySalaryRe = regexp.MustCompile(`\b\$?\d{5,7}(?:\.\d{2})?\b`)
	entityNameRe   = regexp.MustCompile(`\b[A-Z][a-z]{1,}(?:\s+[A-Z][a-z]{1,}){1,2}\b`)
)

func ibanOK(candidate string) bool {
	rearranged := candidate[4:] + candidate[:4]
	remainder := 0
	for _, ch := range rearranged {
		var digits string
		switch {
		case ch >= '0' && ch <= '9':
			digits = string(ch)
		case ch >= 'A' && ch <= 'Z':
			digits = strconv.Itoa(int(ch-'A') + 10)
		default:
			return false
		}
		for _, d := range digits {
			remainder = (remainder*10 + int(d-'0')) % 97
		}
	}
	return remainder == 1
}

func (a *planApplier) entityScrub(text string) string {
	if len(a.entityTokens) == 0 || text == "" {
		return text
	}
	if a.entityTokens["[ADDRESS]"] {
		text = entityStreetRe.ReplaceAllString(text, "[ADDRESS]")
	}
	if a.entityTokens["[IBAN]"] {
		text = entityIBANRe.ReplaceAllStringFunc(text, func(m string) string {
			if ibanOK(m) {
				return "[IBAN]"
			}
			return m
		})
	}
	if a.entityTokens["[DATE]"] {
		text = entityDateRe.ReplaceAllStringFunc(text, func(m string) string {
			parts := entityDateRe.FindStringSubmatch(m)
			month, _ := strconv.Atoi(parts[2])
			day, _ := strconv.Atoi(parts[3])
			if month >= 1 && month <= 12 && day >= 1 && day <= 31 {
				return "[DATE]"
			}
			return m
		})
	}
	for _, token := range []string{"[SALARY]", "[COMPENSATION]", "[FINANCIAL]"} {
		if a.entityTokens[token] {
			text = entitySalaryRe.ReplaceAllString(text, token)
			break
		}
	}
	if a.entityTokens["[NAME]"] {
		text = entityNameRe.ReplaceAllString(text, "[NAME]")
	}
	return text
}
