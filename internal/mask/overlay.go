package mask

import (
	"context"
	"strings"
	"sync/atomic"
)

// OverlayRule is one column's masking rule. Exactly one of Token/Partial is meaningful: Partial
// (an explicit, non-empty opt-in) takes precedence, otherwise Token is used as a full-value
// replacement — the original, and still default, behavior.
type OverlayRule struct {
	// Token is the full-value replacement string, e.g. "[redacted]".
	Token string
	// Partial opts into partial masking instead of a full-value replacement.
	Partial bool
	// PartialKeepChars is the number of Unicode characters retained at PartialKeepFrom (default 4).
	PartialKeepChars int
	// PartialMaskChar is the one-byte replacement character (default '*').
	PartialMaskChar string
	// PartialKeepFrom is "start" or "end" (default "end").
	PartialKeepFrom string
}

// Overlay is the caller-defined layer: a PII schema projected onto column names. It is OFF by
// default (an empty rule set is a no-op) and is applied on top of the default remote masker. Keys
// are matched case-insensitively against the column name.
//
// The rule set is hot-swappable via Replace/ReplaceRules so a control-plane poller (see the agent's
// overlay source) can refresh it while sessions are in flight; reads are lock-free via an atomic
// pointer.
type Overlay struct {
	// rules maps a lowercased column name to its rule (e.g. "email" -> full-replace "[redacted]").
	rules atomic.Pointer[map[string]OverlayRule]
}

func normalizeRules(rules map[string]OverlayRule) map[string]OverlayRule {
	norm := make(map[string]OverlayRule, len(rules))
	for k, v := range rules {
		key := strings.ToLower(strings.TrimSpace(k))
		if key == "" {
			continue
		}
		norm[key] = v
	}
	return norm
}

// tokenRules wraps a plain column->token map as OverlayRule{Token: ...} entries — the shape every
// existing caller (static CURLIX_AGENT_PII_OVERLAY, the dynamic control-plane overlay source) already
// uses, preserved as a full-value replacement with no behavior change.
func tokenRules(tokens map[string]string) map[string]OverlayRule {
	rules := make(map[string]OverlayRule, len(tokens))
	for k, v := range tokens {
		rules[k] = OverlayRule{Token: v}
	}
	return rules
}

// NewOverlay builds an Overlay from a column->token map (full-value replacement only). A nil/empty
// map yields a no-op overlay (which can later be populated via Replace/ReplaceRules). See
// NewOverlayWithRules for the richer form that also supports partial masking.
func NewOverlay(tokens map[string]string) *Overlay {
	return NewOverlayWithRules(tokenRules(tokens))
}

// NewOverlayWithRules builds an Overlay from a column->rule map, supporting both full-value
// replacement (OverlayRule.Token) and partial masking (OverlayRule.Partial).
func NewOverlayWithRules(rules map[string]OverlayRule) *Overlay {
	o := &Overlay{}
	norm := normalizeRules(rules)
	o.rules.Store(&norm)
	return o
}

// Replace atomically swaps the active rule set with a column->token map (full-value replacement
// only — see ReplaceRules for the richer form). Safe to call concurrently with MaskRow.
func (o *Overlay) Replace(tokens map[string]string) {
	o.ReplaceRules(tokenRules(tokens))
}

// ReplaceRules atomically swaps the active rule set. Safe to call concurrently with MaskRow.
func (o *Overlay) ReplaceRules(rules map[string]OverlayRule) {
	norm := normalizeRules(rules)
	o.rules.Store(&norm)
}

func (o *Overlay) current() map[string]OverlayRule {
	if p := o.rules.Load(); p != nil {
		return *p
	}
	return nil
}

// Enabled reports whether any overlay rules are currently configured.
func (o *Overlay) Enabled() bool { return len(o.current()) > 0 }

// Seams for error propagation tests: Overlay itself never fails today, but
// PolicyResolver/RoleOverlay must keep propagating errors if it ever does.
var (
	overlayMaskRow = func(o *Overlay, ctx context.Context, cols []Column, row [][]byte) ([][]byte, error) {
		return o.MaskRow(ctx, cols, row)
	}
	overlayMaskMandatory = func(o *Overlay, cols []Column, row [][]byte) ([][]byte, []bool, error) {
		return o.MaskMandatoryRowWithMatches(cols, row)
	}
)

// MaskRow implements Masker by replacing values whose column name matches a configured rule.
func (o *Overlay) MaskRow(_ context.Context, cols []Column, row [][]byte) ([][]byte, error) {
	out, _, err := o.MaskRowWithMatches(cols, row, nil)
	return out, err
}

// MaskRowWithMatches applies ordinary rules and returns a per-column match bitmap. Ordinary
// organization defaults and Resource Role overrides are free-text-only in scope.
func (o *Overlay) MaskRowWithMatches(cols []Column, row [][]byte, skip []bool) ([][]byte, []bool, error) {
	return o.maskRowWithMatches(cols, row, skip, false)
}

// MaskMandatoryRowWithMatches additionally permits type-valid replacements for explicitly
// mandatory typed columns. Unknown typed shapes are never rewritten with arbitrary string tokens.
func (o *Overlay) MaskMandatoryRowWithMatches(cols []Column, row [][]byte) ([][]byte, []bool, error) {
	return o.maskRowWithMatches(cols, row, nil, true)
}

func (o *Overlay) maskRowWithMatches(cols []Column, row [][]byte, skip []bool, allowTyped bool) ([][]byte, []bool, error) {
	matched := make([]bool, len(row))
	rules := o.current()
	if len(rules) == 0 {
		return row, matched, nil
	}
	for i := range row {
		if i >= len(cols) || row[i] == nil || !cols[i].Text || cols[i].skipPolicy || (i < len(skip) && skip[i]) {
			continue
		}
		rule, ok := rules[strings.ToLower(cols[i].Name)]
		if !ok {
			continue
		}
		if !cols[i].FreeText {
			if !allowTyped {
				continue
			}
			// The mandatory rule still owns this field even when the parser has not
			// supplied a safe placeholder. Preserve the bytes, but block weaker layers.
			matched[i] = true
			if cols[i].TypeKind == TypeKindUnspecified {
				continue
			}
			if cols[i].TypeKind == TypeKindJSON {
				row[i] = []byte("null")
				continue
			}
			if token, valid := typeValidPlaceholder[cols[i].TypeKind]; valid {
				row[i] = []byte(token)
			}
			continue
		}
		if cols[i].TypeKind == TypeKindJSON {
			row[i] = []byte("null")
		} else if rule.Partial {
			maskChar := byte(partialMaskChar)
			if len(rule.PartialMaskChar) == 1 {
				maskChar = rule.PartialMaskChar[0]
			}
			row[i] = partialMaskWithOptions(row[i], rule.PartialKeepChars, maskChar, rule.PartialKeepFrom)
		} else {
			row[i] = []byte(rule.Token)
		}
		matched[i] = true
	}
	return row, matched, nil
}
