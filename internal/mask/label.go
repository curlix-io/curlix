package mask

import "strings"

// Rendered masking labels: [EMAIL], [SSN], … (approved 2027-01-01,
// replacing [REDACTED:EMAIL_ADDRESS] / [REDACTED:US_SSN]).
//
// Entity config/API names are unchanged; only the rendered label
// simplifies. The canonical mapping below is the whole decided set.
// A known entity with no decided label renders [MASKED] until a
// label is decided for it — never an invented abbreviation. A
// customer-defined entity/label renders its sanitized name. Stored
// audit records keep their old strings; nothing rewrites history.
// Parsers that detect an already-masked value accept both the old
// [X] form and the new [X] form (IsMaskedToken /
// NormalizeToken) during the transition.

// MaskedToken is the generic rendered label: unknown, undecided, or
// unlabeled values.
const MaskedToken = "[MASKED]"

// maxLabelLen caps a sanitized custom label.
const maxLabelLen = 32

// entityLabels is the canonical entity -> rendered label mapping.
// DATE_OF_BIRTH is the registry name for the decided DOB label.
var entityLabels = map[string]string{
	"EMAIL_ADDRESS": "[EMAIL]",
	"US_SSN":        "[SSN]",
	"US_ITIN":       "[ITIN]",
	"PHONE_NUMBER":  "[PHONE]",
	"CREDIT_CARD":   "[CREDIT_CARD]",
	"PERSON":        "[NAME]",
	"LOCATION":      "[LOCATION]",
	"DATE_TIME":     "[DATE]",
	"DOB":           "[DOB]",
	"DATE_OF_BIRTH": "[DOB]",
	"URL":           "[URL]",
	"IP_ADDRESS":    "[IP]",
	"MAC_ADDRESS":   "[MAC]",
	"IBAN_CODE":     "[IBAN]",
	"ORGANIZATION":  "[ORG]",
	"SALARY":        "[SALARY]",
}

// undecidedEntities are builtin entity names with no decided label
// yet: they render MaskedToken, not their sanitized name, so an
// undecided abbreviation is never invented. SECRET and CUSTOM are
// classifier-internal entities; DEFAULT is the anonymizer fallback.
var undecidedEntities = func() map[string]bool {
	m := map[string]bool{"SECRET": true, "CUSTOM": true, "DEFAULT": true}
	for _, e := range KnownEntities() {
		if _, decided := entityLabels[e]; !decided {
			m[e] = true
		}
	}
	return m
}()

// Label renders the masking label for an entity name. Decided
// entities use the canonical mapping, known-but-undecided entities
// render [MASKED], and any other (customer-defined) entity renders
// its sanitized name, e.g. ACME_ACCOUNT_NUMBER ->
// [ACME_ACCOUNT_NUMBER]. A custom label that collides with a
// builtin label is allowed; sanitization strips brackets and every
// other non [A-Z0-9_] character, so it cannot escape the label.
func Label(entity string) string {
	e := strings.ToUpper(strings.TrimSpace(entity))
	if label, ok := entityLabels[e]; ok {
		return label
	}
	if e == "" || undecidedEntities[e] {
		return MaskedToken
	}
	return bracketLabel(e)
}

// SanitizeLabel normalizes a custom label: uppercase, A-Z0-9_ only,
// separator runs collapse to one underscore, leading/trailing
// separators trimmed, length capped. Empty when nothing survives.
func SanitizeLabel(s string) string {
	var b strings.Builder
	pendingSep := false
	for _, r := range strings.ToUpper(s) {
		if r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' {
			if pendingSep && b.Len() > 0 {
				b.WriteByte('_')
			}
			pendingSep = false
			b.WriteRune(r)
		} else {
			pendingSep = true
		}
	}
	out := b.String()
	if len(out) > maxLabelLen {
		out = strings.TrimRight(out[:maxLabelLen], "_")
	}
	return out
}

func bracketLabel(s string) string {
	if clean := SanitizeLabel(s); clean != "" {
		return "[" + clean + "]"
	}
	return MaskedToken
}

// CustomLabel renders a customer-supplied label, falling back to
// the normalized column name when no label was supplied, and to
// [MASKED] when neither survives sanitization. A supplied label
// that sanitizes to empty renders [MASKED], never the column name:
// the customer named a label and it was unusable.
func CustomLabel(label, column string) string {
	if strings.TrimSpace(label) != "" {
		return bracketLabel(label)
	}
	return ColumnLabel(column)
}

// ColumnLabel renders the label for a masked column/key with no
// entity label of its own: a column the classifier recognizes uses
// that entity's decided label (email_address -> [EMAIL],
// full_name -> [NAME]); any other column uses its normalized name
// (tax_id -> [TAX_ID]); an unusable name renders [MASKED].
func ColumnLabel(column string) string {
	if cl, ok := defaultClassification(column); ok {
		if label := Label(cl.Entity); label != MaskedToken {
			return label
		}
	}
	return bracketLabel(column)
}

// NormalizeToken converts a masking token from the old format to
// the new one: [REDACTED] / [redacted] / ***redacted*** /
// <redacted> -> [MASKED], [REDACTED:X] -> Label(X), and a bare
// lowercase label like [email] -> [EMAIL]. ok is false when s is
// not a recognized masking token (an arbitrary user token passes
// through unchanged at call sites).
func NormalizeToken(s string) (string, bool) {
	t := strings.TrimSpace(s)
	switch strings.ToLower(t) {
	case "[redacted]", "***redacted***", "<redacted>":
		return MaskedToken, true
	}
	if strings.HasPrefix(t, "[REDACTED:") && strings.HasSuffix(t, "]") {
		return Label(t[len("[REDACTED:") : len(t)-1]), true
	}
	if len(t) > 2 && t[0] == '[' && t[len(t)-1] == ']' {
		inner := t[1 : len(t)-1]
		if isBareLowerLabel(inner) {
			return "[" + SanitizeLabel(inner) + "]", true
		}
	}
	return s, false
}

// isBareLowerLabel matches the old lowercase plan/overlay label
// form: [email], [salary], [address] — one lowercase word.
func isBareLowerLabel(s string) bool {
	if s == "" || s[0] < 'a' || s[0] > 'z' {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_') {
			return false
		}
	}
	return true
}

// IsMaskedToken reports whether s is an already-masked value in
// either format: old [REDACTED] / [REDACTED:X] / [redacted] /
// ***redacted*** / <redacted>, or new [LABEL] with a sanitized
// uppercase label. Detection only; stored records are not rewritten.
func IsMaskedToken(s string) bool {
	if _, ok := NormalizeToken(s); ok {
		return true
	}
	t := strings.TrimSpace(s)
	if len(t) < 3 || t[0] != '[' || t[len(t)-1] != ']' {
		return false
	}
	inner := t[1 : len(t)-1]
	return len(inner) <= maxLabelLen && SanitizeLabel(inner) == inner &&
		inner[0] >= 'A' && inner[0] <= 'Z'
}
