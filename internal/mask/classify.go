package mask

import (
	"fmt"
	"path"
	"regexp"
	"strings"
)

// Column classification: which columns are sensitive, for every
// customer, not a hardcoded few.
//
// Two layers, one classifier shared by whole-cell masking
// (Local.MaskRow) and the strict-mode derived-statement guard
// (DerivedSensitive), so a column a customer declares sensitive is
// protected both when read directly and when transformed
// (substr/split_part/CASE/tainted aggregate/…):
//
//  1. Customer rules (mask.columns / masking.columns in curlix.yaml,
//     unlimited): match is a glob over the dotted column path
//     ("customers.acct_no", "*.member_id", "acct_*") or, prefixed
//     "regex:", a regular expression. entity is any label — a known
//     entity (EMAIL_ADDRESS, US_SSN, …) or a customer-defined one
//     (ACME_ACCOUNT_NUMBER); the replacement strategy comes from
//     mask.rules for that entity, defaulting to its label ([EMAIL], [SSN], …; see label.go).
//     derived: block (default; strict mode rejects statements that
//     derive output from the column) or allow (customer accepts
//     derived output for this column — direct reads still mask).
//     Customer rules win over defaults, including derived: allow
//     and reclassifying a default-sensitive name.
//  2. Defaults: name aliases for every known entity plus secret-like
//     names (password, api_key, …). A default only redacts when its
//     entity is enabled, except secret-like names, which always
//     redact. Defaults are a floor, not the product: innocuously
//     named sensitive columns (acct_no, member_id, col_7) are covered
//     by declaring them in layer 1, by a custom recognizer, by the
//     PII overlay, or by confirmed path labels.
type ColumnRule struct {
	Match   string `json:"match" yaml:"match"`
	Entity  string `json:"entity" yaml:"entity"`
	Derived string `json:"derived,omitempty" yaml:"derived,omitempty"` // block (default) | allow
}

// Classification is the resolved decision for one column.
type Classification struct {
	Entity  string
	Derived string // block | allow
	Custom  bool   // from a customer rule (explicit config wins)
	Always  bool   // secret-like default: redact regardless of enabled entities
}

type compiledColumnRule struct {
	rule ColumnRule
	re   *regexp.Regexp // regex: form; nil for glob
}

// Classifier resolves column names/paths to classifications.
type Classifier struct {
	rules []compiledColumnRule
}

// NewClassifier compiles customer rules. Invalid rules are an error:
// a typo must fail config load closed, never silently unmask.
func NewClassifier(rules []ColumnRule) (*Classifier, error) {
	c := &Classifier{}
	for i, r := range rules {
		r.Match = strings.TrimSpace(r.Match)
		r.Entity = strings.ToUpper(strings.TrimSpace(r.Entity))
		r.Derived = strings.ToLower(strings.TrimSpace(r.Derived))
		if r.Match == "" {
			return nil, fmt.Errorf("columns[%d]: match is required", i)
		}
		if !validEntityName(r.Entity) {
			return nil, fmt.Errorf("columns[%d]: invalid entity %q (want UPPER_SNAKE, e.g. ACME_ACCOUNT_NUMBER)", i, r.Entity)
		}
		switch r.Derived {
		case "", "block":
			r.Derived = "block"
		case "allow":
		default:
			return nil, fmt.Errorf("columns[%d]: derived %q (want block|allow)", i, r.Derived)
		}
		cr := compiledColumnRule{rule: r}
		if pat, ok := strings.CutPrefix(r.Match, "regex:"); ok {
			re, err := regexp.Compile("(?i)^(?:" + pat + ")$")
			if err != nil {
				return nil, fmt.Errorf("columns[%d]: bad regex match: %w", i, err)
			}
			cr.re = re
		} else if _, err := path.Match(strings.ToLower(r.Match), ""); err != nil {
			return nil, fmt.Errorf("columns[%d]: bad glob match %q: %w", i, r.Match, err)
		}
		c.rules = append(c.rules, cr)
	}
	return c, nil
}

// ValidateColumnRules checks rules without keeping the classifier.
func ValidateColumnRules(rules []ColumnRule) error {
	_, err := NewClassifier(rules)
	return err
}

// DefaultClassifier is defaults only (no customer rules).
func DefaultClassifier() *Classifier { return &Classifier{} }

// Classify resolves a column by path ("customers.email", may be
// empty) and bare name ("email"). Customer rules match against the
// path, the name, and every dotted suffix of the path, so
// "customers.acct_no", "*.acct_no" and "acct_no" all work.
func (c *Classifier) Classify(colPath, name string) (Classification, bool) {
	if c != nil {
		candidates := candidates(colPath, name)
		for _, cr := range c.rules {
			for _, cand := range candidates {
				if cr.matches(cand) {
					return Classification{Entity: cr.rule.Entity, Derived: cr.rule.Derived, Custom: true}, true
				}
			}
		}
	}
	for _, cand := range []string{name, lastSegment(colPath)} {
		if cl, ok := defaultClassification(cand); ok {
			return cl, true
		}
	}
	return Classification{}, false
}

func (cr compiledColumnRule) matches(cand string) bool {
	cand = strings.ToLower(strings.TrimSpace(cand))
	if cand == "" {
		return false
	}
	if cr.re != nil {
		return cr.re.MatchString(cand)
	}
	ok, _ := path.Match(strings.ToLower(cr.rule.Match), cand)
	return ok
}

func candidates(colPath, name string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(s string) {
		s = strings.ToLower(strings.TrimSpace(s))
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	add(colPath)
	parts := strings.Split(colPath, ".")
	for i := range parts {
		add(strings.Join(parts[i:], "."))
	}
	add(name)
	return out
}

func lastSegment(p string) string {
	if i := strings.LastIndex(p, "."); i >= 0 {
		return p[i+1:]
	}
	return p
}

func validEntityName(e string) bool {
	if e == "" {
		return false
	}
	for _, r := range e {
		if !(r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_') {
			return false
		}
	}
	return true
}

// defaultAliases maps name tokens to entities: every known entity
// plus secret-like names. Token match, so customer_email,
// email_address and e_mail all classify; "mailing_list_id" does not
// (no email token). This is the floor — customer rules above are
// how any other name becomes sensitive.
var defaultAliases = []struct {
	entity  string
	always  bool
	phrases []string // underscore-joined token phrases
}{
	{"EMAIL_ADDRESS", false, []string{"email", "e_mail"}},
	{"US_SSN", false, []string{"ssn", "social_security", "social_security_number"}},
	{"CREDIT_CARD", false, []string{"credit_card", "card_number", "card", "cc_number", "pan"}},
	{"PHONE_NUMBER", false, []string{"phone", "phone_number", "mobile", "cell_phone", "telephone"}},
	{"IP_ADDRESS", false, []string{"ip_address", "ip_addr", "client_ip"}},
	{"IBAN_CODE", false, []string{"iban"}},
	{"CRYPTO", false, []string{"crypto", "wallet_address", "btc_address", "eth_address"}},
	{"URL", false, []string{"url"}},
	{"MAC_ADDRESS", false, []string{"mac_address"}},
	{"US_ITIN", false, []string{"itin"}},
	// DOB names classify as DATE_OF_BIRTH (default-on, cue-only in
	// free text), never DATE_TIME: a birthdate column masks by name
	// + shape, while created_at/order_date stay visible unless the
	// customer opts into DATE_TIME or declares the column. _id/oid
	// deliberately have no default alias: an identifier is not a
	// secret by default (its ObjectId timestamp prefix does reveal
	// creation second + random/process bytes) — declare it in
	// mask.columns (e.g. {match: "_id", entity: OBJECT_ID}) and the
	// typed-scalar path in Local.MaskRow redacts it.
	{"DATE_OF_BIRTH", false, []string{"date_of_birth", "dob", "birth_date", "birthdate"}},
	{"PERSON", false, []string{"person_name", "full_name", "first_name", "last_name"}},
	{"LOCATION", false, []string{"home_address", "street_address", "postal_address"}},
	{"US_PASSPORT", false, []string{"passport", "passport_number"}},
	{"US_DRIVER_LICENSE", false, []string{"driver_license", "drivers_license", "driving_licence"}},
	{"US_BANK_NUMBER", false, []string{"bank_account", "account_number", "routing_number", "sort_code"}},
	{"MEDICAL_LICENSE", false, []string{"medical_license", "medical_licence"}},
	{"SECRET", true, []string{"password", "passwd", "pwd", "secret", "api_key", "access_token", "auth_token", "private_key", "client_secret", "session_token", "refresh_token"}},
}

func defaultClassification(name string) (Classification, bool) {
	tokens := strings.FieldsFunc(strings.ToLower(name), func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9')
	})
	if len(tokens) == 0 {
		return Classification{}, false
	}
	joined := "_" + strings.Join(tokens, "_") + "_"
	for _, a := range defaultAliases {
		for _, p := range a.phrases {
			if strings.Contains(joined, "_"+p+"_") {
				return Classification{Entity: a.entity, Derived: "block", Always: a.always}, true
			}
		}
	}
	return Classification{}, false
}
