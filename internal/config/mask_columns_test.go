package config

import (
	"strings"
	"testing"
)

// mask.columns / masking.columns: unlimited customer-declared
// sensitive columns, merged across schemas, validated closed.
func TestMaskColumnsYAML(t *testing.T) {
	values, _, _, err := ParseConfigYAML([]byte(`
mask:
  mode: strict
  columns:
    - {match: "customers.acct_no", entity: ACME_ACCOUNT_NUMBER}
    - {match: "*.member_id", entity: MEMBER_ID, derived: allow}
masking:
  columns:
    - {match: "regex:col_[0-9]+", entity: CUSTOM}
listeners:
  - {name: db, protocol: postgres, listen: 127.0.0.1:15432, upstream: db.internal:5432}
`))
	if err != nil {
		t.Fatal(err)
	}
	got := values["CURLIX_AGENT_MASK_COLUMNS"].value
	for _, want := range []string{"customers.acct_no", "ACME_ACCOUNT_NUMBER", "member_id", "allow", "col_[0-9]+"} {
		if !strings.Contains(got, want) {
			t.Errorf("columns env %q missing %q", got, want)
		}
	}
	cols := parseMaskColumns(got)
	if len(cols) != 3 {
		t.Fatalf("parsed %d columns, want 3: %+v", len(cols), cols)
	}

	for name, yaml := range map[string]string{
		"conflicting match": "mask:\n  columns: [{match: acct_no, entity: A}]\nmasking:\n  columns: [{match: acct_no, entity: B}]\n",
		"bad derived":       "mask:\n  columns: [{match: acct_no, entity: A, derived: maybe}]\n",
		"bad entity":        "mask:\n  columns: [{match: acct_no, entity: 'bad-entity'}]\n",
		"missing match":     "mask:\n  columns: [{entity: A}]\n",
	} {
		if _, _, _, err := ParseConfigYAML([]byte(yaml)); err == nil {
			t.Errorf("%s: want error", name)
		}
	}

	// Invalid env JSON fails closed (all columns sensitive).
	cols = parseMaskColumns("{not json")
	if len(cols) != 1 || cols[0].Match != "*" {
		t.Errorf("invalid env: got %+v, want fail-closed wildcard", cols)
	}
}

// Identical rule declared in both schemas dedupes to one; a later
// env: entry conflicting with mask.columns still fails closed.
func TestMaskColumnsDuplicateAndEnvConflict(t *testing.T) {
	values, _, _, err := ParseConfigYAML([]byte(`
mask:
  columns: [{match: acct_no, entity: ACME_ACCOUNT_NUMBER}]
masking:
  columns: [{match: acct_no, entity: ACME_ACCOUNT_NUMBER}]
`))
	if err != nil {
		t.Fatal(err)
	}
	if cols := parseMaskColumns(values["CURLIX_AGENT_MASK_COLUMNS"].value); len(cols) != 1 {
		t.Fatalf("duplicate rule not deduped: %+v", cols)
	}
	if _, _, _, err := ParseConfigYAML([]byte(`
mask:
  columns: [{match: acct_no, entity: ACME_ACCOUNT_NUMBER}]
env:
  CURLIX_AGENT_MASK_COLUMNS: '[{"match":"other","entity":"CUSTOM"}]'
`)); err == nil {
		t.Fatal("conflicting env: entry must fail")
	}
}
