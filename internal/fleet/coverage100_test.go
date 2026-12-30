package fleet

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// Remaining validation/compile branches: caps, control characters,
// scoped recognizer strategies, strict/strategy lookups.
func TestCentralCoverage100Branches(t *testing.T) {
	// Recognizer plain-shape type error.
	var rec Recognizer
	if err := json.Unmarshal([]byte(`{"patterns":"x"}`), &rec); err == nil {
		t.Fatal("recognizer patterns string accepted")
	}
	// CentralConfig decode errors: truncated JSON, wrong field type.
	var c CentralConfig
	if err := json.Unmarshal([]byte(`{"version":`), &c); err == nil {
		t.Fatal("truncated central config accepted")
	}
	// Direct call: encoding/json pre-validates syntax, so the decode
	// error branch is only reachable through the method itself.
	if err := c.UnmarshalJSON([]byte(`{`)); err == nil {
		t.Fatal("direct truncated central config accepted")
	}
	if err := json.Unmarshal([]byte(`{"version":1,"mask_entities":"x"}`), &c); err == nil {
		t.Fatal("mask_entities string accepted")
	}
	// column_rule_scopes partial_redaction_config is a data-name map:
	// category keys shaped like secret names are allowed there.
	raw := `{"version":1,"column_rule_scopes":{"eu":{"pii":{"partial_redaction_config":{"payment_token":{"keep_last":4}}}}}}`
	if err := json.Unmarshal([]byte(raw), &c); err != nil {
		t.Fatalf("scoped partial_redaction_config rejected: %v", err)
	}

	bad := []CentralConfig{
		{Version: "1", Description: strings.Repeat("x", 501)},
		{Version: "1", Description: "bad\x01desc"},
		{Version: "1", IgnoredEntities: make([]string, 129)},
		{Version: "1", FieldRules: []FieldRule{{
			Driver: "postgres", DatabaseName: "a", ObjectName: "t",
			PIIFields: func() map[string]any {
				m := make(map[string]any, 513)
				for i := 0; i < 513; i++ {
					m[fmt.Sprintf("f%d", i)] = "y"
				}
				return m
			}(),
		}}},
		{Version: "1", Recognizers: []Recognizer{{
			Name:     "r",
			Patterns: make([]RecognizerPattern, 65),
		}}},
		{Version: "1", Recognizers: []Recognizer{{
			Name:     "r",
			DenyList: []string{"x"},
			SupportedEntities: func() []string {
				out := make([]string, 129)
				for i := range out {
					out[i] = fmt.Sprintf("ENTITY_%d", i)
				}
				return out
			}(),
		}}},
	}
	for i, cfg := range bad {
		if err := ValidateCentral(cfg); err == nil {
			t.Errorf("bad[%d] accepted", i)
		}
	}
	// checkList cap directly (ignored_entities limit is 128).
	if err := checkList("x", make([]string, 3), 2); err == nil {
		t.Fatal("checkList over limit accepted")
	}

	// Scoped detection rule referencing a recognizer: strategy is
	// recorded for the recognizer, rule stays connection-scoped.
	score := 0.5
	compiled, err := CompileCentral(CentralConfig{
		Version: "1",
		Recognizers: []Recognizer{{
			Name: "acct", SupportedEntities: []string{"ACCOUNT"},
			Patterns: []RecognizerPattern{{Regex: "acct-[0-9]+", Score: &score}},
		}},
		DetectionRules: []DetectionRule{{
			Name: "scoped", MatchBy: "recognizer", Strategy: "hash",
			RecognizerNames: []string{"acct"}, ConnectionIDs: []string{"db1"},
		}},
		ResourceOverrides: map[string]ResourceOverride{
			"db2": {MaskMode: "strict"},
		},
		FieldRules: []FieldRule{{
			Driver: "postgres", DatabaseName: "a", ObjectName: "t",
			JSONPathPII: []string{"a.b.email"},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(compiled.Scoped) != 1 || compiled.Recognizers[0].Strategy != "hash" {
		t.Fatalf("scoped recognizer strategy = %+v", compiled.Recognizers)
	}
	if _, ok := compiled.ColumnStrategyFor("", "email"); !ok {
		t.Fatal("jsonpath leaf column not mandatory")
	}
	// StrategyFor on a non-matching connection skips scoped rules.
	if _, ok := compiled.StrategyFor("other", "ACCOUNT"); ok {
		t.Fatal("scoped strategy leaked to other connection")
	}
	// StrictFor: resource override strict, empty key, unknown key.
	if !compiled.StrictFor("db2") || compiled.StrictFor("") || compiled.StrictFor("nope") {
		t.Fatal("StrictFor resource/empty/unknown mismatch")
	}
	if got := compiled.SortedEntities(); len(got) == 0 {
		t.Fatal("SortedEntities empty")
	}
	// addColumn guards: empty name ignored, empty strategy = redact.
	compiled.addColumn("  ", "hash")
	compiled.addColumn("ssn", "")
	if compiled.ColumnStrategies["ssn"] != "redact" {
		t.Fatalf("addColumn default strategy = %q", compiled.ColumnStrategies["ssn"])
	}
	if leafName("a.b.email") != "email" {
		t.Fatal("leafName dotted path")
	}
	// resolveSecretRefs invalid reference rejects whole config.
	if _, err := resolveSecretRefs(map[string]string{"x": "not-a-ref"}); err == nil {
		t.Fatal("invalid secret ref accepted")
	}
}
