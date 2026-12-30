package fleet

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestCentralValidationBranches(t *testing.T) {
	bad := []string{
		`{"version":1,"name":"` + strings.Repeat("x", 121) + `"}`,
		`{"version":1,"description":"baddesc"}`,
		`{"version":1,"mask_entities":[""]}`,
		`{"version":1,"ignored_entities":["` + strings.Repeat("x", 513) + `"]}`,
		`{"version":1,"resource_overrides":{"":{"mask_entities":[]}}}`,
		`{"version":1,"resource_overrides":{"r":{"mask_mode":"off"}}}`,
		`{"version":1,"resource_overrides":{"r":{"mask_entities":[""]}}}`,
		`{"version":1,"column_rule_scopes":{"":{"pii":{}}}}`,
		`{"version":1,"column_rule_scopes":{"eu":{"bogus":{}}}}`,
		`{"version":1,"field_rules":[{"driver":"","database_name":"a","object_name":"t","pii_fields":{"x":"y"}}]}`,
		`{"version":1,"field_rules":[{"driver":"postgres","database_name":"","object_name":"t","pii_fields":{"x":"y"}}]}`,
		`{"version":1,"field_rules":[{"driver":"postgres","database_name":"a","object_name":"","pii_fields":{"x":"y"}}]}`,
		`{"version":1,"field_rules":[{"driver":"postgres","database_name":"a","object_name":"t","scope_type":"row","pii_fields":{"x":"y"}}]}`,
		`{"version":1,"field_rules":[{"driver":"postgres","database_name":"a","object_name":"t","source":"magic","pii_fields":{"x":"y"}}]}`,
		`{"version":1,"field_rules":[{"driver":"postgres","database_name":"a","object_name":"t","pii_fields":{"x":"y"},"jsonpath_pii":[""]}]}`,
		`{"version":1,"recognizers":[{"name":""}]}`,
		`{"version":1,"recognizers":[{"name":"a","deny_list":["x"]},{"name":"A","deny_list":["y"]}]}`,
		`{"version":1,"recognizers":[{"name":"a"}]}`,
		`{"version":1,"recognizers":[{"name":"a","patterns":[{"regex":""}]}]}`,
		`{"version":1,"recognizers":[{"name":"a","patterns":[{"regex":"x","score":2}]}]}`,
		`{"version":1,"recognizers":[{"name":"a","deny_list":[""]}]}`,
		`{"version":1,"entity_bundles":[{"name":""}]}`,
		`{"version":1,"entity_bundles":[{"name":"a"},{"name":"A"}]}`,
		`{"version":1,"entity_bundles":[{"name":"a","entity_types":[""]}]}`,
		`{"version":1,"detection_rules":[{"name":""}]}`,
		`{"version":1,"detection_rules":[{"name":"a","supported_entity_types":["EMAIL_ADDRESS"]},{"name":"A","supported_entity_types":["EMAIL_ADDRESS"]}]}`,
		`{"version":1,"detection_rules":[{"name":"a","delivery_mode":"push","supported_entity_types":["EMAIL_ADDRESS"]}]}`,
		`{"version":1,"detection_rules":[{"name":"a","score_threshold":-1,"supported_entity_types":["EMAIL_ADDRESS"]}]}`,
		`{"version":1,"detection_rules":[{"name":"a","column_names":[""],"supported_entity_types":["EMAIL_ADDRESS"]}]}`,
		`{"version":1,"detection_rules":[{"name":"a","entity_bundle_name":"nope","supported_entity_types":["EMAIL_ADDRESS"]}],"entity_bundles":[{"name":"b"}]}`,
		`{"version":1,"detection_rules":[{"name":"a","match_by":"detected_entities"}]}`,
		`{"version":1,"detection_rules":[{"name":"a","match_by":"recognizer"}]}`,
		`{"version":1,"secret_refs":{"Bad Purpose":"env:X"}}`,
		`{"version":1,"secret_refs":{"ok":"ssm:/a/../b"}}`,
		`{"version":1,"default_score_threshold":2}`,
		`{"version":1,"language":"EN"}`,
	}
	for _, raw := range bad {
		var c CentralConfig
		if err := json.Unmarshal([]byte(raw), &c); err != nil {
			continue
		}
		if err := ValidateCentral(c); err == nil {
			t.Errorf("accepted invalid central config: %s", raw)
		}
	}
	// Caps.
	var c CentralConfig
	c.Version = "1"
	c.Recognizers = make([]Recognizer, 257)
	if err := ValidateCentral(c); err == nil {
		t.Fatal("recognizer cap")
	}
	c = CentralConfig{Version: "1", DetectionRules: make([]DetectionRule, 257)}
	if err := ValidateCentral(c); err == nil {
		t.Fatal("detection rule cap")
	}
	c = CentralConfig{Version: "1", EntityBundles: make([]EntityBundle, 257)}
	if err := ValidateCentral(c); err == nil {
		t.Fatal("bundle cap")
	}
	c = CentralConfig{Version: "1", FieldRules: make([]FieldRule, 2001)}
	if err := ValidateCentral(c); err == nil {
		t.Fatal("field rule cap")
	}
	c = CentralConfig{Version: "1", SecretRefs: map[string]string{}}
	for i := 0; i < 33; i++ {
		c.SecretRefs[string(rune('a'+i%26))+string(rune('a'+i/26))] = "env:X"
	}
	if err := ValidateCentral(c); err == nil {
		t.Fatal("secret refs cap")
	}
	c = CentralConfig{Version: "1", ResourceOverrides: map[string]ResourceOverride{}}
	for i := 0; i < 513; i++ {
		c.ResourceOverrides[strings.Repeat("r", i%50+1)+string(rune(i))] = ResourceOverride{}
	}
	if err := ValidateCentral(c); err == nil {
		t.Fatal("resource overrides cap")
	}
	c = CentralConfig{Version: "1", ColumnRuleScopes: map[string]map[string]map[string]any{}}
	for i := 0; i < 129; i++ {
		c.ColumnRuleScopes[strings.Repeat("s", i%40+1)+string(rune(i))] = nil
	}
	if err := ValidateCentral(c); err == nil {
		t.Fatal("column scopes cap")
	}
}

func TestCentralCompileBranches(t *testing.T) {
	ResetForTest()
	defer ResetForTest()
	if _, ok := CurrentCompiled(); ok {
		t.Fatal("compiled before apply")
	}
	if _, ok := ResolvedSecret("x"); ok {
		t.Fatal("secret before apply")
	}
	// Inferred match_by variants + preset fill + bundle + partial config.
	var c CentralConfig
	raw := `{"version":"v1",
	  "detection_rules":[
	    {"name":"by-rec","recognizer_names":["r1"],"strategy":"mask"},
	    {"name":"by-col","column_names":["note"]},
	    {"name":"by-preset","preset":"contact"},
	    {"name":"by-bundle","entity_bundle_name":"B"}],
	  "recognizers":[{"name":"r1","supported_entities":"CUSTOM_ID","patterns":[{"regex":"X-\\d+"}]},
	                 {"name":"r2","supported_entities":["OTHER_ID"],"deny_list":["zzz"],"supported_language":"en"}],
	  "entity_bundles":[{"name":"B","entity_types":["US_SSN"]}],
	  "column_rules":{"pii":{"partial_redaction_config":{"password_fields":{"patterns":["$..password"]},"broken":"x","sensitive_date_field_names":{"patterns":["$..dob"]}}},
	                  "non_pii":{"direct_pii_field_names":["city"]}},
	  "field_rules":[{"driver":"postgres","database_name":"a","object_name":"t","redaction_enabled":false,"pii_fields":{"skip_me":"x"}}]}`
	if err := json.Unmarshal([]byte(raw), &c); err != nil {
		t.Fatal(err)
	}
	if err := ValidateCentral(c); err != nil {
		t.Fatal(err)
	}
	compiled, err := CompileCentral(c)
	if err != nil {
		t.Fatal(err)
	}
	if compiled.ColumnStrategies["password"] != "partial" || compiled.ColumnStrategies["note"] != "redact" {
		t.Fatalf("columns = %v", compiled.ColumnStrategies)
	}
	if _, ok := compiled.ColumnStrategies["city"]; ok {
		t.Fatal("non_pii must not add mandatory column")
	}
	if _, ok := compiled.ColumnStrategies["skip_me"]; ok {
		t.Fatal("redaction_enabled=false field rule applied")
	}
	for _, e := range []string{"CUSTOM_ID", "OTHER_ID", "PHONE_NUMBER", "US_SSN"} {
		if !compiled.Entities[e] {
			t.Fatalf("entities missing %s: %v", e, compiled.SortedEntities())
		}
	}
	if compiled.StrictFor("anything") {
		t.Fatal("strict without strict config")
	}
	SetAppliedCentral(MergeTightenOnly(LocalFloor{}, c), c)
	if got, ok := CurrentCompiled(); !ok || got != compiled && got.Config.Version != "v1" {
		t.Fatalf("CurrentCompiled = %v %v", got, ok)
	}
	// Bad regex compile fails closed even without validation.
	if _, err := CompileCentral(CentralConfig{Recognizers: []Recognizer{{Name: "x", Patterns: []RecognizerPattern{{Regex: "[bad"}}}}}); err == nil {
		t.Fatal("compile bad regex accepted")
	}
	// Recognizer unmarshal variants.
	var rec Recognizer
	if err := json.Unmarshal([]byte(`{"name":"x","supported_entities":123}`), &rec); err == nil {
		t.Fatal("bad supported_entities accepted")
	}
	if err := json.Unmarshal([]byte(`{"name":"x","language":"fr","deny_list":["a"]}`), &rec); err != nil || rec.Language != "fr" {
		t.Fatalf("language fallback = %+v %v", rec, err)
	}
	if StrategyStrength("bogus") != -1 || StrategyStrength("redact") != 3 {
		t.Fatal("strategy strength")
	}
}

func TestCentralUnmarshalBranches(t *testing.T) {
	for _, raw := range []string{
		`{"version":1.5}`,
		`{"version":true}`,
		`{"version":"1","hold_at":"30"}`,
		`{"version":"1","hold_at":30.5}`,
		`{"version":"1","sidecar_overrides":{"token-scope":{"resource_overrides":{"token-db":{"mask_entities":["EMAIL_ADDRESS"]}}}}}`,
	} {
		var c CentralConfig
		err := json.Unmarshal([]byte(raw), &c)
		if strings.Contains(raw, "sidecar_overrides") {
			if err != nil {
				t.Fatalf("data-name nested overrides rejected: %v", err)
			}
			continue
		}
		if err == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
	// Deep nesting fails closed.
	deep := `{"version":"1","x":` + strings.Repeat(`{"a":`, 20) + `1` + strings.Repeat(`}`, 20) + `}`
	var c CentralConfig
	if err := json.Unmarshal([]byte(deep), &c); err == nil {
		t.Fatal("deep nesting accepted")
	}
}
