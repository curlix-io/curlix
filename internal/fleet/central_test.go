package fleet

import (
	"encoding/json"
	"strings"
	"testing"
)

const fullCentralJSON = `{
  "version": 42,
  "name": "Payments masking",
  "description": "Masks payment identifiers",
  "mask_entities": ["EMAIL_ADDRESS"],
  "mask_mode": "strict",
  "hold_at": 40.0,
  "block_at": 80,
  "deny_words": ["drop"],
  "resource_overrides": {"pg-main": {"mask_entities": ["US_SSN"], "mask_mode": "strict"}, "token-db": {"mask_entities": ["CREDIT_CARD"]}},
  "default_score_threshold": 0.5,
  "language": "pt-BR",
  "ignored_entities": ["DATE_TIME"],
  "allow_list": ["Acme Corp"],
  "ner_enabled": true,
  "column_rules": {"pii": {"direct_pii_field_names": ["email"]}, "non_pii": {}, "sql_pii": {"sql_pii_fields": ["ssn"]}, "sql_non_pii": {}},
  "column_rule_scopes": {"eu": {"pii": {"direct_pii_field_names": ["iban"]}}},
  "field_rules": [{"driver": "postgres", "database_name": "app", "object_name": "payments", "scope_type": "table", "redaction_enabled": true, "pii_fields": {"payment_token": "financial_fields", "password": {"category": "credential_fields"}}, "jsonpath_pii": ["$..api_key"], "discovered_fields": {"auth_token": "credential_fields"}, "source": "org"}],
  "detection_rules": [
    {"name": "cards", "match_by": "detected_entities", "preset": "financial", "strategy": "hash", "supported_entity_types": ["CREDIT_CARD"]},
    {"name": "cols", "match_by": "column_name", "strategy": "mask", "column_names": ["secret_note"]},
    {"name": "ids", "match_by": "recognizer", "strategy": "partial", "recognizer_names": ["employee-id"]}
  ],
  "recognizers": [{"name": "employee-id", "supported_entity": "EMPLOYEE_ID", "patterns": [{"name": "emp", "regex": "EMP-\\d{6}", "score": 0.9}], "deny_list": ["EMP-000000"]}],
  "entity_bundles": [{"name": "Financial", "entity_types": ["IBAN_CODE"]}],
  "attribute_ids": ["aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"],
  "secret_refs": {"masking_llm": "env:CURLIX_TEST_LLM_KEY", "analyzer": "ssm:/curlix/prod/analyzer"}
}`

func TestCentralFullDecodeIntVersion(t *testing.T) {
	var c CentralConfig
	if err := json.Unmarshal([]byte(fullCentralJSON), &c); err != nil {
		t.Fatal(err)
	}
	if c.Version != "42" || c.HoldAt != 40 || c.MaskMode != "strict" || !c.NEREnabled {
		t.Fatalf("decoded = %+v", c)
	}
	if err := ValidateCentral(c); err != nil {
		t.Fatal(err)
	}
	compiled, err := CompileCentral(c)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range []string{"EMAIL_ADDRESS", "CREDIT_CARD", "IBAN_CODE", "EMPLOYEE_ID", "PERSON"} {
		if !compiled.Entities[e] {
			t.Fatalf("compiled entities missing %s: %v", e, compiled.SortedEntities())
		}
	}
	if compiled.Entities["US_SSN"] {
		t.Fatal("resource-override entity leaked into global set")
	}
	if !compiled.EntitiesFor("postgres__pg-main")["US_SSN"] || !compiled.StrictFor("pg-main") {
		t.Fatal("resource override not matched by connection key")
	}
	if compiled.Strategies["CREDIT_CARD"] != "hash" || compiled.Strategies["EMPLOYEE_ID"] != "partial" {
		t.Fatalf("strategies = %v", compiled.Strategies)
	}
	for col, want := range map[string]string{
		"email": "redact", "ssn": "redact", "iban": "redact",
		"payment_token": "redact", "password": "redact", "api_key": "redact",
		"secret_note": "mask",
	} {
		if compiled.ColumnStrategies[col] != want {
			t.Fatalf("column %s = %q want %q (%v)", col, compiled.ColumnStrategies[col], want, compiled.ColumnStrategies)
		}
	}
	eff := MergeTightenOnly(LocalFloor{MaskEntities: []string{"PHONE_NUMBER"}, HoldAt: 50}, c)
	if eff.MaskMode != "strict" || eff.HoldAt != 40 {
		t.Fatalf("effective = %+v", eff)
	}
	joined := strings.Join(eff.MaskEntities, ",")
	for _, e := range []string{"PHONE_NUMBER", "EMAIL_ADDRESS", "CREDIT_CARD", "EMPLOYEE_ID"} {
		if !strings.Contains(joined, e) {
			t.Fatalf("effective entities %s missing %s", joined, e)
		}
	}
}

func TestCentralRejectsForbiddenNested(t *testing.T) {
	for _, raw := range []string{
		`{"version":1,"presidio_url":"https://example.invalid"}`,
		`{"version":1,"column_rules":{"pii":{"llm_endpoint":"https://example.invalid"}}}`,
		`{"version":1,"field_rules":[{"driver":"postgres","database_name":"app","object_name":"t","pii_fields":{"payment_token":{"api_key":"x"}}}]}`,
		`{"version":1,"resource_overrides":{"token-db":{"api_key":"x"}}}`,
		`{"version":1,"recognizers":[{"name":"x","secret_refs":{"a":"ssm:/a"}}]}`,
		`{"version":1,"Secret_Refs":{"masking_llm":"ssm:/a"}}`,
		`{"version":1,"api_key_ref":"ssm:/a"}`,
		`{"version":1,"detection_rules":[{"name":"r","supported_entity_types":["EMAIL_ADDRESS"],"model":"x"}]}`,
	} {
		var c CentralConfig
		if err := json.Unmarshal([]byte(raw), &c); err == nil {
			t.Fatalf("accepted forbidden central config: %s", raw)
		}
	}
}

func TestCentralValidateFailClosed(t *testing.T) {
	base := func() CentralConfig {
		var c CentralConfig
		if err := json.Unmarshal([]byte(fullCentralJSON), &c); err != nil {
			t.Fatal(err)
		}
		return c
	}
	cases := map[string]func(*CentralConfig){
		"bad mask_mode":      func(c *CentralConfig) { c.MaskMode = "off" },
		"bad strategy":       func(c *CentralConfig) { c.DetectionRules[0].Strategy = "hide" },
		"bad match_by":       func(c *CentralConfig) { c.DetectionRules[0].MatchBy = "vibes" },
		"bad preset":         func(c *CentralConfig) { c.DetectionRules[0].Preset = "everything" },
		"bad regex":          func(c *CentralConfig) { c.Recognizers[0].Patterns[0].Regex = "[unclosed" },
		"unknown recognizer": func(c *CentralConfig) { c.DetectionRules[2].RecognizerNames = []string{"nope"} },
		"bad threshold": func(c *CentralConfig) {
			v := 1.5
			c.DefaultScoreThreshold = &v
		},
		"bad language":       func(c *CentralConfig) { c.Language = "english!" },
		"secret value":       func(c *CentralConfig) { c.SecretRefs = map[string]string{"masking_llm": "hunter2"} },
		"secret url":         func(c *CentralConfig) { c.SecretRefs = map[string]string{"masking_llm": "https://example.invalid/key"} },
		"bad column section": func(c *CentralConfig) { c.ColumnRules["unknown"] = map[string]any{} },
		"empty field rule": func(c *CentralConfig) {
			c.FieldRules[0].PIIFields = nil
			c.FieldRules[0].JSONPathPII = nil
		},
		"column rule no columns": func(c *CentralConfig) { c.DetectionRules[1].ColumnNames = nil },
	}
	for name, mutate := range cases {
		c := base()
		mutate(&c)
		if err := ValidateCentral(c); err == nil {
			t.Fatalf("%s: ValidateCentral accepted", name)
		} else if strings.Contains(err.Error(), "hunter2") {
			t.Fatalf("%s: error echoed secret value: %v", name, err)
		}
	}
}

func TestCentralSecretRefsResolveAndReject(t *testing.T) {
	ResetForTest()
	defer ResetForTest()
	t.Setenv("CURLIX_TEST_LLM_KEY", "resolved-value")
	client := &Client{Settings: Settings{ConfigPull: true}, Logger: testLogger()}
	var c CentralConfig
	raw := `{"version":7,"mask_entities":["EMAIL_ADDRESS"],"secret_refs":{"masking_llm":"env:CURLIX_TEST_LLM_KEY"}}`
	if err := json.Unmarshal([]byte(raw), &c); err != nil {
		t.Fatal(err)
	}
	client.applyConfig(&c)
	if v, ok := ResolvedSecret("masking_llm"); !ok || v != "resolved-value" {
		t.Fatalf("ResolvedSecret = %q %v", v, ok)
	}
	// Unresolvable ref rejects whole config, last good keeps applying.
	var bad CentralConfig
	raw = `{"version":8,"mask_entities":["US_SSN"],"secret_refs":{"masking_llm":"env:CURLIX_TEST_MISSING_KEY_XYZ"}}`
	if err := json.Unmarshal([]byte(raw), &bad); err != nil {
		t.Fatal(err)
	}
	client.applyConfig(&bad)
	if _, version, ok := Current(); !ok || version != "7" {
		t.Fatalf("last good lost: version=%q ok=%v", version, ok)
	}
	if HasMaskEntity("US_SSN") {
		t.Fatal("rejected config applied")
	}
}

func TestClientRoleInEnrollHeartbeat(t *testing.T) {
	if (&Client{Role: "agent"}).role() != "agent" {
		t.Fatal("agent role")
	}
	if (&Client{}).role() != "sidecar" {
		t.Fatal("default role must be sidecar")
	}
	enroll, _ := json.Marshal(enrollRequest{Role: "agent"})
	heartbeat, _ := json.Marshal(heartbeatRequest{Role: "agent"})
	if !strings.Contains(string(enroll), `"role":"agent"`) || !strings.Contains(string(heartbeat), `"role":"agent"`) {
		t.Fatalf("role missing: %s %s", enroll, heartbeat)
	}
}

func TestCentralScopedDetectionRule(t *testing.T) {
	var c CentralConfig
	raw := `{"version":1,"detection_rules":[{"name":"scoped","match_by":"column_name","strategy":"hash","column_names":["note"],"connection_ids":["pg-main"]},{"name":"scoped-ent","match_by":"detected_entities","strategy":"mask","supported_entity_types":["US_SSN"],"connection_ids":["pg-main"]}]}`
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
	if compiled.Entities["US_SSN"] || !compiled.EntitiesFor("postgres__pg-main")["US_SSN"] || compiled.EntitiesFor("mysql__other")["US_SSN"] {
		t.Fatal("scoped entities wrong")
	}
	if s, ok := compiled.ColumnStrategyFor("pg-main", "note"); !ok || s != "hash" {
		t.Fatalf("scoped column = %q %v", s, ok)
	}
	if _, ok := compiled.ColumnStrategyFor("other", "note"); ok {
		t.Fatal("scoped column leaked to other connection")
	}
	if s, ok := compiled.StrategyFor("pg-main", "US_SSN"); !ok || s != "mask" {
		t.Fatalf("scoped strategy = %q %v", s, ok)
	}
}
