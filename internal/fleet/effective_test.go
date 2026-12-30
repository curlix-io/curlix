package fleet

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestCentralConfigRejectsEndpointAndSecretFields(t *testing.T) {
	for _, field := range []string{
		"presidio_url", "presidioUrl", "analyzeUrl", "anonymize_url",
		"llm_endpoint", "llmEndpoint", "endpoint", "api_key", "apiKey",
		"enrollment_token", "bot_token", "password", "client_secret",
		"credentials", "recognizers_file",
	} {
		payload := `{"version":"v1","mask_entities":["PERSON"],"` + field + `":"planted-value-123"}`
		var c CentralConfig
		err := json.Unmarshal([]byte(payload), &c)
		if err == nil {
			t.Errorf("field %s: accepted, want rejection", field)
			continue
		}
		if strings.Contains(err.Error(), "planted-value-123") {
			t.Errorf("field %s: error leaked the value: %v", field, err)
		}
		if !strings.Contains(err.Error(), "YAML-only") {
			t.Errorf("field %s: error does not state YAML-only: %v", field, err)
		}
	}
}

func TestCentralConfigAllowedAndUnknownFields(t *testing.T) {
	var c CentralConfig
	payload := `{"version":"v7","mask_entities":["PERSON"],"hold_at":30,"block_at":80,"deny_words":["drop"],"future_policy_field":true}`
	if err := json.Unmarshal([]byte(payload), &c); err != nil {
		t.Fatalf("allowed + unknown non-sensitive field rejected: %v", err)
	}
	if c.Version != "v7" || c.HoldAt != 30 || len(c.MaskEntities) != 1 {
		t.Fatalf("decoded = %+v", c)
	}
	// A nested endpoint block under an unknown key is ignored whole,
	// never applied: the merge surface stays the allowed fields.
	var nested CentralConfig
	if err := json.Unmarshal([]byte(`{"version":"v8","masking":{"analyzeUrl":"https://evil.example/analyze"}}`), &nested); err != nil {
		t.Fatalf("nested unknown block: %v", err)
	}
	if nested.Version != "v8" || len(nested.MaskEntities) != 0 {
		t.Fatalf("nested decoded = %+v", nested)
	}
	var bad CentralConfig
	if err := json.Unmarshal([]byte(`{"version":`), &bad); err == nil {
		t.Fatal("malformed JSON accepted")
	}
}

func TestCurrentCentral(t *testing.T) {
	ResetForTest()
	defer ResetForTest()
	if _, ok := CurrentCentral(); ok {
		t.Fatal("CurrentCentral ok before apply")
	}
	central := CentralConfig{Version: "v9", MaskEntities: []string{"PERSON"}, HoldAt: 30}
	SetAppliedCentral(MergeTightenOnly(LocalFloor{HoldAt: 50}, central), central)
	got, ok := CurrentCentral()
	if !ok || got.Version != "v9" || got.HoldAt != 30 {
		t.Fatalf("CurrentCentral = %+v %v", got, ok)
	}
	eff, ver, ok := Current()
	if !ok || ver != "v9" || eff.HoldAt != 30 {
		t.Fatalf("Current = %+v %q %v", eff, ver, ok)
	}
}

func TestPrecedenceStatement(t *testing.T) {
	for _, want := range []string{"YAML only", "tighten-only", "never central"} {
		if !strings.Contains(Precedence, want) {
			t.Errorf("Precedence missing %q: %s", want, Precedence)
		}
	}
}

func TestCentralConfigUnmarshalTypeErrors(t *testing.T) {
	// Valid JSON that is not an object fails the field scan.
	var c CentralConfig
	if err := json.Unmarshal([]byte(`["version"]`), &c); err == nil {
		t.Fatal("non-object central config accepted")
	}
	// Allowed field with the wrong type fails the typed decode.
	if err := json.Unmarshal([]byte(`{"version":"v1","hold_at":"30"}`), &c); err == nil {
		t.Fatal("string hold_at accepted")
	}
}
