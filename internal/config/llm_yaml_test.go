package config

import (
	"strings"
	"testing"
)

func TestMaskingLLMYAMLWiresLabellerEnv(t *testing.T) {
	t.Setenv("CURLIX_LLM_KEY_FOR_TEST", "test-key-value")
	values, role, _, err := ParseConfigYAML([]byte(`
masking:
  mode: strict
  entities: [EMAIL_ADDRESS, PERSON]
  llm:
    endpoint: http://llm.internal:8080/complete
    model: label-model-1
    categories: [pii, secret, financial]
    apiKey: {env: CURLIX_LLM_KEY_FOR_TEST}
listeners:
  - name: localdb
    protocol: postgres
    listen: 127.0.0.1:15432
    upstream: db.internal:5432
`))
	if err != nil {
		t.Fatalf("ParseConfigYAML: %v", err)
	}
	if role != RoleSidecar {
		t.Fatalf("role %q, want sidecar", role)
	}
	want := map[string]string{
		"CURLIX_AGENT_LABELLER_LLM_ENDPOINT":       "http://llm.internal:8080/complete",
		"CURLIX_AGENT_LABELLER_LLM_MODEL":          "label-model-1",
		"CURLIX_AGENT_LABELLER_LLM_CATEGORIES":     "pii,secret,financial",
		"CURLIX_AGENT_LABELLER_LLM_API_KEY":        "test-key-value",
		"CURLIX_AGENT_LABELLER_LLM_MIN_CONFIDENCE": "0.5", // default
	}
	for k, v := range want {
		if got := values[k].value; got != v {
			t.Errorf("%s = %q, want %q", k, got, v)
		}
	}
	if _, ok := values["CURLIX_AGENT_LABELLER_LLM_TIMEOUT"]; ok {
		t.Error("timeout must stay unset when not configured")
	}
}

func TestMaskingLLMAbsentOrDisabledWiresNothing(t *testing.T) {
	for name, raw := range map[string]string{
		"absent":   "masking:\n  mode: strict\n",
		"disabled": "masking:\n  llm:\n    enabled: false\n",
	} {
		values, _, _, err := ParseConfigYAML([]byte(raw))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for k := range values {
			if strings.Contains(k, "LABELLER_LLM") {
				t.Errorf("%s: %s wired, want no behavior change", name, k)
			}
		}
	}
}

func TestMaskingLLMValidationErrorsNameTheFix(t *testing.T) {
	cases := map[string]string{
		"missing endpoint":    "masking:\n  llm:\n    categories: [pii]\n",
		"missing categories":  "masking:\n  llm:\n    endpoint: https://llm.internal/complete\n",
		"bad scheme":          "masking:\n  llm:\n    endpoint: ftp://llm.internal/x\n    categories: [pii]\n",
		"embedded creds":      "masking:\n  llm:\n    endpoint: https://user:pass@llm.internal/x\n    categories: [pii]\n",
		"metadata host":       "masking:\n  llm:\n    endpoint: http://169.254.169.254/latest\n    categories: [pii]\n",
		"confidence too high": "masking:\n  llm:\n    endpoint: https://llm.internal/x\n    categories: [pii]\n    minConfidence: 1.5\n",
		"bad timeout":         "masking:\n  llm:\n    endpoint: https://llm.internal/x\n    categories: [pii]\n    timeout: soon\n",
		"inline api key":      "masking:\n  llm:\n    endpoint: https://llm.internal/x\n    categories: [pii]\n    apiKey: sk-inline-secret\n",
		"unknown field":       "masking:\n  llm:\n    endpoint: https://llm.internal/x\n    categories: [pii]\n    bogus: 1\n",
	}
	for name, raw := range cases {
		if _, _, _, err := ParseConfigYAML([]byte(raw)); err == nil {
			t.Errorf("%s: want error, got nil", name)
		} else if name != "unknown field" && !strings.Contains(err.Error(), "masking.llm") && !strings.Contains(err.Error(), "secret") {
			t.Errorf("%s: error %q does not name the fix", name, err)
		}
	}
}
