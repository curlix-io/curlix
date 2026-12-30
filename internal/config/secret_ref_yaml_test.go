package config

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestSecretRefStoreKindsParse(t *testing.T) {
	for in, want := range map[string]string{
		"{ssm: /curlix/prod/llm-key}":               "ssm",
		"{secretsManager: curlix/prod/llm#api_key}": "secretsManager",
		"{secrets_manager: curlix/prod/llm}":        "secretsManager",
		"{vault: secret/data/curlix/llm#api_key}":   "vault",
	} {
		var r secretRef
		if err := yaml.Unmarshal([]byte(in), &r); err != nil {
			t.Fatalf("%s: %v", in, err)
		}
		if kind, _ := r.kindRef(); kind != want {
			t.Fatalf("%s kind=%s", in, kind)
		}
	}
	for _, in := range []string{"hunter2", "{ssm: relative}", "{env: A, ssm: /a}", "{unknown: /a}"} {
		var r secretRef
		if err := yaml.Unmarshal([]byte(in), &r); err == nil || strings.Contains(err.Error(), "hunter2") {
			t.Fatalf("%s accepted or leaked: %v", in, err)
		}
	}
}
