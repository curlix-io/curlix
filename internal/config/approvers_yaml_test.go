package config

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/curlix-io/curlix/internal/approver"
)

const approversYAMLValid = `
approvers:
  groups:
    - name: dba
      candidates: [alice, bob]
    - name: model-review
      kind: ai
  routes:
    - {risk: high, resource: "payments_*", groups: [model-review, dba]}
    - {risk: medium, groups: [dba]}
  default_group: dba
listeners:
  - name: localdb
    protocol: postgres
    listen: 127.0.0.1:15432
    upstream: db.internal:5432
`

func TestApproversYAMLWiresRouting(t *testing.T) {
	values, _, _, err := ParseConfigYAML([]byte(approversYAMLValid))
	if err != nil {
		t.Fatal(err)
	}
	raw := values["CURLIX_AGENT_APPROVERS"].value
	var cfg approver.Config
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		t.Fatal(err)
	}
	d := cfg.Route("high", "payments_db")
	if !d.CanDecide("alice") || d.CanDecide("model-review") ||
		len(d.AdvisoryGroups) != 1 {
		t.Fatalf("route = %+v", d)
	}
}

func TestApproversYAMLRejectsAIOnlyRoute(t *testing.T) {
	yaml := strings.Replace(approversYAMLValid, "groups: [model-review, dba]", "groups: [model-review]", 1)
	if _, _, _, err := ParseConfigYAML([]byte(yaml)); err == nil ||
		!strings.Contains(err.Error(), "AI approver") {
		t.Fatalf("AI-only route err = %v", err)
	}
	yaml = strings.Replace(approversYAMLValid, "default_group: dba", "default_group: ghost", 1)
	if _, _, _, err := ParseConfigYAML([]byte(yaml)); err == nil {
		t.Fatal("unknown default group accepted")
	}
}

func TestAnalyzerYAMLTuningPromptResourceCheck(t *testing.T) {
	t.Setenv("CURLIX_ANALYZER_KEY_FOR_TEST", "test-key-value")
	yaml := strings.Replace(analyzerYAMLValid, "  timeout: 5s\n", `  timeout: 5s
  prompt_template: "judge {{operation}} on {{resource}}"
  resource_check: {fields: [operation, resource, tables]}
  tuning: {temperature: 0, top_p: 0.9, top_k: 40, seed: 7, max_output_tokens: 128, max_retries: 2, thinking: low, effort: medium}
`, 1)
	values, _, _, err := ParseConfigYAML([]byte(yaml))
	if err != nil {
		t.Fatal(err)
	}
	var out analyzerJSON
	if err := json.Unmarshal([]byte(values["CURLIX_AGENT_ANALYZER"].value), &out); err != nil {
		t.Fatal(err)
	}
	if out.PromptTemplate != "judge {{operation}} on {{resource}}" ||
		out.ResourceCheck == nil || len(out.ResourceCheck.Fields) != 3 ||
		out.Tuning == nil || *out.Tuning.Temperature != 0 ||
		*out.Tuning.MaxRetries != 2 || out.Tuning.Thinking != "low" ||
		out.Tuning.Effort != "medium" {
		t.Fatalf("resolved = %+v tuning=%+v", out, out.Tuning)
	}
	for name, bad := range map[string]string{
		"temperature":    "tuning: {temperature: 3}",
		"top_p":          "tuning: {top_p: 0}",
		"max_retries":    "tuning: {max_retries: 9}",
		"thinking":       "tuning: {thinking: deep}",
		"placeholder":    `prompt_template: "judge {{statement}}"`,
		"resource_field": "resource_check: {fields: [statement]}",
	} {
		yaml := strings.Replace(analyzerYAMLValid, "  timeout: 5s\n",
			"  timeout: 5s\n  "+bad+"\n", 1)
		if _, _, _, err := ParseConfigYAML([]byte(yaml)); err == nil {
			t.Errorf("%s: invalid analyzer YAML accepted", name)
		}
	}
}
