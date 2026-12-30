package config

import (
	"strings"
	"testing"

	"github.com/curlix-io/curlix/internal/fleet"
)

const effectiveYAML = `
log_level: info
mask:
  mode: strict
  entities: [EMAIL_ADDRESS, US_SSN]
policy:
  hold_at: 50
  block_at: 90
  approver_token: {env: CURLIX_APPROVER_TOKEN}
listeners:
  - name: orders-api
    protocol: http
    listen: 127.0.0.1:18080
    upstream: https://api.internal
    caller_token: {file: /etc/curlix/caller.token}
    deny_words: [truncate]
masking:
  analyzeUrl: https://user:planted-pass@presidio.internal:3000/analyze?api_key=planted-query
  anonymizeUrl: https://presidio.internal:3000/anonymize
  language: en
  llm:
    endpoint: https://model.internal/v1/completions
    model: local-model
    apiKey: {env: CURLIX_LLM_KEY}
control_plane:
  url: https://fleet.example.com
  enrollment_token: {env: CURLIX_FLEET_ENROLLMENT_TOKEN}
  config_pull: true
`

func TestEffectiveConfigReportMergeAndRedaction(t *testing.T) {
	central := &fleet.CentralConfig{
		Version:      "v42",
		MaskEntities: []string{"PERSON", "EMAIL_ADDRESS"},
		HoldAt:       30,
		BlockAt:      95,
		DenyWords:    []string{"drop"},
	}
	report, err := EffectiveConfigReport([]byte(effectiveYAML), central)
	if err != nil {
		t.Fatalf("report: %v", err)
	}
	for _, want := range []string{
		"central: version v42",
		"mask.entities | local YAML: [EMAIL_ADDRESS, US_SSN] | central: [PERSON, EMAIL_ADDRESS] | merged: [EMAIL_ADDRESS, PERSON, US_SSN] | source: yaml+central (tighten-only union)",
		"policy.hold_at | local YAML: 50 | central: 30 | merged: 30",
		"policy.block_at | local YAML: 90 | central: 95 | merged: 90",
		"deny_words | local YAML: [truncate] | central: [drop] | merged: [drop, truncate]",
		"presidio.analyze_url | local YAML: https://presidio.internal:3000/analyze | central: - (yaml only)",
		"llm.endpoint | local YAML: https://model.internal/v1/completions | central: - (yaml only)",
		"llm.model | local YAML: local-model",
		"policy.approver_token = {env: CURLIX_APPROVER_TOKEN}",
		"listeners[0].caller_token = {file: /etc/curlix/caller.token}",
		"masking.llm.apiKey = {env: CURLIX_LLM_KEY}",
		"control_plane.enrollment_token = {env: CURLIX_FLEET_ENROLLMENT_TOKEN}",
		"# warning: masking/policy is set in YAML and control_plane is set",
		"tighten-only over YAML",
	} {
		if !strings.Contains(report, want) {
			t.Errorf("report missing %q\n%s", want, report)
		}
	}
	for _, leaked := range []string{"planted-pass", "planted-query", "user:"} {
		if strings.Contains(report, leaked) {
			t.Errorf("report leaked %q\n%s", leaked, report)
		}
	}
}

func TestEffectiveConfigReportNoCentralAndInlineSecret(t *testing.T) {
	yamlText := `
mask: {entities: [EMAIL_ADDRESS]}
policy: {hold_at: 50, approver_token: inline-secret-value-999}
listeners:
  - {name: db, protocol: postgres, listen: 127.0.0.1:15432, upstream: db.internal:5432}
`
	report, err := EffectiveConfigReport([]byte(yamlText), nil)
	if err != nil {
		t.Fatalf("report: %v", err)
	}
	for _, want := range []string{
		"none pulled in this process",
		"mask.entities | local YAML: [EMAIL_ADDRESS] | central: (not pulled) | merged: [EMAIL_ADDRESS] | source: yaml",
		"policy.approver_token = <redacted: inline secret value not shown>",
	} {
		if !strings.Contains(report, want) {
			t.Errorf("report missing %q\n%s", want, report)
		}
	}
	if strings.Contains(report, "inline-secret-value-999") {
		t.Fatalf("report leaked inline secret\n%s", report)
	}
}

func TestEffectiveConfigReportErrors(t *testing.T) {
	if _, err := EffectiveConfigReport([]byte("mask: [unclosed"), nil); err == nil {
		t.Fatal("invalid YAML accepted")
	}
	bad := &fleet.CentralConfig{Version: "v1", HoldAt: 90, BlockAt: 10}
	if _, err := EffectiveConfigReport([]byte("log_level: info\n"), bad); err == nil {
		t.Fatal("invalid central config accepted")
	}
	report, err := EffectiveConfigReport([]byte(""), nil)
	if err != nil {
		t.Fatalf("empty YAML: %v", err)
	}
	if !strings.Contains(report, "mask.entities | local YAML: (unset)") {
		t.Fatalf("empty report:\n%s", report)
	}
}

func TestValidateWarnsMaskingPolicyWithControlPlane(t *testing.T) {
	t.Setenv("CURLIX_FLEET_ENROLLMENT_TOKEN", "enroll-value")
	t.Setenv("CURLIX_APPROVER_TOKEN", "approver-value")
	withBoth := `
mask: {mode: strict, entities: [EMAIL_ADDRESS]}
policy: {hold_at: 50, block_at: 90, approver_token: {env: CURLIX_APPROVER_TOKEN}, approver_listen: 127.0.0.1:18091}
listeners:
  - {name: db, protocol: postgres, listen: 127.0.0.1:15432, upstream: db.internal:5432}
control_plane:
  url: https://fleet.example.com
  enrollment_token: {env: CURLIX_FLEET_ENROLLMENT_TOKEN}
`
	_, _, warnings, err := ParseConfigYAML([]byte(withBoth))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	joined := strings.Join(warnings, "\n")
	if !strings.Contains(joined, "masking/policy is set in YAML and control_plane is set") ||
		!strings.Contains(joined, "can only tighten") ||
		!strings.Contains(joined, "--print-effective-config") {
		t.Fatalf("warnings = %v", warnings)
	}
	if strings.Contains(joined, "enroll-value") || strings.Contains(joined, "approver-value") {
		t.Fatalf("warning leaked a secret: %v", warnings)
	}

	controlOnly := `
listeners:
  - {name: db, protocol: postgres, listen: 127.0.0.1:15432, upstream: db.internal:5432}
control_plane:
  url: https://fleet.example.com
  enrollment_token: {env: CURLIX_FLEET_ENROLLMENT_TOKEN}
`
	_, _, warnings, err = ParseConfigYAML([]byte(controlOnly))
	if err != nil {
		t.Fatalf("parse control only: %v", err)
	}
	if strings.Contains(strings.Join(warnings, "\n"), "control_plane is set") {
		t.Fatalf("unexpected warning without YAML masking/policy: %v", warnings)
	}

	yamlOnly := `
mask: {mode: strict, entities: [EMAIL_ADDRESS]}
listeners:
  - {name: db, protocol: postgres, listen: 127.0.0.1:15432, upstream: db.internal:5432}
`
	_, _, warnings, err = ParseConfigYAML([]byte(yamlOnly))
	if err != nil {
		t.Fatalf("parse yaml only: %v", err)
	}
	if strings.Contains(strings.Join(warnings, "\n"), "control_plane is set") {
		t.Fatalf("unexpected warning without control_plane: %v", warnings)
	}
}

func TestEffectiveConfigReportAdvancedShapes(t *testing.T) {
	yamlText := `
mask: {enabled: false}
agent:
  statementGate: {holdAt: 40, blockAt: 80}
  httpListeners:
    - name: api
      callers:
        - name: app
          safetyRules: {denyWords: [grant]}
masking:
  analyze_url: presidio.internal/analyze?token=planted
  llm: {endpoint: "model.internal@evil.example/v1", model: m}
`
	central := &fleet.CentralConfig{Version: "v1", MaskEntities: []string{"PERSON"}}
	report, err := EffectiveConfigReport([]byte(yamlText), central)
	if err != nil {
		t.Fatalf("report: %v", err)
	}
	for _, want := range []string{
		"mask.mode | local YAML: off",
		"policy.hold_at | local YAML: 40 | central: (unset) | merged: 40 | source: yaml",
		"deny_words | local YAML: [grant]",
		"mask.entities | local YAML: (unset) | central: [PERSON] | merged: [PERSON] | source: central",
		"presidio.analyze_url | local YAML: <redacted endpoint>",
		"llm.endpoint | local YAML: <redacted endpoint>",
		"secret refs (values never shown):\n  (none)",
	} {
		if !strings.Contains(report, want) {
			t.Errorf("report missing %q\n%s", want, report)
		}
	}
	if strings.Contains(report, "planted") || strings.Contains(report, "evil.example") {
		t.Fatalf("report leaked endpoint secret\n%s", report)
	}
}

func TestOnePlaceWarningShapes(t *testing.T) {
	if w := onePlaceWarning(nestedConfig{}); w != "" {
		t.Fatalf("no control_plane: %q", w)
	}
	cfg := nestedConfig{ControlPlaneFleet: &fleetYAML{URL: "https://fleet.example.com"}}
	if w := onePlaceWarning(cfg); w != "" {
		t.Fatalf("control only: %q", w)
	}
	cfg.Listeners = []simpleListener{{DenyWords: []string{"drop"}}}
	if w := onePlaceWarning(cfg); !strings.Contains(w, "can only tighten") {
		t.Fatalf("listener deny words: %q", w)
	}
	cfg = nestedConfig{ControlPlaneFleet: &fleetYAML{URL: "https://fleet.example.com"}}
	cfg.Masking.AnalyzeURL = "https://presidio.internal/analyze"
	if w := onePlaceWarning(cfg); w == "" {
		t.Fatal("presidio URL with control_plane: no warning")
	}
}

func TestEffectiveConfigReportScalarAndRuleEntities(t *testing.T) {
	yamlText := `
mask:
  mode: strict
  entities: EMAIL_ADDRESS
  rules:
    - {entity: US_SSN}
    - {entities: [PERSON, PHONE_NUMBER]}
masking:
  entities: ""
  analyzeUrl: presidio.internal:5001/analyze
  llm: {endpoint: model.internal:8080/v1, model: m, key: planted-inline-key}
listeners:
  - {name: db, protocol: postgres, listen: 127.0.0.1:15432, upstream: db.internal:5432}
`
	report, err := EffectiveConfigReport([]byte(yamlText), nil)
	if err != nil {
		t.Fatalf("report: %v", err)
	}
	for _, want := range []string{
		"mask.entities | local YAML: [EMAIL_ADDRESS, US_SSN, PERSON, PHONE_NUMBER]",
		"presidio.analyze_url | local YAML: presidio.internal:5001/analyze",
		"llm.endpoint | local YAML: model.internal:8080/v1",
		"masking.llm.key = <redacted: inline secret value not shown>",
	} {
		if !strings.Contains(report, want) {
			t.Errorf("report missing %q\n%s", want, report)
		}
	}
	if strings.Contains(report, "planted-inline-key") {
		t.Fatalf("report leaked inline key\n%s", report)
	}
	// Nil node is a no-op for the secret scan.
	var refs []string
	scanSecretRefs("x", nil, &refs)
	if len(refs) != 0 {
		t.Fatalf("nil scan refs = %v", refs)
	}
}

func TestEffectiveConfigReportCentralFull(t *testing.T) {
	central := &fleet.CentralConfig{
		Version: "9", MaskMode: "strict",
		DetectionRules: []fleet.DetectionRule{{Name: "r", SupportedEntityTypes: []string{"EMAIL_ADDRESS"}}},
		SecretRefs:     map[string]string{"masking_llm": "ssm:/curlix/prod/llm-key"},
	}
	report, err := EffectiveConfigReport([]byte(effectiveYAML), central)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"mask.mode", "strict", "detection_rules=1", "masking_llm (paths only)"} {
		if !strings.Contains(report, want) {
			t.Fatalf("report missing %q\n%s", want, report)
		}
	}
	if strings.Contains(report, "/curlix/prod/llm-key") {
		t.Fatalf("report leaked secret path\n%s", report)
	}
}
