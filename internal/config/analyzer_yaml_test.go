package config

import (
	"encoding/json"
	"strings"
	"testing"
)

const analyzerYAMLValid = `
analyzer:
  provider: openai-compatible
  model: risk-model-1
  endpoint: http://model.internal:8080/v1
  api_key: {env: CURLIX_ANALYZER_KEY_FOR_TEST}
  timeout: 5s
  max_calls: 1000
  rate_limit: 60/min
  cache: {enabled: true, ttl: 5m, max_entries: 512}
  actions: {high: block, medium: require_approval, low: warn}
  trigger:
    operations: [delete, update]
    tables: ["payments_*"]
    exclude: {tables: [payments_archive]}
listeners:
  - name: localdb
    protocol: postgres
    listen: 127.0.0.1:15432
    upstream: db.internal:5432
    analyzer_trigger: {any: true, exclude: {operations: [select]}}
`

func TestAnalyzerYAMLWiresResolvedBlock(t *testing.T) {
	t.Setenv("CURLIX_ANALYZER_KEY_FOR_TEST", "test-key-value")
	values, role, _, err := ParseConfigYAML([]byte(analyzerYAMLValid))
	if err != nil {
		t.Fatalf("ParseConfigYAML: %v", err)
	}
	if role != RoleSidecar {
		t.Fatalf("role %q, want sidecar", role)
	}
	if got := values["CURLIX_AGENT_ANALYZER_API_KEY"].value; got != "test-key-value" {
		t.Errorf("api key env = %q", got)
	}
	raw := values["CURLIX_AGENT_ANALYZER"].value
	if strings.Contains(raw, "test-key-value") {
		t.Fatal("api key must not be inside CURLIX_AGENT_ANALYZER JSON")
	}
	var out analyzerJSON
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		t.Fatalf("analyzer JSON: %v", err)
	}
	if out.Provider != "openai-compatible" || out.Model != "risk-model-1" ||
		out.Endpoint != "http://model.internal:8080/v1" || out.Timeout != "5s" ||
		out.MaxCalls != 1000 || out.RatePerMinute != 60 {
		t.Errorf("resolved block = %+v", out)
	}
	if out.FailOpen {
		t.Error("fail_open must default to false (fail closed)")
	}
	if !out.Cache.Enabled || out.Cache.TTL != "5m" || out.Cache.MaxEntries != 512 {
		t.Errorf("cache = %+v", out.Cache)
	}
	if out.Actions.High != "block" || out.Actions.Medium != "require_approval" || out.Actions.Low != "warn" {
		t.Errorf("actions = %+v", out.Actions)
	}
	if out.Trigger == nil || len(out.Trigger.Operations) != 2 ||
		out.Trigger.Exclude == nil || out.Trigger.Exclude.Tables[0] != "payments_archive" {
		t.Errorf("trigger = %+v", out.Trigger)
	}
	tr := out.Triggers["localdb"]
	if tr == nil || !tr.Any || tr.Exclude == nil || tr.Exclude.Operations[0] != "select" {
		t.Errorf("per-listener trigger = %+v", tr)
	}
}

func TestAnalyzerDefaultsAndAbsent(t *testing.T) {
	values, _, _, err := ParseConfigYAML([]byte(`
analyzer:
  provider: ollama
  model: local-model
  endpoint: http://127.0.0.1:11434
`))
	if err != nil {
		t.Fatalf("ParseConfigYAML: %v", err)
	}
	var out analyzerJSON
	if err := json.Unmarshal([]byte(values["CURLIX_AGENT_ANALYZER"].value), &out); err != nil {
		t.Fatal(err)
	}
	if out.Timeout != "10s" || out.FailOpen || out.Cache.Enabled ||
		out.Actions.High != "require_approval" || out.Actions.Medium != "warn" || out.Actions.Low != "allow" {
		t.Errorf("defaults = %+v", out)
	}
	for name, raw := range map[string]string{
		"absent":   "mask:\n  mode: strict\n",
		"disabled": "analyzer:\n  enabled: false\n",
	} {
		values, _, _, err := ParseConfigYAML([]byte(raw))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for k := range values {
			if strings.Contains(k, "ANALYZER") {
				t.Errorf("%s: %s wired, want no behavior change", name, k)
			}
		}
	}
	// Explicit fail_open and rate units.
	values, _, _, err = ParseConfigYAML([]byte(`
analyzer:
  provider: custom
  model: m
  endpoint: https://model.internal/score
  fail_open: true
  rate_limit: 2/s
  cache: {enabled: true}
`))
	if err != nil {
		t.Fatalf("fail_open parse: %v", err)
	}
	if err := json.Unmarshal([]byte(values["CURLIX_AGENT_ANALYZER"].value), &out); err != nil {
		t.Fatal(err)
	}
	if !out.FailOpen || out.RatePerMinute != 120 || out.Cache.TTL != "5m" || out.Cache.MaxEntries != 1024 {
		t.Errorf("explicit = %+v cache=%+v", out, out.Cache)
	}
	if got, err := parseRateLimit("3600/hour"); err != nil || got != 60 {
		t.Errorf("hourly rate = %d, %v; want 60", got, err)
	}
}

func TestAnalyzerValidationErrorsNameTheFix(t *testing.T) {
	base := "analyzer:\n  provider: custom\n  model: m\n  endpoint: https://model.internal/score\n"
	cases := map[string]string{
		"missing provider":   "analyzer:\n  model: m\n  endpoint: https://model.internal/score\n",
		"bad provider":       "analyzer:\n  provider: hosted-default\n  model: m\n  endpoint: https://model.internal/score\n",
		"missing model":      "analyzer:\n  provider: custom\n  endpoint: https://model.internal/score\n",
		"missing endpoint":   "analyzer:\n  provider: custom\n  model: m\n",
		"bad scheme":         base + "  timeout: 5s\n", // placeholder replaced below
		"embedded creds":     "analyzer:\n  provider: custom\n  model: m\n  endpoint: https://user:pass@model.internal/score\n",
		"fragment":           "analyzer:\n  provider: custom\n  model: m\n  endpoint: https://model.internal/score#x\n",
		"metadata host":      "analyzer:\n  provider: custom\n  model: m\n  endpoint: http://169.254.169.254/latest\n",
		"inline api key":     base + "  api_key: plain-inline-value\n",
		"bad timeout":        base + "  timeout: soon\n",
		"timeout too long":   base + "  timeout: 10m\n",
		"negative max_calls": base + "  max_calls: -1\n",
		"bad rate limit":     base + "  rate_limit: lots\n",
		"hourly rate uneven": base + "  rate_limit: 90/hour\n",
		"bad cache ttl":      base + "  cache: {enabled: true, ttl: soon}\n",
		"bad cache entries":  base + "  cache: {enabled: true, max_entries: 0}\n",
		"bad action":         base + "  actions: {high: maybe}\n",
		"actions inverted":   base + "  actions: {high: allow, low: block}\n",
		"any with lists":     base + "  trigger: {any: true, operations: [delete]}\n",
		"bad glob":           base + "  trigger: {tables: ['[bad']}\n",
		"bad exclude glob":   base + "  trigger: {exclude: {tables: ['[bad']}}\n",
		"unknown field":      base + "  bogus: 1\n",
		"trigger no block": "listeners:\n  - name: db\n    protocol: postgres\n" +
			"    listen: 127.0.0.1:15432\n    upstream: db.internal:5432\n" +
			"    analyzer_trigger: {any: true}\n",
	}
	cases["bad scheme"] = "analyzer:\n  provider: custom\n  model: m\n  endpoint: ftp://model.internal/score\n"
	for name, raw := range cases {
		_, _, _, err := ParseConfigYAML([]byte(raw))
		if err == nil {
			t.Errorf("%s: want error, got nil", name)
		} else if name != "unknown field" && !strings.Contains(err.Error(), "analyzer") && !strings.Contains(err.Error(), "secret") {
			t.Errorf("%s: error %q does not name the fix", name, err)
		}
	}
}
