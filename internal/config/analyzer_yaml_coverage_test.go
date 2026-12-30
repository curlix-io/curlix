package config

import (
	"errors"
	"strings"
	"testing"
)

func TestAnalyzerCoverageBranches(t *testing.T) {
	if got := cleanList([]string{" a ", "", "a", "b", " "}); len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Errorf("cleanList = %v", got)
	}
	if tr, err := translateTrigger("analyzer.trigger", nil); tr != nil || err != nil {
		t.Errorf("nil trigger = %v, %v", tr, err)
	}
	for raw, want := range map[string]int{"": 0, "2/sec": 120, "2/second": 120, "5/minute": 5, "120/h": 2} {
		if got, err := parseRateLimit(raw); err != nil || got != want {
			t.Errorf("parseRateLimit(%q) = %d, %v; want %d", raw, got, err, want)
		}
	}
	for _, raw := range []string{"0/min", "-1/min", "x/min", "5/day", "5"} {
		if _, err := parseRateLimit(raw); err == nil {
			t.Errorf("parseRateLimit(%q): want error", raw)
		}
	}
	base := "analyzer:\n  provider: custom\n  model: m\n  endpoint: https://model.internal/score\n"
	for name, raw := range map[string]string{
		"bad url":           "analyzer:\n  provider: custom\n  model: m\n  endpoint: \"https://model.internal/%zz\"\n",
		"metadata google":   "analyzer:\n  provider: custom\n  model: m\n  endpoint: http://metadata.google.internal/\n",
		"metadata v6":       "analyzer:\n  provider: custom\n  model: m\n  endpoint: \"http://[fd00:ec2::254]/\"\n",
		"cache ttl long":    base + "  cache: {enabled: true, ttl: 25h}\n",
		"medium below low":  base + "  actions: {high: block, medium: allow, low: warn}\n",
		"exclude bad ops":   base + "  trigger: {exclude: {operations: ['[bad']}}\n",
		"exclude bad res":   base + "  trigger: {exclude: {resources: ['[bad']}}\n",
		"listener bad glob": base + "listeners:\n  - {name: db, protocol: postgres, listen: '127.0.0.1:15432', upstream: 'db.internal:5432', analyzer_trigger: {tables: ['[bad']}}\n",
	} {
		if _, _, _, err := ParseConfigYAML([]byte(raw)); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
	// Cache explicitly disabled and max_calls 0 are valid.
	if _, _, _, err := ParseConfigYAML([]byte(base + "  max_calls: 0\n  cache: {enabled: false, ttl: soon}\n")); err != nil {
		t.Errorf("disabled cache: %v", err)
	}
	// Unnamed listeners key triggers by protocol, k8s normalized.
	values, _, _, err := ParseConfigYAML([]byte(base + "listeners:\n" +
		"  - {protocol: k8s, listen: '127.0.0.1:16443', upstream: 'k8s.internal:443', credential_exchange_url: 'https://control.internal/exchange', client_tls_self_signed: true, analyzer_trigger: {any: true}}\n" +
		"  - {protocol: postgres, listen: '127.0.0.1:15432', upstream: 'db.internal:5432', analyzer_trigger: {any: false, operations: [delete]}}\n"))
	if err != nil {
		t.Fatalf("unnamed listeners: %v", err)
	}
	if raw := values["CURLIX_AGENT_ANALYZER"].value; !strings.Contains(raw, `"kubernetes"`) || !strings.Contains(raw, `"postgres"`) {
		t.Errorf("trigger keys missing: %s", raw)
	}
}

func TestTranslateAnalyzerSetErrors(t *testing.T) {
	enabled := true
	cfg := nestedConfig{Analyzer: &analyzerYAML{
		Enabled: &enabled, Provider: "custom", Model: "m", Endpoint: "https://model.internal/score",
	}}
	boom := errors.New("boom")
	setErr := func(string, string, string) error { return boom }
	setOK := func(string, string, string) error { return nil }
	secretErr := func(string, *secretRef, string) error { return boom }
	secretOK := func(string, *secretRef, string) error { return nil }
	if err := translateAnalyzer(cfg, setErr, secretOK); !errors.Is(err, boom) {
		t.Errorf("set error = %v", err)
	}
	if err := translateAnalyzer(cfg, setOK, secretErr); !errors.Is(err, boom) {
		t.Errorf("setSecret error = %v", err)
	}
}
