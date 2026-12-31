package config

import (
	"strings"
	"testing"
)

func TestMaskingBoundsYAMLWiresEnv(t *testing.T) {
	values, _, _, err := ParseConfigYAML([]byte(`
masking:
  aggregateCountPolicy: withhold
  bounds:
    smallGroupK: 5
    aggregateBudget: 100
    shadowEnabled: true
`))
	if err != nil {
		t.Fatalf("ParseConfigYAML: %v", err)
	}
	want := map[string]string{
		"CURLIX_AGENT_MASK_AGGREGATE_POLICY": "withhold",
		"CURLIX_AGENT_MASK_SMALL_GROUP_K":    "5",
		"CURLIX_AGENT_MASK_AGGREGATE_BUDGET": "100",
		"CURLIX_AGENT_MASK_SHADOW_ENABLED":   "true",
	}
	for k, v := range want {
		if got := values[k].value; got != v {
			t.Errorf("%s = %q, want %q", k, got, v)
		}
	}
}

func TestMaskingBoundsYAMLDefaultsUnset(t *testing.T) {
	values, _, _, err := ParseConfigYAML([]byte("masking:\n  mode: strict\n"))
	if err != nil {
		t.Fatalf("ParseConfigYAML: %v", err)
	}
	for _, k := range []string{
		"CURLIX_AGENT_MASK_AGGREGATE_POLICY", "CURLIX_AGENT_MASK_SMALL_GROUP_K",
		"CURLIX_AGENT_MASK_AGGREGATE_BUDGET", "CURLIX_AGENT_MASK_SHADOW_ENABLED",
	} {
		if _, ok := values[k]; ok {
			t.Errorf("%s must stay unset when not configured", k)
		}
	}
}

func TestMaskingBoundsYAMLRejects(t *testing.T) {
	cases := map[string]string{
		"bad policy":            "masking:\n  aggregateCountPolicy: sometimes\n",
		"negative k":            "masking:\n  bounds:\n    smallGroupK: -1\n",
		"negative budget":       "masking:\n  bounds:\n    aggregateBudget: -2\n",
		"model loosening":       "masking:\n  bounds:\n    allowModelLoosening: true\n",
		"explicit no-loosen ok": "",
	}
	for name, y := range cases {
		if y == "" {
			continue
		}
		if _, _, _, err := ParseConfigYAML([]byte(y)); err == nil {
			t.Errorf("%s: must be a startup error", name)
		}
	}
	if _, _, _, err := ParseConfigYAML([]byte(
		"masking:\n  bounds:\n    allowModelLoosening: false\n")); err != nil {
		t.Errorf("allowModelLoosening: false must load: %v", err)
	}
	// Error names the fix.
	_, _, _, err := ParseConfigYAML([]byte(cases["model loosening"]))
	if err == nil || !strings.Contains(err.Error(), "allowModelLoosening") {
		t.Errorf("error must name the field: %v", err)
	}
}

func TestValidateMaskYAMLBoundsSetError(t *testing.T) {
	var cfg nestedConfig
	cfg.Masking.AggregateCountPolicy = "withhold"
	calls := 0
	set := func(string, string, string) error {
		calls++
		if calls > 1 { // first call is ignored-entities; fail on bounds
			return errSetBoom
		}
		return nil
	}
	if err := validateMaskYAML(cfg, set); err == nil {
		t.Fatal("set error must propagate")
	}
}
