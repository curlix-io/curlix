package config

import (
	"errors"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestMaskIgnoredAndNERYAML(t *testing.T) {
	values, _, _, err := ParseConfigYAML([]byte(`
mask:
  mode: strict
  entities: [EMAIL_ADDRESS, URL, MAC_ADDRESS, US_ITIN, DATE_TIME]
  ignored: [PHONE_NUMBER, CRYPTO]
  ner:
    enabled: true
    threads: 2
`))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"CURLIX_AGENT_MASK_IGNORED_ENTITIES": "PHONE_NUMBER,CRYPTO",
		"CURLIX_AGENT_MASK_NER_ENABLED":      "true",
		"CURLIX_AGENT_MASK_NER_THREADS":      "2",
	}
	for k, v := range want {
		if got := values[k].value; got != v {
			t.Errorf("%s = %q, want %q", k, got, v)
		}
	}
}

func TestMaskingIgnoredAndNERYAML(t *testing.T) {
	values, _, _, err := ParseConfigYAML([]byte(`
masking:
  mode: strict
  entities: [EMAIL_ADDRESS, PERSON]
  ignored: [IP_ADDRESS]
  ner:
    enabled: true
    modelsDir: /opt/curlix/models
    threads: 4
`))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"CURLIX_AGENT_MASK_IGNORED_ENTITIES": "IP_ADDRESS",
		"CURLIX_AGENT_MASK_NER_ENABLED":      "true",
		"CURLIX_AGENT_MASK_NER_MODELS_DIR":   "/opt/curlix/models",
		"CURLIX_AGENT_MASK_NER_THREADS":      "4",
	}
	for k, v := range want {
		if got := values[k].value; got != v {
			t.Errorf("%s = %q, want %q", k, got, v)
		}
	}
}

func TestMaskYAMLValidationErrors(t *testing.T) {
	cases := map[string]string{
		"unknown entity":        "mask:\n  entities: [NOPE]\n",
		"unknown ignored":       "masking:\n  ignored: [NOPE]\n",
		"entities ∩ ignored":    "mask:\n  entities: [EMAIL_ADDRESS]\n  ignored: [EMAIL_ADDRESS]\n",
		"cross-section overlap": "mask:\n  entities: [EMAIL_ADDRESS]\nmasking:\n  ignored: [EMAIL_ADDRESS]\n",
		"threads zero":          "mask:\n  ner: {enabled: true, threads: 0}\n",
		"threads negative":      "masking:\n  ner: {enabled: true, threads: -1}\n",
		"models_dir no enabled": "mask:\n  ner: {models_dir: /opt/models}\n",
		"ner off with PERSON":   "mask:\n  entities: [PERSON]\n  ner: {enabled: false}\n",
	}
	for name, y := range cases {
		if _, _, _, err := ParseConfigYAML([]byte(y)); err == nil {
			t.Errorf("%s: expected error, got nil", name)
		}
	}
}

func TestParseOptionalBoolAndNERThreads(t *testing.T) {
	if parseOptionalBool("") != nil || parseOptionalBool("  ") != nil {
		t.Fatal("empty NER enabled must be unset")
	}
	if v := parseOptionalBool(" true "); v == nil || !*v {
		t.Fatalf("true = %v", v)
	}
	if v := parseOptionalBool("false"); v == nil || *v {
		t.Fatalf("false = %v", v)
	}
	if parseOptionalBool("nope") != nil {
		t.Fatal("invalid NER enabled must be unset")
	}
	for raw, want := range map[string]int{"": 0, " 3 ": 3, "0": -1, "-2": -1, "x": -1} {
		if got := parseNERThreads(raw); got != want {
			t.Errorf("parseNERThreads(%q) = %d, want %d", raw, got, want)
		}
	}
}

func TestValidateMaskYAMLSetAndConflictErrors(t *testing.T) {
	boom := errors.New("set boom")
	if err := validateMaskYAML(nestedConfig{}, func(string, string, string) error { return boom }); !errors.Is(err, boom) {
		t.Fatalf("ignored set error = %v, want boom", err)
	}
	cases := map[string]string{
		"ner enabled conflict":  "mask:\n  ner: {enabled: true}\nmasking:\n  ner: {enabled: false}\n",
		"ner models conflict":   "mask:\n  ner: {enabled: true, models_dir: /a}\nmasking:\n  ner: {enabled: true, modelsDir: /b}\n",
		"ner threads conflict":  "mask:\n  ner: {enabled: true, threads: 2}\nmasking:\n  ner: {enabled: true, threads: 3}\n",
		"ner off LOCATION":      "mask:\n  entities: [LOCATION]\n  ner: {enabled: false}\n",
		"ner off ORGANIZATION":  "masking:\n  entities: [ORGANIZATION]\n  ner: {enabled: false}\n",
		"unknown rule entity":   "mask:\n  rules: [{entity: NOPE}]\n",
		"unknown rule entities": "mask:\n  rules: [{entities: [NOPE]}]\n",
	}
	for name, y := range cases {
		if _, _, _, err := ParseConfigYAML([]byte(y)); err == nil {
			t.Errorf("%s: expected error, got nil", name)
		}
	}
	// Valid: NER off with no NER entities; rules naming known types.
	for name, y := range map[string]string{
		"ner off plain": "mask:\n  entities: [EMAIL_ADDRESS]\n  ner: {enabled: false}\n",
		"known rules":   "mask:\n  rules: [{entity: URL, entities: [MAC_ADDRESS]}, {entities: [DATE_TIME]}]\n",
	} {
		if _, _, _, err := ParseConfigYAML([]byte(y)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestValidateMaskYAMLNERSetErrors(t *testing.T) {
	// Each NER set() failure must propagate, not be swallowed: fail
	// exactly one env name at a time so every return is exercised.
	var cfg nestedConfig
	y := "mask:\n  ner: {enabled: true, models_dir: /opt/models, threads: 2}\n"
	if err := yaml.Unmarshal([]byte(y), &cfg); err != nil {
		t.Fatal(err)
	}
	boom := errors.New("set boom")
	for _, failName := range []string{
		"CURLIX_AGENT_MASK_IGNORED_ENTITIES",
		"CURLIX_AGENT_MASK_NER_ENABLED",
		"CURLIX_AGENT_MASK_NER_MODELS_DIR",
		"CURLIX_AGENT_MASK_NER_THREADS",
	} {
		set := func(name, _, _ string) error {
			if name == failName {
				return boom
			}
			return nil
		}
		if err := validateMaskYAML(cfg, set); !errors.Is(err, boom) {
			t.Errorf("set %s error = %v, want boom", failName, err)
		}
	}
}
