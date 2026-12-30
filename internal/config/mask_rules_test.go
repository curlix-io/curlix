package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func anonymizersFrom(t *testing.T, values map[string]sourcedValue) map[string]map[string]any {
	t.Helper()
	raw := values["CURLIX_AGENT_MASK_ANONYMIZERS"].value
	if raw == "" {
		t.Fatal("no anonymizers resolved")
	}
	var out map[string]map[string]any
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		t.Fatalf("anonymizers JSON: %v (%s)", err, raw)
	}
	return out
}

func TestMaskRulesSimpleStrategies(t *testing.T) {
	t.Setenv("CURLIX_TEST_HASH_SALT", "salt-value-123")
	values, role, _, err := ParseConfigYAML([]byte(`
mask:
  mode: strict
  rules:
    - {name: emails, entity: EMAIL_ADDRESS, strategy: hash, salt: {env: CURLIX_TEST_HASH_SALT}}
    - {name: ssns, entity: US_SSN, strategy: partial}
    - {name: cards, entities: [CREDIT_CARD], strategy: mask, mask_char: "#"}
    - {name: phones, entity: PHONE_NUMBER, strategy: redact}
listeners:
  - {name: api, protocol: http, listen: 127.0.0.1:18080, upstream: https://api.internal, caller_token: {env: CURLIX_TEST_HASH_SALT}}
  - {name: db, protocol: postgres, listen: 127.0.0.1:15432, upstream: db.internal:5432}
`))
	if err != nil {
		t.Fatal(err)
	}
	if role != RoleSidecar {
		t.Errorf("role = %q", role)
	}
	anon := anonymizersFrom(t, values)
	if anon["EMAIL_ADDRESS"]["type"] != "hash" || anon["EMAIL_ADDRESS"]["salt"] != "salt-value-123" {
		t.Errorf("email op = %v", anon["EMAIL_ADDRESS"])
	}
	if anon["US_SSN"]["type"] != "partial" || anon["US_SSN"]["keep_last"] != float64(4) || anon["US_SSN"]["mask_char"] != "*" {
		t.Errorf("ssn op = %v", anon["US_SSN"])
	}
	if anon["CREDIT_CARD"]["type"] != "mask_all" || anon["CREDIT_CARD"]["mask_char"] != "#" {
		t.Errorf("card op = %v", anon["CREDIT_CARD"])
	}
	if anon["PHONE_NUMBER"]["new_value"] != "[REDACTED:PHONE_NUMBER]" {
		t.Errorf("phone op = %v", anon["PHONE_NUMBER"])
	}
	entities := values["CURLIX_AGENT_MASK_ENTITIES"].value
	for _, e := range []string{"EMAIL_ADDRESS", "US_SSN", "CREDIT_CARD", "PHONE_NUMBER"} {
		if !strings.Contains(entities, e) {
			t.Errorf("entities %q missing %s", entities, e)
		}
	}
	// Strategies reach the simple HTTP listener JSON too.
	httpJSON := values["CURLIX_AGENT_HTTP_LISTENERS"].value
	if !strings.Contains(httpJSON, `"anonymizers"`) || !strings.Contains(httpJSON, `"partial"`) {
		t.Errorf("http listener missing anonymizers: %s", httpJSON)
	}
	// Salt-bearing anonymizers are secret: redacted in config print.
	if !isSecretKey("CURLIX_AGENT_MASK_ANONYMIZERS") {
		t.Error("anonymizers must be treated as secret")
	}
}

func TestMaskRulesAdvancedEquivalent(t *testing.T) {
	t.Setenv("CURLIX_TEST_HASH_SALT", "salt-value-123")
	values, _, _, err := ParseConfigYAML([]byte(`
masking:
  mode: strict
  rules:
    - {name: emails, entity: EMAIL_ADDRESS, strategy: hash, salt: {env: CURLIX_TEST_HASH_SALT}}
    - {name: ssns, entity: US_SSN, strategy: partial, keepLast: 2, maskChar: "#"}
agent:
  httpListeners:
    - name: api
      listen: 127.0.0.1:18080
      upstream: https://api.internal
      callers:
        - {name: caller, token: {env: CURLIX_TEST_HASH_SALT}}
      masking:
        rules:
          - {entity: CREDIT_CARD, strategy: mask}
`))
	if err != nil {
		t.Fatal(err)
	}
	anon := anonymizersFrom(t, values)
	if anon["US_SSN"]["keep_last"] != float64(2) || anon["US_SSN"]["mask_char"] != "#" {
		t.Errorf("ssn op = %v", anon["US_SSN"])
	}
	// Per-listener rules merge with top-level strategies.
	httpJSON := values["CURLIX_AGENT_HTTP_LISTENERS"].value
	for _, frag := range []string{`"mask_all"`, `"hash"`, `"partial"`, "CREDIT_CARD", "EMAIL_ADDRESS"} {
		if !strings.Contains(httpJSON, frag) {
			t.Errorf("http listener JSON missing %s: %s", frag, httpJSON)
		}
	}
}

func TestMaskRulesInvalidFailClosed(t *testing.T) {
	t.Setenv("CURLIX_TEST_HASH_SALT", "salt-value-123")
	for name, doc := range map[string]string{
		"unknown strategy":   "mask:\n  rules:\n    - {entity: EMAIL_ADDRESS, strategy: scramble}\n",
		"keep_last negative": "mask:\n  rules:\n    - {entity: US_SSN, strategy: partial, keep_last: -1}\n",
		"keep_last too big":  "mask:\n  rules:\n    - {entity: US_SSN, strategy: partial, keep_last: 65}\n",
		"mask_char long":     "mask:\n  rules:\n    - {entity: US_SSN, strategy: mask, mask_char: '**'}\n",
		"mask_char letter":   "mask:\n  rules:\n    - {entity: US_SSN, strategy: mask, mask_char: x}\n",
		"salt on partial":    "mask:\n  rules:\n    - {entity: US_SSN, strategy: partial, salt: {env: CURLIX_TEST_HASH_SALT}}\n",
		"inline salt":        "mask:\n  rules:\n    - {entity: EMAIL_ADDRESS, strategy: hash, salt: inline-value}\n",
		"salt env unset":     "mask:\n  rules:\n    - {entity: EMAIL_ADDRESS, strategy: hash, salt: {env: CURLIX_TEST_SALT_UNSET_XYZ}}\n",
		"conflicting entity": "mask:\n  rules:\n    - {entity: US_SSN, strategy: partial}\n    - {entity: US_SSN, strategy: mask}\n",
		"bad entity":         "mask:\n  rules:\n    - {entity: 'us ssn', strategy: mask}\n",
		"advanced unknown":   "masking:\n  rules:\n    - {entity: EMAIL_ADDRESS, strategy: scramble}\n",
		"advanced keepLast":  "masking:\n  rules:\n    - {entity: US_SSN, strategy: partial, keepLast: 100}\n",
		"listener unknown":   "agent:\n  mcpListeners:\n    - name: m\n      listen: 127.0.0.1:18081\n      upstream: https://mcp.internal\n      callers: [{name: c, token: {env: CURLIX_TEST_HASH_SALT}}]\n      masking:\n        rules:\n          - {entity: EMAIL_ADDRESS, strategy: scramble}\n",
	} {
		if _, _, _, err := ParseConfigYAML([]byte(doc)); err == nil {
			t.Errorf("%s: want error, got nil", name)
		} else if strings.Contains(err.Error(), "salt-value-123") || strings.Contains(err.Error(), "inline-value") {
			t.Errorf("%s: error leaks secret: %v", name, err)
		}
	}
}

func TestMaskRulesUnlimitedAndDefaultEntity(t *testing.T) {
	var b strings.Builder
	b.WriteString("mask:\n  rules:\n    - {strategy: mask}\n")
	for i := 0; i < 200; i++ {
		b.WriteString("    - {entity: EMAIL_ADDRESS, strategy: hash}\n")
	}
	values, _, _, err := ParseConfigYAML([]byte(b.String()))
	if err != nil {
		t.Fatal(err)
	}
	anon := anonymizersFrom(t, values)
	if anon["DEFAULT"]["type"] != "mask_all" || anon["EMAIL_ADDRESS"]["type"] != "hash" {
		t.Errorf("anon = %v", anon)
	}
	if _, hasSalt := anon["EMAIL_ADDRESS"]["salt"]; hasSalt {
		t.Error("unsalted hash must not carry a salt")
	}
}

// A salt secret file that resolves empty (blank file) must fail
// config load, not silently degrade to an unsalted hash.
func TestMaskRulesEmptySaltFileFailsClosed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "salt")
	if err := os.WriteFile(path, []byte("  \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	doc := fmt.Sprintf("mask:\n  rules:\n    - {entity: EMAIL_ADDRESS, strategy: hash, salt: {file: %q}}\n", path)
	if _, _, _, err := ParseConfigYAML([]byte(doc)); err == nil ||
		!strings.Contains(err.Error(), "secret resolved empty") {
		t.Fatalf("empty salt file: err = %v, want secret resolved empty", err)
	}
}

// Top-level rule errors propagate through every consumer of the
// compiled rules, and listener entity merging de-duplicates
// case-insensitively against entities the listener already lists.
func TestMaskRuleErrorPropagationAndListenerMerge(t *testing.T) {
	bad := nestedConfig{}
	bad.Masking.Rules = []advancedMaskRule{{Entity: "EMAIL_ADDRESS", Strategy: "scramble"}}
	if _, _, err := listenerMasking(bad, nil, nil, "agent.httpListeners[0].masking.rules"); err == nil ||
		!strings.Contains(err.Error(), "scramble") {
		t.Errorf("listenerMasking top-level error = %v", err)
	}
	if _, err := sharedSimple(bad); err == nil || !strings.Contains(err.Error(), "scramble") {
		t.Errorf("sharedSimple error = %v", err)
	}
	set := func(key, value, source string) error { return nil }
	if err := translateSimpleListeners(bad, set); err == nil ||
		!strings.Contains(err.Error(), "scramble") {
		t.Errorf("translateSimpleListeners error = %v", err)
	}

	good := nestedConfig{}
	good.Masking.Rules = []advancedMaskRule{{Entity: "EMAIL_ADDRESS", Strategy: "hash"}}
	entities, anonymizers, err := listenerMasking(good,
		[]string{"email_address", "US_SSN"},
		[]advancedMaskRule{{Entity: "CREDIT_CARD", Strategy: "mask"}},
		"agent.httpListeners[0].masking.rules")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := strings.Join(entities, ","), "email_address,US_SSN,CREDIT_CARD"; got != want {
		t.Errorf("merged entities = %q, want %q (no duplicate EMAIL_ADDRESS)", got, want)
	}
	if anonymizers["EMAIL_ADDRESS"] == nil || anonymizers["CREDIT_CARD"] == nil {
		t.Errorf("merged anonymizers = %v", anonymizers)
	}
}

// An invalid strategy on a listener's own masking.rules fails
// config load for each advanced listener type that carries rules.
func TestMaskRulesListenerInvalidStrategyFailsClosed(t *testing.T) {
	for name, doc := range map[string]string{
		"http": "agent:\n  httpListeners:\n    - name: api\n      listen: 127.0.0.1:18080\n      upstream: https://api.internal\n      masking:\n        rules:\n          - {entity: EMAIL_ADDRESS, strategy: scramble}\n",
		"grpc": "agent:\n  grpcListeners:\n    - name: api\n      listen: 127.0.0.1:18082\n      upstream: 127.0.0.1:50051\n      masking:\n        rules:\n          - {entity: EMAIL_ADDRESS, strategy: scramble}\n",
		"sql":  "agent:\n  sqlListeners:\n    - name: analytics\n      dialect: clickhouse\n      listen: 127.0.0.1:18123\n      upstream: https://clickhouse.internal:8123\n      masking:\n        rules:\n          - {entity: EMAIL_ADDRESS, strategy: scramble}\n",
	} {
		if _, _, _, err := ParseConfigYAML([]byte(doc)); err == nil ||
			!strings.Contains(err.Error(), "masking.rules") ||
			!strings.Contains(err.Error(), "scramble") {
			t.Errorf("%s listener invalid strategy: err = %v", name, err)
		}
	}
}
