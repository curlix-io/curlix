package config

import (
	"strings"
	"testing"
)

// TestPolicyRulesSimpleYAML: policy.mode/rules reach both the
// statement-gate JSON (database listeners) and the HTTP listener
// JSON (rulePolicy), thresholds unchanged alongside.
func TestPolicyRulesSimpleYAML(t *testing.T) {
	t.Setenv("CURLIX_TEST_APPROVER_TOKEN", "approver-token-1234567890")
	t.Setenv("CURLIX_TEST_CALLER_TOKEN", "caller-token-1234567890")
	values, role, _, err := ParseConfigYAML([]byte(`
policy:
  mode: observe
  hold_at: 50
  block_at: 90
  approver_token: {env: CURLIX_TEST_APPROVER_TOKEN}
  approver_listen: 127.0.0.1:18091
  rules:
    - {name: no-pay-write, type: table, table: "payments*", access: write, action: deny, message: "read-only"}
    - {name: hold-export, type: http_resource, resource: "/customers/*/export", access: read, action: hold}
    - {name: hold-5xx, type: http_status, statuses: [500, 502], action: hold}
    - {name: no-debug, type: http_header, header: X-Debug, phase: request}
    - {name: no-ssn, type: pii, entities: [US_SSN, CREDIT_CARD]}
    - {name: hold-prod, type: metadata, key: environment, value: "prod*", action: hold}

listeners:
  - {name: localdb, protocol: postgres, listen: 127.0.0.1:15432, upstream: db.internal:5432}
  - name: api
    protocol: http
    listen: 127.0.0.1:18080
    upstream: https://api.internal:8443/v1
    caller_token: {env: CURLIX_TEST_CALLER_TOKEN}
    read_only: true
`))
	if err != nil {
		t.Fatal(err)
	}
	if role != RoleSidecar {
		t.Errorf("role = %q, want sidecar", role)
	}
	gate := values["CURLIX_AGENT_STATEMENT_GATE"].value
	for _, frag := range []string{
		`"mode":"observe"`, `"holdAt":50`, `"blockAt":90`,
		`"name":"no-pay-write"`, `"type":"table"`, `"table":"payments*"`,
		`"name":"no-ssn"`, `"entities":["US_SSN","CREDIT_CARD"]`,
	} {
		if !strings.Contains(gate, frag) {
			t.Errorf("gate JSON missing %s: %s", frag, gate)
		}
	}
	httpJSON := values["CURLIX_AGENT_HTTP_LISTENERS"].value
	for _, frag := range []string{
		`"rulePolicy"`, `"mode":"observe"`,
		`"name":"hold-export"`, `"type":"http_resource"`,
		`"name":"hold-5xx"`, `"statuses":[500,502]`,
		`"name":"no-debug"`, `"header":"X-Debug"`,
		`"name":"hold-prod"`, `"key":"environment"`,
	} {
		if !strings.Contains(httpJSON, frag) {
			t.Errorf("http JSON missing %s: %s", frag, httpJSON)
		}
	}
}

// TestPolicyRulesAdvancedYAML: agent.statementGate.mode/rules and
// agent.httpListeners[].rulePolicy carry the same entries.
func TestPolicyRulesAdvancedYAML(t *testing.T) {
	t.Setenv("CURLIX_TEST_APPROVER_TOKEN", "approver-token-1234567890")
	t.Setenv("CURLIX_TEST_CALLER_TOKEN", "caller-token-1234567890")
	values, _, _, err := ParseConfigYAML([]byte(`
agent:
  statementGate:
    mode: enforce
    blockAt: 90
    approverToken: {env: CURLIX_TEST_APPROVER_TOKEN}
    approverListen: 127.0.0.1:18091
    rules:
      - {name: no-pay-write, type: table, table: payments, access: write}
  httpListeners:
    - name: api
      listen: 127.0.0.1:18080
      upstream: https://api.internal:8443/v1
      approverToken: {env: CURLIX_TEST_APPROVER_TOKEN}
      rulePolicy:
        mode: observe
        rules:
          - {name: hold-5xx, type: http_status, status: 500, action: hold}
      callers:
        - name: reader
          token: {env: CURLIX_TEST_CALLER_TOKEN}
          safetyRules: {readOnly: true}
`))
	if err != nil {
		t.Fatal(err)
	}
	gate := values["CURLIX_AGENT_STATEMENT_GATE"].value
	if !strings.Contains(gate, `"mode":"enforce"`) || !strings.Contains(gate, `"name":"no-pay-write"`) {
		t.Errorf("gate JSON: %s", gate)
	}
	httpJSON := values["CURLIX_AGENT_HTTP_LISTENERS"].value
	if !strings.Contains(httpJSON, `"rulePolicy":{"mode":"observe"`) ||
		!strings.Contains(httpJSON, `"name":"hold-5xx"`) {
		t.Errorf("http JSON: %s", httpJSON)
	}
}

// TestPolicyRulesInvalidFailsClosed: invalid rules and hold rules
// with no approver are config errors, never silently ignored.
func TestPolicyRulesInvalidFailsClosed(t *testing.T) {
	t.Setenv("CURLIX_TEST_CALLER_TOKEN", "caller-token-1234567890")
	for name, doc := range map[string]string{
		"bad mode":               "policy:\n  mode: audit\n  block_at: 90\n",
		"bad type":               "policy:\n  rules:\n    - {name: a, type: query}\n",
		"bad action":             "policy:\n  rules:\n    - {name: a, type: table, table: t, action: allow}\n",
		"foreign field":          "policy:\n  rules:\n    - {name: a, type: table, table: t, resource: /x}\n",
		"unknown rule field":     "policy:\n  rules:\n    - {name: a, type: table, table: t, bogus: 1}\n",
		"duplicate name":         "policy:\n  rules:\n    - {name: a, type: table, table: t}\n    - {name: a, type: table, table: u}\n",
		"bad status":             "policy:\n  rules:\n    - {name: a, type: http_status, status: 99}\n",
		"bad entity":             "policy:\n  rules:\n    - {name: a, type: pii, entities: [DNA]}\n",
		"hold table no approver": "policy:\n  rules:\n    - {name: a, type: table, table: t, action: hold}\n",
		"hold http no approver": "policy:\n  rules:\n    - {name: a, type: http_status, status: 500, action: hold}\n" +
			"listeners:\n  - name: api\n    protocol: http\n    listen: 127.0.0.1:18080\n" +
			"    upstream: https://api.internal\n    caller_token: {env: CURLIX_TEST_CALLER_TOKEN}\n",
		"advanced bad rule": "agent:\n  statementGate:\n    blockAt: 90\n    rules:\n      - {name: a, type: nope}\n",
		"advanced http bad rule": "agent:\n  httpListeners:\n    - name: api\n      listen: 127.0.0.1:18080\n" +
			"      upstream: https://api.internal\n      rulePolicy:\n        rules:\n          - {name: a, type: http_status}\n" +
			"      callers:\n        - {name: reader, token: {env: CURLIX_TEST_CALLER_TOKEN}}\n",
	} {
		if _, _, _, err := ParseConfigYAML([]byte(doc)); err == nil {
			t.Errorf("%s: want config error, got nil", name)
		}
	}
	// Observe hold needs no approver.
	if _, _, _, err := ParseConfigYAML([]byte(
		"policy:\n  mode: observe\n  rules:\n    - {name: a, type: table, table: t, action: hold}\n")); err != nil {
		t.Errorf("observe hold must parse: %v", err)
	}
}

// TestPolicyRulesSQLListenerYAML: agent.sqlListeners[].statementGate
// mode/rules reach the listener JSON; an invalid rule and a hold
// rule with no approver are config errors.
func TestPolicyRulesSQLListenerYAML(t *testing.T) {
	t.Setenv("CURLIX_TEST_APPROVER_TOKEN", "approver-token-1234567890")
	t.Setenv("CURLIX_TEST_CALLER_TOKEN", "caller-token-1234567890")
	base := `
agent:
  sqlListeners:
    - name: analytics
      dialect: clickhouse
      listen: "127.0.0.1:18123"
      upstream: http://clickhouse.internal:8123
      clientToken: {env: CURLIX_TEST_CALLER_TOKEN}
      statementGate:
`
	values, _, _, err := ParseConfigYAML([]byte(base + `
        mode: observe
        approverToken: {env: CURLIX_TEST_APPROVER_TOKEN}
        approverListen: "127.0.0.1:18090"
        rules:
          - {name: no-pay-write, type: table, table: payments, access: write}
`))
	if err != nil {
		t.Fatal(err)
	}
	listeners := values["CURLIX_AGENT_SQL_LISTENERS"].value
	for _, frag := range []string{`"mode":"observe"`, `"name":"no-pay-write"`, `"table":"payments"`} {
		if !strings.Contains(listeners, frag) {
			t.Errorf("sql listeners JSON missing %s: %s", frag, listeners)
		}
	}
	for name, gate := range map[string]string{
		"bad rule": `
        rules:
          - {name: a, type: nope}
`,
		"hold no approver": `
        rules:
          - {name: a, type: table, table: payments, action: hold}
`,
		"hold token no listen": `
        approverToken: {env: CURLIX_TEST_APPROVER_TOKEN}
        rules:
          - {name: a, type: table, table: payments, action: hold}
`,
	} {
		if _, _, _, err := ParseConfigYAML([]byte(base + gate)); err == nil {
			t.Errorf("%s: want config error, got nil", name)
		}
	}
}

// TestPolicyRulesAdvancedHoldNeedsApprover: the advanced forms
// reject a hold rule with nobody to decide it, same as the simple
// policy form.
func TestPolicyRulesAdvancedHoldNeedsApprover(t *testing.T) {
	t.Setenv("CURLIX_TEST_CALLER_TOKEN", "caller-token-1234567890")
	for name, doc := range map[string]string{
		"http listener hold": `
agent:
  httpListeners:
    - name: api
      listen: 127.0.0.1:18080
      upstream: https://api.internal
      rulePolicy:
        rules:
          - {name: hold-500, type: http_status, status: 500, action: hold}
      callers:
        - {name: reader, token: {env: CURLIX_TEST_CALLER_TOKEN}}
`,
		"statement gate hold": `
agent:
  statementGate:
    rules:
      - {name: hold-pay, type: table, table: payments, action: hold}
`,
	} {
		if _, _, _, err := ParseConfigYAML([]byte(doc)); err == nil ||
			!strings.Contains(err.Error(), "hold Safety Rule needs approver") {
			t.Errorf("%s: want hold-approver config error, got %v", name, err)
		}
	}
}
