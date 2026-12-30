package config

import (
	"strings"
	"testing"
)

// TestSimpleConfigSchema: the canonical user-facing form is flat —
// log_level, mask, policy, listeners — with no apiVersion/kind/role/
// mode boilerplate. Role and mode are inferred.
func TestSimpleConfigSchema(t *testing.T) {
	t.Setenv("CURLIX_TEST_APPROVER_TOKEN", "approver-token-1234567890")
	values, role, _, err := ParseConfigYAML([]byte(`
log_level: info

mask:
  mode: strict
  entities: [EMAIL_ADDRESS, US_SSN, CREDIT_CARD]
  rules:
    - {name: emails, entity: EMAIL_ADDRESS, strategy: redact}
    - {name: ids, entities: [US_SSN]}

policy:
  hold_at: 25
  block_at: 90
  approver_token: {env: CURLIX_TEST_APPROVER_TOKEN}
  approver_listen: 127.0.0.1:18090
  approval_ttl: 15m
  max_pending: 32

listeners:
  - name: localdb
    protocol: postgres
    listen: 127.0.0.1:15432
    upstream: db.internal:5432
  - protocol: mysql
    listen: 127.0.0.1:13306
    upstream: mysql.internal:3306
`))
	if err != nil {
		t.Fatal(err)
	}
	if role != RoleSidecar {
		t.Errorf("role = %q, want sidecar (inferred from listeners)", role)
	}
	want := map[string]string{
		"CURLIX_AGENT_LOG_LEVEL": "info",
		"CURLIX_AGENT_MASK_MODE": "strict",
		"CURLIX_AGENT_LISTEN":    "127.0.0.1:15432",
		"CURLIX_AGENT_UPSTREAM":  "db.internal:5432",
		"CURLIX_AGENT_DB_TYPE":   "postgres",
	}
	for k, v := range want {
		if got := values[k].value; got != v {
			t.Errorf("%s = %q, want %q", k, got, v)
		}
	}
	if got := values["CURLIX_AGENT_MASK_ENTITIES"].value; got != "EMAIL_ADDRESS,US_SSN,CREDIT_CARD,EMAIL_ADDRESS,US_SSN" {
		t.Errorf("mask entities = %q", got)
	}
	gate := values["CURLIX_AGENT_STATEMENT_GATE"].value
	for _, frag := range []string{`"holdAt":25`, `"blockAt":90`, `"approverToken":"approver-token-1234567890"`, `"approverListen":"127.0.0.1:18090"`, `"approvalTtl":"15m"`, `"maxPending":32`} {
		if !strings.Contains(gate, frag) {
			t.Errorf("policy gate JSON missing %s: %s", frag, gate)
		}
	}
	targets := values["CURLIX_AGENT_TARGETS"].value
	for _, frag := range []string{`"name":"localdb"`, `"addr":"db.internal:5432"`, `"name":"mysql"`, `"addr":"mysql.internal:3306"`} {
		if !strings.Contains(targets, frag) {
			t.Errorf("targets JSON missing %s: %s", frag, targets)
		}
	}
	if _, ok := values["CURLIX_AGENT_MODE"]; ok {
		t.Error("listener config must not set tunnel mode")
	}
}

func TestSimpleConfigMaskDisabled(t *testing.T) {
	values, role, _, err := ParseConfigYAML([]byte("mask:\n  enabled: false\n"))
	if err != nil {
		t.Fatal(err)
	}
	if role != RoleSidecar {
		t.Errorf("role = %q, want sidecar", role)
	}
	if got := values["CURLIX_AGENT_MASK_MODE"].value; got != ModeOff {
		t.Errorf("mask mode = %q, want off", got)
	}
}

func TestSimpleConfigRoleAndModeInference(t *testing.T) {
	_, role, _, err := ParseConfigYAML([]byte("gateway:\n  agentListen: :8010\n"))
	if err != nil {
		t.Fatal(err)
	}
	if role != RoleGateway {
		t.Errorf("role = %q, want gateway", role)
	}
	_, role, _, err = ParseConfigYAML([]byte("log_level: debug\n"))
	if err != nil {
		t.Fatal(err)
	}
	if role != "" {
		t.Errorf("role = %q, want empty for log_level only", role)
	}
	values, _, _, err := ParseConfigYAML([]byte("gateway:\n  addr: gateway.example.com:443\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got := values["CURLIX_AGENT_MODE"].value; got != ModeTunnel {
		t.Errorf("mode = %q, want tunnel inferred from gateway.addr", got)
	}
	t.Setenv("CURLIX_TEST_AGENT_KEY", "curlix://?agent_id=a1")
	values, _, _, err = ParseConfigYAML([]byte("identity:\n  key: {env: CURLIX_TEST_AGENT_KEY}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got := values["CURLIX_AGENT_MODE"].value; got != ModeTunnel {
		t.Errorf("mode = %q, want tunnel inferred from identity.key", got)
	}
}

func TestSimpleConfigRejectsBoilerplate(t *testing.T) {
	for name, doc := range map[string]string{
		"apiVersion":  "apiVersion: curlix.io/v1alpha1\n",
		"kind":        "kind: Agent\n",
		"role":        "role: agent\n",
		"agent mode":  "agent:\n  mode: listener\n",
		"target mode": "targets:\n  - name: db\n    addr: db.internal:5432\n    mode: listener\n",
	} {
		if _, _, _, err := ParseConfigYAML([]byte(doc)); err == nil {
			t.Errorf("%s: boilerplate field must be rejected (clean break)", name)
		}
	}
}

func TestSimpleConfigErrors(t *testing.T) {
	for name, doc := range map[string]string{
		"mask strategy":      "mask:\n  rules:\n    - {name: x, entity: EMAIL_ADDRESS, strategy: scramble}\n",
		"policy and gate":    "policy:\n  hold_at: 25\nagent:\n  statementGate:\n    holdAt: 25\n",
		"listeners+targets":  "listeners:\n  - {protocol: postgres, listen: 127.0.0.1:15432, upstream: db.internal:5432}\ntargets:\n  - {name: db, addr: db.internal:5432}\n",
		"bad protocol":       "listeners:\n  - {protocol: oracle, listen: 127.0.0.1:11521, upstream: db.internal:1521}\n",
		"missing listen":     "listeners:\n  - {protocol: postgres, upstream: db.internal:5432}\n",
		"missing upstream":   "listeners:\n  - {protocol: postgres, listen: 127.0.0.1:15432}\n",
		"log conflict":       "log_level: debug\nobservability:\n  logLevel: info\n",
		"mask mode conflict": "mask:\n  mode: strict\nmasking:\n  mode: off\n",
		"entities conflict":  "mask:\n  entities: [EMAIL_ADDRESS]\nmasking:\n  entities: [US_SSN]\n",
		"listen conflict":    "listeners:\n  - {protocol: postgres, listen: 127.0.0.1:15432, upstream: db.internal:5432}\nagent:\n  listen: 127.0.0.1:9999\n",
		"approver env unset": "policy:\n  approver_token: {env: CURLIX_TEST_UNSET_APPROVER_TOKEN}\n",
	} {
		if _, _, _, err := ParseConfigYAML([]byte(doc)); err == nil {
			t.Errorf("%s: want error, got nil", name)
		}
	}
}

// TestSimpleConfigSlackApproval: policy.slack (snake_case, secret refs)
// resolves into the statement-gate JSON slack block; inline secrets and
// missing env refs fail closed without echoing secret values.
func TestSimpleConfigSlackApproval(t *testing.T) {
	t.Setenv("CURLIX_TEST_SLACK_BOT_TOKEN", "xoxb-test-token-0123456789")
	t.Setenv("CURLIX_TEST_SLACK_SIGNING_SECRET", "slack-signing-secret-0123456789")
	values, role, _, err := ParseConfigYAML([]byte(`
policy:
  hold_at: 50
  block_at: 90
  approver_listen: 127.0.0.1:18091
  slack:
    bot_token: {env: CURLIX_TEST_SLACK_BOT_TOKEN}
    signing_secret: {env: CURLIX_TEST_SLACK_SIGNING_SECRET}
    channel: C0123
    approver_user_ids: [U000APPROVER]

listeners:
  - name: localdb
    protocol: postgres
    listen: 127.0.0.1:15432
    upstream: db.internal:5432
`))
	if err != nil {
		t.Fatal(err)
	}
	if role != RoleSidecar {
		t.Errorf("role = %q, want sidecar", role)
	}
	gate := values["CURLIX_AGENT_STATEMENT_GATE"].value
	for _, frag := range []string{
		`"slack":{`, `"botToken":"xoxb-test-token-0123456789"`,
		`"signingSecret":"slack-signing-secret-0123456789"`,
		`"channel":"C0123"`, `"approverUserIds":["U000APPROVER"]`,
	} {
		if !strings.Contains(gate, frag) {
			t.Errorf("policy slack gate JSON missing %s: %s", frag, gate)
		}
	}
	for name, doc := range map[string]string{
		"inline bot token": "policy:\n  hold_at: 50\n  approver_listen: 127.0.0.1:18091\n  slack:\n    bot_token: xoxb-inline-secret\n",
		"inline signing":   "policy:\n  hold_at: 50\n  approver_listen: 127.0.0.1:18091\n  slack:\n    signing_secret: inline-secret-value\n",
		"missing bot env":  "policy:\n  hold_at: 50\n  approver_listen: 127.0.0.1:18091\n  slack:\n    bot_token: {env: CURLIX_TEST_SLACK_UNSET_XYZ}\n",
		"missing sign env": "policy:\n  hold_at: 50\n  approver_listen: 127.0.0.1:18091\n  slack:\n    signing_secret: {env: CURLIX_TEST_SLACK_UNSET_XYZ}\n",
	} {
		if _, _, _, err := ParseConfigYAML([]byte(doc)); err == nil {
			t.Errorf("%s must fail", name)
		} else if strings.Contains(err.Error(), "xoxb-inline-secret") || strings.Contains(err.Error(), "inline-secret-value") {
			t.Errorf("%s error leaks secret: %v", name, err)
		}
	}
}

// TestStatementGateSlackApproval: the advanced agent.statementGate.slack
// block (camelCase, secret refs) resolves the same way.
func TestStatementGateSlackApproval(t *testing.T) {
	t.Setenv("CURLIX_TEST_SLACK_BOT_TOKEN", "xoxb-test-token-0123456789")
	t.Setenv("CURLIX_TEST_SLACK_SIGNING_SECRET", "slack-signing-secret-0123456789")
	values, _, _, err := ParseConfigYAML([]byte(`
agent:
  statementGate:
    holdAt: 50
    blockAt: 90
    approverListen: 127.0.0.1:18091
    slack:
      botToken: {env: CURLIX_TEST_SLACK_BOT_TOKEN}
      signingSecret: {env: CURLIX_TEST_SLACK_SIGNING_SECRET}
      channel: C0123
      approverUserIds: [U000APPROVER]
      apiBaseUrl: https://slack.example/api
`))
	if err != nil {
		t.Fatal(err)
	}
	gate := values["CURLIX_AGENT_STATEMENT_GATE"].value
	for _, frag := range []string{
		`"botToken":"xoxb-test-token-0123456789"`, `"channel":"C0123"`,
		`"apiBaseUrl":"https://slack.example/api"`,
	} {
		if !strings.Contains(gate, frag) {
			t.Errorf("statementGate slack JSON missing %s: %s", frag, gate)
		}
	}
	for name, doc := range map[string]string{
		"missing bot env":  "agent:\n  statementGate:\n    holdAt: 50\n    approverListen: 127.0.0.1:18091\n    slack:\n      botToken: {env: CURLIX_TEST_SLACK_UNSET_XYZ}\n",
		"missing sign env": "agent:\n  statementGate:\n    holdAt: 50\n    approverListen: 127.0.0.1:18091\n    slack:\n      signingSecret: {env: CURLIX_TEST_SLACK_UNSET_XYZ}\n",
	} {
		if _, _, _, err := ParseConfigYAML([]byte(doc)); err == nil {
			t.Errorf("%s must fail", name)
		}
	}
}
