package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const mcpListenersYAML = `
agent:
  mcpListeners:
    - name: tools
      listen: "127.0.0.1:18090"
      upstream: https://tools.internal/mcp
      upstreamToken: {env: DEMO_MCP_UPSTREAM_TOKEN}
      approverToken: {file: DEMO_MCP_APPROVER_FILE}
      approvalTtl: 10m
      maxPending: 32
      maxRequestBytes: 65536
      maxResponseBytes: 131072
      upstreamTimeout: 5s
      upstreamInsecureSkipVerify: true
      defaultAction: block
      analyzer:
        holdAt: 50
        blockAt: 90
      callers:
        - name: agent-1
          requireGrant: true
          token: {env: DEMO_MCP_CALLER_TOKEN}
      tools:
        - name: "read_*"
          action: allow
        - name: "export_*"
          action: hold
        - name: "delete_*"
          action: block
      masking:
        entities: [EMAIL_ADDRESS, US_SSN]
        fields: [ssn]
      slack:
        botToken: {env: DEMO_SLACK_BOT_TOKEN}
        signingSecret: {env: DEMO_SLACK_SIGNING_SECRET}
        channel: C123
        approverUserIds: [U-approver]
        apiBaseUrl: https://slack.example/api
      teams:
        appId: teams-app-id
        appPassword: {env: DEMO_TEAMS_APP_PASSWORD}
        serviceUrl: https://smba.trafficmanager.net/teams
        conversationId: conv-1
        approverIds: ["29:approver"]
        tokenUrl: https://login.example/token
        issuer: https://api.botframework.com
        jwksUrl: https://login.example/keys
`

func setMCPEnv(t *testing.T) string {
	t.Helper()
	approverFile := filepath.Join(t.TempDir(), "approver-token")
	if err := os.WriteFile(approverFile, []byte("approver-token-0123456789\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DEMO_MCP_UPSTREAM_TOKEN", "upstream-token-0123456789")
	t.Setenv("DEMO_MCP_CALLER_TOKEN", "caller-token-0123456789")
	t.Setenv("DEMO_SLACK_BOT_TOKEN", "xoxb-test-token-0123456789")
	t.Setenv("DEMO_SLACK_SIGNING_SECRET", "signing-secret-0123456789")
	t.Setenv("DEMO_TEAMS_APP_PASSWORD", "teams-app-password-0123456789")
	return approverFile
}

func TestMCPListenersYAML(t *testing.T) {
	approverFile := setMCPEnv(t)
	raw := []byte(strings.Replace(mcpListenersYAML, "DEMO_MCP_APPROVER_FILE", approverFile, 1))
	values, role, _, err := ParseConfigYAML(raw)
	if err != nil {
		t.Fatalf("ParseConfigYAML: %v", err)
	}
	if role != RoleSidecar {
		t.Fatalf("role %q", role)
	}
	v, ok := values["CURLIX_AGENT_MCP_LISTENERS"]
	if !ok {
		t.Fatal("mcp listeners not resolved to CURLIX_AGENT_MCP_LISTENERS")
	}
	for _, want := range []string{
		`"name":"tools"`, `"defaultAction":"block"`,
		`"analyzer":{"holdAt":50,"blockAt":90}`,
		`"name":"read_*","action":"allow"`, `"name":"export_*","action":"hold"`,
		`"name":"delete_*","action":"block"`,
		"caller-token-0123456789", "upstream-token-0123456789",
		"approver-token-0123456789", "xoxb-test-token-0123456789",
		"signing-secret-0123456789", `"channel":"C123"`,
		`"approverUserIds":["U-approver"]`, `"maxPending":32`,
		`"requireGrant":true`, `"appId":"teams-app-id"`,
		"teams-app-password-0123456789", `"conversationId":"conv-1"`,
		`"approverIds":["29:approver"]`, `"tokenUrl":"https://login.example/token"`,
		`"issuer":"https://api.botframework.com"`, `"jwksUrl":"https://login.example/keys"`,
		`"maxRequestBytes":65536`, `"maxResponseBytes":131072`,
		`"upstreamInsecureSkipVerify":true`,
		`"entities":["EMAIL_ADDRESS","US_SSN"]`, `"fields":["ssn"]`,
	} {
		if !strings.Contains(v.value, want) {
			t.Errorf("listeners JSON missing %s: %s", want, v.value)
		}
	}
	if !isSecretKey("CURLIX_AGENT_MCP_LISTENERS") {
		t.Error("mcp listeners value carries secrets and must be treated as secret")
	}
	// Inline secrets are rejected: secret fields only take {env:}/{file:}.
	for _, inline := range []string{
		"agent:\n  mcpListeners:\n    - name: x\n      callers:\n        - name: a\n          token: inline-secret-value\n",
		"agent:\n  mcpListeners:\n    - name: x\n      slack:\n        botToken: xoxb-inline\n",
		"agent:\n  mcpListeners:\n    - name: x\n      slack:\n        signingSecret: inline-secret\n",
		"agent:\n  mcpListeners:\n    - name: x\n      teams:\n        appPassword: inline-secret-value\n",
	} {
		if _, _, _, err := ParseConfigYAML([]byte(inline)); err == nil {
			t.Errorf("inline secret accepted: %q", inline)
		}
	}
	// Unknown nested field still fails (KnownFields).
	if _, _, _, err := ParseConfigYAML([]byte(
		"agent:\n  mcpListeners:\n    - name: x\n      bogus: 1\n")); err == nil {
		t.Error("unknown mcpListeners field must fail")
	}
}

func TestMCPListenersSecretRefErrors(t *testing.T) {
	approverFile := setMCPEnv(t)
	full := strings.Replace(mcpListenersYAML, "DEMO_MCP_APPROVER_FILE", approverFile, 1)
	// Each secret ref, when its env var is missing, fails with its source.
	for _, envName := range []string{
		"DEMO_MCP_UPSTREAM_TOKEN", "DEMO_MCP_CALLER_TOKEN",
		"DEMO_SLACK_BOT_TOKEN", "DEMO_SLACK_SIGNING_SECRET", "DEMO_TEAMS_APP_PASSWORD",
	} {
		t.Run(envName, func(t *testing.T) {
			setMCPEnv(t)
			os.Unsetenv(envName)
			if _, _, _, err := ParseConfigYAML([]byte(full)); err == nil {
				t.Fatalf("missing %s accepted", envName)
			}
		})
	}
	// Missing approver secret file fails too.
	missing := strings.Replace(mcpListenersYAML, "DEMO_MCP_APPROVER_FILE",
		filepath.Join(t.TempDir(), "absent"), 1)
	if _, _, _, err := ParseConfigYAML([]byte(missing)); err == nil {
		t.Fatal("missing approver secret file accepted")
	}
}

func TestMCPListenersDoctor(t *testing.T) {
	t.Setenv("CURLIX_AGENT_MCP_LISTENERS",
		`[{"name":"tools","listen":"127.0.0.1:18090"}]`)
	found := false
	for _, check := range Doctor(RoleAgent) {
		if check.Name == "mcp listeners" {
			found = true
			if check.Status != "ok" || !strings.Contains(check.Detail, "tools on 127.0.0.1:18090") {
				t.Fatalf("doctor mcp check: %+v", check)
			}
		}
	}
	if !found {
		t.Fatal("doctor has no mcp listeners check")
	}
	t.Setenv("CURLIX_AGENT_MCP_LISTENERS", "not json")
	found = false
	for _, check := range Doctor(RoleAgent) {
		if check.Name == "mcp listeners" && check.Status == "error" {
			found = true
		}
	}
	if !found {
		t.Fatal("doctor did not flag unparseable mcp listeners")
	}
}

func TestMCPListenersMinimalYAML(t *testing.T) {
	// No secret refs at all: optional tokens resolve to empty.
	values, _, _, err := ParseConfigYAML([]byte(`
agent:
  mcpListeners:
    - name: bare
      listen: "127.0.0.1:18091"
      upstream: http://127.0.0.1:18092/mcp
      callers:
        - name: agent-1
`))
	if err != nil {
		t.Fatalf("ParseConfigYAML: %v", err)
	}
	if !strings.Contains(values["CURLIX_AGENT_MCP_LISTENERS"].value, `"name":"bare"`) {
		t.Fatalf("minimal listeners: %s", values["CURLIX_AGENT_MCP_LISTENERS"].value)
	}
}
