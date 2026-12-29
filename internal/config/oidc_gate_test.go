package config

import (
	"strings"
	"testing"
)

// TestOIDCAndStatementGateYAML: oidc callers/approver and the
// statement gate round-trip from nested YAML to their JSON env forms.
func TestOIDCAndStatementGateYAML(t *testing.T) {
	t.Setenv("CURLIX_TEST_APPROVER", "approver-token-123456")
	values, _, _, err := ParseConfigYAML([]byte(`
agent:
  dbType: mssql
  statementGate:
    holdAt: 25
    blockAt: 90
    approverToken: {env: CURLIX_TEST_APPROVER}
    approverListen: 127.0.0.1:18090
  httpListeners:
    - name: api
      listen: 127.0.0.1:18080
      upstream: https://api.internal:8443/v1
      approverOidc:
        issuer: https://idp.example.com
        audience: curlix-agent
        groups: [approvers]
      callers:
        - name: platform-agents
          oidc:
            issuer: https://idp.example.com
            audience: curlix-agent
            groups: [platform, readonly]
          safetyRules:
            writeAction: hold
`))
	if err != nil {
		t.Fatal(err)
	}
	gate := values["CURLIX_AGENT_STATEMENT_GATE"].value
	for _, want := range []string{`"holdAt":25`, `"blockAt":90`, `"approverListen":"127.0.0.1:18090"`, "approver-token-123456"} {
		if !strings.Contains(gate, want) {
			t.Errorf("statement gate JSON missing %s: %s", want, gate)
		}
	}
	listeners := values["CURLIX_AGENT_HTTP_LISTENERS"].value
	for _, want := range []string{`"oidc"`, `"issuer":"https://idp.example.com"`, `"groups":["platform","readonly"]`, `"approverOidc"`, `"groups":["approvers"]`} {
		if !strings.Contains(listeners, want) {
			t.Errorf("http listeners JSON missing %s: %s", want, listeners)
		}
	}
	if got := defaultListen("mssql"); got != ":11433" {
		t.Errorf("mssql default listen = %s", got)
	}
}
