package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSQLListenersYAML(t *testing.T) {
	t.Setenv("DEMO_CLIENT_TOKEN", "client-token-0123456789abcdef")
	t.Setenv("DEMO_UPSTREAM_PASSWORD", "upstream-password")
	t.Setenv("DEMO_APPROVER_TOKEN", "approver-token-0123456789abcd")
	tokenFile := filepath.Join(t.TempDir(), "upstream-token")
	if err := os.WriteFile(tokenFile, []byte("upstream-bearer\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	raw := []byte(`
agent:
  sqlListeners:
    - name: analytics
      dialect: clickhouse
      listen: "127.0.0.1:18123"
      upstream: http://clickhouse.internal:8123
      clientToken: {env: DEMO_CLIENT_TOKEN}
      upstreamUser: svc
      upstreamPassword: {env: DEMO_UPSTREAM_PASSWORD}
      upstreamDatabase: analytics
      writeAction: hold
      masking:
        entities: [EMAIL_ADDRESS]
        fields: [ssn]
      statementGate:
        holdAt: 40
        blockAt: 90
        approverToken: {env: DEMO_APPROVER_TOKEN}
        approverListen: "127.0.0.1:18090"
        approvalTtl: 10m
        maxPending: 8
      maxRequestBytes: 1048576
      maxResponseBytes: 16777216
      upstreamTimeout: 30s
      upstreamInsecureSkipVerify: true
    - name: hr
      dialect: spanner
      listen: "127.0.0.1:18081"
      upstream: https://spanner.googleapis.com
      clientToken: {env: DEMO_CLIENT_TOKEN}
      upstreamToken: {file: ` + tokenFile + `}
      masking:
        enabled: false
`)
	values, role, _, err := ParseConfigYAML(raw)
	if err != nil {
		t.Fatalf("ParseConfigYAML: %v", err)
	}
	if role != RoleSidecar {
		t.Fatalf("role %q", role)
	}
	v, ok := values["CURLIX_AGENT_SQL_LISTENERS"]
	if !ok {
		t.Fatal("sql listeners not resolved to CURLIX_AGENT_SQL_LISTENERS")
	}
	for _, want := range []string{
		`"name":"analytics"`, `"dialect":"clickhouse"`, `"writeAction":"hold"`,
		"client-token-0123456789abcdef", "upstream-password", "upstream-bearer",
		`"upstreamDatabase":"analytics"`, `"statementGate":{"holdAt":40,"blockAt":90`,
		`"approvalTtl":"10m"`, `"maxPending":8`, `"maxRequestBytes":1048576`,
		`"upstreamTimeout":"30s"`, `"upstreamInsecureSkipVerify":true`,
		`"dialect":"spanner"`, `"enabled":false`,
	} {
		if !strings.Contains(v.value, want) {
			t.Errorf("listeners JSON missing %s: %s", want, v.value)
		}
	}
	if !isSecretKey("CURLIX_AGENT_SQL_LISTENERS") {
		t.Error("sql listeners value carries secrets and must be treated as secret")
	}
	if _, _, _, err := ParseConfigYAML([]byte("agent:\n  sqlListeners:\n    - name: x\n      bogus: 1\n")); err == nil {
		t.Error("unknown sqlListeners field must fail")
	}
	// Inline secrets are refused: secret refs only.
	inline := "agent:\n  sqlListeners:\n    - name: x\n      clientToken: hunter2\n"
	if _, _, _, err := ParseConfigYAML([]byte(inline)); err == nil {
		t.Error("inline clientToken must fail")
	}
}

func TestSQLListenersYAMLSecretErrors(t *testing.T) {
	base := func(secret string) string {
		return "agent:\n  sqlListeners:\n    - name: x\n      dialect: clickhouse\n      listen: \"127.0.0.1:18123\"\n      upstream: http://ch:8123\n" + secret
	}
	cases := map[string]string{
		"clientToken":      "      clientToken: {env: CURLIX_TEST_UNSET_XYZ}\n",
		"upstreamPassword": "      clientToken: {env: DEMO_CLIENT_TOKEN}\n      upstreamPassword: {env: CURLIX_TEST_UNSET_XYZ}\n",
		"upstreamToken":    "      clientToken: {env: DEMO_CLIENT_TOKEN}\n      upstreamToken: {env: CURLIX_TEST_UNSET_XYZ}\n",
		"approverToken":    "      clientToken: {env: DEMO_CLIENT_TOKEN}\n      statementGate:\n        holdAt: 40\n        approverToken: {env: CURLIX_TEST_UNSET_XYZ}\n        approverListen: \"127.0.0.1:18090\"\n",
	}
	t.Setenv("DEMO_CLIENT_TOKEN", "client-token-0123456789abcdef")
	for name, secret := range cases {
		if _, _, _, err := ParseConfigYAML([]byte(base(secret))); err == nil ||
			!strings.Contains(err.Error(), name) {
			t.Errorf("%s secret error: %v", name, err)
		}
	}
}

func TestDoctorSQLListeners(t *testing.T) {
	covCleanEnv(t)
	t.Setenv("CURLIX_AGENT_SQL_LISTENERS", "not json")
	covCheck(t, Doctor(RoleAgent), "sql listeners", "error")
	t.Setenv("CURLIX_AGENT_SQL_LISTENERS", `[{"name":"analytics","dialect":"clickhouse","listen":"127.0.0.1:18123"}]`)
	checks := Doctor(RoleAgent)
	covCheck(t, checks, "sql listeners", "ok")
	for _, c := range checks {
		if c.Name == "upstream" {
			t.Errorf("sql-listener-only agent should not warn about upstream: %+v", checks)
		}
	}
}
