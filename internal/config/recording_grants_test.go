package config

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestRecordingAndAccessGrantsYAML(t *testing.T) {
	t.Setenv("DEMO_APPROVER_TOKEN", "approver-token-0123456789abcd")
	t.Setenv("DEMO_REQUESTER_TOKEN", "requester-token-0123456789abc")
	t.Setenv("DEMO_CALLER_TOKEN", "reader-token-0123456789abcdef")
	ResetResolutionForTest()
	defer ResetResolutionForTest()
	raw := []byte(`
agent:
  recording:
    dir: /var/lib/curlix/recordings
    retention: 720h
    maxSummaryBytes: 2048
  accessGrants:
    listen: "127.0.0.1:18091"
    dir: /var/lib/curlix/grants
    approverToken: {env: DEMO_APPROVER_TOKEN}
    requesterToken: {env: DEMO_REQUESTER_TOKEN}
    approverOidc:
      issuer: https://issuer.example
      audience: curlix
      groups: [approvers]
    maxTtl: 8h
    defaultTtl: 1h
    requestTtl: 24h
    resources: [demo-api]
  httpListeners:
    - name: demo-api
      listen: "127.0.0.1:18080"
      upstream: http://127.0.0.1:18081
      callers:
        - name: reader-agent
          token: {env: DEMO_CALLER_TOKEN}
          requireGrant: true
          safetyRules:
            readOnly: true
`)
	values, role, _, err := ParseConfigYAML(raw)
	if err != nil {
		t.Fatal(err)
	}
	if role != RoleAgent {
		t.Fatal(role)
	}
	var rec map[string]any
	if err := json.Unmarshal([]byte(values["CURLIX_AGENT_RECORDING"].value), &rec); err != nil {
		t.Fatal(err)
	}
	if rec["enabled"] != true || rec["dir"] != "/var/lib/curlix/recordings" ||
		rec["retention"] != "720h" || rec["maxSummaryBytes"] != float64(2048) {
		t.Fatalf("recording %v", rec)
	}
	var grants map[string]any
	if err := json.Unmarshal([]byte(values["CURLIX_AGENT_ACCESS_GRANTS"].value), &grants); err != nil {
		t.Fatal(err)
	}
	if grants["enabled"] != true || grants["listen"] != "127.0.0.1:18091" ||
		grants["approverToken"] != "approver-token-0123456789abcd" ||
		grants["requesterToken"] != "requester-token-0123456789abc" ||
		grants["maxTtl"] != "8h" || grants["defaultTtl"] != "1h" || grants["requestTtl"] != "24h" {
		t.Fatalf("grants %v", grants)
	}
	if !strings.Contains(values["CURLIX_AGENT_HTTP_LISTENERS"].value, `"requireGrant":true`) {
		t.Fatalf("listeners %s", values["CURLIX_AGENT_HTTP_LISTENERS"].value)
	}
	// Access-grants JSON is secret-bearing: redacted in config print.
	if !isSecretKey("CURLIX_AGENT_ACCESS_GRANTS") {
		t.Fatal("access grants must be a secret key")
	}
}

func TestRecordingAndAccessGrantsYAMLMinimalAndDisabled(t *testing.T) {
	ResetResolutionForTest()
	defer ResetResolutionForTest()
	values, _, _, err := ParseConfigYAML([]byte(`
agent:
  recording:
    enabled: false
  accessGrants:
    enabled: false
`))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(values["CURLIX_AGENT_RECORDING"].value, `"enabled":false`) {
		t.Fatal(values["CURLIX_AGENT_RECORDING"].value)
	}
	if !strings.Contains(values["CURLIX_AGENT_ACCESS_GRANTS"].value, `"enabled":false`) {
		t.Fatal(values["CURLIX_AGENT_ACCESS_GRANTS"].value)
	}
	// Secret ref resolution failures are startup errors.
	for _, raw := range []string{
		"agent:\n  accessGrants:\n    approverToken: {env: MISSING_APPROVER_TOKEN_XYZ}\n",
		"agent:\n  accessGrants:\n    requesterToken: {env: MISSING_REQUESTER_TOKEN_XYZ}\n",
	} {
		if _, _, _, err := ParseConfigYAML([]byte(raw)); err == nil {
			t.Fatalf("want secret ref error for %q", raw)
		}
	}
}

func TestDoctorRecordingAndAccessGrants(t *testing.T) {
	ResetResolutionForTest()
	defer ResetResolutionForTest()
	find := func(checks []Check, name string) Check {
		for _, c := range checks {
			if c.Name == name {
				return c
			}
		}
		return Check{}
	}
	t.Setenv("CURLIX_AGENT_RECORDING", `{"enabled":true,"dir":"/tmp/rec"}`)
	t.Setenv("CURLIX_AGENT_ACCESS_GRANTS", `{"enabled":true,"dir":"/tmp/grants","listen":"127.0.0.1:1"}`)
	checks := Doctor(RoleAgent)
	if c := find(checks, "recording"); c.Status != "ok" {
		t.Fatalf("recording check %+v", c)
	}
	if c := find(checks, "access grants"); c.Status != "ok" {
		t.Fatalf("grants check %+v", c)
	}
	t.Setenv("CURLIX_AGENT_RECORDING", `{bad`)
	t.Setenv("CURLIX_AGENT_ACCESS_GRANTS", `{"enabled":true}`)
	checks = Doctor(RoleAgent)
	if c := find(checks, "recording"); c.Status != "error" {
		t.Fatalf("recording parse check %+v", c)
	}
	if c := find(checks, "access grants"); c.Status != "error" {
		t.Fatalf("grants dir check %+v", c)
	}
	t.Setenv("CURLIX_AGENT_RECORDING", `{"enabled":false}`)
	t.Setenv("CURLIX_AGENT_ACCESS_GRANTS", `{bad`)
	checks = Doctor(RoleAgent)
	if c := find(checks, "recording"); c.Status != "ok" || c.Detail != "disabled" {
		t.Fatalf("recording disabled check %+v", c)
	}
	if c := find(checks, "access grants"); c.Status != "error" {
		t.Fatalf("grants parse check %+v", c)
	}
}
