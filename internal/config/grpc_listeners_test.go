package config

import (
	"strings"
	"testing"
)

func TestGRPCListenersYAML(t *testing.T) {
	t.Setenv("DEMO_GRPC_CALLER_TOKEN", "reader-token-0123456789abcdef")
	t.Setenv("DEMO_GRPC_APPROVER_TOKEN", "approver-token-0123456789abcd")
	t.Setenv("DEMO_GRPC_UPSTREAM_TOKEN", "upstream-token-0123456789abcd")
	raw := []byte(`
agent:
  grpcListeners:
    - name: demo-grpc
      listen: "127.0.0.1:18082"
      upstream: 127.0.0.1:50051
      upstreamToken: {env: DEMO_GRPC_UPSTREAM_TOKEN}
      approverToken: {env: DEMO_GRPC_APPROVER_TOKEN}
      approverListen: "127.0.0.1:18083"
      approvalTtl: 10m
      maxPending: 8
      maxMessageBytes: 1048576
      upstreamTls: true
      upstreamInsecureSkipVerify: true
      upstreamCaFile: /etc/curlix/ca.pem
      upstreamServerName: api.internal
      callers:
        - name: reader-agent
          requireGrant: true
          token: {env: DEMO_GRPC_CALLER_TOKEN}
          safetyRules:
            readOnly: true
            blockedMethods: ["/shop.Admin/*"]
        - name: writer-agent
          token: {env: DEMO_GRPC_CALLER_TOKEN}
          safetyRules:
            writeAction: hold
            allowedMethods: ["/shop.Users/*"]
      analyzer:
        holdAt: 50
        blockAt: 80
      masking:
        entities: [EMAIL_ADDRESS, US_SSN]
        fields: [3, 7]
        strict: true
`)
	values, role, _, err := ParseConfigYAML(raw)
	if err != nil {
		t.Fatalf("ParseConfigYAML: %v", err)
	}
	if role != RoleSidecar {
		t.Fatalf("role %q", role)
	}
	v, ok := values["CURLIX_AGENT_GRPC_LISTENERS"]
	if !ok {
		t.Fatal("grpc listeners not resolved to CURLIX_AGENT_GRPC_LISTENERS")
	}
	for _, want := range []string{`"name":"demo-grpc"`, `"writeAction":"hold"`, `"readOnly":true`,
		"reader-token-0123456789abcdef", "upstream-token-0123456789abcd",
		`"entities":["EMAIL_ADDRESS","US_SSN"]`, `"fields":[3,7]`, `"strict":true`,
		`"analyzer":{"holdAt":50,"blockAt":80}`, `"requireGrant":true`, `"upstreamTls":true`, `"upstreamInsecureSkipVerify":true`} {
		if !strings.Contains(v.value, want) {
			t.Errorf("listeners JSON missing %s: %s", want, v.value)
		}
	}
	if !isSecretKey("CURLIX_AGENT_GRPC_LISTENERS") || !isSecretKey("CURLIX_AGENT_STATEMENT_GATE") {
		t.Error("listener/gate values carry tokens and must be treated as secret")
	}
	// Inline secrets are refused; unknown fields fail.
	if _, _, _, err := ParseConfigYAML([]byte("agent:\n  grpcListeners:\n    - name: x\n      callers:\n        - name: c\n          token: inline-secret-value-123456\n")); err == nil {
		t.Error("inline caller token must fail")
	}
	if _, _, _, err := ParseConfigYAML([]byte("agent:\n  grpcListeners:\n    - name: x\n      bogus: 1\n")); err == nil {
		t.Error("unknown grpcListeners field must fail")
	}
	// Unresolved secret refs are startup errors naming the field.
	for name, yaml := range map[string]string{
		"upstream token": "agent:\n  grpcListeners:\n    - name: a\n      upstreamToken: {env: CURLIX_TEST_UNSET_XYZ}\n",
		"approver token": "agent:\n  grpcListeners:\n    - name: a\n      approverToken: {env: CURLIX_TEST_UNSET_XYZ}\n",
		"caller token":   "agent:\n  grpcListeners:\n    - name: a\n      callers:\n        - name: c\n          token: {env: CURLIX_TEST_UNSET_XYZ}\n",
	} {
		if _, _, _, err := ParseConfigYAML([]byte(yaml)); err == nil {
			t.Errorf("%s: unset secret env must fail", name)
		}
	}
}

func TestDoctorGRPCListeners(t *testing.T) {
	covCleanEnv(t)
	t.Setenv("CURLIX_AGENT_GRPC_LISTENERS", "not json")
	covCheck(t, Doctor(RoleAgent), "grpc listeners", "error")
	t.Setenv("CURLIX_AGENT_GRPC_LISTENERS", `[{"name":"api","listen":"127.0.0.1:18082"}]`)
	covCheck(t, Doctor(RoleAgent), "grpc listeners", "ok")
}
