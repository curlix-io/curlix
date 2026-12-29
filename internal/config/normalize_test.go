package config

import "testing"

func TestSwapGatewayPort(t *testing.T) {
	cases := []struct {
		addr, from, to, want string
	}{
		{"", "7100", "7200", ""},
		{"gw.internal:7100", "7100", "7200", "gw.internal:7200"},
		{"gw.internal:9999", "7100", "7200", "gw.internal:9999"},
		{"gw.internal", "7100", "7200", "gw.internal:7200"},
	}
	for _, c := range cases {
		if got := swapGatewayPort(c.addr, c.from, c.to); got != c.want {
			t.Errorf("swapGatewayPort(%q, %q, %q) = %q, want %q", c.addr, c.from, c.to, got, c.want)
		}
	}
}

func TestNormalizeAgentNilIsNoop(t *testing.T) {
	NormalizeAgent(nil) // must not panic
}

func TestNormalizeAgentSkipsWhenQueryNotWanted(t *testing.T) {
	e := &Agent{GatewayAddr: "gw:7100"}
	NormalizeAgent(e)
	if e.QueryGateway != "" {
		t.Fatalf("expected QueryGateway to remain empty when no query signal is present, got %q", e.QueryGateway)
	}
}

func TestNormalizeAgentSkipsWhenAutoDisabled(t *testing.T) {
	t.Setenv("CURLIX_AGENT_GATEWAY_AUTO", "0")
	e := &Agent{GatewayAddr: "gw:7100", QueryTargetsJSON: `[{"name":"x"}]`}
	NormalizeAgent(e)
	if e.QueryGateway != "" {
		t.Fatalf("expected QueryGateway untouched when CURLIX_AGENT_GATEWAY_AUTO=0, got %q", e.QueryGateway)
	}
}

func TestNormalizeAgentDerivesQueryGatewayFromGatewayAddr(t *testing.T) {
	e := &Agent{GatewayAddr: "gw.internal:7100", QueryTargetsJSON: `[{"name":"x"}]`}
	NormalizeAgent(e)
	if e.QueryGateway != "gw.internal:7200" {
		t.Fatalf("expected derived query gateway, got %q", e.QueryGateway)
	}
}

func TestNormalizeAgentDoesNotOverrideExplicitQueryGateway(t *testing.T) {
	e := &Agent{GatewayAddr: "gw.internal:7100", QueryGateway: "explicit:7200"}
	NormalizeAgent(e)
	if e.QueryGateway != "explicit:7200" {
		t.Fatalf("expected explicit QueryGateway to be preserved, got %q", e.QueryGateway)
	}
}

func TestNormalizeAgentDerivesQueryEnrollGatewayFromEnrollTarget(t *testing.T) {
	e := &Agent{GatewayAddr: "gw:7100", EnrollTarget: "enroll.internal:7101", QueryGateway: "query:7200"}
	NormalizeAgent(e)
	if e.QueryEnrollGateway != "enroll.internal:7201" {
		t.Fatalf("expected enroll gateway derived from EnrollTarget, got %q", e.QueryEnrollGateway)
	}
}

func TestNormalizeAgentDerivesQueryEnrollGatewayFromGatewayAddrWhenNoEnrollTarget(t *testing.T) {
	e := &Agent{GatewayAddr: "gw.internal:7100", QueryGateway: "query:7200"}
	NormalizeAgent(e)
	if e.QueryEnrollGateway != "gw.internal:7201" {
		t.Fatalf("expected enroll gateway derived from GatewayAddr, got %q", e.QueryEnrollGateway)
	}
}

func TestNormalizeAgentPropagatesEnrollTokenAndAgentID(t *testing.T) {
	e := &Agent{GatewayAddr: "gw:7100", QueryGateway: "query:7200", EnrollToken: "tok", AgentID: "agent-1"}
	NormalizeAgent(e)
	if e.QueryEnrollmentToken != "tok" {
		t.Fatalf("expected QueryEnrollmentToken to fall back to EnrollToken, got %q", e.QueryEnrollmentToken)
	}
	if e.QueryAgentID != "agent-1" {
		t.Fatalf("expected QueryAgentID to fall back to AgentID, got %q", e.QueryAgentID)
	}
}

func TestNormalizeAgentDoesNotOverrideExplicitQueryFields(t *testing.T) {
	e := &Agent{
		GatewayAddr:          "gw:7100",
		QueryGateway:         "query:7200",
		EnrollToken:          "tok",
		QueryEnrollmentToken: "explicit-token",
		AgentID:              "agent-1",
		QueryAgentID:         "explicit-agent",
	}
	NormalizeAgent(e)
	if e.QueryEnrollmentToken != "explicit-token" || e.QueryAgentID != "explicit-agent" {
		t.Fatalf("expected explicit query fields preserved, got token=%q agent=%q", e.QueryEnrollmentToken, e.QueryAgentID)
	}
}
