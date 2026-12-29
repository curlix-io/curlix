package config

import "strings"

// swapGatewayPort replaces :fromPort with :toPort on a host:port address.
func swapGatewayPort(addr, fromPort, toPort string) string {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return ""
	}
	if strings.HasSuffix(addr, ":"+fromPort) {
		return strings.TrimSuffix(addr, ":"+fromPort) + ":" + toPort
	}
	if !strings.Contains(addr, ":") {
		return addr + ":" + toPort
	}
	return addr
}

// NormalizeAgent fills derived Query gateway settings from the agent gateway when
// CURLIX_AGENT_GATEWAY_AUTO is enabled (default) and Query dispatch is configured.
func NormalizeAgent(e *Agent) {
	if e == nil {
		return
	}
	wantQuery := strings.TrimSpace(e.QueryTargetsJSON) != "" ||
		strings.TrimSpace(e.QueryEnrollmentToken) != "" ||
		strings.TrimSpace(e.QueryGateway) != ""
	if !wantQuery {
		return
	}
	if !truthy(env("CURLIX_AGENT_GATEWAY_AUTO", "1")) {
		return
	}
	if strings.TrimSpace(e.QueryGateway) == "" && strings.TrimSpace(e.GatewayAddr) != "" {
		if strings.HasSuffix(e.GatewayAddr, ":8010") {
			e.QueryGateway = muxAddr(e.GatewayAddr, "gateway")
		} else {
			e.QueryGateway = swapGatewayPort(e.GatewayAddr, "7100", "7200")
		}
	}
	if strings.TrimSpace(e.QueryEnrollGateway) == "" {
		if strings.HasSuffix(e.GatewayAddr, ":8010") {
			e.QueryEnrollGateway = muxAddr(e.GatewayAddr, "gateway")
		} else if strings.TrimSpace(e.EnrollTarget) != "" {
			e.QueryEnrollGateway = swapGatewayPort(e.EnrollTarget, "7101", "7201")
		} else if strings.TrimSpace(e.GatewayAddr) != "" {
			e.QueryEnrollGateway = swapGatewayPort(e.GatewayAddr, "7100", "7201")
		}
	}
	if strings.TrimSpace(e.QueryEnrollmentToken) == "" {
		e.QueryEnrollmentToken = e.EnrollToken
	}
	if strings.TrimSpace(e.QueryAgentID) == "" {
		e.QueryAgentID = e.AgentID
	}
}
