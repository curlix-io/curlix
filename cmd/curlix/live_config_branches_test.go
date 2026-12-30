package main

import (
	"context"
	"errors"
	"log/slog"
	"testing"
)

// Startup branches for the analyzer/approvers blocks and live
// config (telemetry/trust) in agent and gateway modes: a bad block
// is exit 2, never silently off.
func TestAgentGatewayLiveConfigBranches(t *testing.T) {
	env := setupCmdTest(t)
	installNotify(t)

	t.Setenv("CURLIX_AGENT_ANALYZER", "{not json")
	requireCode(t, runAgent(nil), 2, env)
	t.Setenv("CURLIX_AGENT_ANALYZER", "")

	t.Setenv("CURLIX_AGENT_APPROVERS", "{not json")
	requireCode(t, runAgent(nil), 2, env)
	t.Setenv("CURLIX_AGENT_APPROVERS", "")

	// Bad telemetry endpoint via env escape hatch: validate fails
	// in both modes.
	t.Setenv("CURLIX_AGENT_TELEMETRY_OTLP_ENDPOINT", "http://otel.example.com:4318")
	requireCode(t, runAgent(nil), 2, env)
	requireCode(t, runGateway(nil), 2, env)
	t.Setenv("CURLIX_AGENT_TELEMETRY_OTLP_ENDPOINT", "")

	// Live-config start failure (defensive seam) is exit 2 in both
	// modes. Agent needs a listener to reach startup; gateway
	// reaches it directly.
	old := startLiveConfigFn
	startLiveConfigFn = func(context.Context, string, *slog.Logger, *slog.Logger, *slog.LevelVar) error {
		return errors.New("live config boom")
	}
	defer func() { startLiveConfigFn = old }()
	t.Setenv("CURLIX_AGENT_HTTP_LISTENERS", validHTTPListeners)
	requireCode(t, runAgent(nil), 2, env)
	requireCode(t, runGateway(nil), 1, env) // gatewayFail
}
