package main

import (
	"context"
	"errors"
	"testing"

	"github.com/curlix-io/curlix/internal/mcplistener"
)

const validMCPListeners = `[{"name":"tools","listen":"127.0.0.1:18090","upstream":"https://tools.internal/mcp","callers":[{"name":"agent-1","token":"caller-token-0123456789"}],"tools":[{"name":"read_*","action":"allow"},{"name":"export_*","action":"hold"}]}]`

func TestRunAgentMCPListeners(t *testing.T) {
	env := setupCmdTest(t)
	installNotify(t)

	// Help names the MCP listener and its docs.
	requireCode(t, runAgent([]string{"--help"}), 0, env)
	requireContains(t, env.out.String(), "agent.mcpListeners", "agent help mcp")
	requireContains(t, env.out.String(), "docs/mcp-listener.md", "agent help mcp docs")

	// Malformed MCP listener config is a startup error.
	t.Setenv("CURLIX_AGENT_MCP_LISTENERS", "{not json")
	requireCode(t, runAgent(nil), 2, env)
	requireContains(t, env.err.String(), "curlix agent:", "agent mcp listeners error")

	// Validate reports the MCP listener count.
	t.Setenv("CURLIX_AGENT_MCP_LISTENERS", validMCPListeners)
	env.out.Reset()
	requireCode(t, runAgent([]string{"--validate"}), 0, env)
	requireContains(t, env.out.String(), "grpc_listeners=0 mcp_listeners=1", "validate mcp count")
}

func TestRunAgentMCPListenerOnlyFailureStopsAgent(t *testing.T) {
	env := setupCmdTest(t)
	installNotify(t)
	t.Setenv("CURLIX_AGENT_MCP_LISTENERS", validMCPListeners)
	mcpListenersRun = func(_ context.Context, cfgs []mcplistener.Config, opts mcplistener.Options) error {
		if len(cfgs) != 1 || cfgs[0].Name != "tools" || opts.Audit == nil {
			t.Errorf("mcp listener wiring: cfgs=%+v audit=%v", cfgs, opts.Audit)
		}
		return errors.New("mcp boom")
	}
	// No call-home gateway: the MCP listener alone keeps the agent alive
	// until its failure stops the process cleanly.
	requireCode(t, runAgent(nil), 0, env)
	requireContains(t, env.err.String(), "mcp listener ended", "mcp failure log")
	requireContains(t, env.err.String(), "mcp boom", "mcp failure detail")
}
