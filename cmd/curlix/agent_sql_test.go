package main

import (
	"context"
	"errors"
	"testing"

	"github.com/curlix-io/curlix/internal/sqllistener"
)

const validSQLListeners = `[{"name":"analytics","dialect":"clickhouse","listen":"127.0.0.1:18123","upstream":"http://clickhouse.internal:8123","clientToken":"client-token-0123456789","upstreamUser":"svc"}]`

func TestRunAgentSQLListenerConfigErrorAndValidate(t *testing.T) {
	env := setupCmdTest(t)
	installNotify(t)

	t.Setenv("CURLIX_AGENT_SQL_LISTENERS", "{not json")
	requireCode(t, runAgent(nil), 2, env)
	requireContains(t, env.err.String(), "curlix agent:", "agent sql listeners error")

	t.Setenv("CURLIX_AGENT_SQL_LISTENERS", validSQLListeners)
	env.out.Reset()
	requireCode(t, runAgent([]string{"--validate"}), 0, env)
	requireContains(t, env.out.String(), "sql_listeners=1", "validate sql listeners")
}

func TestRunAgentSQLListenerFailureStopsAgent(t *testing.T) {
	env := setupCmdTest(t)
	installNotify(t)
	t.Setenv("CURLIX_AGENT_GATEWAY", "enroll.example.com:8010")
	t.Setenv("CURLIX_AGENT_SQL_LISTENERS", validSQLListeners)

	sqlListenersRun = func(_ context.Context, cfgs []sqllistener.Config, opts sqllistener.Options) error {
		if len(cfgs) != 1 || cfgs[0].Name != "analytics" || cfgs[0].Dialect != "clickhouse" || opts.Audit == nil {
			t.Errorf("sql listener wiring: cfgs=%+v opts=%+v", cfgs, opts)
		}
		return errors.New("sql boom")
	}
	stubAgentTransport(t, func(ctx context.Context) error {
		<-ctx.Done()
		return ctx.Err()
	})
	requireCode(t, runAgent(nil), 0, env)
	requireContains(t, env.err.String(), "sql listener ended", "sql failure log")
	requireContains(t, env.err.String(), "sql boom", "sql failure detail")
}

func TestRunAgentSQLListenerOnlyStandalone(t *testing.T) {
	env := setupCmdTest(t)
	installNotify(t)
	t.Setenv("CURLIX_AGENT_SQL_LISTENERS", validSQLListeners)
	sqlListenersRun = func(context.Context, []sqllistener.Config, sqllistener.Options) error {
		return errors.New("sql boom")
	}
	requireCode(t, runAgent(nil), 0, env)
	requireContains(t, env.err.String(), "sql listener ended", "sql-only failure log")
}
