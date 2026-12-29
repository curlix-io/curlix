package dbexec

import (
	"context"
	"testing"

	"github.com/curlix-io/curlix/internal/agent"
	"github.com/curlix-io/curlix/internal/agent/dbquery"
)

func TestDbExecMissingTarget(t *testing.T) {
	reg := agent.NewRegistry()
	Register(reg, Options{Targets: []dbquery.Target{}})
	res := reg.Dispatch(context.Background(), agent.ToolCall{
		Name: ToolDBQueryPostgres,
		Arguments: map[string]any{
			"database":         "app",
			"connection_scope": "111",
			"statement":        "SELECT 1",
			"read_only":        true,
		},
	})
	if res["ok"] != false {
		t.Fatalf("expected ok=false: %+v", res)
	}
}

func TestDbExecMissingArgs(t *testing.T) {
	reg := agent.NewRegistry()
	Register(reg, Options{})
	res := reg.Dispatch(context.Background(), agent.ToolCall{
		Name: ToolDBQueryPostgres,
		Arguments: map[string]any{
			"database": "app",
		},
	})
	if res["ok"] != false {
		t.Fatalf("expected ok=false: %+v", res)
	}
}

func TestRegistryHasDbQueryTools(t *testing.T) {
	reg := agent.NewRegistry()
	Register(reg, Options{})
	for _, name := range []string{ToolDBQueryPostgres, ToolDBQueryMySQL, ToolDBQueryMongo, ToolDBQuerySnowflake} {
		if !reg.Has(name) {
			t.Fatalf("missing %s", name)
		}
	}
}

func TestDbExecSnowflakeMissingTarget(t *testing.T) {
	reg := agent.NewRegistry()
	Register(reg, Options{Targets: []dbquery.Target{}})
	res := reg.Dispatch(context.Background(), agent.ToolCall{
		Name: ToolDBQuerySnowflake,
		Arguments: map[string]any{
			"database":         "app",
			"connection_scope": "111",
			"statement":        "SELECT 1",
			"read_only":        true,
		},
	})
	if res["ok"] != false {
		t.Fatalf("expected ok=false: %+v", res)
	}
	if res["tool"] != ToolDBQuerySnowflake {
		t.Fatalf("expected tool=%s: %+v", ToolDBQuerySnowflake, res)
	}
}
