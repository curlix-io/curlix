package dbexec

import (
	"context"
	"strings"
	"testing"

	"github.com/curlix-io/curlix/internal/agent/dbquery"
	"github.com/curlix-io/curlix/internal/mask"
)

func planExecutor() Executor {
	return New(Options{
		Targets: []dbquery.Target{{DBType: "postgres", DatabaseName: "app", Host: "127.0.0.1:1", User: "u", Password: "p", SSLMode: "disable"}},
		Masker:  mask.Noop{},
	})
}

// A strict plan with no live masking chain must error from the tool handler without executing.
func TestRun_StrictMaskingPlanFailsClosed(t *testing.T) {
	e := planExecutor()
	res, err := e.runPostgres(context.Background(), map[string]any{
		"database":  "app",
		"statement": "SELECT salary AS s FROM employees",
		"masking_plan": map[string]any{
			"version": 1, "strict": true,
			"outputs": []any{map[string]any{"name": "s", "source": "salary"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res["ok"] == true || !strings.Contains(res["error"].(string), "masking_plan") {
		t.Fatalf("expected masking_plan error result, got %v", res)
	}
}

func TestRun_InvalidMaskingPlanRejected(t *testing.T) {
	e := planExecutor()
	res, err := e.runPostgres(context.Background(), map[string]any{
		"database": "app", "statement": "SELECT 1", "masking_plan": `{"version":"banana"}`,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res["ok"] == true || !strings.Contains(res["error"].(string), "masking_plan") {
		t.Fatalf("expected masking_plan error result, got %v", res)
	}
}

// Write path: a strict plan over unknown lineage fails before the write executes.
func TestRunWrite_StrictMaskingPlanFailsClosed(t *testing.T) {
	e := planExecutor()
	res, err := e.runWrite(context.Background(), map[string]any{
		"db_type": "postgres", "database": "app",
		"statement": "UPDATE employees SET salary = 1 RETURNING salary AS s",
		"masking_plan": map[string]any{
			"version": 1, "strict": true, "unknown_lineage": true,
			"classified_sources": []any{"salary"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res["ok"] == true || !strings.Contains(res["error"].(string), "masking_plan") {
		t.Fatalf("expected masking_plan error result, got %v", res)
	}
}
