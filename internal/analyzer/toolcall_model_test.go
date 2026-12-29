package analyzer

import (
	"errors"
	"strings"
	"testing"
)

func TestAnalyzeToolCallScoresAndNeverRecordsValues(t *testing.T) {
	low := AnalyzeToolCall(ToolCallInput{Tool: "read_customer", ArgumentKeys: []string{"id"}, StringValues: []string{"42"}})
	if low.Score != 0 || low.Level != "low" {
		t.Fatalf("low = %+v", low)
	}
	high := AnalyzeToolCall(ToolCallInput{
		Tool:         "delete_customers",
		ArgumentKeys: []string{"ssn", "records", "ssn"},
		StringValues: []string{"all", "https://example.invalid/x", "a; rm -rf /", "DELETE FROM customers"},
	})
	if high.Score < 80 || high.Level != "critical" {
		t.Fatalf("high = %+v", high)
	}
	for _, want := range []string{"destructive_tool", "sensitive_argument_key", "bulk_argument_key", "sql_in_argument", "shell_metacharacters", "external_url_argument", "unbounded_scope_argument"} {
		found := false
		for _, r := range high.Rules() {
			if r == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("missing rule %s in %v", want, high.Rules())
		}
	}
	for _, f := range high.Findings {
		if strings.Contains(f.Detail, "example.invalid") || strings.Contains(f.Detail, "rm -rf") {
			t.Fatalf("finding leaked payload: %+v", f)
		}
	}
	// Each tool-name family fires.
	for tool, rule := range map[string]string{
		"grant_role": "privilege_tool", "run_shell": "shell_tool",
		"export_rows": "export_tool", "send_email": "outbound_tool",
		"update_record": "write_tool",
	} {
		got := AnalyzeToolCall(ToolCallInput{Tool: tool})
		ok := false
		for _, r := range got.Rules() {
			ok = ok || r == rule
		}
		if !ok {
			t.Fatalf("%s missing %s: %+v", tool, rule, got)
		}
	}
	// SQL points cap at 60.
	capped := AnalyzeToolCall(ToolCallInput{Tool: "read_x", StringValues: []string{"DROP TABLE customers; DELETE FROM customers"}})
	for _, f := range capped.Findings {
		if f.Rule == "sql_in_argument" && f.Points != 60 {
			t.Fatalf("sql points = %d, want cap 60", f.Points)
		}
	}
}

func TestCombineModelNeverLowersFloorAndFailsClosed(t *testing.T) {
	floor := AnalyzeSQL("DELETE FROM customers") // unbounded write
	if floor.Score == 0 {
		t.Fatal("floor score is zero")
	}
	if got := CombineModel(floor, 0, nil); got.Score != floor.Score {
		t.Fatalf("model lowered floor: %+v vs %+v", got, floor)
	}
	if got := CombineModel(floor, floor.Score, nil); got.Score != floor.Score {
		t.Fatalf("equal model changed floor: %+v", got)
	}
	raised := CombineModel(Result{Score: 10, Level: "low"}, 65, nil)
	if raised.Score != 65 || raised.Level != "high" {
		t.Fatalf("raised = %+v", raised)
	}
	for _, tc := range []struct {
		score int
		err   error
	}{{0, errors.New("down")}, {-1, nil}, {101, nil}} {
		got := CombineModel(Result{Score: 10, Level: "low"}, tc.score, tc.err)
		if got.Score != 80 || got.Level != "critical" {
			t.Fatalf("fail-closed(%d,%v) = %+v", tc.score, tc.err, got)
		}
	}
	// A floor above the fail-closed level stays.
	if got := CombineModel(Result{Score: 95, Level: "critical"}, 0, errors.New("down")); got.Score != 95 {
		t.Fatalf("floor above fail-closed lowered: %+v", got)
	}
	// Thresholds: raised score holds for a human; floor block still blocks.
	th := Thresholds{HoldAt: 50, BlockAt: 90}
	if th.Decide(raised.Score) != ActionHold || th.Decide(95) != ActionBlock {
		t.Fatal("threshold decisions wrong")
	}
}
