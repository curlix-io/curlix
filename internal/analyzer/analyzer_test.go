package analyzer

import (
	"strings"
	"testing"
)

func hasRule(r Result, name string) bool {
	for _, f := range r.Findings {
		if f.Rule == name {
			return true
		}
	}
	return false
}

func TestAnalyzeSQLScores(t *testing.T) {
	cases := []struct {
		sql      string
		minScore int
		level    string
		rules    []string
	}{
		{"SELECT id, email FROM customers WHERE id = 1 LIMIT 10", 0, "low", nil},
		{"SELECT * FROM customers", 25, "medium", []string{"select_star", "unbounded_read"}},
		{"SELECT full_name, email, ssn FROM customers LIMIT 3", 25, "medium", []string{"sensitive_object"}},
		{"DELETE FROM customers", 65, "high", []string{"write_statement", "unbounded_write"}},
		{"DELETE FROM customers WHERE id = 1", 20, "low", []string{"write_statement"}},
		{"DROP TABLE customers", 60, "high", []string{"destructive_ddl"}},
		{"GRANT ALL ON customers TO app", 55, "high", []string{"privilege_change"}},
		{"SELECT password FROM users WHERE id = 1", 25, "medium", []string{"sensitive_object"}},
		{"SELECT id FROM t WHERE x = 'drop table users; delete'", 0, "low", nil},
		{"SELECT 1; DROP TABLE t", 85, "critical", []string{"multiple_statements", "destructive_ddl"}},
		{"COPY customers TO PROGRAM 'curl example.invalid'", 95, "critical", []string{"external_program"}},
	}
	for _, c := range cases {
		r := AnalyzeSQL(c.sql)
		if r.Score < c.minScore || r.Level != c.level {
			t.Errorf("%q: score=%d level=%s, want >=%d %s (%v)", c.sql, r.Score, r.Level, c.minScore, c.level, r.Rules())
		}
		for _, name := range c.rules {
			if !hasRule(r, name) {
				t.Errorf("%q: missing rule %s in %v", c.sql, name, r.Rules())
			}
		}
		if c.rules == nil && len(r.Findings) != 0 {
			t.Errorf("%q: want no findings, got %v", c.sql, r.Rules())
		}
		// Findings must never echo statement text.
		for _, f := range r.Findings {
			if strings.Contains(f.Detail, "customers") {
				t.Errorf("%q: finding detail leaks statement text: %q", c.sql, f.Detail)
			}
		}
	}
}

func TestAnalyzeHTTPScores(t *testing.T) {
	cases := []struct {
		method, path string
		score        int
		level        string
	}{
		{"GET", "/health", 0, "low"},
		{"GET", "/customers", 20, "low"},
		{"POST", "/customers", 40, "medium"},
		{"DELETE", "/customers/1", 65, "high"},
		{"GET", "/admin/keys", 75, "high"},
		{"POST", "/reports/export", 55, "high"},
		{"DELETE", "/admin/keys/1", 100, "critical"},
	}
	for _, c := range cases {
		r := AnalyzeHTTP(c.method, c.path)
		if r.Score != c.score || r.Level != c.level {
			t.Errorf("%s %s: score=%d level=%s rules=%v, want %d %s", c.method, c.path, r.Score, r.Level, r.Rules(), c.score, c.level)
		}
	}
}

func TestThresholdsDecideAndValidate(t *testing.T) {
	if (Thresholds{}).Decide(100) != ActionAllow {
		t.Fatal("zero thresholds must be audit-only")
	}
	th := Thresholds{HoldAt: 50, BlockAt: 80}
	for score, want := range map[int]Action{49: ActionAllow, 50: ActionHold, 79: ActionHold, 80: ActionBlock, 100: ActionBlock} {
		if got := th.Decide(score); got != want {
			t.Errorf("Decide(%d)=%s want %s", score, got, want)
		}
	}
	for _, bad := range []Thresholds{{HoldAt: -1}, {BlockAt: 101}, {HoldAt: 80, BlockAt: 80}, {HoldAt: 90, BlockAt: 80}} {
		if bad.Validate() {
			t.Errorf("%+v should be invalid", bad)
		}
	}
	if !th.Validate() || !(Thresholds{HoldAt: 50}).Validate() {
		t.Fatal("valid thresholds rejected")
	}
}
