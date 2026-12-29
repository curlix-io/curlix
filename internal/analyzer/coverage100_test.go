package analyzer

import "testing"

func TestCoverage100RulesAndUnusualMethod(t *testing.T) {
	r := AnalyzeSQL("DELETE FROM customers")
	names := r.Rules()
	if len(names) != 2 || names[0] != "unbounded_write" || names[1] != "write_statement" {
		t.Fatalf("rules = %v", names)
	}
	if got := (Result{}).Rules(); len(got) != 0 {
		t.Fatalf("empty rules = %v", got)
	}
	// Non-standard method fires unusual_method; safe methods do not.
	if !hasRule(AnalyzeHTTP("PROPFIND", "/things"), "unusual_method") {
		t.Fatal("unusual method not flagged")
	}
	for _, m := range []string{"GET", "HEAD", "OPTIONS"} {
		if len(AnalyzeHTTP(m, "/things").Findings) != 0 {
			t.Fatalf("%s should have no findings", m)
		}
	}
	// Threshold validation cases.
	for _, th := range []Thresholds{{HoldAt: -1}, {HoldAt: 101}, {BlockAt: -1}, {BlockAt: 101}, {HoldAt: 50, BlockAt: 50}, {HoldAt: 60, BlockAt: 50}} {
		if th.Validate() {
			t.Errorf("%+v should not validate", th)
		}
	}
}
