package analyzer

import (
	"testing"
	"time"
)

func TestActionsCoverageBranches(t *testing.T) {
	a := Actions{High: RiskBlock, Medium: RiskWarn, Low: RiskAllow}
	if got := a.Decide(ActionAllow, "unknown-level"); got != ActionAllow {
		t.Errorf("unknown level uses low = %s", got)
	}
	if got := a.Decide(Action("bogus"), "low"); got != Action("bogus") {
		t.Errorf("unknown floor fails closed, kept = %s", got)
	}
	tr := Trigger{Any: true, Exclude: &TriggerExclude{Resources: []string{"prod-*"}}}
	if tr.Matches("select", "t", "prod-db") || !tr.Matches("select", "t", "dev") {
		t.Error("exclude by resource must win")
	}
	if (Trigger{Operations: []string{"[bad"}}).Matches("delete", "", "") {
		t.Error("invalid glob must not match")
	}
	now := time.Unix(1_700_000_000, 0)
	l := NewLimiter(Budget{CacheTTL: time.Minute, CacheMaxEntries: 1})
	l.cache["x"] = cacheEntry{score: 1, expires: now.Add(time.Minute)}
	l.cache["y"] = cacheEntry{score: 2, expires: now.Add(time.Minute)}
	l.CachePut("z", 3, now) // evicts z (only ordered entry), then order empty
	if len(l.cache) != 2 {
		t.Errorf("cache len = %d, want 2", len(l.cache))
	}
}
