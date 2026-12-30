package analyzer

import (
	"testing"
	"time"
)

func TestActionsDecideNeverLowersFloor(t *testing.T) {
	a := Actions{High: RiskBlock, Medium: RiskWarn, Low: RiskAllow}
	cases := []struct {
		floor Action
		level string
		want  Action
	}{
		{ActionAllow, "critical", ActionBlock},
		{ActionAllow, "high", ActionBlock},
		{ActionAllow, "medium", ActionWarn},
		{ActionAllow, "low", ActionAllow},
		{ActionBlock, "low", ActionBlock},  // model cannot lower the floor
		{ActionHold, "medium", ActionHold}, // warn cannot loosen a hold
		{ActionHold, "high", ActionBlock},  // model can tighten
		{ActionWarn, "low", ActionWarn},
	}
	for _, c := range cases {
		if got := a.Decide(c.floor, c.level); got != c.want {
			t.Errorf("Decide(%s,%s) = %s, want %s", c.floor, c.level, got, c.want)
		}
	}
	// Defaults: high holds for approval, medium warns, low allows.
	d := Actions{}
	if got := d.Decide(ActionAllow, "high"); got != ActionHold {
		t.Errorf("default high = %s, want hold", got)
	}
	if got := d.Decide(ActionAllow, "medium"); got != ActionWarn {
		t.Errorf("default medium = %s, want warn", got)
	}
	if got := d.Decide(ActionAllow, "low"); got != ActionAllow {
		t.Errorf("default low = %s, want allow", got)
	}
}

func TestRiskActionMappingAndValidity(t *testing.T) {
	for a, want := range map[RiskAction]Action{
		RiskAllow: ActionAllow, RiskWarn: ActionWarn,
		RiskRequireApproval: ActionHold, RiskBlock: ActionBlock,
	} {
		if !a.Valid() || a.ToAction() != want {
			t.Errorf("%s: valid=%v action=%s, want %s", a, a.Valid(), a.ToAction(), want)
		}
	}
	if RiskAction("maybe").Valid() {
		t.Error("unknown action must be invalid")
	}
	if RiskAction("maybe").ToAction() != ActionBlock || RiskAction("maybe").Severity() != 3 {
		t.Error("unknown action must fail closed as block")
	}
	if !(RiskAllow.Severity() < RiskWarn.Severity() &&
		RiskWarn.Severity() < RiskRequireApproval.Severity() &&
		RiskRequireApproval.Severity() < RiskBlock.Severity()) {
		t.Error("severity order allow<warn<require_approval<block")
	}
}

func TestOnModelErrorFailsClosedByDefault(t *testing.T) {
	if got := OnModelError(ActionAllow, false); got != ActionBlock {
		t.Errorf("fail closed = %s, want block", got)
	}
	if got := OnModelError(ActionHold, true); got != ActionHold {
		t.Errorf("fail open keeps floor = %s, want hold", got)
	}
}

func TestTriggerMatches(t *testing.T) {
	tr := Trigger{
		Operations: []string{"delete", "update"},
		Tables:     []string{"payments_*"},
		Resources:  []string{"prod-db"},
		Exclude:    &TriggerExclude{Tables: []string{"payments_archive"}},
	}
	cases := []struct {
		op, table, res string
		want           bool
	}{
		{"DELETE", "users", "dev", true},
		{"select", "payments_2026", "dev", true},
		{"select", "users", "Prod-DB", true},
		{"select", "users", "dev", false},
		{"delete", "payments_archive", "prod-db", false}, // exclude wins
		{"", "", "", false},
	}
	for _, c := range cases {
		if got := tr.Matches(c.op, c.table, c.res); got != c.want {
			t.Errorf("Matches(%q,%q,%q) = %v, want %v", c.op, c.table, c.res, got, c.want)
		}
	}
	if !(Trigger{}).Matches("select", "t", "r") {
		t.Error("empty trigger matches everything")
	}
	if !(Trigger{Any: true}).Matches("", "", "") {
		t.Error("any trigger matches everything")
	}
	ex := Trigger{Any: true, Exclude: &TriggerExclude{Operations: []string{"select"}}}
	if ex.Matches("select", "t", "r") || !ex.Matches("delete", "t", "r") {
		t.Error("exclude must win over any")
	}
}

func TestLimiterBudgetAndCache(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	l := NewLimiter(Budget{MaxCalls: 3, RatePerMinute: 2, CacheTTL: time.Minute, CacheMaxEntries: 2})
	if !l.Reserve(now) || !l.Reserve(now) {
		t.Fatal("first two calls within rate")
	}
	if l.Reserve(now) {
		t.Fatal("third call in same minute exceeds rate_limit")
	}
	if !l.Reserve(now.Add(time.Minute)) {
		t.Fatal("new minute resets rate window")
	}
	if l.Reserve(now.Add(2 * time.Minute)) {
		t.Fatal("max_calls cap reached")
	}

	l.CachePut("a", 10, now)
	l.CachePut("b", 20, now)
	if s, ok := l.CacheGet("a", now.Add(time.Second)); !ok || s != 10 {
		t.Fatalf("cache a = %d,%v", s, ok)
	}
	l.CachePut("c", 30, now) // evicts oldest (a)
	if _, ok := l.CacheGet("a", now); ok {
		t.Fatal("oldest cache entry must be evicted past cap")
	}
	l.CachePut("b", 25, now)
	if s, ok := l.CacheGet("b", now); !ok || s != 25 {
		t.Fatalf("cache b updated = %d,%v", s, ok)
	}
	if _, ok := l.CacheGet("b", now.Add(2*time.Minute)); ok {
		t.Fatal("expired cache entry must miss")
	}
	if _, ok := l.CacheGet("missing", now); ok {
		t.Fatal("missing key must miss")
	}

	off := NewLimiter(Budget{})
	off.CachePut("x", 1, now)
	if _, ok := off.CacheGet("x", now); ok {
		t.Fatal("cache disabled without ttl/max entries")
	}
	if !off.Reserve(now) {
		t.Fatal("uncapped budget allows calls")
	}
}
