package approver

import "testing"

func testConfig() Config {
	return Config{
		Groups: []Group{
			{Name: "dba", Candidates: []string{"alice", "bob"}},
			{Name: "security", Candidates: []string{"carol", "alice"}},
			{Name: "model-review", Kind: "ai"},
		},
		Routes: []Route{
			{Risk: "high", Resource: "payments_*", Groups: []string{"model-review", "dba", "security"}},
			{Risk: "medium", Groups: []string{"dba"}},
		},
		DefaultGroup: "security",
	}
}

func TestRouteByRiskAndResource(t *testing.T) {
	cfg := testConfig()
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	d := cfg.Route("critical", "payments_db")
	if !d.Matched || len(d.Candidates) != 3 || d.Candidates[0] != "alice" ||
		len(d.AdvisoryGroups) != 1 || d.AdvisoryGroups[0] != "model-review" ||
		len(d.HumanGroups) != 2 {
		t.Fatalf("critical payments route = %+v", d)
	}
	// AI advice never decides: group name, empty, and strangers fail.
	for _, id := range []string{"model-review", "", "mallory"} {
		if d.CanDecide(id) {
			t.Errorf("CanDecide(%q) must be false", id)
		}
	}
	if !d.CanDecide("alice") || !d.CanDecide(" carol ") {
		t.Fatal("routed humans must decide")
	}
	// Medium routes to dba anywhere; low falls to the default.
	if d := cfg.Route("medium", "orders"); len(d.Candidates) != 2 || d.Candidates[1] != "bob" {
		t.Fatalf("medium route = %+v", d)
	}
	if d := cfg.Route("low", "orders"); len(d.HumanGroups) != 1 || d.HumanGroups[0] != "security" {
		t.Fatalf("default route = %+v", d)
	}
	// High on a non-payments resource misses the glob, uses default.
	if d := cfg.Route("high", "orders"); d.HumanGroups[0] != "security" {
		t.Fatalf("high non-payments = %+v", d)
	}
	// No default and no match: nobody decides (fail closed).
	cfg.DefaultGroup = ""
	d = cfg.Route("low", "orders")
	if d.Matched || d.CanDecide("alice") {
		t.Fatalf("unrouted = %+v", d)
	}
	var nilCfg *Config
	if d := nilCfg.Route("high", "x"); d.Matched {
		t.Fatal("nil config must not route")
	}
}

func TestValidateRejectsAIOnlyAndBadShapes(t *testing.T) {
	bad := []Config{
		{}, // no groups
		{Groups: []Group{{Name: "dba", Candidates: []string{"alice"}}}},
		{Groups: []Group{{Candidates: []string{"alice"}}}, DefaultGroup: "x"},
		{Groups: []Group{{Name: "dba", Candidates: []string{"a"}}, {Name: "dba", Candidates: []string{"b"}}}, DefaultGroup: "dba"},
		{Groups: []Group{{Name: "dba"}}, DefaultGroup: "dba"},
		{Groups: []Group{{Name: "dba", Candidates: []string{""}}}, DefaultGroup: "dba"},
		{Groups: []Group{{Name: "dba", Candidates: []string{"a", "a"}}}, DefaultGroup: "dba"},
		{Groups: []Group{{Name: "ai", Kind: "ai", Candidates: []string{"bot"}}}, DefaultGroup: "ai"},
		{Groups: []Group{{Name: "dba", Kind: "robot", Candidates: []string{"a"}}}, DefaultGroup: "dba"},
		{Groups: []Group{{Name: "ai", Kind: "ai"}}, DefaultGroup: "ai"},
		{Groups: []Group{{Name: "dba", Candidates: []string{"a"}}}, DefaultGroup: "ghost"},
		{Groups: []Group{{Name: "dba", Candidates: []string{"a"}}, {Name: "ai", Kind: "ai"}},
			Routes: []Route{{Risk: "high", Groups: []string{"ai"}}}},
		{Groups: []Group{{Name: "dba", Candidates: []string{"a"}}},
			Routes: []Route{{Risk: "severe", Groups: []string{"dba"}}}},
		{Groups: []Group{{Name: "dba", Candidates: []string{"a"}}},
			Routes: []Route{{Resource: "[bad", Groups: []string{"dba"}}}},
		{Groups: []Group{{Name: "dba", Candidates: []string{"a"}}},
			Routes: []Route{{Risk: "high"}}},
		{Groups: []Group{{Name: "dba", Candidates: []string{"a"}}},
			Routes: []Route{{Risk: "high", Groups: []string{"ghost"}}}},
	}
	for i, cfg := range bad {
		if err := cfg.Validate(); err == nil {
			t.Errorf("bad[%d] accepted: %+v", i, cfg)
		}
	}
}

func TestParseConfig(t *testing.T) {
	if cfg, err := ParseConfig(""); cfg != nil || err != nil {
		t.Fatalf("empty = %v %v", cfg, err)
	}
	if _, err := ParseConfig("{nope"); err == nil {
		t.Fatal("malformed accepted")
	}
	if _, err := ParseConfig(`{"groups":[{"name":"dba","candidates":["alice"]}],"defaultGroup":"dba","bogus":1}`); err == nil {
		t.Fatal("unknown field accepted")
	}
	cfg, err := ParseConfig(`{"groups":[{"name":"dba","candidates":["alice"]}],"defaultGroup":"dba"}`)
	if err != nil || cfg.Route("low", "x").Candidates[0] != "alice" {
		t.Fatalf("parse = %+v %v", cfg, err)
	}
}

// Invalid config reaching Route/ParseConfig directly still fails
// closed: bad JSON shape, invalid glob route, any-risk route.
func TestRouteFailClosedBranches(t *testing.T) {
	if _, err := ParseConfig(`{"groups":[{"name":"dba"}]}`); err == nil {
		t.Fatal("group without candidates accepted")
	}
	cfg := Config{
		Groups: []Group{{Name: "dba", Candidates: []string{"alice"}}},
		Routes: []Route{
			{Resource: "[bad", Groups: []string{"dba"}},
			{Groups: []string{"dba"}},
		},
	}
	if d := cfg.Route("low", "orders"); !d.CanDecide("alice") {
		t.Fatalf("any-risk fallback route = %+v", d)
	}
}
