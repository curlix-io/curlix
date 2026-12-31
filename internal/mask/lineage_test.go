package mask

import "testing"

func TestDecisionStringAndStricter(t *testing.T) {
	if Show.String() != "show" || Mask.String() != "mask" || Withhold.String() != "withhold" {
		t.Fatal("decision strings")
	}
	if Stricter(Show, Mask) != Mask || Stricter(Withhold, Mask) != Withhold || Stricter(Mask, Mask) != Mask {
		t.Fatal("stricter")
	}
}

func TestAggregatePolicyNormalizeResolve(t *testing.T) {
	cases := map[string]AggregatePolicy{
		"allow": AggregateAllow, " ALLOW ": AggregateAllow,
		"withhold": AggregateWithhold, "mask": AggregateMask,
		"": AggregateMask, "bogus": AggregateMask,
	}
	for in, want := range cases {
		if got := NormalizeAggregatePolicy(in); got != want {
			t.Errorf("NormalizeAggregatePolicy(%q)=%q want %q", in, got, want)
		}
	}
	// Strictest wins; a role can never loosen the floor; unset inherits.
	if got := ResolveAggregatePolicy("mask", "allow"); got != AggregateMask {
		t.Errorf("loosen floor: %q", got)
	}
	if got := ResolveAggregatePolicy("allow", "withhold", "mask"); got != AggregateWithhold {
		t.Errorf("strictest: %q", got)
	}
	if got := ResolveAggregatePolicy("allow", "", "allow"); got != AggregateAllow {
		t.Errorf("inherit: %q", got)
	}
	if got := ResolveAggregatePolicy("bogus"); got != AggregateMask {
		t.Errorf("fail closed: %q", got)
	}
}

func TestClassifyOperators(t *testing.T) {
	sql := map[string]OperatorClass{
		"count": OperatorCountLike, "COUNT": OperatorCountLike,
		"sum": OperatorValueAggregate, "avg": OperatorValueAggregate,
		"min": OperatorValueAggregate, "string_agg": OperatorValueAggregate,
		"upper": OperatorTransformInherits, "coalesce": OperatorTransformInherits,
		"": OperatorDirect, "made_up_fn": OperatorUnknown,
	}
	for in, want := range sql {
		if got := ClassifySQLOperator(in); got != want {
			t.Errorf("ClassifySQLOperator(%q)=%v want %v", in, got, want)
		}
	}
	if ClassifyMongoOperator("$count", false) != OperatorCountLike ||
		ClassifyMongoOperator("$sum", true) != OperatorCountLike ||
		ClassifyMongoOperator("$sum", false) != OperatorValueAggregate ||
		ClassifyMongoOperator("$push", false) != OperatorValueAggregate ||
		ClassifyMongoOperator("$toUpper", false) != OperatorTransformInherits ||
		ClassifyMongoOperator("$madeUp", false) != OperatorUnknown {
		t.Fatal("mongo operator classes")
	}
}

func TestDecideOutputMatrix(t *testing.T) {
	cases := []struct {
		name   string
		facts  OutputFacts
		policy AggregatePolicy
		want   Decision
		reason string
	}{
		{"plain count shows", OutputFacts{Operator: OperatorCountLike}, AggregateMask, Show, ReasonPlainCount},
		{"count distinct classified col shows", OutputFacts{Operator: OperatorCountLike}, AggregateWithhold, Show, ReasonPlainCount},
		{"tainted count allow", OutputFacts{Operator: OperatorCountLike, PredicateTainted: true}, AggregateAllow, Show, ReasonTaintedCount},
		{"tainted count mask", OutputFacts{Operator: OperatorCountLike, PredicateTainted: true}, AggregateMask, Mask, ReasonTaintedCount},
		{"tainted count withhold", OutputFacts{Operator: OperatorCountLike, PredicateTainted: true}, AggregateWithhold, Withhold, ReasonTaintedCount},
		{"tainted count bogus policy masks", OutputFacts{Operator: OperatorCountLike, PredicateTainted: true}, "bogus", Mask, ReasonTaintedCount},
		{"mixed count masks", OutputFacts{Operator: OperatorCountLike, MixedClassified: true}, AggregateAllow, Mask, ReasonMixedCount},
		{"window count masks", OutputFacts{Operator: OperatorCountLike, WindowOrFilter: true}, AggregateAllow, Mask, ReasonWindowFilter},
		{"sum classified masks", OutputFacts{Operator: OperatorValueAggregate, Classified: true}, AggregateAllow, Mask, ReasonValueAggregate},
		{"sum unclassified shows", OutputFacts{Operator: OperatorValueAggregate}, AggregateMask, Show, ReasonUnclassified},
		{"transform classified masks", OutputFacts{Operator: OperatorTransformInherits, Classified: true}, AggregateAllow, Mask, ReasonClassifiedSource},
		{"direct classified masks", OutputFacts{Operator: OperatorDirect, Classified: true}, AggregateAllow, Mask, ReasonClassifiedSource},
		{"direct unclassified shows", OutputFacts{Operator: OperatorDirect}, AggregateMask, Show, ReasonUnclassified},
		{"mixed transform masks", OutputFacts{Operator: OperatorTransformInherits, MixedClassified: true}, AggregateAllow, Mask, ReasonClassifiedSource},
		{"unknown operator withholds", OutputFacts{Operator: OperatorUnknown}, AggregateAllow, Withhold, ReasonUnknown},
		{"unknown lineage withholds", OutputFacts{Operator: OperatorDirect, Unknown: true}, AggregateAllow, Withhold, ReasonUnknown},
	}
	for _, c := range cases {
		got, reason := DecideOutput(c.facts, c.policy)
		if got != c.want || reason != c.reason {
			t.Errorf("%s: got %v/%s want %v/%s", c.name, got, reason, c.want, c.reason)
		}
	}
}

func TestExpandStar(t *testing.T) {
	unknown := ExpandStar(nil, map[string]bool{"email": true})
	if len(unknown) != 1 || unknown[0].Decision != Withhold || unknown[0].Reason != ReasonStarUnknown {
		t.Fatalf("unknown star: %+v", unknown)
	}
	known := ExpandStar([]string{"id", "Email", "status"}, map[string]bool{"email": true})
	want := []Decision{Show, Mask, Show}
	if len(known) != 3 {
		t.Fatalf("known star len %d", len(known))
	}
	for i, o := range known {
		if o.Decision != want[i] || o.Reason != ReasonStarKnown {
			t.Errorf("star[%d]=%+v want %v", i, o, want[i])
		}
	}
}

func TestBoundsValidateAndApply(t *testing.T) {
	if err := (Bounds{AggregatePolicy: "allow", SmallGroupK: 5, AggregateBudget: 100}).Validate(); err != nil {
		t.Fatal(err)
	}
	if err := (Bounds{}).Validate(); err != nil {
		t.Fatal(err)
	}
	for _, b := range []Bounds{
		{SmallGroupK: -1}, {AggregateBudget: -1},
		{AllowModelLoosening: true}, {AggregatePolicy: "sometimes"},
	} {
		if err := b.Validate(); err == nil {
			t.Errorf("bounds %+v must fail validation", b)
		}
	}
	b := Bounds{SmallGroupK: 5, AggregateBudget: 3}
	if !b.SuppressSmallGroup(4) || b.SuppressSmallGroup(5) || (Bounds{}).SuppressSmallGroup(0) {
		t.Fatal("small group")
	}
	if d, exhausted := b.BudgetDecision(3); d != Withhold || !exhausted {
		t.Fatal("budget exhausted must withhold")
	}
	if d, exhausted := b.BudgetDecision(2); d != Show || exhausted {
		t.Fatal("budget available")
	}
	if _, exhausted := (Bounds{}).BudgetDecision(999); exhausted {
		t.Fatal("unconfigured budget is off")
	}
}

func TestShadowAndTightenOnly(t *testing.T) {
	if r := EvaluateShadow(Mask, Show); r.Effective != Mask || r.Disagreement != "loosen" {
		t.Fatalf("shadow loosen must not apply: %+v", r)
	}
	if r := EvaluateShadow(Show, Withhold); r.Effective != Show || r.Disagreement != "tighten" {
		t.Fatalf("shadow changes no outcome: %+v", r)
	}
	if r := EvaluateShadow(Mask, Mask); r.Effective != Mask || r.Disagreement != "none" {
		t.Fatalf("shadow agree: %+v", r)
	}
	if ApplyTightenOnly(Show, Mask) != Mask || ApplyTightenOnly(Mask, Show) != Mask {
		t.Fatal("tighten auto, loosen ignored")
	}
}
