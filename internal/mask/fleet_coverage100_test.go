package mask

import (
	"testing"

	"github.com/curlix-io/curlix/internal/fleet"
)

// Remaining fleet-overlay branches: marked-but-invalid local op,
// scoped-rule entities in anonymizersWithCentral, recognizer span
// scoring/empty-match/suppression/empty-deny, central-ignored
// subtraction in the remote entity set.
func TestFleetCoverage100Branches(t *testing.T) {
	// Marked strategy op with an invalid keep_last fails closed to
	// redact strength.
	bad := map[string]any{"E": map[string]any{
		"curlix_strategy": true, "type": "partial", "keep_last": "x",
	}}
	if got := localOpStrength(bad, "E"); got != fleet.StrategyStrength("redact") {
		t.Fatalf("invalid marked op strength = %d", got)
	}

	// Scoped detection rule entities join anonymizersWithCentral.
	applyCentral(t, `{"version":1,"detection_rules":[
	  {"name":"scoped","match_by":"detected_entities","strategy":"hash",
	   "supported_entity_types":["US_SSN"],"connection_ids":["db1"]}]}`)
	out := anonymizersWithCentral(map[string]any{}, false, "db1")
	if out["US_SSN"] == nil {
		t.Fatalf("scoped central op missing: %v", out)
	}

	// Recognizer spans: scored pattern, empty matches skipped,
	// allow-listed value suppressed, empty deny entry skipped.
	// Hand-built config bypasses validation on purpose: these are
	// defense-in-depth branches for configs that validation rejects.
	score := 0.5
	fleet.ResetForTest()
	t.Cleanup(fleet.ResetForTest)
	fleet.SetAppliedCentral(fleet.Effective{}, fleet.CentralConfig{
		Version:   "1",
		AllowList: []string{"acct-9"},
		Recognizers: []fleet.Recognizer{{
			Name: "acct", SupportedEntities: []string{"ACCOUNT"},
			Patterns: []fleet.RecognizerPattern{
				{Regex: "acct-[0-9]+", Score: &score},
				{Regex: "z*"},
			},
			DenyList: []string{"", "denyword"},
		}},
	})
	spans := centralRecognizerSpans("acct-9 acct-7 denyword", map[string]bool{})
	found := map[string]bool{}
	for _, s := range spans {
		found["span"] = true
		if s.Score == 0.5 {
			found["scored"] = true
		}
		if s.Start >= s.End {
			t.Fatalf("empty span kept: %+v", s)
		}
	}
	if !found["span"] || !found["scored"] {
		t.Fatalf("recognizer spans = %+v", spans)
	}
	// acct-9 is allow-listed (suppressed); acct-7 + denyword remain.
	if len(spans) != 2 {
		t.Fatalf("spans after suppression = %+v", spans)
	}

	// Central ignored_entities suppress central-added entities in
	// the remote entity set, never the local floor.
	applyCentral(t, `{"version":1,"mask_entities":["US_SSN","CREDIT_CARD"],
	  "ignored_entities":["US_SSN"]}`)
	r := NewRemote(RemoteConfig{Entities: []string{"EMAIL_ADDRESS"}})
	entities := r.currentEntities()
	seen := map[string]bool{}
	for _, e := range entities {
		seen[e] = true
	}
	if seen["US_SSN"] || !seen["CREDIT_CARD"] || !seen["EMAIL_ADDRESS"] {
		t.Fatalf("remote entities with central ignored = %v", entities)
	}
}
