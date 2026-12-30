package mask

import (
	"strings"
	"testing"

	"github.com/curlix-io/curlix/internal/fleet"
)

func TestFleetStrategyExplicitLocalWins(t *testing.T) {
	applyCentral(t, `{"version":1,"detection_rules":[
	  {"name":"mail","match_by":"detected_entities","strategy":"partial","supported_entity_types":["EMAIL_ADDRESS"]},
	  {"name":"ssn","match_by":"detected_entities","strategy":"hash","supported_entity_types":["US_SSN"]}]}`)
	// Explicit local redact for EMAIL beats central partial.
	l := NewLocal(LocalConfig{
		Entities:    []string{"EMAIL_ADDRESS", "US_SSN"},
		Anonymizers: map[string]any{"EMAIL_ADDRESS": Strategy{Kind: "redact"}.AnonymizerOp("EMAIL_ADDRESS")},
	})
	got := localRow(t, l, "mail ada@example.com ssn 123-45-6789")
	if !strings.Contains(got, "[REDACTED:EMAIL_ADDRESS]") {
		t.Fatalf("explicit local redact weakened: %q", got)
	}
	if !strings.Contains(got, "sha256:") {
		t.Fatalf("central hash for uncovered entity not applied: %q", got)
	}
	// Explicit local partial vs central hash: hash (stronger) wins.
	l2 := NewLocal(LocalConfig{
		Entities:    []string{"US_SSN"},
		Anonymizers: map[string]any{"US_SSN": Strategy{Kind: "partial"}.AnonymizerOp("US_SSN")},
	})
	if got := localRow(t, l2, "ssn 123-45-6789"); !strings.Contains(got, "sha256:") {
		t.Fatalf("strongest strategy did not win: %q", got)
	}
	// Plain local ops strength mapping.
	for _, tc := range []struct {
		op   map[string]any
		want int
	}{
		{map[string]any{"type": "replace", "new_value": "x"}, 3},
		{map[string]any{"type": "hash"}, 2},
		{map[string]any{"type": "mask"}, 0},
		{map[string]any{"type": "bogus"}, 3},
	} {
		op, want := tc.op, tc.want
		if got := localOpStrength(map[string]any{"E": op}, "E"); got != want {
			t.Fatalf("localOpStrength(%v) = %d want %d", op, got, want)
		}
	}
	if localOpStrength(nil, "E") != 3 {
		t.Fatal("nil anonymizers strength")
	}
	fleet.ResetForTest()
	if op := centralStrategyOp(nil, false, "", "EMAIL_ADDRESS"); op != nil {
		t.Fatal("strategy op without central config")
	}
}

func TestFleetMandatoryColumnPathAndNull(t *testing.T) {
	applyCentral(t, `{"version":1,"column_rules":{"pii":{"direct_pii_field_names":["email"]}}}`)
	l := NewLocal(LocalConfig{Entities: []string{"EMAIL_ADDRESS"}})
	cols := []Column{
		{Name: "contact", Path: "profile.email", Text: true, FreeText: false},
		{Name: "email", Text: true, FreeText: true},
		{Name: "other", Text: false, FreeText: false},
	}
	row := [][]byte{[]byte("ada@example.com"), nil, []byte("x")}
	out, err := l.MaskRow(t.Context(), cols, row)
	if err != nil {
		t.Fatal(err)
	}
	if string(out[0]) != "[REDACTED]" || out[1] != nil || string(out[2]) != "x" {
		t.Fatalf("mandatory path/null = %q %v %q", out[0], out[1], out[2])
	}
}
