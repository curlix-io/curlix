package mask

import (
	"strings"
	"testing"

	"github.com/curlix-io/curlix/internal/fleet"
)

func TestFleetOverlayAddsMaskEntitiesLive(t *testing.T) {
	fleet.ResetForTest()
	defer fleet.ResetForTest()
	// Local set: email only. SSN passes until fleet adds US_SSN.
	l := NewLocal(LocalConfig{Entities: []string{"EMAIL_ADDRESS"}})
	if got := localRow(t, l, "ssn 123-45-6789"); got != "ssn 123-45-6789" {
		t.Fatalf("US_SSN not enabled locally, must pass: %q", got)
	}
	fleet.SetApplied(fleet.Effective{MaskEntities: []string{"US_SSN", "PERSON"}}, "v1")
	if got := localRow(t, l, "ssn 123-45-6789"); !strings.Contains(got, "[REDACTED:US_SSN]") {
		t.Fatalf("fleet US_SSN not applied live: %q", got)
	}
	// Local entities keep masking (union, never removed).
	if got := localRow(t, l, "mail ada@example.com"); !strings.Contains(got, "[REDACTED:EMAIL_ADDRESS]") {
		t.Fatalf("local EMAIL_ADDRESS lost: %q", got)
	}
	// NER entities enabled via fleet run the bundled detector path.
	_ = localRow(t, l, "ask Ada Lovelace about it")
	fleet.ResetForTest()
	if got := localRow(t, l, "ssn 123-45-6789"); got != "ssn 123-45-6789" {
		t.Fatalf("overlay reset must restore local set: %q", got)
	}
}

func TestFleetOverlayRemoteEntities(t *testing.T) {
	fleet.ResetForTest()
	defer fleet.ResetForTest()
	r := NewRemote(RemoteConfig{AnalyzeURL: "http://a", AnonymizeURL: "http://b",
		Entities: []string{"EMAIL_ADDRESS"}})
	if got := r.currentEntities(); len(got) != 1 || got[0] != "EMAIL_ADDRESS" {
		t.Fatalf("no overlay: %v", got)
	}
	fleet.SetApplied(fleet.Effective{MaskEntities: []string{"US_SSN", "EMAIL_ADDRESS"}}, "v1")
	got := r.currentEntities()
	if strings.Join(got, ",") != "EMAIL_ADDRESS,US_SSN" {
		t.Fatalf("fleet union = %v", got)
	}
}
