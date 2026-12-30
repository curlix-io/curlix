package mask

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/curlix-io/curlix/internal/fleet"
	"github.com/curlix-io/curlix/internal/ner"
)

func TestKnownEntityCounts(t *testing.T) {
	if len(PatternEntities) != 11 || len(NEREntities) != 3 || len(RemoteOnlyEntities) != 5 {
		t.Fatalf("pattern=%d ner=%d remoteOnly=%d, want 11/3/5",
			len(PatternEntities), len(NEREntities), len(RemoteOnlyEntities))
	}
	if got := len(KnownEntities()); got != 19 {
		t.Fatalf("KnownEntities = %d, want 19", got)
	}
	if len(defaultEntities) != 7 {
		t.Fatalf("defaultEntities = %d, want 7 (wider types are opt-in)", len(defaultEntities))
	}
}

func TestValidateEntities(t *testing.T) {
	if err := ValidateEntities([]string{"EMAIL_ADDRESS", "URL"}, []string{"PHONE_NUMBER"}); err != nil {
		t.Fatalf("valid: %v", err)
	}
	if err := ValidateEntities([]string{"NOPE"}, nil); err == nil {
		t.Fatal("unknown entity must error")
	}
	if err := ValidateEntities(nil, []string{"nope"}); err == nil {
		t.Fatal("unknown ignored entity must error")
	}
	if err := ValidateEntities([]string{"EMAIL_ADDRESS"}, []string{"email_address"}); err == nil {
		t.Fatal("entities ∩ ignored must error")
	}
}

func TestSubtractIgnored(t *testing.T) {
	got := SubtractIgnored(nil, []string{"EMAIL_ADDRESS", "CRYPTO"})
	if len(got) != 5 {
		t.Fatalf("default minus 2 = %v, want 5", got)
	}
	for _, e := range got {
		if e == "EMAIL_ADDRESS" || e == "CRYPTO" {
			t.Fatalf("ignored %s still present in %v", e, got)
		}
	}
	if got := SubtractIgnored([]string{"URL", "URL", " url "}, []string{"URL"}); len(got) != 0 {
		t.Fatalf("all ignored = %v, want empty", got)
	}
}

// Positive and negative cases per new recognizer. Negatives must
// pass through byte-identical.
func TestWiderRecognizers(t *testing.T) {
	cases := []struct {
		entity, in, want string
	}{
		{"URL", "see https://example.com/path?q=1 end", "see [REDACTED:URL] end"},
		{"URL", "see www.example.com/a end", "see [REDACTED:URL] end"},
		{"URL", "see http://localhost:8080/x end", "see [REDACTED:URL] end"},
		{"URL", "see https:// end", "see https:// end"},
		{"URL", "see example.com end", "see example.com end"},
		{"MAC_ADDRESS", "mac AA:BB:CC:DD:EE:FF end", "mac [REDACTED:MAC_ADDRESS] end"},
		{"MAC_ADDRESS", "mac aa-bb-cc-dd-ee-ff end", "mac [REDACTED:MAC_ADDRESS] end"},
		{"MAC_ADDRESS", "mac AA:BB:CC:DD:EE end", "mac AA:BB:CC:DD:EE end"},
		{"MAC_ADDRESS", "mac AA:BB-CC:DD-EE:FF end", "mac AA:BB-CC:DD-EE:FF end"},
		{"MAC_ADDRESS", "mac 00:00:00:00:00:00 end", "mac 00:00:00:00:00:00 end"},
		{"US_ITIN", "itin 912-78-1234 end", "itin [REDACTED:US_ITIN] end"},
		{"US_ITIN", "itin 912-94-1234 end", "itin [REDACTED:US_ITIN] end"},
		{"US_ITIN", "itin 912-34-1234 end", "itin 912-34-1234 end"},
		{"US_ITIN", "itin 123-78-1234 end", "itin 123-78-1234 end"},
		{"DATE_TIME", "on 2026-01-05 end", "on [REDACTED:DATE_TIME] end"},
		{"DATE_TIME", "at 2026-01-05T10:30:00Z end", "at [REDACTED:DATE_TIME] end"},
		{"DATE_TIME", "on 01/05/2026 end", "on [REDACTED:DATE_TIME] end"},
		{"DATE_TIME", "on January 5, 2026 end", "on [REDACTED:DATE_TIME] end"},
		{"DATE_TIME", "on 5 January 2026 end", "on [REDACTED:DATE_TIME] end"},
		{"DATE_TIME", "on 2026-13-40 end", "on 2026-13-40 end"},
		{"DATE_TIME", "on 13/40/2026 end", "on 13/40/2026 end"},
		{"DATE_TIME", "on January 45, 2026 end", "on January 45, 2026 end"},
		{"DATE_TIME", "in 2026 end", "in 2026 end"},
	}
	for _, c := range cases {
		l := NewLocal(LocalConfig{Entities: []string{c.entity}})
		got, err := l.MaskText(c.in)
		if err != nil {
			t.Fatalf("%s %q: %v", c.entity, c.in, err)
		}
		if got != c.want {
			t.Errorf("%s %q = %q, want %q", c.entity, c.in, got, c.want)
		}
	}
}

func TestIgnoredLocal(t *testing.T) {
	// Ignored subtracts from the default set.
	l := NewLocal(LocalConfig{Ignored: []string{"EMAIL_ADDRESS"}})
	got, err := l.MaskText("mail a@example.com ssn 123-45-6789")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "a@example.com") || strings.Contains(got, "123-45-6789") {
		t.Fatalf("ignored email must pass, ssn must mask: %q", got)
	}
	// Ignored wins over an explicit entity list at the detector
	// level too (config validation rejects the combination, but the
	// detector must not mask an ignored type regardless).
	l = NewLocal(LocalConfig{Entities: []string{"EMAIL_ADDRESS"}, Ignored: []string{"EMAIL_ADDRESS"}})
	got, _ = l.MaskText("mail a@example.com")
	if got != "mail a@example.com" {
		t.Fatalf("ignored must not mask: %q", got)
	}
	// ReplaceConfig cannot re-add an ignored type.
	l.ReplaceConfig(nil, []string{"EMAIL_ADDRESS", "US_SSN"}, 0)
	got, _ = l.MaskText("mail a@example.com ssn 123-45-6789")
	if !strings.Contains(got, "a@example.com") || strings.Contains(got, "123-45-6789") {
		t.Fatalf("ReplaceConfig re-added ignored type: %q", got)
	}
}

func TestIgnoredRemote(t *testing.T) {
	var sentEntities []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Entities []string `json:"entities"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		sentEntities = body.Entities
		// Service returns an ignored span anyway; it must be dropped.
		_ = json.NewEncoder(w).Encode([][]detectedSpan{
			{{EntityType: "EMAIL_ADDRESS", Start: 5, End: 18, Score: 0.9}},
		})
	}))
	defer srv.Close()
	r := NewRemote(RemoteConfig{
		AnalyzeURL: srv.URL, AnonymizeURL: srv.URL,
		Entities: []string{"EMAIL_ADDRESS", "US_SSN"}, Ignored: []string{"EMAIL_ADDRESS"},
	})
	if _, _, ok := r.Detect(context.Background(), "mail a@example.com"); ok {
		t.Fatal("ignored span from service must be dropped")
	}
	for _, e := range sentEntities {
		if e == "EMAIL_ADDRESS" {
			t.Fatalf("ignored entity sent to analyze: %v", sentEntities)
		}
	}
	r.ReplaceConfig(nil, []string{"EMAIL_ADDRESS"}, 0)
	for _, e := range r.currentEntities() {
		if e == "EMAIL_ADDRESS" {
			t.Fatal("ReplaceConfig re-added ignored type")
		}
	}
}

type errNERForTest struct{}

func (errNERForTest) Detect(string) ([]ner.Span, error) { return nil, errors.New("ner down") }

func TestValidatorBranches(t *testing.T) {
	for in, want := range map[string]bool{
		"https://example.com/x": true, "www.example.com": true,
		"https://localhost:8080/x": true, "https://intranet/x": false,
		"https:///path": false, "https://%zz": false,
	} {
		if got := validURL(in); got != want {
			t.Errorf("validURL(%q) = %v, want %v", in, got, want)
		}
	}
	for in, want := range map[string]bool{
		"AA:BB:CC:DD:EE:FF": true, "aa-bb-cc-dd-ee-ff": true,
		"AA:BB-CC:DD-EE:FF": false, "00:00:00:00:00:00": false,
		"00-00-00-00-00-00": false,
	} {
		if got := validMAC(in); got != want {
			t.Errorf("validMAC(%q) = %v, want %v", in, got, want)
		}
	}
	for in, want := range map[string]bool{
		"912-70-1234": true, "912-88-1234": true, "912-89-1234": false,
		"912-90-1234": true, "912-92-1234": true, "912-93-1234": false,
		"912-94-1234": true, "912-99-1234": true, "912-78": false,
		"912-xx-1234": false,
	} {
		if got := validITIN(in); got != want {
			t.Errorf("validITIN(%q) = %v, want %v", in, got, want)
		}
	}
	for in, want := range map[string]bool{
		"2026-01-05": true, "2026-01-05T10:30": true,
		"2026-01-05 10:30:00": true, "2026-01-05T10:30:00Z": true,
		"2026-01-05T10:30:00.123+02:00": true,
		"2026-01-05T10:30:00+0200":      true,
		"2026-01-05T10:30:00.123+0200":  true,
		"01/05/2026":                    true, "January 5, 2026": true, "5 January 2026": true,
		"2026-13-40": false, "not a date": false,
	} {
		if got := validDateTime(in); got != want {
			t.Errorf("validDateTime(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestIgnoredCustomFleetAndNERFailClosed(t *testing.T) {
	// Custom recognizer naming an ignored type never masks.
	l := NewLocal(LocalConfig{
		Entities: []string{"US_SSN"}, Ignored: []string{"EMAIL_ADDRESS"},
		AdHocRecognizers: []any{map[string]any{
			"supported_entity": "EMAIL_ADDRESS",
			"patterns":         []any{map[string]any{"regex": `[A-Za-z]+@example\.com`}},
		}},
	})
	got, err := l.MaskText("mail a@example.com")
	if err != nil || got != "mail a@example.com" {
		t.Fatalf("ignored custom recognizer masked: %q %v", got, err)
	}
	// Fleet overlay cannot re-add an ignored type, local or remote.
	fleet.SetApplied(fleet.Effective{MaskEntities: []string{"EMAIL_ADDRESS", "US_SSN"}}, "test")
	defer fleet.ResetForTest()
	got, err = NewLocal(LocalConfig{Ignored: []string{"EMAIL_ADDRESS"}}).MaskText("mail a@example.com ssn 123-45-6789")
	if err != nil || !strings.Contains(got, "a@example.com") || strings.Contains(got, "123-45-6789") {
		t.Fatalf("fleet re-added ignored locally: %q %v", got, err)
	}
	r := NewRemote(RemoteConfig{Entities: []string{"US_SSN"}, Ignored: []string{"EMAIL_ADDRESS"}})
	for _, e := range r.currentEntities() {
		if e == "EMAIL_ADDRESS" {
			t.Fatalf("fleet re-added ignored remotely: %v", r.currentEntities())
		}
	}
	if err := ValidateEntities([]string{"", " EMAIL_ADDRESS ", "EMAIL_ADDRESS"}, []string{""}); err != nil {
		t.Fatalf("normalize empty/dup: %v", err)
	}
	// Remote: ignored span dropped, kept span still reported.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode([][]detectedSpan{{
			{EntityType: "EMAIL_ADDRESS", Start: 5, End: 18, Score: 0.99},
			{EntityType: "US_SSN", Start: 23, End: 34, Score: 0.9},
		}})
	}))
	defer srv.Close()
	rr := NewRemote(RemoteConfig{AnalyzeURL: srv.URL, AnonymizeURL: srv.URL, Ignored: []string{"EMAIL_ADDRESS"}})
	if cat, _, ok := rr.Detect(context.Background(), "mail a@example.com ssn 123-45-6789"); !ok || cat != "US_SSN" {
		t.Fatalf("mixed ignored/kept spans = %q %v, want US_SSN true", cat, ok)
	}
	// NER fail-closed: detector error blocks even with no NER entity on.
	l = NewLocal(LocalConfig{Entities: []string{"EMAIL_ADDRESS"}, NERDetector: errNERForTest{}, NERFailClosed: true})
	if _, err := l.MaskText("mail a@example.com"); err == nil {
		t.Fatal("NER fail-closed must error, not pass text through")
	}
}

// TestDetectEntitiesLabelsOnly: the pii Safety Rule scan reports
// sorted, deduplicated entity labels, never values, and detector
// failures are errors so callers fail closed.
func TestDetectEntitiesLabelsOnly(t *testing.T) {
	l := NewLocal(LocalConfig{Entities: []string{"EMAIL_ADDRESS", "US_SSN"}})
	got, err := l.DetectEntities("mail ada@example.com or grace@example.com, ssn 123-45-6789")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, ",") != "EMAIL_ADDRESS,US_SSN" {
		t.Errorf("entities = %v, want [EMAIL_ADDRESS US_SSN]", got)
	}
	if got, err = l.DetectEntities("nothing sensitive here"); err != nil || len(got) != 0 {
		t.Errorf("clean text = %v %v", got, err)
	}
	// NER detector failure with fail-closed configured.
	l = NewLocal(LocalConfig{Entities: []string{"PERSON"}, NERDetector: errNERForTest{}, NERFailClosed: true})
	if _, err := l.DetectEntities("Dr. Jane Smith"); err == nil {
		t.Error("NER failure must error, not report clean")
	}
	// A recognizer that did not compile makes the scan incomplete.
	l = NewLocal(LocalConfig{
		Entities: []string{"EMAIL_ADDRESS"},
		AdHocRecognizers: []any{map[string]any{
			"supported_entity": "EMAIL_ADDRESS",
			"patterns":         []any{map[string]any{"regex": `[unclosed`}},
		}},
	})
	if _, err := l.DetectEntities("mail ada@example.com"); err == nil {
		t.Error("uncompiled recognizer must error, not report clean")
	}
}
