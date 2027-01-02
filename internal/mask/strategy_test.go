package mask

import (
	"context"
	"strings"
	"testing"
)

func intPtr(n int) *int { return &n }

func TestStrategyApply(t *testing.T) {
	cases := []struct {
		name  string
		strat Strategy
		value string
		want  string
	}{
		{"redact default", Strategy{}, "ada@example.com", "[EMAIL]"},
		{"redact explicit", Strategy{Kind: "redact"}, "ada@example.com", "[EMAIL]"},
		{"partial default keep 4", Strategy{Kind: "partial"}, "123-45-6789", "*******6789"},
		{"partial keep 2", Strategy{Kind: "partial", KeepLast: intPtr(2)}, "123-45-6789", "*********89"},
		{"partial keep 0", Strategy{Kind: "partial", KeepLast: intPtr(0)}, "secret", "******"},
		{"partial short fully masked", Strategy{Kind: "partial"}, "abc", "***"},
		{"partial equal length fully masked", Strategy{Kind: "partial"}, "abcd", "****"},
		{"partial mask char", Strategy{Kind: "partial", KeepLast: intPtr(4), MaskChar: "#"}, "123-45-6789", "#######6789"},
		{"partial unicode", Strategy{Kind: "partial", KeepLast: intPtr(2)}, "héllo wörld", "*********ld"},
		{"mask default", Strategy{Kind: "mask"}, "ada@example.com", strings.Repeat("*", 15)},
		{"mask char", Strategy{Kind: "mask", MaskChar: "•"}, "secret", "••••••"},
	}
	for _, tc := range cases {
		if got := tc.strat.Apply("EMAIL_ADDRESS", tc.value); got != tc.want {
			t.Errorf("%s: got %q want %q", tc.name, got, tc.want)
		}
	}
}

func TestStrategyHashDeterministicSalted(t *testing.T) {
	plain := Strategy{Kind: "hash"}
	a, b := plain.Apply("EMAIL_ADDRESS", "ada@example.com"), plain.Apply("EMAIL_ADDRESS", "ada@example.com")
	if a != b || !strings.HasPrefix(a, "sha256:") || len(a) != len("sha256:")+64 {
		t.Fatalf("hash not deterministic sha256: %q %q", a, b)
	}
	if strings.Contains(a, "ada") {
		t.Fatalf("hash leaks raw: %q", a)
	}
	salted := Strategy{Kind: "hash", Salt: "test-salt-value"}
	c := salted.Apply("EMAIL_ADDRESS", "ada@example.com")
	if c == a || c != salted.Apply("EMAIL_ADDRESS", "ada@example.com") {
		t.Fatalf("salted hash wrong: %q vs %q", c, a)
	}
	if other := (Strategy{Kind: "hash", Salt: "other-salt"}).Apply("EMAIL_ADDRESS", "ada@example.com"); other == c {
		t.Fatal("different salts must give different hashes")
	}
	if diff := plain.Apply("EMAIL_ADDRESS", "bob@example.com"); diff == a {
		t.Fatal("different values must give different hashes")
	}
}

func TestStrategyValidateRejects(t *testing.T) {
	bad := []Strategy{
		{Kind: "bogus"},
		{Kind: "partial", KeepLast: intPtr(-1)},
		{Kind: "partial", KeepLast: intPtr(65)},
		{Kind: "mask", MaskChar: "**"},
		{Kind: "mask", MaskChar: "x"},
		{Kind: "mask", MaskChar: " "},
		{Kind: "redact", KeepLast: intPtr(4)},
		{Kind: "redact", MaskChar: "*"},
		{Kind: "partial", Salt: "s"},
		{Kind: "hash", KeepLast: intPtr(4)},
		{Kind: "hash", MaskChar: "*"},
	}
	for _, s := range bad {
		if err := s.Validate(); err == nil {
			t.Errorf("%+v: want validation error", s)
		}
		// Even if a bad strategy reaches the engine, it redacts.
		if got := s.Apply("US_SSN", "123-45-6789"); strings.Contains(got, "123") {
			t.Errorf("%+v: Apply leaked raw: %q", s, got)
		}
	}
	good := []Strategy{
		{}, {Kind: "partial"}, {Kind: "partial", KeepLast: intPtr(0)},
		{Kind: "partial", KeepLast: intPtr(64), MaskChar: "#"},
		{Kind: "hash"}, {Kind: "hash", Salt: "s"}, {Kind: "mask", MaskChar: "•"},
	}
	for _, s := range good {
		if err := s.Validate(); err != nil {
			t.Errorf("%+v: unexpected error %v", s, err)
		}
	}
}

// Leak test: raw values absent from masked rows/text for every
// strategy, through the Local engine used on governed paths.
func TestStrategyLeakRawAbsent(t *testing.T) {
	anonymizers := map[string]any{
		"EMAIL_ADDRESS": Strategy{Kind: "hash", Salt: "leak-test-salt"}.AnonymizerOp("EMAIL_ADDRESS"),
		"US_SSN":        Strategy{Kind: "partial"}.AnonymizerOp("US_SSN"),
		"CREDIT_CARD":   Strategy{Kind: "mask", MaskChar: "#"}.AnonymizerOp("CREDIT_CARD"),
	}
	l := NewLocal(LocalConfig{Entities: []string{"EMAIL_ADDRESS", "US_SSN", "CREDIT_CARD"}, Anonymizers: anonymizers})
	raw := "mail ada@example.com ssn 123-45-6789 card 4111 1111 1111 1111"
	out, err := l.MaskText(raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{"ada@example.com", "123-45", "4111", "leak-test-salt"} {
		if strings.Contains(out, leak) {
			t.Errorf("masked text leaks %q: %q", leak, out)
		}
	}
	if !strings.Contains(out, "*******6789") || !strings.Contains(out, "sha256:") {
		t.Errorf("strategies not applied: %q", out)
	}
	cols := []Column{{Name: "note", Text: true, FreeText: true}}
	row, err := l.MaskRow(context.Background(), cols, [][]byte{[]byte(raw)})
	if err != nil || strings.Contains(string(row[0]), "ada@example.com") {
		t.Errorf("MaskRow leak: %q err=%v", row[0], err)
	}
}

func TestValidateAnonymizers(t *testing.T) {
	good := map[string]any{
		"EMAIL_ADDRESS": Strategy{Kind: "hash", Salt: "s"}.AnonymizerOp("EMAIL_ADDRESS"),
		"US_SSN":        map[string]any{"type": "replace", "new_value": "[X]"},
	}
	if err := ValidateAnonymizers(good); err != nil {
		t.Fatal(err)
	}
	// JSON-decoded form: keep_last arrives as float64.
	jsonForm := map[string]any{"US_SSN": map[string]any{
		"type": "partial", "curlix_strategy": true, "keep_last": float64(4), "mask_char": "*",
	}}
	if err := ValidateAnonymizers(jsonForm); err != nil {
		t.Fatal(err)
	}
	bad := []map[string]any{
		{"US_SSN": map[string]any{"type": "partial", "curlix_strategy": true, "keep_last": float64(99)}},
		{"US_SSN": map[string]any{"type": "partial", "curlix_strategy": true, "keep_last": 1.5}},
		{"US_SSN": map[string]any{"type": "mask_all", "curlix_strategy": true, "mask_char": "**"}},
		{"US_SSN": map[string]any{"type": "bogus"}},
		{"US_SSN": "not-an-object"},
	}
	for _, m := range bad {
		if err := ValidateAnonymizers(m); err == nil {
			t.Errorf("%v: want error", m)
		}
	}
	// Malformed strategy op in the engine redacts, never passes raw.
	got := applyAnonymizerOp(bad[0], "US_SSN", "123-45-6789")
	if got != "[SSN]" {
		t.Errorf("malformed op got %q, want redacted", got)
	}
}

// Remote path: strategy spans are applied locally, so the salt is
// never sent to the anonymize service.
func TestRemoteStrategyAppliedLocally(t *testing.T) {
	r := NewRemote(RemoteConfig{
		AnalyzeURL: "http://127.0.0.1:1/analyze", AnonymizeURL: "http://127.0.0.1:1/anonymize",
		Anonymizers: map[string]any{
			"EMAIL_ADDRESS": Strategy{Kind: "hash", Salt: "remote-salt"}.AnonymizerOp("EMAIL_ADDRESS"),
		},
	})
	text := "mail ada@example.com now"
	spans := []detectedSpan{{EntityType: "EMAIL_ADDRESS", Start: 5, End: 20}}
	out, ok := r.anonymizeSpans(context.Background(), text, spans)
	if !ok || strings.Contains(out, "ada@example.com") || strings.Contains(out, "remote-salt") || !strings.Contains(out, "sha256:") {
		t.Fatalf("remote strategy: ok=%v out=%q", ok, out)
	}
	// Out-of-bounds spans fail closed.
	if _, ok := r.anonymizeSpans(context.Background(), text, []detectedSpan{{EntityType: "EMAIL_ADDRESS", Start: 5, End: 999}}); ok {
		t.Fatal("out-of-bounds span must fail")
	}
}

// Redact with no specific entity uses the bare token, and the
// redact strategy round-trips through its anonymizer op form.
func TestStrategyRedactDefaultEntityAndOp(t *testing.T) {
	for _, entity := range []string{"", "DEFAULT", " default "} {
		if got := (Strategy{Kind: "redact"}).Apply(entity, "ada@example.com"); got != "[MASKED]" {
			t.Errorf("Apply(%q) = %q, want [MASKED]", entity, got)
		}
	}
	op := Strategy{Kind: "redact"}.AnonymizerOp("US_SSN")
	if op["type"] != "replace" || op["new_value"] != "[SSN]" {
		t.Fatalf("redact op = %v", op)
	}
	anonymizers := map[string]any{"US_SSN": op}
	if got := applyAnonymizerOp(anonymizers, "US_SSN", "123-45-6789"); got != "[SSN]" {
		t.Errorf("applyAnonymizerOp(redact op) = %q", got)
	}
	// A marked replace op without new_value still redacts.
	// Transition: an old-format new_value renders the new label.
	old := map[string]any{"US_SSN": map[string]any{"type": "replace", "new_value": "[REDACTED:US_SSN]"}}
	if got := applyAnonymizerOp(old, "US_SSN", "123-45-6789"); got != "[SSN]" {
		t.Errorf("applyAnonymizerOp(old new_value) = %q, want [SSN]", got)
	}
	oldMarked := map[string]any{"US_SSN": map[string]any{"type": "replace", "curlix_strategy": true, "new_value": "[REDACTED:US_SSN]"}}
	if got := applyAnonymizerOp(oldMarked, "US_SSN", "123-45-6789"); got != "[SSN]" {
		t.Errorf("applyAnonymizerOp(old marked new_value) = %q, want [SSN]", got)
	}
	custom := map[string]any{"US_SSN": map[string]any{"type": "replace", "curlix_strategy": true, "new_value": "XXX"}}
	if got := applyAnonymizerOp(custom, "US_SSN", "123-45-6789"); got != "XXX" {
		t.Errorf("applyAnonymizerOp(custom new_value) = %q, want XXX", got)
	}
	bare := map[string]any{"US_SSN": map[string]any{"type": "replace", "curlix_strategy": true}}
	if got := applyAnonymizerOp(bare, "US_SSN", "123-45-6789"); got != "[SSN]" {
		t.Errorf("applyAnonymizerOp(bare replace) = %q, want redacted", got)
	}
}

// Malformed marked ops are rejected at validation (fail closed),
// and keep_last accepts the integer forms config plumbing produces.
func TestStrategyFromOpMalformedOps(t *testing.T) {
	if _, marked, err := strategyFromOp(nil); marked || err != nil {
		t.Errorf("strategyFromOp(nil) marked=%v err=%v, want unmarked, nil", marked, err)
	}
	bad := []map[string]any{
		{"US_SSN": map[string]any{"type": "partial", "curlix_strategy": true, "mask_char": 123}},
		{"US_SSN": map[string]any{"type": "mask_all", "curlix_strategy": true, "mask_char": ""}},
		{"EMAIL_ADDRESS": map[string]any{"type": "hash", "curlix_strategy": true, "salt": ""}},
		{"EMAIL_ADDRESS": map[string]any{"type": "hash", "curlix_strategy": true, "salt": 123}},
		{"US_SSN": map[string]any{"type": "scramble", "curlix_strategy": true}},
		{"US_SSN": map[string]any{"type": "partial", "curlix_strategy": true, "keep_last": "4"}},
	}
	for _, m := range bad {
		if err := ValidateAnonymizers(m); err == nil {
			t.Errorf("%v: want validation error", m)
		}
	}
	// keep_last as int64 (non-JSON plumbing) and int both decode.
	for _, keep := range []any{int64(2), int(2)} {
		anonymizers := map[string]any{"US_SSN": map[string]any{
			"type": "partial", "curlix_strategy": true, "keep_last": keep, "mask_char": "*",
		}}
		if err := ValidateAnonymizers(anonymizers); err != nil {
			t.Errorf("keep_last %T: %v", keep, err)
		}
		if got := applyAnonymizerOp(anonymizers, "US_SSN", "123-45-6789"); got != "*********89" {
			t.Errorf("keep_last %T: got %q, want *********89", keep, got)
		}
	}
}

// A DEFAULT strategy op governs spans of any entity type, so the
// local-application check must fall back to it.
func TestHasStrategyOpDefaultFallback(t *testing.T) {
	anonymizers := map[string]any{
		"DEFAULT": Strategy{Kind: "mask"}.AnonymizerOp("DEFAULT"),
	}
	spans := []detectedSpan{{EntityType: "EMAIL_ADDRESS", Start: 0, End: 3}}
	if !hasStrategyOp(anonymizers, spans) {
		t.Error("DEFAULT strategy op must count for EMAIL_ADDRESS spans")
	}
	if hasStrategyOp(nil, spans) {
		t.Error("no anonymizers must not count as a strategy op")
	}
	if hasStrategyOp(map[string]any{"US_SSN": map[string]any{"type": "redact"}}, spans) {
		t.Error("plain unmarked op for another entity must not count")
	}
}
