package mask

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func localRow(t *testing.T, l *Local, value string) string {
	t.Helper()
	cols := []Column{{Name: "note", Text: true, FreeText: true}}
	row, err := l.MaskRow(context.Background(), cols, [][]byte{[]byte(value)})
	if err != nil {
		t.Fatalf("MaskRow: %v", err)
	}
	return string(row[0])
}

func TestLocalMasksDefaultEntitiesInProcess(t *testing.T) {
	l := NewLocal(LocalConfig{})
	cases := []struct{ in, want, gone string }{
		{"mail ada@example.com now", "[REDACTED:EMAIL_ADDRESS]", "ada@example.com"},
		{"ssn 123-45-6789", "[REDACTED:US_SSN]", "123-45-6789"},
		{"card 4111 1111 1111 1111", "[REDACTED:CREDIT_CARD]", "4111"},
		{"iban GB29NWBK60161331926819", "[REDACTED:IBAN_CODE]", "GB29"},
		{"ip 10.0.0.7", "[REDACTED:IP_ADDRESS]", "10.0.0.7"},
		{"call 415-555-0132", "[REDACTED:PHONE_NUMBER]", "415-555-0132"},
	}
	for _, c := range cases {
		got := localRow(t, l, c.in)
		if !strings.Contains(got, c.want) || strings.Contains(got, c.gone) {
			t.Errorf("%q -> %q, want %s and no %q", c.in, got, c.want, c.gone)
		}
	}
}

func TestLocalChecksumsRejectLookalikes(t *testing.T) {
	l := NewLocal(LocalConfig{})
	for _, in := range []string{"card 4111 1111 1111 1112", "ssn 666-45-6789", "iban GB29NWBK60161331926818", "order 1234567890123"} {
		if got := localRow(t, l, in); got != in {
			t.Errorf("%q unexpectedly masked -> %q", in, got)
		}
	}
}

func TestLocalEntityOptOutAndAllowList(t *testing.T) {
	l := NewLocal(LocalConfig{Entities: []string{"EMAIL_ADDRESS"}, AllowList: []string{"support@example.com"}})
	if got := localRow(t, l, "ssn 123-45-6789"); got != "ssn 123-45-6789" {
		t.Errorf("entity not enabled must pass: %q", got)
	}
	if got := localRow(t, l, "mail support@example.com"); !strings.Contains(got, "support@example.com") {
		t.Errorf("allow-listed value masked: %q", got)
	}
	l.ReplaceConfig(nil, []string{"US_SSN"}, 0)
	if got := localRow(t, l, "ssn 123-45-6789"); !strings.Contains(got, "[REDACTED:US_SSN]") {
		t.Errorf("ReplaceConfig entities not applied: %q", got)
	}
}

func TestLocalCustomRecognizerAndFailClosed(t *testing.T) {
	l := NewLocal(LocalConfig{AdHocRecognizers: []any{map[string]any{
		"supported_entity": "ACCOUNT_ID",
		"patterns":         []any{map[string]any{"name": "acct", "regex": `ACCT-\d{6}`, "score": 0.9}},
	}}})
	if got := localRow(t, l, "acct ACCT-123456"); strings.Contains(got, "ACCT-123456") {
		t.Errorf("custom recognizer not applied: %q", got)
	}
	bad := NewLocal(LocalConfig{AdHocRecognizers: []any{map[string]any{
		"supported_entity": "X",
		"patterns":         []any{map[string]any{"regex": `(?=lookahead)`}},
	}}})
	cols := []Column{{Name: "note", Text: true, FreeText: true}}
	if _, err := bad.MaskRow(context.Background(), cols, [][]byte{[]byte("hello world")}); !errors.Is(err, ErrMaskerUnavailable) {
		t.Fatalf("uncompilable recognizer must fail closed, got %v", err)
	}
}

func TestLocalSkipsNonFreeTextAndDetect(t *testing.T) {
	l := NewLocal(LocalConfig{})
	cols := []Column{{Name: "created_at", Text: true, FreeText: false}}
	row, err := l.MaskRow(context.Background(), cols, [][]byte{[]byte("ada@example.com")})
	if err != nil || string(row[0]) != "ada@example.com" {
		t.Fatalf("typed/non-free-text must pass untouched: %q %v", row[0], err)
	}
	if cat, _, ok := l.Detect(context.Background(), "ada@example.com"); !ok || cat != "EMAIL_ADDRESS" {
		t.Fatalf("Detect = %q %v", cat, ok)
	}
}

func TestLocalMaskText(t *testing.T) {
	l := NewLocal(LocalConfig{Entities: []string{"EMAIL_ADDRESS", "US_SSN"}})
	got, err := l.MaskText("mail ada@example.com ssn 123-45-6789 phone 415-555-0132")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(got, "ada@example.com") || strings.Contains(got, "123-45-6789") {
		t.Fatalf("MaskText leaked: %q", got)
	}
	if !strings.Contains(got, "415-555-0132") {
		t.Fatalf("entity narrowing must keep unlisted entities: %q", got)
	}
}

// Name-classified columns redact whole-cell whatever the value
// format: invalid-format and alt-format SSNs leak through patterns.
func TestLocalNameClassifiedColumn(t *testing.T) {
	l := NewLocal(LocalConfig{Entities: []string{"EMAIL_ADDRESS", "US_SSN", "CREDIT_CARD"}})
	for _, tc := range []struct{ col, val, want string }{
		{"ssn", "999-99-9999", "[REDACTED:US_SSN]"},
		{"ssn_alt", "123 45 6789", "[REDACTED:US_SSN]"},
		{"ssn_alt", "234567890", "[REDACTED:US_SSN]"},
		{"email", "not-an-email", "[REDACTED:EMAIL_ADDRESS]"},
		{"card", "4111", "[REDACTED:CREDIT_CARD]"},
		{"name", "Maya Patel", "Maya Patel"},
	} {
		row, err := l.MaskRow(context.Background(),
			[]Column{{Name: tc.col, Path: tc.col, Text: true, FreeText: true}},
			[][]byte{[]byte(tc.val)})
		if err != nil {
			t.Fatal(err)
		}
		if string(row[0]) != tc.want {
			t.Errorf("%s=%q: got %q want %q", tc.col, tc.val, row[0], tc.want)
		}
	}
}
