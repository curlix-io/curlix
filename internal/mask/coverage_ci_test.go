package mask

import (
	"context"
	"strings"
	"testing"
)

// CI coverage gate (100% hand-written): branches added by the
// generalize lane that only other packages' tests exercised.

func TestValidateAndDefaultClassifier(t *testing.T) {
	if err := ValidateColumnRules([]ColumnRule{{Match: "acct_no", Entity: "CUSTOM"}}); err != nil {
		t.Fatalf("valid rules: %v", err)
	}
	if err := ValidateColumnRules([]ColumnRule{{Match: "acct_no", Entity: ""}}); err == nil {
		t.Fatal("empty entity must fail validation")
	}
	clf := DefaultClassifier()
	if cl, ok := clf.Classify("customers.email", "email"); !ok || cl.Entity != "EMAIL_ADDRESS" {
		t.Fatalf("default classify email = %+v %v", cl, ok)
	}
	if _, ok := clf.Classify("", ""); ok {
		t.Fatal("empty column must not classify")
	}
	cr := compiledColumnRule{rule: ColumnRule{Match: "*", Entity: "CUSTOM"}}
	if cr.matches("") || cr.matches("  ") {
		t.Fatal("empty candidate must never match")
	}
}

func TestDerivedSensitiveNilClassifierCaseAndNested(t *testing.T) {
	// Nil classifier means defaults only.
	if !DerivedSensitive("SELECT CASE WHEN email LIKE 'm%' THEN 'y' ELSE 'n' END FROM customers", nil) {
		t.Fatal("CASE over email must be derived-sensitive")
	}
	// Nested call inside the enclosing call's argument list.
	if !DerivedSensitive("SELECT substr(email, length('x'), 2) FROM customers", nil) {
		t.Fatal("substr(email, length(...)) must be derived-sensitive")
	}
	if DerivedSensitive("SELECT email FROM customers", nil) {
		t.Fatal("bare email read must flow")
	}
}

func TestLocalInvalidColumnsFailClosed(t *testing.T) {
	l := NewLocal(LocalConfig{Columns: []ColumnRule{{Match: "[", Entity: "CUSTOM"}}})
	cols := []Column{{Name: "anything", Text: true, FreeText: true}}
	row, err := l.MaskRow(context.Background(), cols, [][]byte{[]byte("plain-value")})
	if err != nil {
		t.Fatal(err)
	}
	if string(row[0]) == "plain-value" {
		t.Fatalf("invalid columns must fail closed, got %q", row[0])
	}
}

func TestLocalEntityEnabledNilState(t *testing.T) {
	l := &Local{}
	// No local state: only fleet/central entities count; a plain
	// default entity is not enabled by the nil state alone.
	if l.entityEnabled(nil, "EMAIL_ADDRESS") {
		t.Fatal("nil state must not enable EMAIL_ADDRESS by itself")
	}
}

func TestLocalMaskRowClassifiedTypedAndMetrics(t *testing.T) {
	fake := &fakeMetricsRecorder{}
	l := NewLocal(LocalConfig{Metrics: fake, ConnectionKey: "pg"})
	cols := []Column{
		{Name: "email", Text: true, FreeText: true},
		{Name: "email", Text: true, FreeText: false, TypeKind: TypeKindJSON},
		{Name: "email", Text: true, FreeText: false, TypeKind: TypeKindUnspecified},
	}
	row := [][]byte{[]byte("maya@example.com"), []byte(`{"a":1}`), []byte("keep-me")}
	out, err := l.MaskRow(context.Background(), cols, row)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out[0]), "maya@example.com") {
		t.Fatalf("free-text email not masked: %q", out[0])
	}
	if string(out[1]) != "null" {
		t.Fatalf("classified JSON column = %q, want null", out[1])
	}
	if string(out[2]) != "keep-me" {
		t.Fatalf("typed column with no safe placeholder must be left alone, got %q", out[2])
	}
	found := false
	for _, m := range fake.masked {
		if m.source == "column-name" && m.entityType == "EMAIL_ADDRESS" {
			found = true
		}
	}
	if !found {
		t.Fatalf("column-name metric not recorded: %+v", fake.masked)
	}
}
