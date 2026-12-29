package mask

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

func TestPolicyResolverMaskRowDirect(t *testing.T) {
	p := NewPolicyResolver(NewOverlay(map[string]string{"email": "[EMAIL]"}), nil)
	cols := []Column{{Name: "email", Text: true, FreeText: true}, {Name: "note", Text: true, FreeText: true}}
	out, err := p.MaskRow(context.Background(), cols, [][]byte{[]byte("a@b.example"), []byte("hi")})
	if err != nil {
		t.Fatal(err)
	}
	if string(out[0]) != "[EMAIL]" || string(out[1]) != "hi" {
		t.Fatalf("got %q %q", out[0], out[1])
	}
}

func TestPolicyResolverNilAndEmpty(t *testing.T) {
	var p *PolicyResolver
	row := [][]byte{[]byte("x")}
	out, err := p.MaskRow(context.Background(), nil, row)
	if err != nil || string(out[0]) != "x" {
		t.Fatalf("nil resolver %q %v", out[0], err)
	}
	out, bypass, err := NewPolicyResolver(nil, nil).MaskBeforeDetection(context.Background(), nil, row)
	if err != nil || len(bypass) != 1 || bypass[0] {
		t.Fatalf("empty resolver %v %v", bypass, err)
	}
	_ = out
}

func TestRoleOverlayMandatoryOverlayAccessors(t *testing.T) {
	var nilOverlay *RoleOverlay
	if nilOverlay.MandatoryOverlay() != nil || nilOverlay.MandatoryMasker() != nil {
		t.Fatal("nil accessors")
	}
	r := NewRoleOverlay(map[string]string{"email": "[E]"})
	if r.MandatoryOverlay() == nil {
		t.Fatal("mandatory overlay nil")
	}
	r.ReplaceMandatory(map[string]string{"ssn": "[SSN]"})
	cols := []Column{{Name: "ssn", Text: true, FreeText: true}}
	out, err := r.MandatoryMasker().MaskRow(context.Background(), cols, [][]byte{[]byte("123-45-6789")})
	if err != nil || string(out[0]) != "[SSN]" {
		t.Fatalf("got %q %v", out[0], err)
	}
}

func TestRoleOverlayReplaceMandatoryOnZeroValue(t *testing.T) {
	r := &RoleOverlay{defaultOverlay: NewOverlay(nil)}
	r.ReplaceMandatory(map[string]string{"ssn": "[SSN]"})
	if r.MandatoryOverlay() == nil {
		t.Fatal("mandatory not created")
	}
}

func TestLocalEnabledAlways(t *testing.T) {
	if !NewLocal(LocalConfig{}).Enabled() {
		t.Fatal("local should be enabled")
	}
}

func TestLocalReplacementOperators(t *testing.T) {
	mk := func(op map[string]any) *Local {
		return NewLocal(LocalConfig{Anonymizers: map[string]any{"EMAIL_ADDRESS": op}})
	}
	if got := mk(map[string]any{"type": "replace", "new_value": "<email>"}).replacement("EMAIL_ADDRESS", "a@b.c"); got != "<email>" {
		t.Fatalf("replace %q", got)
	}
	if got := mk(map[string]any{"type": "replace"}).replacement("EMAIL_ADDRESS", "a@b.c"); got != "[REDACTED:EMAIL_ADDRESS]" {
		t.Fatalf("replace-no-value %q", got)
	}
	if got := mk(map[string]any{"type": "redact"}).replacement("EMAIL_ADDRESS", "a@b.c"); got != "" {
		t.Fatalf("redact %q", got)
	}
	sum := sha256.Sum256([]byte("a@b.c"))
	if got := mk(map[string]any{"type": "hash"}).replacement("EMAIL_ADDRESS", "a@b.c"); got != hex.EncodeToString(sum[:]) {
		t.Fatalf("hash %q", got)
	}
	if got := mk(map[string]any{"type": "mask"}).replacement("EMAIL_ADDRESS", "abcdefgh"); got == "abcdefgh" || len(got) == 0 {
		t.Fatalf("mask %q", got)
	}
	if got := mk(map[string]any{"type": "bogus"}).replacement("EMAIL_ADDRESS", "a@b.c"); got != "[REDACTED:EMAIL_ADDRESS]" {
		t.Fatalf("bogus %q", got)
	}
}

func TestLocalReplacementDefaultFallback(t *testing.T) {
	l := NewLocal(LocalConfig{Anonymizers: map[string]any{"DEFAULT": map[string]any{"type": "replace", "new_value": "[X]"}}})
	if got := l.replacement("PHONE_NUMBER", "555"); got != "[X]" {
		t.Fatalf("got %q", got)
	}
	l2 := NewLocal(LocalConfig{Anonymizers: map[string]any{"OTHER": map[string]any{"type": "redact"}}})
	if got := l2.replacement("PHONE_NUMBER", "555"); got != "[REDACTED:PHONE_NUMBER]" {
		t.Fatalf("got %q", got)
	}
}

func TestLocalDetectBelowMinLenAndNoEntity(t *testing.T) {
	l := NewLocal(LocalConfig{MinLen: 10})
	if _, _, ok := l.Detect(context.Background(), "a@b.co"); ok {
		t.Fatal("below minLen should not detect")
	}
	if _, _, ok := l.Detect(context.Background(), "nothing sensitive here at all"); ok {
		t.Fatal("plain text detected")
	}
}
