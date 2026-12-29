package mask

import (
	"context"
	"testing"

	"github.com/curlix-io/curlix/internal/pathlabel/label"
)

func TestPathOverlay_ConfigurablePartialMaskFromStart(t *testing.T) {
	store := label.NewMemStore()
	ctx := context.Background()
	if err := store.Put(ctx, label.Label{
		ObjectID: "org1:postgres:app:users", FieldPath: "account", Source: label.SourceManual,
		Category: "financial_fields", Profile: "partial_mask",
		PartialMaskOptions: &label.PartialMaskOptions{KeepChars: 3, MaskChar: "X", KeepFrom: "start"},
	}); err != nil {
		t.Fatal(err)
	}
	p := NewPathOverlay(store)
	cols := []Column{{Name: "account", ObjectID: "org1:postgres:app:users", Text: true, FreeText: true}}
	out, err := p.MaskRow(ctx, cols, [][]byte{[]byte("1234567890")})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(out[0]), "123XXXXXXX"; got != want {
		t.Fatalf("configured partial mask: got %q want %q", got, want)
	}
	t.Log("REDACTED path-label partial keep=3 from=start mask=X")
}

func TestPathOverlay_ConfigurablePartialMaskFromEnd(t *testing.T) {
	store := label.NewMemStore()
	ctx := context.Background()
	if err := store.Put(ctx, label.Label{
		ObjectID: "org1:postgres:app:users", FieldPath: "account", Source: label.SourceManual,
		Category: "financial_fields", Profile: "partial_mask",
		PartialMaskOptions: &label.PartialMaskOptions{KeepChars: 6, MaskChar: "#", KeepFrom: "end"},
	}); err != nil {
		t.Fatal(err)
	}
	p := NewPathOverlay(store)
	cols := []Column{{Name: "account", ObjectID: "org1:postgres:app:users", Text: true, FreeText: true}}
	out, err := p.MaskRow(ctx, cols, [][]byte{[]byte("1234567890")})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(out[0]), "####567890"; got != want {
		t.Fatalf("configured partial mask: got %q want %q", got, want)
	}
	t.Log("REDACTED path-label partial keep=6 from=end mask=#")
}

func TestPathOverlay_PartialMaskOptionsAbsentKeepsDefault(t *testing.T) {
	store := label.NewMemStore()
	ctx := context.Background()
	if err := store.Put(ctx, label.Label{
		ObjectID: "org1:postgres:app:users", FieldPath: "account", Source: label.SourceManual,
		Category: "financial_fields", Profile: "partial_mask",
	}); err != nil {
		t.Fatal(err)
	}
	p := NewPathOverlay(store)
	cols := []Column{{Name: "account", ObjectID: "org1:postgres:app:users", Text: true, FreeText: true}}
	out, err := p.MaskRow(ctx, cols, [][]byte{[]byte("1234567890")})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(out[0]), "******7890"; got != want {
		t.Fatalf("partial-mask default: got %q want %q", got, want)
	}
	t.Log("REDACTED path-label partial default keep-last=4")
}

func TestPathOverlay_InvalidPartialMaskOptionsFallBackToFullRedaction(t *testing.T) {
	cases := []struct {
		name string
		opts *label.PartialMaskOptions
	}{
		{name: "zero keep", opts: &label.PartialMaskOptions{KeepChars: 0, MaskChar: "*", KeepFrom: "end"}},
		{name: "too many keep", opts: &label.PartialMaskOptions{KeepChars: 129, MaskChar: "*", KeepFrom: "end"}},
		{name: "multi-byte mask", opts: &label.PartialMaskOptions{KeepChars: 2, MaskChar: "é", KeepFrom: "end"}},
		{name: "control mask", opts: &label.PartialMaskOptions{KeepChars: 2, MaskChar: "\n", KeepFrom: "end"}},
		{name: "invalid direction", opts: &label.PartialMaskOptions{KeepChars: 2, MaskChar: "*", KeepFrom: "middle"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := label.NewMemStore()
			ctx := context.Background()
			if err := store.Put(ctx, label.Label{
				ObjectID: "org1:postgres:app:users", FieldPath: "account", Source: label.SourceManual,
				Category: "financial_fields", Profile: "partial_mask", PartialMaskOptions: tc.opts,
			}); err != nil {
				t.Fatal(err)
			}
			p := NewPathOverlay(store)
			cols := []Column{{Name: "account", ObjectID: "org1:postgres:app:users", Text: true, FreeText: true}}
			out, err := p.MaskRow(ctx, cols, [][]byte{[]byte("1234567890")})
			if err != nil {
				t.Fatal(err)
			}
			if got, want := string(out[0]), "[redacted]"; got != want {
				t.Fatalf("invalid options must fail closed to full redaction: got %q want %q", got, want)
			}
		})
	}
	t.Log("REDACTED invalid-path-label-options fallback=full-redact")
}

func TestPathOverlay_ConfigurablePartialMaskCountsUnicodeCodePoints(t *testing.T) {
	store := label.NewMemStore()
	ctx := context.Background()
	if err := store.Put(ctx, label.Label{
		ObjectID: "org1:postgres:app:users", FieldPath: "account", Source: label.SourceManual,
		Category: "financial_fields", Profile: "partial_mask",
		PartialMaskOptions: &label.PartialMaskOptions{KeepChars: 2, MaskChar: "#", KeepFrom: "end"},
	}); err != nil {
		t.Fatal(err)
	}
	p := NewPathOverlay(store)
	cols := []Column{{Name: "account", ObjectID: "org1:postgres:app:users", Text: true, FreeText: true}}
	out, err := p.MaskRow(ctx, cols, [][]byte{[]byte("é12345")})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(out[0]), "####45"; got != want {
		t.Fatalf("Unicode code-point partial mask: got %q want %q", got, want)
	}
	t.Log("REDACTED path-label partial unicode-code-point-count")
}
