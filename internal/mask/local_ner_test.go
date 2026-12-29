package mask

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/curlix-io/curlix/internal/ner"
)

func TestLocalEmbeddedNERMasking(t *testing.T) {
	l := NewLocal(LocalConfig{Entities: []string{"PERSON", "LOCATION", "ORGANIZATION", "EMAIL_ADDRESS"}})
	out, err := l.MaskText("Dr. Jane Smith lives in Springfield and works at Acme Inc; mail jane@example.com")
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{"Jane Smith", "Springfield", "Acme", "jane@example.com"} {
		if strings.Contains(out, leak) {
			t.Errorf("leaked %q in %q", leak, out)
		}
	}
	for _, want := range []string{"[REDACTED:PERSON]", "[REDACTED:LOCATION]", "[REDACTED:ORGANIZATION]"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in %q", want, out)
		}
	}
	// Entities not enabled: no NER masking.
	l = NewLocal(LocalConfig{})
	out, _ = l.MaskText("Dr. Jane Smith lives in Springfield")
	if !strings.Contains(out, "Jane Smith") {
		t.Fatalf("NER must be opt-in via entities: %q", out)
	}
	// Explicit off wins even when entities are enabled.
	l = NewLocal(LocalConfig{Entities: []string{"PERSON"}, NEROff: true})
	out, _ = l.MaskText("Dr. Jane Smith called")
	if !strings.Contains(out, "Jane Smith") {
		t.Fatalf("NEROff: %q", out)
	}
	// Only enabled entity types are masked.
	l = NewLocal(LocalConfig{Entities: []string{"PERSON"}})
	out, _ = l.MaskText("Dr. Jane Smith lives in Springfield")
	if strings.Contains(out, "Jane Smith") || !strings.Contains(out, "Springfield") {
		t.Fatalf("entity filter: %q", out)
	}
	// Allowlist wins.
	l = NewLocal(LocalConfig{Entities: []string{"PERSON"}, AllowList: []string{"Jane Smith"}})
	out, _ = l.MaskText("Dr. Jane Smith called")
	if !strings.Contains(out, "Jane Smith") {
		t.Fatalf("allowlist: %q", out)
	}
}

type stubNER struct {
	spans []ner.Span
	err   error
}

func (s stubNER) Detect(string) ([]ner.Span, error) { return s.spans, s.err }

func TestLocalNERFailClosedAndCustomDetector(t *testing.T) {
	boom := stubNER{err: errors.New("model down")}
	l := NewLocal(LocalConfig{Entities: []string{"PERSON"}, NERDetector: boom, NERFailClosed: true})
	if _, err := l.MaskText("some free text here"); !errors.Is(err, ErrMaskerUnavailable) {
		t.Fatalf("MaskText fail-closed: %v", err)
	}
	cols := []Column{{Text: true, FreeText: true}}
	if _, err := l.MaskRow(context.Background(), cols, [][]byte{[]byte("some free text")}); !errors.Is(err, ErrMaskerUnavailable) {
		t.Fatalf("MaskRow fail-closed: %v", err)
	}
	// Fail-open is explicit opt-out only.
	l = NewLocal(LocalConfig{Entities: []string{"PERSON"}, NERDetector: boom})
	out, err := l.MaskText("some free text here")
	if err != nil || out != "some free text here" {
		t.Fatalf("fail-open: %q %v", out, err)
	}
	// Custom (model) detector spans are honored; invalid spans dropped.
	l = NewLocal(LocalConfig{Entities: []string{"PERSON"}, NERDetector: stubNER{spans: []ner.Span{
		{Entity: ner.Person, Start: 0, End: 4, Score: 0.99},
		{Entity: ner.Location, Start: 5, End: 9, Score: 0.99},
		{Entity: ner.Person, Start: -1, End: 3, Score: 0.99},
		{Entity: ner.Person, Start: 5, End: 999, Score: 0.99},
	}}})
	out, err = l.MaskText("Jane went home")
	if err != nil || !strings.HasPrefix(out, "[REDACTED:PERSON]") || strings.Contains(out, "Jane") {
		t.Fatalf("custom detector: %q %v", out, err)
	}
}
