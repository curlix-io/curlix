package ner

import (
	"errors"
	"strings"
	"testing"
)

func entitiesIn(t *testing.T, text string) map[string][]string {
	t.Helper()
	spans, err := (&Embedded{}).Detect(text)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]string{}
	for _, s := range spans {
		out[s.Entity] = append(out[s.Entity], text[s.Start:s.End])
	}
	return out
}

func TestEmbeddedFixtures(t *testing.T) {
	cases := []struct {
		text   string
		entity string
		want   string
	}{
		{"Dr. Jane Smith reviewed the chart", Person, "Jane Smith"},
		{"patient John Doe was discharged", Person, "John Doe"},
		{"the note was signed by Maria Garcia yesterday", Person, "Maria Garcia"},
		{"she lives in Springfield now", Location, "Springfield"},
		{"based in Austin since 2020", Location, "Austin"},
		{"the office moved to London", Location, "London"},
		{"she works at Acme", Organization, "Acme"},
		{"employed by Globex Corporation", Organization, "Globex Corporation"},
		{"Acme Inc reported earnings", Organization, "Acme Inc"},
		{"enrolled at Springfield University", Organization, "Springfield University"},
		{"meet on Main Street tomorrow", Location, "Main Street"},
		{"Mr. van der Berg called", Person, "van der Berg"},
	}
	for _, c := range cases {
		got := entitiesIn(t, c.text)
		found := false
		for _, v := range got[c.entity] {
			if v == c.want {
				found = true
			}
		}
		if !found {
			t.Errorf("%q: want %s %q, got %v", c.text, c.entity, c.want, got)
		}
	}
}

func TestEmbeddedNoFalsePositivesOnPlainText(t *testing.T) {
	for _, text := range []string{
		"the total amount is pending approval",
		"January totals were higher than December",
		"SELECT name FROM users WHERE status is active",
		"",
		"no names here at all",
	} {
		spans, err := (&Embedded{}).Detect(text)
		if err != nil || len(spans) != 0 {
			t.Errorf("%q: got %v err %v", text, spans, err)
		}
	}
}

func TestEmbeddedMinScoreAndLabelsOnly(t *testing.T) {
	text := "signed by Maria Garcia"
	spans, _ := (&Embedded{MinScore: 0.8}).Detect(text)
	if len(spans) != 0 {
		t.Fatalf("minScore should drop bare-sequence span, got %v", spans)
	}
	spans, _ = (&Embedded{}).Detect(text)
	if len(spans) != 1 || spans[0].Entity != Person || spans[0].Score <= 0 {
		t.Fatalf("got %v", spans)
	}
}

func TestNewModes(t *testing.T) {
	d, err := New(Config{})
	if err != nil || d == nil {
		t.Fatalf("embedded default: %v %v", d, err)
	}
	d, err = New(Config{Mode: ModeOff})
	if err != nil || d != nil {
		t.Fatalf("off: %v %v", d, err)
	}
	if _, err := New(Config{Mode: ModeModel}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("model without path: %v", err)
	}
	if _, err := New(Config{Mode: ModeModel, ModelPath: "/tmp/m.onnx"}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("model without factory must fail closed: %v", err)
	}
	if _, err := New(Config{Mode: "bogus"}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("unknown mode: %v", err)
	}
}

type fakeDetector struct {
	spans []Span
	err   error
}

func (f fakeDetector) Detect(string) ([]Span, error) { return f.spans, f.err }

func TestModelFactoryRegistration(t *testing.T) {
	RegisterModelFactory("onnx", func(path string) (Detector, error) {
		if !strings.HasSuffix(path, ".onnx") {
			return nil, errors.New("bad model")
		}
		return fakeDetector{spans: []Span{{Entity: Person, Start: 0, End: 4, Score: 0.99}}}, nil
	})
	defer RegisterModelFactory("onnx", nil)
	d, err := New(Config{Mode: ModeModel, ModelPath: "/tmp/m.onnx"})
	if err != nil {
		t.Fatal(err)
	}
	spans, err := d.Detect("Jane")
	if err != nil || len(spans) != 1 {
		t.Fatalf("%v %v", spans, err)
	}
	if _, err := New(Config{Mode: ModeModel, ModelPath: "/tmp/m.bin"}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("factory error must fail closed: %v", err)
	}
	RegisterModelFactory("onnx", func(string) (Detector, error) { return nil, nil })
	if _, err := New(Config{Mode: ModeModel, ModelPath: "/tmp/m.onnx"}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("nil detector must fail closed: %v", err)
	}
}

func TestGuardFailClosed(t *testing.T) {
	boom := fakeDetector{err: errors.New("boom")}
	if _, err := Guard(boom, true, "x"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("fail-closed: %v", err)
	}
	spans, err := Guard(boom, false, "x")
	if err != nil || spans != nil {
		t.Fatalf("fail-open: %v %v", spans, err)
	}
	spans, err = Guard(nil, true, "x")
	if err != nil || spans != nil {
		t.Fatalf("nil detector: %v %v", spans, err)
	}
	ok := fakeDetector{spans: []Span{{Entity: Location, Start: 0, End: 6, Score: 1}}}
	spans, err = Guard(ok, true, "London")
	if err != nil || len(spans) != 1 {
		t.Fatalf("ok: %v %v", spans, err)
	}
}

func TestEmbeddedAgentsAndResolve(t *testing.T) {
	got := entitiesIn(t, "signed by Maria de Garcia today")
	if len(got[Person]) != 1 || got[Person][0] != "Maria de Garcia" {
		t.Fatalf("agent: %v", got)
	}
	if spans, _ := (&Embedded{}).Detect("Mr. van left"); len(spans) != 0 {
		t.Fatalf("dangling particle: %v", spans)
	}
	out := resolve([]Span{
		{Entity: Person, Start: 0, End: 5, Score: 0.7},
		{Entity: Organization, Start: 0, End: 9, Score: 0.7},
		{Entity: Location, Start: 3, End: 12, Score: 0.99},
		{Entity: Location, Start: 20, End: 26, Score: 0.8},
	})
	if len(out) != 2 || out[0].Entity != Organization || out[1].Start != 20 {
		t.Fatalf("resolve: %v", out)
	}
	if out := resolve(nil); len(out) != 0 {
		t.Fatalf("resolve empty: %v", out)
	}
}

func TestEmbeddedCapitalizedParticleAlone(t *testing.T) {
	if spans, _ := (&Embedded{}).Detect("Van left early"); len(spans) != 0 {
		t.Fatalf("got %v", spans)
	}
}
