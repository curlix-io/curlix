package mask

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/curlix-io/curlix/internal/pathlabel/label"
)

type errPreDetector struct{ err error }

func (e errPreDetector) MaskRow(_ context.Context, _ []Column, row [][]byte) ([][]byte, error) {
	return row, e.err
}
func (e errPreDetector) MaskBeforeDetection(_ context.Context, _ []Column, row [][]byte) ([][]byte, []bool, error) {
	return row, nil, e.err
}

type errLabelStore struct{ err error }

func (s errLabelStore) Lookup(context.Context, string, string) (label.Label, bool, error) {
	return label.Label{}, false, s.err
}
func (s errLabelStore) Put(context.Context, label.Label) error { return s.err }
func (s errLabelStore) ListBySource(context.Context, string, label.Source) ([]label.Label, error) {
	return nil, s.err
}

func TestCoverage100ChainAndIsNoop(t *testing.T) {
	boom := errors.New("boom")
	chain := NewChain(errPreDetector{boom})
	if _, err := chain.MaskRow(context.Background(), nil, [][]byte{[]byte("x")}); !errors.Is(err, boom) {
		t.Fatalf("chain pre-detector err = %v", err)
	}
	if !IsNoop(nil) || !IsNoop(Noop{}) || !IsNoop(&Noop{}) {
		t.Fatal("nil/Noop must be noop")
	}
	var nilChain *Chain
	if !IsNoop(nilChain) {
		t.Fatal("typed nil chain must be noop")
	}
	if !IsNoop(NewChain()) || !IsNoop(NewChain(Noop{}, NewChain(&Noop{}))) {
		t.Fatal("empty/all-noop chain must be noop")
	}
	if IsNoop(NewChain(Noop{}, NewLocal(LocalConfig{}))) {
		t.Fatal("chain with a real masker is not noop")
	}
	if IsNoop(NewLocal(LocalConfig{})) {
		t.Fatal("Local is not noop")
	}
}

func TestCoverage100LocalRecognizerParsing(t *testing.T) {
	// Non-map recognizer and non-map pattern both fail closed.
	for _, recs := range [][]any{
		{"not-a-map"},
		{map[string]any{"supported_entity": "X", "patterns": []any{"not-a-map"}}},
	} {
		l := NewLocal(LocalConfig{AdHocRecognizers: recs})
		if _, err := l.MaskText("some longer text"); !errors.Is(err, ErrMaskerUnavailable) {
			t.Fatalf("recs %v: MaskText err = %v", recs, err)
		}
	}
	// supported_entities fallback + deny_list (incl. empty entry and non-string entry).
	l := NewLocal(LocalConfig{
		Entities: []string{"SECRET_WORD"},
		AdHocRecognizers: []any{map[string]any{
			"supported_entities": "secret_word",
			"deny_list":          []any{"hunter2", "", 42},
		}},
	})
	out, err := l.MaskText("pw hunter2 and hunter2 again")
	if err != nil || strings.Contains(out, "hunter2") {
		t.Fatalf("deny_list masking: %q err=%v", out, err)
	}
	// Deny-only recognizer whose entity is not enabled is skipped.
	l2 := NewLocal(LocalConfig{
		Entities: []string{"EMAIL_ADDRESS"},
		AdHocRecognizers: []any{map[string]any{
			"supported_entity": "OTHER",
			"deny_list":        []any{"hunter2"},
		}},
	})
	if out, _ := l2.MaskText("pw hunter2 here"); !strings.Contains(out, "hunter2") {
		t.Fatalf("disabled deny entity should not mask: %q", out)
	}
}

func TestCoverage100LocalDetectCases(t *testing.T) {
	// Zero-value Local (nil state) still detects with defaults.
	bare := &Local{minLen: 4, anonymizers: defaultAnonymizer}
	if spans := bare.detect("mail a@b.com now"); len(spans) != 1 {
		t.Fatalf("bare detect spans = %+v", spans)
	}
	// IPv6 detection.
	l := NewLocal(LocalConfig{Entities: []string{"IP_ADDRESS"}})
	out, err := l.MaskText("host 2001:db8:85a3::8a2e:370:7334 end")
	if err != nil || strings.Contains(out, "2001:db8") {
		t.Fatalf("ipv6 masking: %q err=%v", out, err)
	}
	// Regex allow-list suppresses a match; invalid regex entry is ignored.
	lAllow := NewLocal(LocalConfig{
		Entities:       []string{"EMAIL_ADDRESS"},
		AllowList:      []string{"[invalid", `.*@example\.com`},
		AllowListMatch: AllowListMatchRegex,
	})
	if out, _ := lAllow.MaskText("mail a@example.com ok"); !strings.Contains(out, "a@example.com") {
		t.Fatalf("regex allow-list: %q", out)
	}
	// Custom pattern matching empty strings and allow-listed values is skipped.
	lCustom := NewLocal(LocalConfig{
		Entities:  []string{"CUSTOM"},
		AllowList: []string{"skipme"},
		AdHocRecognizers: []any{map[string]any{
			"supported_entity": "CUSTOM",
			"patterns": []any{
				map[string]any{"regex": `z*`},
				map[string]any{"regex": `skipme|keepme`},
			},
		}},
	})
	out, err = lCustom.MaskText("skipme keepme")
	if err != nil || !strings.Contains(out, "skipme") || strings.Contains(out, "keepme") {
		t.Fatalf("custom empty/allowed: %q err=%v", out, err)
	}
	// Overlapping spans at the same start: longer wins, shorter is dropped.
	lOverlap := NewLocal(LocalConfig{
		Entities: []string{"EMAIL_ADDRESS", "CUSTOM"},
		AdHocRecognizers: []any{map[string]any{
			"supported_entity": "CUSTOM",
			"patterns":         []any{map[string]any{"regex": `a@b`}},
		}},
	})
	spans := lOverlap.detect("a@b.com")
	if len(spans) != 1 || spans[0].EntityType != "EMAIL_ADDRESS" {
		t.Fatalf("overlap spans = %+v", spans)
	}
}

func TestCoverage100Validators(t *testing.T) {
	if validCard("123") || validCard(strings.Repeat("1", 20)) || validCard("4111a11111111111") {
		t.Fatal("validCard must reject short/long/non-digit")
	}
	if validSSN("12345") || validSSN("123-45") {
		t.Fatal("validSSN must reject wrong part count")
	}
	if validIBAN("DE89") || validIBAN(strings.Repeat("A", 35)) || validIBAN("DE8937040044053201300!") {
		t.Fatal("validIBAN must reject short/long/bad-char")
	}
}

func TestCoverage100LocalMaskTextAndMetrics(t *testing.T) {
	fake := &fakeMetricsRecorder{}
	l := NewLocal(LocalConfig{Metrics: fake, ConnectionKey: "conn", MinLen: 4})
	if out, err := l.MaskText("abc"); err != nil || out != "abc" {
		t.Fatalf("short MaskText = %q %v", out, err)
	}
	if out, err := l.MaskText("nothing to see here"); err != nil || out != "nothing to see here" {
		t.Fatalf("no-span MaskText = %q %v", out, err)
	}
	out, err := l.MaskText("mail a@b.com now")
	if err != nil || strings.Contains(out, "a@b.com") {
		t.Fatalf("MaskText = %q %v", out, err)
	}
	if len(fake.masked) != 1 {
		t.Fatalf("metrics masked = %+v", fake.masked)
	}
	cols := []Column{{Name: "note", Text: true, FreeText: true}}
	row, err := l.MaskRow(context.Background(), cols, [][]byte{[]byte("mail a@b.com now")})
	if err != nil || strings.Contains(string(row[0]), "a@b.com") {
		t.Fatalf("MaskRow = %q %v", row[0], err)
	}
	if len(fake.analyzed) != 1 || len(fake.masked) != 2 {
		t.Fatalf("metrics analyzed=%v masked=%+v", fake.analyzed, fake.masked)
	}
}

func TestCoverage100OverlayMandatoryTyped(t *testing.T) {
	o := NewOverlay(map[string]string{"payload": "[redacted]", "note": "[redacted]"})
	cols := []Column{
		{Name: "payload", Text: true, FreeText: false, TypeKind: TypeKindUnspecified},
		{Name: "note", Text: true, FreeText: false, TypeKind: TypeKindJSON},
	}
	row := [][]byte{[]byte("keep-bytes"), []byte(`{"a":1}`)}
	out, matched, err := o.MaskMandatoryRowWithMatches(cols, row)
	if err != nil || !matched[0] || !matched[1] {
		t.Fatalf("matched=%v err=%v", matched, err)
	}
	if string(out[0]) != "keep-bytes" {
		t.Fatalf("unspecified typed value must be preserved, got %q", out[0])
	}
	if string(out[1]) != "null" {
		t.Fatalf("JSON typed value must become null, got %q", out[1])
	}
	if act, tok := profileAction("do_not_mask", false, TypeKindJSON); act != actionNone || tok != "" {
		t.Fatalf("profileAction json do_not_mask = %v %q", act, tok)
	}
	if got := partialMaskWithOptions([]byte("abcdefgh"), 4, 0, "end"); string(got) != "****efgh" {
		t.Fatalf("partialMaskWithOptions zero mask char = %q", got)
	}
}

func TestCoverage100PolicyAndRoleErrorPropagation(t *testing.T) {
	boom := errors.New("boom")
	cols := []Column{{Name: "email", Text: true, FreeText: true, ObjectID: "obj", Path: "email"}}
	row := [][]byte{[]byte("a@b.com")}

	origMandatory, origRow := overlayMaskMandatory, overlayMaskRow
	defer func() { overlayMaskMandatory, overlayMaskRow = origMandatory, origRow }()

	overlayMaskMandatory = func(*Overlay, []Column, [][]byte) ([][]byte, []bool, error) {
		return nil, nil, boom
	}
	p := NewPolicyResolver(NewOverlay(map[string]string{"email": "x"}), nil)
	if _, _, err := p.MaskBeforeDetection(context.Background(), cols, row); !errors.Is(err, boom) {
		t.Fatalf("policy mandatory err = %v", err)
	}
	r := NewRoleOverlay(map[string]string{"email": "x"})
	if _, err := r.MaskRow(context.Background(), cols, row); !errors.Is(err, boom) {
		t.Fatalf("role mandatory err = %v", err)
	}
	overlayMaskMandatory = origMandatory

	// Path store error propagates through PolicyResolver.
	p2 := NewPolicyResolver(nil, NewPathOverlay(errLabelStore{boom}))
	if _, _, err := p2.MaskBeforeDetection(context.Background(), cols, row); !errors.Is(err, boom) {
		t.Fatalf("policy paths err = %v", err)
	}

	overlayMaskRow = func(*Overlay, context.Context, []Column, [][]byte) ([][]byte, error) {
		return nil, boom
	}
	if _, err := r.MaskRow(context.Background(), cols, row); !errors.Is(err, boom) {
		t.Fatalf("role default err = %v", err)
	}
}

func TestCoverage100RemotePostJSONBadURL(t *testing.T) {
	r := NewRemote(RemoteConfig{AnalyzeURL: "http://\x7f.invalid", AnonymizeURL: "http://\x7f.invalid"})
	if r.postJSON(context.Background(), "http://\x7f.invalid", map[string]any{"a": 1}, &struct{}{}) {
		t.Fatal("postJSON with control-char URL must fail")
	}
}
