// Package ner is bundled, customer-side entity detection for the
// types pattern recognizers cannot see: PERSON, LOCATION, and
// ORGANIZATION in free text.
//
// The default backend is an embedded rules/gazetteer engine: context
// cues (titles, "lives in", "works at"), organization/location
// suffixes, a small place gazetteer, and capitalized-sequence
// heuristics. It is pure standard library, runs in-process next to
// the resource, and returns labels only — a Span carries the entity
// type, byte offsets, and a score, never the matched text. The
// embedded data is a few KiB of source; no model file is shipped and
// the binary grows only by this package's code (see
// docs/entity-detection.md for the measured size).
//
// A model backend (for example an ONNX runtime supplied by the
// operator's build) plugs in through RegisterModelFactory without
// changing callers: masking code depends only on Detector. The
// stock build registers none; a configured models_dir then loads
// a deterministic operator gazetteer (gazetteer.json, see
// gazetteer.go) or fails closed — never silently degrades to no
// detection, and never claims learned-model detection it lacks.
package ner

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

// Entity types emitted by this package.
const (
	Person       = "PERSON"
	Location     = "LOCATION"
	Organization = "ORGANIZATION"
)

// Span is one detected entity: label and byte offsets only.
type Span struct {
	Entity string
	Start  int
	End    int
	Score  float64
}

// Detector finds entities in text. Implementations must not retain
// or log the text.
type Detector interface {
	Detect(text string) ([]Span, error)
}

// ErrUnavailable reports a requested backend that cannot run.
var ErrUnavailable = errors.New("ner: detector unavailable")

// Mode selects the detection backend.
type Mode string

const (
	ModeOff      Mode = "off"
	ModeEmbedded Mode = "embedded"
	ModeModel    Mode = "model" // operator-supplied model backend (e.g. ONNX)
)

// Config selects a backend. FailClosed is honored by callers via
// Guard: when true a detector error must block the value rather
// than forward it unmasked.
type Config struct {
	Mode       Mode
	ModelPath  string
	FailClosed bool
	MinScore   float64
	// ModelsDir is the operator model directory (mask.ner.models_dir
	// / masking.ner.modelsDir). When set with ModeModel it is the
	// model location; it must exist and be non-empty.
	ModelsDir string
	// Threads bounds model inference parallelism. 0 means unset
	// (backend default); a negative value is invalid. Configuration
	// layers reject an explicit threads < 1 before this point.
	Threads int
}

// OperatorConfig is the mask.ner / masking.ner YAML shape.
type OperatorConfig struct {
	Enabled   *bool // nil = unset (embedded runs iff NER entities are enabled)
	ModelsDir string
	Threads   *int // nil = unset; explicit value must be >= 1
}

// NewFromOperatorConfig builds the detector for mask.ner /
// masking.ner. Enabled unset returns (nil, nil): the caller keeps
// today's behavior (embedded detector when PERSON/LOCATION/
// ORGANIZATION are in the entity set). Enabled=false returns
// (nil, nil) with off=true. Enabled=true with no ModelsDir returns
// the embedded detector. Enabled=true with ModelsDir requires that
// directory to exist, be non-empty, and have a registered model
// backend — otherwise ErrUnavailable (fail closed, never silently
// degrade to no detection).
func NewFromOperatorConfig(cfg OperatorConfig) (detector Detector, off bool, err error) {
	if cfg.Threads != nil && *cfg.Threads < 1 {
		return nil, false, fmt.Errorf("%w: ner threads must be >= 1, got %d", ErrUnavailable, *cfg.Threads)
	}
	if cfg.Enabled == nil {
		if cfg.ModelsDir != "" || cfg.Threads != nil {
			return nil, false, fmt.Errorf("%w: ner models_dir/threads require ner.enabled: true", ErrUnavailable)
		}
		return nil, false, nil
	}
	if !*cfg.Enabled {
		return nil, true, nil
	}
	threads := 0
	if cfg.Threads != nil {
		threads = *cfg.Threads
	}
	if cfg.ModelsDir == "" {
		d, err := New(Config{Mode: ModeEmbedded, Threads: threads})
		return d, false, err
	}
	if err := checkModelsDir(cfg.ModelsDir); err != nil {
		return nil, false, err
	}
	d, err := New(Config{Mode: ModeModel, ModelsDir: cfg.ModelsDir, Threads: threads})
	return d, false, err
}

func checkModelsDir(dir string) error {
	// One ReadDir covers missing, not-a-directory, and unreadable:
	// all fail closed with ErrUnavailable.
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("%w: ner models_dir %q: %v", ErrUnavailable, dir, err)
	}
	for _, e := range entries {
		if !e.IsDir() {
			return nil // at least one model file present
		}
	}
	return fmt.Errorf("%w: ner models_dir %q contains no model file", ErrUnavailable, dir)
}

// ModelFactory builds a Detector from an operator-supplied model
// file. A build that links a model runtime registers one factory.
type ModelFactory func(modelPath string) (Detector, error)

var (
	factoryMu      sync.RWMutex
	modelFactories = map[string]ModelFactory{}
)

// RegisterModelFactory registers a named model backend factory
// (for example "onnx"). Registering the same name twice replaces
// the previous factory.
func RegisterModelFactory(name string, f ModelFactory) {
	factoryMu.Lock()
	defer factoryMu.Unlock()
	modelFactories[strings.ToLower(strings.TrimSpace(name))] = f
}

func lookupFactory(name string) ModelFactory {
	factoryMu.RLock()
	defer factoryMu.RUnlock()
	return modelFactories[name]
}

// New builds the configured detector. ModeOff returns (nil, nil).
// ModeModel requires a model path: a registered factory ("onnx"
// first, then "model") builds from it; with no factory registered
// (the stock build), a models directory carrying gazetteer.json
// loads the deterministic gazetteer detector (see gazetteer.go).
// Anything else fails closed with ErrUnavailable rather than
// pretending model detection is on.
func New(cfg Config) (Detector, error) {
	if cfg.Threads < 0 {
		return nil, fmt.Errorf("%w: ner threads must be >= 1, got %d", ErrUnavailable, cfg.Threads)
	}
	switch cfg.Mode {
	case "", ModeEmbedded:
		return &Embedded{MinScore: cfg.MinScore}, nil
	case ModeOff:
		return nil, nil
	case ModeModel:
		if strings.TrimSpace(cfg.ModelPath) == "" {
			cfg.ModelPath = strings.TrimSpace(cfg.ModelsDir)
		}
		if cfg.ModelPath == "" {
			return nil, fmt.Errorf("%w: model mode requires a model path", ErrUnavailable)
		}
		if cfg.ModelsDir != "" {
			if err := checkModelsDir(cfg.ModelsDir); err != nil {
				return nil, err
			}
			cfg.ModelPath = filepath.Clean(cfg.ModelsDir)
		}
		f := lookupFactory("onnx")
		if f == nil {
			f = lookupFactory("model")
		}
		if f == nil {
			// Stock build: deterministic gazetteer fallback,
			// honestly labelled; missing/corrupt file fails closed.
			dir := cfg.ModelPath
			if filepath.Base(dir) == GazetteerFile {
				dir = filepath.Dir(dir)
			}
			return GazetteerLoader{}.Load(dir, cfg.Threads)
		}
		d, err := f(cfg.ModelPath)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
		}
		if d == nil {
			return nil, fmt.Errorf("%w: model factory returned no detector", ErrUnavailable)
		}
		return d, nil
	default:
		return nil, fmt.Errorf("%w: unknown mode %q", ErrUnavailable, cfg.Mode)
	}
}

// Guard wraps a Detector with the fail-closed option: on detector
// error it returns ErrUnavailable when failClosed is set, and no
// spans otherwise. A nil detector yields no spans.
func Guard(d Detector, failClosed bool, text string) ([]Span, error) {
	if d == nil {
		return nil, nil
	}
	spans, err := d.Detect(text)
	if err != nil {
		if failClosed {
			return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
		}
		return nil, nil
	}
	return spans, nil
}

// --- embedded engine -------------------------------------------------------

// Embedded is the bundled rules/gazetteer detector.
type Embedded struct {
	MinScore float64 // spans below this score are dropped; 0 keeps all
}

type token struct {
	text       string
	lower      string
	start, end int
	cap        bool // Capitalized (first upper, rest not all upper)
	upper      bool // ALL-CAPS word of length >= 2
	sentenceAt bool // first token of a sentence
}

func tokenize(text string) []token {
	var toks []token
	sentenceStart := true
	for i := 0; i < len(text); {
		r, size := utf8.DecodeRuneInString(text[i:])
		if !unicode.IsLetter(r) {
			if r == '.' || r == '!' || r == '?' || r == '\n' {
				sentenceStart = true
			}
			i += size
			continue
		}
		start := i
		for i < len(text) {
			r, size = utf8.DecodeRuneInString(text[i:])
			if unicode.IsLetter(r) || ((r == '\'' || r == '-' || r == '.') && i > start &&
				i+size < len(text) && isLetterAt(text, i+size)) {
				i += size
				continue
			}
			break
		}
		word := text[start:i]
		toks = append(toks, token{
			text: word, lower: strings.ToLower(word), start: start, end: i,
			cap: isCapitalized(word), upper: isUpper(word), sentenceAt: sentenceStart,
		})
		sentenceStart = false
	}
	return toks
}

func isLetterAt(s string, i int) bool {
	r, _ := utf8.DecodeRuneInString(s[i:])
	return unicode.IsLetter(r)
}

func isCapitalized(w string) bool {
	r, size := utf8.DecodeRuneInString(w)
	if !unicode.IsUpper(r) {
		return false
	}
	rest := w[size:]
	return rest == "" || strings.ToLower(rest) == rest
}

func isUpper(w string) bool {
	letters := 0
	for _, r := range w {
		if unicode.IsLetter(r) {
			letters++
			if !unicode.IsUpper(r) {
				return false
			}
		}
	}
	return letters >= 2
}

var (
	titles = map[string]bool{
		"mr": true, "mrs": true, "ms": true, "miss": true, "dr": true,
		"prof": true, "professor": true, "sir": true, "madam": true,
	}
	personCues = map[string]bool{
		"named": true, "called": true, "patient": true, "customer": true,
		"client": true, "user": true, "employee": true, "author": true,
		"contact": true, "owner": true, "manager": true, "doctor": true,
	}
	orgSuffixes = map[string]bool{
		"inc": true, "corp": true, "corporation": true, "llc": true,
		"ltd": true, "gmbh": true, "university": true, "hospital": true,
		"bank": true, "labs": true, "laboratories": true, "systems": true,
		"technologies": true, "group": true, "holdings": true,
		"foundation": true, "institute": true, "airlines": true,
	}
	locSuffixes = map[string]bool{
		"city": true, "street": true, "avenue": true, "road": true,
		"boulevard": true, "county": true, "province": true,
		"airport": true, "harbor": true, "harbour": true,
	}
	// Words that are capitalized for reasons other than being a name.
	notName = map[string]bool{
		"the": true, "a": true, "an": true, "this": true, "that": true,
		"january": true, "february": true, "march": true, "april": true,
		"may": true, "june": true, "july": true, "august": true,
		"september": true, "october": true, "november": true,
		"december": true, "monday": true, "tuesday": true,
		"wednesday": true, "thursday": true, "friday": true,
		"saturday": true, "sunday": true, "i": true, "sql": true,
		"select": true, "from": true, "where": true, "null": true,
		"true": true, "false": true, "error": true, "warning": true,
		"total": true, "amount": true, "status": true, "active": true,
		"pending": true, "approved": true, "rejected": true,
	}
	// Small place gazetteer: single tokens that are locations even
	// without a context cue. Multi-word places are caught by the
	// capitalized-sequence rules below.
	places = map[string]bool{
		"london": true, "paris": true, "berlin": true, "madrid": true,
		"rome": true, "tokyo": true, "sydney": true, "toronto": true,
		"chicago": true, "boston": true, "seattle": true, "denver": true,
		"austin": true, "dallas": true, "houston": true, "miami": true,
		"atlanta": true, "phoenix": true, "portland": true,
		"california": true, "texas": true, "florida": true,
		"france": true, "germany": true, "italy": true, "spain": true,
		"canada": true, "mexico": true, "brazil": true, "india": true,
		"japan": true, "china": true, "australia": true,
		"england": true, "scotland": true, "wales": true, "ireland": true,
	}
)

// capSeq returns the capitalized sequence starting at token i
// (1-4 tokens), or 0 when token i cannot start a name. Agents
// ("of", "de", "van", "the") may join capitalized tokens.
func capSeq(toks []token, i int) int {
	// A leading particle ("van der Berg") may start a name after a cue.
	if i+1 < len(toks) && (toks[i].lower == "van" || toks[i].lower == "de" || toks[i].lower == "der") {
		if n := capSeq(toks, i+1); n > 0 {
			return 1 + n
		}
		return 0
	}
	if i >= len(toks) || !toks[i].cap || notName[toks[i].lower] {
		return 0
	}
	n := 1
	for n < 4 && i+n < len(toks) {
		t := toks[i+n]
		if t.cap && !notName[t.lower] && !t.sentenceAt &&
			!orgSuffixes[t.lower] && !locSuffixes[t.lower] {
			n++
			continue
		}
		if (t.lower == "of" || t.lower == "de" || t.lower == "van" || t.lower == "the") &&
			i+n+1 < len(toks) && toks[i+n+1].cap && !notName[toks[i+n+1].lower] {
			n += 2
			continue
		}
		break
	}
	return n
}

func spanOf(toks []token, i, n int, entity string, score float64) Span {
	return Span{Entity: entity, Start: toks[i].start, End: toks[i+n-1].end, Score: score}
}

// Detect runs the embedded rules. It never errors.
func (e *Embedded) Detect(text string) ([]Span, error) {
	toks := tokenize(text)
	var spans []Span
	add := func(s Span) {
		if s.Score >= e.MinScore {
			spans = append(spans, s)
		}
	}
	for i, t := range toks {
		// Title cue: "Dr. Jane Smith" -> PERSON (title excluded).
		if titles[t.lower] {
			if n := capSeq(toks, i+1); n > 0 {
				add(spanOf(toks, i+1, n, Person, 0.95))
			}
			continue
		}
		// Role cue: "patient Jane Smith", "named Jane Smith".
		if personCues[t.lower] {
			if n := capSeq(toks, i+1); n > 0 {
				add(spanOf(toks, i+1, n, Person, 0.9))
			}
			continue
		}
		// Organization cue: "works at Acme", "employed by Acme".
		if (t.lower == "at" || t.lower == "for" || t.lower == "by") && i > 0 &&
			(toks[i-1].lower == "works" || toks[i-1].lower == "worked" ||
				toks[i-1].lower == "employed" || toks[i-1].lower == "hired") {
			if n := capSeq(toks, i+1); n > 0 {
				add(spanOf(toks, i+1, n, Organization, 0.9))
			}
			continue
		}
		// Place cue: "lives in Springfield", "based in Austin".
		if t.lower == "in" || t.lower == "from" || t.lower == "at" {
			if n := capSeq(toks, i+1); n > 0 && !orgSuffixAt(toks, i+1+n) {
				add(spanOf(toks, i+1, n, Location, 0.8))
			}
			continue
		}
		if !t.cap || notName[t.lower] {
			continue
		}
		n := capSeq(toks, i)
		if n == 0 {
			continue
		}
		// Suffix rules win over the bare-sequence heuristic.
		if orgSuffixAt(toks, i+n) {
			add(spanOf(toks, i, n+1, Organization, 0.92))
			continue
		}
		if locSuffixAt(toks, i+n) {
			add(spanOf(toks, i, n+1, Location, 0.9))
			continue
		}
		if n == 1 && places[t.lower] {
			add(spanOf(toks, i, 1, Location, 0.85))
			continue
		}
		// Bare capitalized sequence mid-sentence: likely a person
		// (or place/org the cues missed). Sentence-initial sequences
		// are skipped — capitalization there proves nothing.
		if n >= 2 && !t.sentenceAt {
			add(spanOf(toks, i, n, Person, 0.7))
		}
	}
	return resolve(spans), nil
}

func orgSuffixAt(toks []token, i int) bool {
	return i < len(toks) && (orgSuffixes[toks[i].lower] && (toks[i].cap || toks[i].upper))
}

func locSuffixAt(toks []token, i int) bool {
	return i < len(toks) && locSuffixes[toks[i].lower] && toks[i].cap
}

// resolve sorts by start and drops overlaps, keeping the higher
// score (then the longer span) at each position.
func resolve(spans []Span) []Span {
	sort.Slice(spans, func(a, b int) bool {
		if spans[a].Start != spans[b].Start {
			return spans[a].Start < spans[b].Start
		}
		if spans[a].Score != spans[b].Score {
			return spans[a].Score > spans[b].Score
		}
		return spans[a].End > spans[b].End
	})
	out := spans[:0]
	end := -1
	for _, s := range spans {
		if s.Start < end {
			continue
		}
		out = append(out, s)
		end = s.End
	}
	if out == nil {
		return []Span{}
	}
	return out
}
