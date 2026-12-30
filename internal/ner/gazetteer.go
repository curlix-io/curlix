package ner

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Gazetteer model files: the stock binary ships no neural model
// runtime or weights. When ner.models_dir is set and no model
// backend factory is registered in the build, the directory may
// instead carry a deterministic gazetteer file, gazetteer.json:
//
//	{"person": ["Ada Lovelace"], "location": ["Springfield"],
//	 "organization": ["Acme Corp"]}
//
// Entries are matched case-insensitively on word boundaries in
// addition to the embedded rules/gazetteer engine, and are
// labelled honestly as gazetteer detection — not a learned model.
// A missing, corrupt, oversized, or empty gazetteer fails closed
// with ErrUnavailable; detection never silently degrades to the
// embedded engine alone when the operator configured a models_dir.
// For model-grade PERSON/LOCATION/ORGANIZATION recall, point
// masking.analyzeUrl/anonymizeUrl at a detector service you run
// (labels only return), or register a model backend factory in
// your build (RegisterModelFactory).

// GazetteerFile is the file name loaded from a models directory.
const GazetteerFile = "gazetteer.json"

const (
	maxGazetteerBytes   = 4 << 20 // 4 MiB
	maxGazetteerEntries = 100000
	maxGazetteerEntry   = 128 // runes
)

// ModelLoader builds a Detector from an operator models directory.
// threads bounds inference parallelism for backends that can use
// it; the gazetteer loader validates it and runs sequentially.
type ModelLoader interface {
	Load(modelsDir string, threads int) (Detector, error)
}

// GazetteerLoader loads gazetteer.json from a models directory.
type GazetteerLoader struct{}

// Load implements ModelLoader.
func (GazetteerLoader) Load(modelsDir string, threads int) (Detector, error) {
	return LoadGazetteerDir(modelsDir, threads)
}

type gazetteerFile struct {
	Person       []string `json:"person"`
	Location     []string `json:"location"`
	Organization []string `json:"organization"`
}

type gazetteerEntry struct {
	entity string
	lower  string // lowercased phrase
}

// GazetteerDetector is the embedded engine plus operator gazetteer
// phrases. It is deterministic and returns labels only.
type GazetteerDetector struct {
	Embedded *Embedded
	Threads  int // validated operator setting; matching is sequential
	entries  []gazetteerEntry
}

// LoadGazetteerDir loads and validates <dir>/gazetteer.json. Any
// problem — missing file, invalid JSON, unknown fields, trailing
// data, empty/oversized entries, no entries at all — is
// ErrUnavailable (fail closed).
func LoadGazetteerDir(dir string, threads int) (*GazetteerDetector, error) {
	if threads < 0 {
		return nil, fmt.Errorf("%w: ner threads must be >= 1, got %d", ErrUnavailable, threads)
	}
	path := filepath.Join(dir, GazetteerFile)
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("%w: ner gazetteer %q: %v", ErrUnavailable, path, err)
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxGazetteerBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: ner gazetteer %q: %v", ErrUnavailable, path, err)
	}
	if len(raw) > maxGazetteerBytes {
		return nil, fmt.Errorf("%w: ner gazetteer %q exceeds %d bytes", ErrUnavailable, path, maxGazetteerBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var gf gazetteerFile
	if err := dec.Decode(&gf); err != nil {
		return nil, fmt.Errorf("%w: ner gazetteer %q: %v", ErrUnavailable, path, err)
	}
	if dec.More() {
		return nil, fmt.Errorf("%w: ner gazetteer %q: trailing data", ErrUnavailable, path)
	}
	d := &GazetteerDetector{Embedded: &Embedded{}, Threads: threads}
	seen := map[string]bool{}
	for _, group := range []struct {
		entity string
		names  []string
	}{{Person, gf.Person}, {Location, gf.Location}, {Organization, gf.Organization}} {
		for _, name := range group.names {
			name = strings.TrimSpace(name)
			if name == "" || utf8.RuneCountInString(name) > maxGazetteerEntry {
				return nil, fmt.Errorf("%w: ner gazetteer %q: empty or over-long %s entry", ErrUnavailable, path, group.entity)
			}
			key := group.entity + "\x00" + foldSameLen(name)
			if seen[key] {
				continue
			}
			seen[key] = true
			d.entries = append(d.entries, gazetteerEntry{entity: group.entity, lower: foldSameLen(name)})
		}
	}
	if len(d.entries) == 0 {
		return nil, fmt.Errorf("%w: ner gazetteer %q contains no entries", ErrUnavailable, path)
	}
	if len(d.entries) > maxGazetteerEntries {
		return nil, fmt.Errorf("%w: ner gazetteer %q exceeds %d entries", ErrUnavailable, path, maxGazetteerEntries)
	}
	// Longest phrase first so a longer entry wins its span.
	sort.Slice(d.entries, func(i, j int) bool {
		return len(d.entries[i].lower) > len(d.entries[j].lower)
	})
	return d, nil
}

// Detect runs the embedded engine plus gazetteer phrase matching.
// Gazetteer hits score 0.98 and win overlaps via resolve.
func (d *GazetteerDetector) Detect(text string) ([]Span, error) {
	spans, _ := d.Embedded.Detect(text) // embedded engine never errors
	lower := foldSameLen(text)
	for _, e := range d.entries {
		for from := 0; from+len(e.lower) <= len(lower); {
			i := strings.Index(lower[from:], e.lower)
			if i < 0 {
				break
			}
			start, end := from+i, from+i+len(e.lower)
			if wordBoundary(lower, start, end) {
				spans = append(spans, Span{Entity: e.entity, Start: start, End: end, Score: 0.98})
			}
			from = start + 1
		}
	}
	return resolve(spans), nil
}

func wordBoundary(s string, start, end int) bool {
	if start > 0 {
		r, _ := utf8.DecodeLastRuneInString(s[:start])
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return false
		}
	}
	if end < len(s) {
		r, _ := utf8.DecodeRuneInString(s[end:])
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return false
		}
	}
	return true
}

// foldSameLen lowercases rune by rune, keeping any rune whose
// lowercase form has a different encoded length unchanged, so
// byte offsets in the folded string match the original.
func foldSameLen(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		lower := unicode.ToLower(r)
		if utf8.RuneLen(lower) == utf8.RuneLen(r) {
			b.WriteRune(lower)
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}
