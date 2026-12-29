package mask

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/curlix-io/curlix/internal/fleet"
	"github.com/curlix-io/curlix/internal/ner"
)

// Local is the in-process content detector: pattern + checksum detection inside
// the agent process, no network call and no external service. It is the
// default content-masking layer (masking on by default on governed paths);
// Remote (Presidio-compatible) is used only when an operator explicitly
// configures analyze/anonymize URLs, e.g. for NER-backed entity types.
//
// Default entity set matches defaultEntities. Admins can narrow/widen it via
// CURLIX_AGENT_MASK_ENTITIES or control-plane rules (ReplaceConfig); custom
// recognizer patterns from those rules are compiled and run locally too.
// A configured recognizer that cannot compile fails closed
// (ErrMaskerUnavailable) for eligible rows rather than forwarding unmasked.
type Local struct {
	minLen        int
	anonymizers   map[string]any
	allowList     []string
	allowMatch    AllowListMatch
	metrics       MetricsRecorder
	connectionKey string
	nerDetector   ner.Detector
	nerOff        bool
	nerFailClosed bool
	state         atomic.Pointer[localState]
}

type localState struct {
	entities   map[string]bool
	custom     []customRecognizer
	compileErr bool
}

type customRecognizer struct {
	entity   string
	patterns []*regexp.Regexp
	deny     map[string]bool
}

// LocalConfig configures the in-process detector.
type LocalConfig struct {
	Entities         []string
	Anonymizers      map[string]any
	AdHocRecognizers []any
	AllowList        []string
	AllowListMatch   AllowListMatch
	MinLen           int
	Metrics          MetricsRecorder
	ConnectionKey    string
	// NERDetector overrides the bundled embedded entity detector
	// used for PERSON/LOCATION/ORGANIZATION when those entities are
	// enabled (for example an operator-supplied model backend).
	// Nil means the embedded detector. NEROff disables bundled
	// entity detection even when those entities are enabled.
	// NERFailClosed makes a detector error fail masking closed
	// (ErrMaskerUnavailable) instead of forwarding unmasked.
	NERDetector   ner.Detector
	NEROff        bool
	NERFailClosed bool
}

func NewLocal(cfg LocalConfig) *Local {
	minLen := cfg.MinLen
	if minLen <= 0 {
		minLen = 4
	}
	anonymizers := cfg.Anonymizers
	if len(anonymizers) == 0 {
		anonymizers = defaultAnonymizer
	}
	allowMatch := cfg.AllowListMatch
	if allowMatch == "" {
		allowMatch = AllowListMatchExact
	}
	l := &Local{
		minLen: minLen, anonymizers: anonymizers, allowList: cfg.AllowList,
		allowMatch: allowMatch, metrics: cfg.Metrics, connectionKey: cfg.ConnectionKey,
		nerDetector: cfg.NERDetector, nerOff: cfg.NEROff, nerFailClosed: cfg.NERFailClosed,
	}
	l.state.Store(buildLocalState(cfg.AdHocRecognizers, cfg.Entities))
	return l
}

// Enabled: the in-process detector needs no service, so it is always on when
// constructed. Explicit opt-out is CURLIX_AGENT_MASK_MODE=off (no Local built).
func (l *Local) Enabled() bool { return true }

// ReplaceConfig hot-swaps entities + custom recognizers from the control
// plane, mirroring Remote.ReplaceConfig. Empty entities = default set.
func (l *Local) ReplaceConfig(recognizers []any, entities []string, _ float64) {
	l.state.Store(buildLocalState(recognizers, entities))
}

func buildLocalState(recognizers []any, entities []string) *localState {
	if len(entities) == 0 {
		entities = defaultEntities
	}
	st := &localState{entities: map[string]bool{}}
	for _, e := range entities {
		st.entities[strings.ToUpper(strings.TrimSpace(e))] = true
	}
	for _, raw := range recognizers {
		rec, ok := raw.(map[string]any)
		if !ok {
			st.compileErr = true
			continue
		}
		entity, _ := rec["supported_entity"].(string)
		if entity == "" {
			entity, _ = rec["supported_entities"].(string)
		}
		cr := customRecognizer{entity: strings.ToUpper(strings.TrimSpace(entity)), deny: map[string]bool{}}
		if pats, ok := rec["patterns"].([]any); ok {
			for _, p := range pats {
				pm, ok := p.(map[string]any)
				if !ok {
					st.compileErr = true
					continue
				}
				expr, _ := pm["regex"].(string)
				re, err := regexp.Compile(expr)
				if err != nil || expr == "" {
					st.compileErr = true
					continue
				}
				cr.patterns = append(cr.patterns, re)
			}
		}
		if deny, ok := rec["deny_list"].([]any); ok {
			for _, d := range deny {
				if s, ok := d.(string); ok {
					cr.deny[s] = true
				}
			}
		}
		if cr.entity != "" && (len(cr.patterns) > 0 || len(cr.deny) > 0) {
			st.custom = append(st.custom, cr)
		}
	}
	return st
}

var (
	localEmail  = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)
	localSSN    = regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`)
	localCard   = regexp.MustCompile(`\b(?:\d[ \-]?){12,18}\d\b`)
	localPhone  = regexp.MustCompile(`(?:\+\d{1,3}[-.\s]?)?(?:\(\d{3}\)\s?|\d{3}[-.\s])\d{3}[-.\s]\d{4}\b`)
	localIPv4   = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	localIPv6   = regexp.MustCompile(`\b(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}\b`)
	localIBAN   = regexp.MustCompile(`\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b`)
	localCrypto = regexp.MustCompile(`\b(?:bc1[a-z0-9]{25,59}|[13][a-km-zA-HJ-NP-Z1-9]{25,34}|0x[0-9a-fA-F]{40})\b`)
)

type localDetector struct {
	entity string
	re     *regexp.Regexp
	valid  func(string) bool
}

var localDetectors = []localDetector{
	{"EMAIL_ADDRESS", localEmail, nil},
	{"CREDIT_CARD", localCard, validCard},
	{"US_SSN", localSSN, validSSN},
	{"IBAN_CODE", localIBAN, validIBAN},
	{"CRYPTO", localCrypto, nil},
	{"IP_ADDRESS", localIPv4, func(s string) bool { return net.ParseIP(s) != nil }},
	{"IP_ADDRESS", localIPv6, func(s string) bool { ip := net.ParseIP(s); return ip != nil && strings.Contains(s, ":") }},
	{"PHONE_NUMBER", localPhone, nil},
}

func validCard(s string) bool {
	digits := strings.NewReplacer(" ", "", "-", "").Replace(s)
	if len(digits) < 13 || len(digits) > 19 {
		return false
	}
	sum, alt := 0, false
	for i := len(digits) - 1; i >= 0; i-- {
		d := int(digits[i] - '0')
		if d < 0 || d > 9 {
			return false
		}
		if alt {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		alt = !alt
	}
	return sum%10 == 0
}

func validSSN(s string) bool {
	parts := strings.Split(s, "-")
	if len(parts) != 3 {
		return false
	}
	area, _ := strconv.Atoi(parts[0])
	group, _ := strconv.Atoi(parts[1])
	serial, _ := strconv.Atoi(parts[2])
	return area >= 1 && area != 666 && area < 900 && group >= 1 && serial >= 1
}

func validIBAN(s string) bool {
	if len(s) < 15 || len(s) > 34 {
		return false
	}
	rearranged := s[4:] + s[:4]
	rem := 0
	for _, c := range rearranged {
		switch {
		case c >= '0' && c <= '9':
			rem = (rem*10 + int(c-'0')) % 97
		case c >= 'A' && c <= 'Z':
			v := int(c-'A') + 10
			rem = (rem*10 + v/10) % 97
			rem = (rem*10 + v%10) % 97
		default:
			return false
		}
	}
	return rem == 1
}

func (l *Local) allowed(value string) bool {
	for _, a := range l.allowList {
		if l.allowMatch == AllowListMatchRegex {
			if re, err := regexp.Compile(a); err == nil && re.MatchString(value) {
				return true
			}
		} else if a == value {
			return true
		}
	}
	return false
}

var embeddedNER = &ner.Embedded{}

// entityEnabled unions the local entity set with the fleet overlay
// (central config can only add mask entities, never remove local
// ones). No overlay applied = local set only.
func entityEnabled(st *localState, entity string) bool {
	return st.entities[entity] || fleet.HasMaskEntity(entity)
}

func (l *Local) detect(text string) []detectedSpan {
	spans, _ := l.detectErr(text)
	return spans
}

func (l *Local) detectErr(text string) ([]detectedSpan, error) {
	st := l.state.Load()
	if st == nil {
		st = buildLocalState(nil, nil)
	}
	var spans []detectedSpan
	for _, d := range localDetectors {
		if !entityEnabled(st, d.entity) {
			continue
		}
		for _, loc := range d.re.FindAllStringIndex(text, -1) {
			v := text[loc[0]:loc[1]]
			if d.valid != nil && !d.valid(v) {
				continue
			}
			if l.allowed(v) {
				continue
			}
			spans = append(spans, detectedSpan{EntityType: d.entity, Start: loc[0], End: loc[1], Score: 0.9})
		}
	}
	for _, cr := range st.custom {
		if len(st.entities) > 0 && !entityEnabled(st, cr.entity) && len(cr.patterns) == 0 {
			continue
		}
		for _, re := range cr.patterns {
			for _, loc := range re.FindAllStringIndex(text, -1) {
				v := text[loc[0]:loc[1]]
				if v == "" || l.allowed(v) {
					continue
				}
				spans = append(spans, detectedSpan{EntityType: cr.entity, Start: loc[0], End: loc[1], Score: 0.85})
			}
		}
		for deny := range cr.deny {
			if deny == "" {
				continue
			}
			for from := 0; ; {
				i := strings.Index(text[from:], deny)
				if i < 0 {
					break
				}
				start := from + i
				spans = append(spans, detectedSpan{EntityType: cr.entity, Start: start, End: start + len(deny), Score: 1})
				from = start + len(deny)
			}
		}
	}
	// Bundled entity detection (PERSON/LOCATION/ORGANIZATION) runs
	// in-process when those entities are enabled; labels only.
	if !l.nerOff && (entityEnabled(st, ner.Person) || entityEnabled(st, ner.Location) || entityEnabled(st, ner.Organization)) {
		detector := l.nerDetector
		if detector == nil {
			detector = embeddedNER
		}
		nerSpans, err := ner.Guard(detector, l.nerFailClosed, text)
		if err != nil {
			return nil, ErrMaskerUnavailable
		}
		for _, ns := range nerSpans {
			if !entityEnabled(st, ns.Entity) || ns.Start < 0 || ns.End > len(text) || ns.Start >= ns.End {
				continue
			}
			if l.allowed(text[ns.Start:ns.End]) {
				continue
			}
			spans = append(spans, detectedSpan{EntityType: ns.Entity, Start: ns.Start, End: ns.End, Score: ns.Score})
		}
	}
	// Earliest first; on overlap keep the longer span.
	sort.Slice(spans, func(i, j int) bool {
		if spans[i].Start != spans[j].Start {
			return spans[i].Start < spans[j].Start
		}
		return spans[i].End > spans[j].End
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
	return out, nil
}

// Detect reports the first entity found, for path-label proposing.
func (l *Local) Detect(_ context.Context, text string) (string, float64, bool) {
	if len(text) < l.minLen {
		return "", 0, false
	}
	spans := l.detect(text)
	if len(spans) == 0 {
		return "", 0, false
	}
	return spans[0].EntityType, spans[0].Score, true
}

func (l *Local) replacement(entity, value string) string {
	op, _ := l.anonymizers[entity].(map[string]any)
	if op == nil {
		op, _ = l.anonymizers["DEFAULT"].(map[string]any)
	}
	if op == nil {
		return "[REDACTED:" + entity + "]"
	}
	switch op["type"] {
	case "replace":
		if nv, ok := op["new_value"].(string); ok {
			return nv
		}
		return "[REDACTED:" + entity + "]"
	case "redact":
		return ""
	case "hash":
		sum := sha256.Sum256([]byte(value))
		return hex.EncodeToString(sum[:])
	case "mask":
		return string(partialMask([]byte(value)))
	default:
		return "[REDACTED:" + entity + "]"
	}
}

// MaskRow masks eligible free-text values in-process. Column/mandatory rules
// run before this layer in the chain and bypass it, so mandatory values are
// never sent to any detector, local or remote.
func (l *Local) MaskRow(_ context.Context, cols []Column, row [][]byte) ([][]byte, error) {
	st := l.state.Load()
	for i := range row {
		if i >= len(cols) || row[i] == nil || !cols[i].Text || !cols[i].FreeText || len(row[i]) < l.minLen {
			continue
		}
		if st != nil && st.compileErr {
			return row, ErrMaskerUnavailable
		}
		if l.metrics != nil {
			l.metrics.RecordAnalyzed(l.connectionKey, "recognizer")
		}
		text := string(row[i])
		spans, err := l.detectErr(text)
		if err != nil {
			return row, err
		}
		if len(spans) == 0 {
			continue
		}
		var b strings.Builder
		pos := 0
		for _, s := range spans {
			b.WriteString(text[pos:s.Start])
			b.WriteString(l.replacement(s.EntityType, text[s.Start:s.End]))
			pos = s.End
			if l.metrics != nil {
				l.metrics.RecordMasked(l.connectionKey, s.EntityType, s.End-s.Start, "recognizer")
			}
		}
		b.WriteString(text[pos:])
		row[i] = []byte(b.String())
	}
	return row, nil
}

// MaskText masks entity patterns in one free-text string in-process. It is
// the string form of MaskRow, for non-row payloads (e.g. JSON API
// responses). A recognizer compile error fails closed with
// ErrMaskerUnavailable rather than returning the text unmasked.
func (l *Local) MaskText(text string) (string, error) {
	if len(text) < l.minLen {
		return text, nil
	}
	if st := l.state.Load(); st != nil && st.compileErr {
		return "", ErrMaskerUnavailable
	}
	spans, err := l.detectErr(text)
	if err != nil {
		return "", err
	}
	if len(spans) == 0 {
		return text, nil
	}
	var b strings.Builder
	pos := 0
	for _, s := range spans {
		b.WriteString(text[pos:s.Start])
		b.WriteString(l.replacement(s.EntityType, text[s.Start:s.End]))
		pos = s.End
		if l.metrics != nil {
			l.metrics.RecordMasked(l.connectionKey, s.EntityType, s.End-s.Start, "recognizer")
		}
	}
	b.WriteString(text[pos:])
	return b.String(), nil
}
