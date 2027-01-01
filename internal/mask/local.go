package mask

import (
	"context"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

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
	anonExplicit  bool
	allowList     []string
	allowMatch    AllowListMatch
	metrics       MetricsRecorder
	connectionKey string
	ignored       []string
	nerDetector   ner.Detector
	nerOff        bool
	nerFailClosed bool
	classifier    *Classifier
	noDefault     bool
	state         atomic.Pointer[localState]
}

type localState struct {
	entities   map[string]bool
	ignored    map[string]bool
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
	Entities []string
	// Ignored entity types are subtracted from Entities (or from the
	// default set when Entities is empty) and never detected, even
	// if a fleet overlay or custom recognizer names them.
	Ignored          []string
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
	// Columns are customer column-classification rules
	// (mask.columns): any column/path declared sensitive, with
	// any entity label. See classify.go.
	Columns       []ColumnRule
	NERDetector   ner.Detector
	NEROff        bool
	NERFailClosed bool
	// NoDefaultEntities builds an empty local floor (no default set):
	// only central-added masking applies. Used when local mode is
	// off but central policy must still tighten over it.
	NoDefaultEntities bool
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
		minLen: minLen, anonymizers: anonymizers, anonExplicit: len(cfg.Anonymizers) > 0, allowList: cfg.AllowList,
		allowMatch: allowMatch, metrics: cfg.Metrics, connectionKey: cfg.ConnectionKey,
		ignored:     cfg.Ignored,
		nerDetector: cfg.NERDetector, nerOff: cfg.NEROff, nerFailClosed: cfg.NERFailClosed,
		noDefault: cfg.NoDefaultEntities,
	}
	if clf, err := NewClassifier(cfg.Columns); err == nil {
		l.classifier = clf
	} else {
		// Invalid customer rules fail closed: classify every
		// column sensitive rather than silently unmasking.
		l.classifier, _ = NewClassifier([]ColumnRule{{Match: "*", Entity: "CUSTOM"}})
	}
	l.state.Store(buildLocalStateMode(cfg.AdHocRecognizers, cfg.Entities, cfg.Ignored, cfg.NoDefaultEntities))
	return l
}

// Enabled: the in-process detector needs no service, so it is always on when
// constructed. Explicit opt-out is CURLIX_AGENT_MASK_MODE=off (no Local built).
func (l *Local) Enabled() bool { return true }

// ReplaceConfig hot-swaps entities + custom recognizers from the control
// plane, mirroring Remote.ReplaceConfig. Empty entities = default set.
func (l *Local) ReplaceConfig(recognizers []any, entities []string, _ float64) {
	l.state.Store(buildLocalStateMode(recognizers, entities, l.ignored, l.noDefault))
}

func buildLocalState(recognizers []any, entities, ignored []string) *localState {
	return buildLocalStateMode(recognizers, entities, ignored, false)
}

func buildLocalStateMode(recognizers []any, entities, ignored []string, noDefault bool) *localState {
	st := &localState{entities: map[string]bool{}, ignored: map[string]bool{}}
	for _, e := range normalizeEntities(ignored) {
		st.ignored[e] = true
	}
	effective := SubtractIgnored(entities, ignored)
	if noDefault && len(normalizeEntities(entities)) == 0 {
		effective = nil
	}
	for _, e := range effective {
		st.entities[e] = true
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
	localURL    = regexp.MustCompile(`\b(?:https?://[^\s<>"']+|www\.[A-Za-z0-9.\-]+\.[A-Za-z]{2,}(?:/[^\s<>"']*)?)`)
	localMAC    = regexp.MustCompile(`\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b`)
	localITIN   = regexp.MustCompile(`\b9\d{2}-\d{2}-\d{4}\b`)
	localDate   = regexp.MustCompile(`\b(?:\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2})?(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)?|\d{1,2}/\d{1,2}/\d{4}|(?:January|February|March|April|May|June|July|August|September|October|November|December) \d{1,2}, \d{4}|\d{1,2} (?:January|February|March|April|May|June|July|August|September|October|November|December) \d{4})\b`)
)

type localDetector struct {
	entity string
	re     *regexp.Regexp
	valid  func(string) bool
	// group, when > 0, is the capture group carrying the value
	// (context-cued recognizers match cue + value but mask and
	// validate only the value).
	group int
}

var baseLocalDetectors = []localDetector{
	{entity: "EMAIL_ADDRESS", re: localEmail},
	{entity: "CREDIT_CARD", re: localCard, valid: validCard},
	{entity: "US_SSN", re: localSSN, valid: validSSN},
	{entity: "IBAN_CODE", re: localIBAN, valid: validIBAN},
	{entity: "CRYPTO", re: localCrypto},
	// MAC before IP_ADDRESS: a colon MAC also matches the IPv6 shape;
	// stable span ordering keeps the MAC label for the same span.
	{entity: "MAC_ADDRESS", re: localMAC, valid: validMAC},
	{entity: "IP_ADDRESS", re: localIPv4, valid: func(s string) bool { return net.ParseIP(s) != nil }},
	{entity: "IP_ADDRESS", re: localIPv6, valid: func(s string) bool { ip := net.ParseIP(s); return ip != nil && strings.Contains(s, ":") }},
	{entity: "PHONE_NUMBER", re: localPhone},
	{entity: "URL", re: localURL, valid: validURL},
	{entity: "US_ITIN", re: localITIN, valid: validITIN},
	{entity: "DATE_TIME", re: localDate, valid: validDateTime},
}

// localDetectors: wide (opt-in, checksum/context) recognizers
// first so a specific type wins its span over a generic one.
var localDetectors = append(append([]localDetector{}, wideDetectors...), baseLocalDetectors...)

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

func validURL(s string) bool {
	if strings.HasPrefix(s, "www.") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return false
	}
	host := u.Hostname()
	return host == "localhost" || strings.Contains(host, ".")
}

func validMAC(s string) bool {
	sep := s[2]
	for i := 2; i < len(s); i += 3 {
		if s[i] != sep {
			return false // mixed separators are not a MAC
		}
	}
	return s != "00:00:00:00:00:00" && s != "00-00-00-00-00-00"
}

// validITIN: 9XX area with middle group 70-88, 90-92, or 94-99
// (IRS ITIN ranges). A 9XX SSN-shaped value outside those groups is
// not an ITIN.
func validITIN(s string) bool {
	parts := strings.Split(s, "-")
	if len(parts) != 3 {
		return false
	}
	mid, err := strconv.Atoi(parts[1])
	if err != nil {
		return false
	}
	return (mid >= 70 && mid <= 88) || (mid >= 90 && mid <= 92) || (mid >= 94 && mid <= 99)
}

var dateLayouts = []string{
	"2006-01-02", "2006-01-02T15:04", "2006-01-02T15:04:05",
	"2006-01-02 15:04", "2006-01-02 15:04:05",
	time.RFC3339, "1/2/2006", "01/02/2006",
	"January 2, 2006", "2 January 2006",
}

func validDateTime(s string) bool {
	for _, layout := range dateLayouts {
		if _, err := time.Parse(layout, s); err == nil {
			return true
		}
	}
	// Fractional seconds / zone without colon (RFC3339 variants the
	// regex admits but the layouts above do not).
	for _, layout := range []string{"2006-01-02T15:04:05.999999999Z07:00", "2006-01-02T15:04:05Z0700", "2006-01-02T15:04:05.999999999Z0700"} {
		if _, err := time.Parse(layout, s); err == nil {
			return true
		}
	}
	return false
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
// ones). No overlay applied = local set only. Central
// ignored_entities suppress only central-added entities: an entity
// in the local floor stays enabled.
func (l *Local) entityEnabled(st *localState, entity string) bool {
	if st == nil {
		return fleet.HasMaskEntity(entity) || centralEntities(l.connectionKey)[entity]
	}
	if st.ignored[entity] {
		return false // explicit operator subtraction wins, fleet included
	}
	if st.entities[entity] {
		return true
	}
	if !centralEntities(l.connectionKey)[entity] && !fleet.HasMaskEntity(entity) {
		return false
	}
	if compiled, ok := centralCompiled(); ok && compiled.Ignored[entity] {
		return false
	}
	return true
}

func (l *Local) detect(text string) []detectedSpan {
	spans, _ := l.detectErr(text)
	return spans
}

func (l *Local) detectErr(text string) ([]detectedSpan, error) {
	st := l.state.Load()
	if st == nil {
		st = buildLocalState(nil, nil, l.ignored)
	}
	var spans []detectedSpan
	for _, d := range localDetectors {
		if !l.entityEnabled(st, d.entity) {
			continue
		}
		for _, loc := range d.re.FindAllStringSubmatchIndex(text, -1) {
			start, end := loc[0], loc[1]
			if d.group > 0 {
				// Context-cued patterns always capture the value.
				start, end = loc[2*d.group], loc[2*d.group+1]
			}
			v := text[start:end]
			if d.valid != nil && !d.valid(v) {
				continue
			}
			if l.allowed(v) {
				continue
			}
			if centralSuppressed(d.entity, v, st.entities[d.entity]) {
				continue
			}
			spans = append(spans, detectedSpan{EntityType: d.entity, Start: start, End: end, Score: 0.9})
		}
	}
	for _, cr := range st.custom {
		if st.ignored[cr.entity] {
			continue
		}
		if len(st.entities) > 0 && !l.entityEnabled(st, cr.entity) && len(cr.patterns) == 0 {
			continue
		}
		for _, re := range cr.patterns {
			for _, loc := range re.FindAllStringIndex(text, -1) {
				v := text[loc[0]:loc[1]]
				if v == "" || l.allowed(v) || centralSuppressed(cr.entity, v, st.entities[cr.entity]) {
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
				if !centralSuppressed(cr.entity, deny, st.entities[cr.entity]) {
					spans = append(spans, detectedSpan{EntityType: cr.entity, Start: start, End: start + len(deny), Score: 1})
				}
				from = start + len(deny)
			}
		}
	}
	// Bundled entity detection (PERSON/LOCATION/ORGANIZATION) runs
	// in-process when those entities are enabled; labels only.
	// NERFailClosed runs the detector even when no NER entity is
	// enabled, so an unavailable configured model blocks eligible
	// values instead of silently degrading to no detection.
	centralNER := false
	if compiled, ok := centralCompiled(); ok && compiled.Config.NEREnabled {
		centralNER = true
	}
	if (!l.nerOff || centralNER) && (l.nerFailClosed || l.entityEnabled(st, ner.Person) || l.entityEnabled(st, ner.Location) || l.entityEnabled(st, ner.Organization)) {
		detector := l.nerDetector
		if detector == nil {
			detector = embeddedNER
		}
		nerSpans, err := ner.Guard(detector, l.nerFailClosed || centralStrict(l.connectionKey), text)
		if err != nil {
			return nil, ErrMaskerUnavailable
		}
		for _, ns := range nerSpans {
			if !l.entityEnabled(st, ns.Entity) || ns.Start < 0 || ns.End > len(text) || ns.Start >= ns.End {
				continue
			}
			if l.allowed(text[ns.Start:ns.End]) || centralSuppressed(ns.Entity, text[ns.Start:ns.End], st.entities[ns.Entity]) {
				continue
			}
			spans = append(spans, detectedSpan{EntityType: ns.Entity, Start: ns.Start, End: ns.End, Score: ns.Score})
		}
	}
	// Central recognizers run in-process; their entities are
	// central-added unless also in the local floor.
	spans = append(spans, centralRecognizerSpans(text, st.entities)...)
	return mergeSpans(spans), nil
}

// DetectEntities reports every entity type found in text, sorted,
// labels only (never the matched values). It backs pii Safety Rules
// scanning a request before it reaches the upstream. A detector
// failure is an error so the caller can fail closed.
func (l *Local) DetectEntities(text string) ([]string, error) {
	// Same fail-closed rule as MaskText: a recognizer that did
	// not compile means the scan is incomplete, not clean.
	if st := l.state.Load(); st != nil && st.compileErr {
		return nil, ErrMaskerUnavailable
	}
	spans, err := l.detectErr(text)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []string
	for _, sp := range spans {
		if !seen[sp.EntityType] {
			seen[sp.EntityType] = true
			out = append(out, sp.EntityType)
		}
	}
	sort.Strings(out)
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
	return replacementWithCentral(l.anonymizers, l.anonExplicit, l.connectionKey, entity, value)
}

// MaskRow masks eligible free-text values in-process. Column/mandatory rules
// run before this layer in the chain and bypass it, so mandatory values are
// never sent to any detector, local or remote.
func (l *Local) MaskRow(_ context.Context, cols []Column, row [][]byte) ([][]byte, error) {
	st := l.state.Load()
	mandatory := maskMandatoryColumns(l.connectionKey, cols, row)
	strict := centralStrict(l.connectionKey)
	for i := range row {
		if mandatory[i] {
			continue
		}
		if i >= len(cols) || row[i] == nil || !cols[i].Text {
			continue
		}
		if st != nil && st.compileErr {
			return row, ErrMaskerUnavailable
		}
		text := string(row[i])
		// Classified column (customer rule or default alias):
		// redact the whole cell whatever format the value is in —
		// including typed non-free-text scalars (Mongo ObjectId /
		// BSON datetime, SQL date/numeric/uuid), which the content
		// detectors below must never scan. Before this, a declared
		// _id/dob was inert on those paths: FreeText=false skipped
		// the classifier entirely and only a confirmed path label
		// could redact. Customer rules and secret-like defaults
		// always redact; other defaults redact when their entity
		// is enabled. Typed columns get the type-valid placeholder
		// (Mongo discards it as a signal and substitutes zero
		// bytes); a typed column with no safe placeholder is left
		// alone rather than corrupted with a string token.
		if cl, ok := l.classifier.Classify(cols[i].Path, cols[i].Name); ok &&
			(cl.Custom || cl.Always || l.entityEnabled(st, cl.Entity)) {
			switch {
			case cols[i].FreeText:
				if _, hasOp := l.anonymizers[cl.Entity]; hasOp {
					row[i] = []byte(l.replacement(cl.Entity, text))
				} else {
					// No strategy configured for this (often
					// customer-defined) entity: typed
					// placeholder, not bare [REDACTED], so
					// the label survives.
					row[i] = []byte(redactToken(cl.Entity))
				}
			case cols[i].TypeKind == TypeKindJSON:
				row[i] = []byte("null")
			default:
				tok, hasTok := typeValidPlaceholder[cols[i].TypeKind]
				if !hasTok {
					continue
				}
				row[i] = []byte(tok)
			}
			if l.metrics != nil {
				l.metrics.RecordMasked(l.connectionKey, cl.Entity, len(text), "column-name")
			}
			continue
		}
		if !cols[i].FreeText || (len(row[i]) < l.minLen && !strict) {
			continue
		}
		if l.metrics != nil {
			l.metrics.RecordAnalyzed(l.connectionKey, "recognizer")
		}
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
	if len(text) < l.minLen && !centralStrict(l.connectionKey) {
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
