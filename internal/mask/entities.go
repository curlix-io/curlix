package mask

import (
	"fmt"
	"sort"
	"strings"
)

// Entity registry: the single list of entity types configuration may
// name. Unknown names are a configuration error (ValidateEntities),
// never silently dropped — a typo must not quietly unmask a type.
//
// Counts: 19 known types = 11 local pattern recognizers (7 default +
// URL, MAC_ADDRESS, US_ITIN, DATE_TIME) + 3 bundled NER types
// (PERSON, LOCATION, ORGANIZATION) + 5 remote-only types that only a
// configured analyze service can detect (no local recognizer; listing
// one without analyze/anonymize URLs masks nothing for that type).
var (
	// PatternEntities have a local recognizer in local.go.
	PatternEntities = []string{
		"EMAIL_ADDRESS", "PHONE_NUMBER", "CREDIT_CARD", "US_SSN",
		"IP_ADDRESS", "IBAN_CODE", "CRYPTO",
		"URL", "MAC_ADDRESS", "US_ITIN", "DATE_TIME",
	}
	// NEREntities are detected by the bundled entity detector
	// (internal/ner) when enabled; see docs/entity-detection.md.
	NEREntities = []string{"PERSON", "LOCATION", "ORGANIZATION"}
	// RemoteOnlyEntities have no local recognizer. They are valid
	// configuration only for a configured analyze/anonymize service.
	RemoteOnlyEntities = []string{
		"US_PASSPORT", "US_DRIVER_LICENSE", "US_BANK_NUMBER",
		"MEDICAL_LICENSE", "NRP",
	}
)

// KnownEntities returns every entity type configuration may name,
// sorted. Custom recognizer entity types (ad-hoc recognizers) are
// not in this list; they are enabled by defining the recognizer.
func KnownEntities() []string {
	out := make([]string, 0, len(PatternEntities)+len(NEREntities)+len(RemoteOnlyEntities))
	out = append(out, PatternEntities...)
	out = append(out, NEREntities...)
	out = append(out, RemoteOnlyEntities...)
	sort.Strings(out)
	return out
}

func normalizeEntities(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, e := range in {
		e = strings.ToUpper(strings.TrimSpace(e))
		if e == "" || seen[e] {
			continue
		}
		seen[e] = true
		out = append(out, e)
	}
	return out
}

// ValidateEntities rejects unknown entity names in either list and
// any type named in both entities and ignored (a contradiction: the
// operator must pick one). Empty lists are valid.
func ValidateEntities(entities, ignored []string) error {
	known := map[string]bool{}
	for _, e := range KnownEntities() {
		known[e] = true
	}
	ent := normalizeEntities(entities)
	ign := normalizeEntities(ignored)
	for _, e := range ent {
		if !known[e] {
			return fmt.Errorf("unknown mask entity %q (known: %s)", e, strings.Join(KnownEntities(), ", "))
		}
	}
	for _, e := range ign {
		if !known[e] {
			return fmt.Errorf("unknown ignored mask entity %q (known: %s)", e, strings.Join(KnownEntities(), ", "))
		}
	}
	ignSet := map[string]bool{}
	for _, e := range ign {
		ignSet[e] = true
	}
	for _, e := range ent {
		if ignSet[e] {
			return fmt.Errorf("mask entity %s is in both entities and ignored; keep one", e)
		}
	}
	return nil
}

// SubtractIgnored returns the effective entity set: entities (or the
// default set when entities is empty) minus ignored, normalized and
// de-duplicated, order preserved.
func SubtractIgnored(entities, ignored []string) []string {
	base := normalizeEntities(entities)
	if len(base) == 0 {
		base = append([]string(nil), defaultEntities...)
	}
	return subtractIgnored(base, ignored)
}

// subtractIgnored removes ignored from an already-effective set.
// Unlike SubtractIgnored it never substitutes the default set, so
// an empty effective set (everything ignored) stays empty.
func subtractIgnored(base, ignored []string) []string {
	ign := map[string]bool{}
	for _, e := range normalizeEntities(ignored) {
		ign[e] = true
	}
	out := make([]string, 0, len(base))
	for _, e := range normalizeEntities(base) {
		if !ign[e] {
			out = append(out, e)
		}
	}
	return out
}
