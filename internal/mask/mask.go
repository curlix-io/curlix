// Package mask provides configurable transformations for result-row values exposed by supported
// wire parsers. The agent applies configured maskers before forwarding those parsed values to native
// clients. Remote may send eligible text values to configured analyze/anonymize endpoints; where
// those endpoints run is deployment-specific. Detection misses, disabled or unconfigured maskers,
// and unsupported or unparseable protocol paths are not guaranteed to be masked.
//
// Two layers compose:
//   - Remote — calls a configured analyze/anonymize service to detect and redact eligible text.
//   - Overlay — applies caller-defined column or path rules, when configured.
package mask

import (
	"context"
	"unicode/utf8"
)

// Column describes one result column for masking decisions.
type Column struct {
	// Name is the column/field name as reported by the server (used by the column-aware overlay).
	Name string
	// Text is true when the wire engine has exposed a value in a representation safe for the
	// configured masker. This is normally text-format data; a protocol engine may also set it for
	// a supported native binary type when it can safely re-encode a type-valid replacement.
	Text bool
	// TypeOID is the protocol-native type identifier when the wire engine exposes one.
	TypeOID uint32
	// BinaryFormat is true when the database protocol represents this value in its native
	// binary format. A wire engine may still set Text=true when it has a safe, type-aware
	// decode/re-encode path for a specific binary type (for example PostgreSQL UUID).
	BinaryFormat bool
	// ObjectID identifies the table/collection this column belongs to, opaque to Masker
	// implementations beyond exact-match lookups (e.g. "{orgID}:mongo:{db}:{collection}"). Empty
	// when the caller doesn't know it yet (e.g. today's wire-proxy paths for Postgres/Mongo) — a
	// path-aware Masker must treat an empty ObjectID as "no path-scoped label available" and fall
	// back to bare-key matching, not as a lookup key of its own.
	ObjectID string
	// Path is the resolved, index-erased document path to this leaf (see internal/pathlabel/docpath),
	// e.g. "profile.contact.email". Equal to Name for flat/tabular rows; only meaningfully differs
	// from Name for nested document fields (Mongo). Empty when the caller hasn't walked a nested
	// path (falls back to Name).
	Path string
	// FreeText is true when the column's declared type is genuinely free-form text (varchar, text,
	// json, ...), the only case a free-text PII detector (Presidio DATE_TIME/PERSON/etc.) should run
	// against. Zero value is false, so every existing caller must set this explicitly true to keep
	// today's behavior (Mongo/MySQL/dbquery/k8sexec callers that don't resolve a schema type do so
	// unconditionally). A caller that DOES know a typed schema (the Postgres wire proxy, via
	// RowDescription's typeOID) must set this false for date/time/numeric/boolean/uuid/binary
	// columns, whose values are drawn from a fixed, driver-decoded wire format: a detector
	// confidently misclassifying an ordinary timestamp as DATE_TIME and redacting it produces a
	// value the client's type decoder cannot parse, corrupting the response rather than just
	// over-redacting free text.
	FreeText bool
	// TypeKind optionally refines FreeText==false with the column's actual type shape, letting
	// PathOverlay substitute a type-valid placeholder for a *confirmed* label's redaction request
	// instead of unconditionally skipping the column — see
	// docs/PATH_LABEL_IDENTITY_GAPS_DESIGN.md's Gap B. Zero value (TypeKindUnspecified) means "no
	// type detail beyond FreeText" — every existing caller that only ever set FreeText needs no
	// change; PathOverlay skips FreeText==false, TypeKindUnspecified columns. Confirmed path
	// labels and explicitly mandatory organization rules may use TypeKind for safe placeholders.
	// Remote still never content-detects typed fields.
	TypeKind TypeKind
	// skipPolicy is set only on Chain's private column-metadata copy after a higher-precedence
	// field decision. It prevents later column overlays from reprocessing that value.
	skipPolicy bool
}

// TypeKind classifies a non-free-text column's wire type shape, for PathOverlay's type-valid
// placeholder substitution (see Column.TypeKind and docs/PATH_LABEL_IDENTITY_GAPS_DESIGN.md's
// Gap B). Meaningless when Column.FreeText is true.
type TypeKind int

const (
	// TypeKindUnspecified means "no type detail beyond FreeText" — the zero value, so every
	// existing caller that never set this field keeps today's behavior unchanged.
	TypeKindUnspecified TypeKind = iota
	TypeKindDate                 // date/time/timestamp/timestamptz/interval
	TypeKindNumeric              // int/float/decimal/numeric
	TypeKindBool
	TypeKindUUID
	// TypeKindObjectID is Mongo's 12-byte BSON ObjectID — kept distinct from TypeKindUUID (a
	// 36-character string-form UUID) since the two have different canonical text/binary shapes.
	// PathOverlay's typeValidPlaceholder for this kind is never actually used: Mongo substitutes
	// its own 12-byte-binary placeholder directly (BSON values aren't the plain-string wire format
	// PathOverlay's placeholder table assumes) — this constant exists so mask.Column can still
	// carry TypeKind for a BSON ObjectID field, and so a future SQL-side "uuid-shaped column
	// backed by a binary type" caller has a distinct kind to reach for instead of overloading
	// TypeKindUUID's string-placeholder semantics.
	TypeKindObjectID
	// TypeKindSQLDate, TypeKindSQLDateTime, TypeKindSQLTime, and TypeKindSQLTimeTZ describe SQL
	// text-protocol representations whose valid zero-value placeholders differ from TypeKindDate's existing
	// cross-engine placeholder. MySQL uses these to avoid substituting a date-only string into a
	// DATETIME/TIME column or a year-one date outside MySQL's DATE range.
	TypeKindSQLDate
	TypeKindSQLDateTime
	TypeKindSQLTime
	TypeKindSQLTimeTZ
	// TypeKindJSON is inspectable structured text; masking must replace it with valid JSON (null),
	// not the ordinary free-text token.
	TypeKindJSON
	TypeKindBytes // opaque byte sequence (e.g. PostgreSQL bytea); never content-detected
)

// Masker transforms a single result row. Implementations MUST return a slice the same length as
// row; a nil element represents SQL NULL and should stay nil. Implementations should be
// best-effort: on any internal error they may return the row unchanged rather than failing the
// whole session (the caller still checks the error).
type Masker interface {
	MaskRow(ctx context.Context, cols []Column, row [][]byte) ([][]byte, error)
}

// Detector is a content-detection masker (Local in-process by default, or
// Remote when a Presidio-compatible service is explicitly configured).
type Detector interface {
	Masker
	Detect(ctx context.Context, text string) (category string, confidence float64, ok bool)
	ReplaceConfig(recognizers []any, entities []string, scoreThreshold float64)
	Enabled() bool
}

// partialMask is the default for labels and file-based overlay rules that omit
// explicit options: keep the last four Unicode code points and replace the rest with '*'. Both
// overlay paths can supply per-rule parameters; PathOverlay receives them from confirmed
// control-plane labels, while file-based rules read them from CURLIX_AGENT_PII_OVERLAY_FILE.
const (
	partialKeepChars = 4
	partialMaskChar  = '*'
)

func partialMask(value []byte) []byte {
	return partialMaskWithOptions(value, partialKeepChars, partialMaskChar, "end")
}

// partialMaskWithOptions keeps keepChars Unicode code points at the selected end and replaces
// every other code point. Kept runes are copied from the original byte slices, so even malformed
// UTF-8 is never normalized or rewritten. A short value is fully masked.
func partialMaskWithOptions(value []byte, keepChars int, maskChar byte, keepFrom string) []byte {
	if keepChars < 1 {
		keepChars = partialKeepChars
	}
	if maskChar == 0 {
		maskChar = partialMaskChar
	}
	starts := make([]int, 0, len(value))
	for off := 0; off < len(value); {
		starts = append(starts, off)
		_, size := utf8.DecodeRune(value[off:]) // size is always >= 1, even for malformed UTF-8
		off += size
	}
	out := make([]byte, 0, len(value))
	for i, start := range starts {
		end := len(value)
		if i+1 < len(starts) {
			end = starts[i+1]
		}
		keep := false
		if len(starts) > keepChars {
			if keepFrom == "start" {
				keep = i < keepChars
			} else {
				keep = i >= len(starts)-keepChars
			}
		}
		if keep {
			out = append(out, value[start:end]...)
		} else {
			out = append(out, maskChar)
		}
	}
	return out
}

// Noop returns rows unchanged. Used only on explicit opt-out with no overlay.
type Noop struct{}

// MaskRow implements Masker.
func (Noop) MaskRow(_ context.Context, _ []Column, row [][]byte) ([][]byte, error) {
	return row, nil
}
