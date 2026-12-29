package mask

import (
	"context"
	"strings"

	"github.com/curlix-io/curlix/internal/pathlabel/label"
)

// PathOverlay is a Store-backed masking layer: it looks up a confirmed label for each column's
// resolved path, falling back to a bare-key match when no path-scoped label exists or ObjectID is
// unknown (e.g. wire-proxy call sites that don't yet resolve table/collection identity). This
// supersedes Overlay's flat column->token map (which becomes, in effect, a store populated entirely
// with MatchKeyAnyDepth labels) without dropping any of Overlay's existing coverage: a miss here
// behaves exactly like a miss in Overlay always did.
type PathOverlay struct {
	store label.Store
	// metrics records analyzed/masked outcome counts (pure metadata, never values). Nil is a safe
	// no-op — see MetricsRecorder's doc comment in remote.go.
	metrics MetricsRecorder
	// connectionKey identifies this agent's connection for metrics (metrics.ConnectionKey format).
	// Only meaningful when metrics is non-nil.
	connectionKey string
}

// NewPathOverlay wraps store as a Masker. A nil store yields a permanent no-op.
func NewPathOverlay(store label.Store) *PathOverlay {
	return &PathOverlay{store: store}
}

// NewPathOverlayWithMetrics is NewPathOverlay plus a metrics recorder for the Data Classification
// dashboard. metrics may be nil (no-op, same as NewPathOverlay).
func NewPathOverlayWithMetrics(store label.Store, metrics MetricsRecorder, connectionKey string) *PathOverlay {
	return &PathOverlay{store: store, metrics: metrics, connectionKey: connectionKey}
}

// seeder is implemented by Store backends (e.g. pathlabel/remotestore.Store) that need to be told
// about an ObjectID before they have any label for it, so a background sync loop knows to start
// pulling confirmed labels for that object. Optional: most Store implementations (MemStore, a
// future direct-DB store) have no such need and don't implement it.
type seeder interface {
	SeedObject(objectID string)
}

// MaskRow implements Masker by replacing values whose column resolves to a confirmed
// full_redact/partial_mask label, by path first and then by bare key name.
//
// A FreeText==false column is only ever considered when col.TypeKind is set (Gap B,
// docs/PATH_LABEL_IDENTITY_GAPS_DESIGN.md) — and even then, lookupMasked only substitutes a
// type-valid placeholder for a *confirmed* label's explicit redaction request, never for a probing
// content-detector guess. FreeText==false with TypeKind unset is skipped
// unconditionally, since an unlabelled/proposed-only typed column has no
// type-valid placeholder to substitute anyway.
func (p *PathOverlay) MaskRow(ctx context.Context, cols []Column, row [][]byte) ([][]byte, error) {
	out, _, err := p.MaskRowWithMatches(ctx, cols, row, nil)
	return out, err
}

// MaskRowWithMatches applies confirmed path decisions and returns a bitmap for every confirmed
// field decision, including do_not_mask. skip contains columns already protected by a higher
// precedence rule (organization-mandatory fields).
func (p *PathOverlay) MaskRowWithMatches(ctx context.Context, cols []Column, row [][]byte, skip []bool) ([][]byte, []bool, error) {
	matched := make([]bool, len(row))
	if p == nil || p.store == nil {
		return row, matched, nil
	}
	for i := range row {
		if i >= len(cols) || row[i] == nil || !cols[i].Text || (i < len(skip) && skip[i]) {
			continue
		}
		if !cols[i].FreeText && cols[i].TypeKind == TypeKindUnspecified {
			continue
		}
		masked, decision, redact, err := p.lookupDecision(ctx, cols[i], row[i])
		if err != nil {
			return nil, nil, err
		}
		if decision {
			matched[i] = true
		}
		if redact {
			row[i] = masked
		}
	}
	return row, matched, nil
}

// lookupDecision resolves a confirmed label. matched is true for every confirmed decision,
// including do_not_mask; redact indicates that value contains the applied replacement.
func (p *PathOverlay) lookupDecision(ctx context.Context, col Column, value []byte) ([]byte, bool, bool, error) {
	if col.ObjectID == "" {
		return nil, false, false, nil
	}
	if sd, ok := p.store.(seeder); ok {
		sd.SeedObject(col.ObjectID)
	}
	if p.metrics != nil {
		p.metrics.RecordAnalyzed(p.connectionKey, "field_rule")
	}
	path := col.Path
	if path == "" {
		path = col.Name
	}
	if l, ok, err := p.store.Lookup(ctx, col.ObjectID, path); err != nil {
		return nil, false, false, err
	} else if ok && isConfirmed(l.Source) {
		masked, redact := p.applyProfile(l, col, value)
		return masked, true, redact, nil
	}
	key := strings.ToLower(strings.TrimSpace(col.Name))
	if key == "" {
		return nil, false, false, nil
	}
	l, ok, err := p.store.Lookup(ctx, col.ObjectID, key)
	if err != nil {
		return nil, false, false, err
	}
	if !ok || !isConfirmed(l.Source) {
		return nil, false, false, nil
	}
	masked, redact := p.applyProfile(l, col, value)
	return masked, true, redact, nil
}

// applyProfile resolves l's Profile into the actual replacement bytes for value, recording a
// RecordMasked outcome when it redacts.
func (p *PathOverlay) applyProfile(l label.Label, col Column, value []byte) ([]byte, bool) {
	action, tok := profileAction(l.Profile, col.FreeText, col.TypeKind)
	switch action {
	case actionNone:
		return nil, false
	case actionPartial:
		p.recordMaskedIfEnabled(l.Category, len(value))
		if l.PartialMaskOptions == nil {
			return partialMask(value), true
		}
		if !validPartialMaskOptions(l.PartialMaskOptions) {
			// A malformed control-plane rule must never weaken masking by passing the
			// original value through. Fall back to full redaction instead.
			return []byte("[redacted]"), true
		}
		opts := l.PartialMaskOptions
		return partialMaskWithOptions(value, opts.KeepChars, opts.MaskChar[0], opts.KeepFrom), true
	default: // actionToken
		p.recordMaskedIfEnabled(l.Category, len(value))
		return []byte(tok), true
	}
}

// validPartialMaskOptions mirrors control-plane validation at the enforcement boundary.
// The agent treats the control-plane response as untrusted input even when the SaaS API validates it.
func validPartialMaskOptions(opts *label.PartialMaskOptions) bool {
	if opts == nil || opts.KeepChars < 1 || opts.KeepChars > 128 {
		return false
	}
	if len(opts.MaskChar) != 1 || opts.MaskChar[0] < 0x21 || opts.MaskChar[0] > 0x7e {
		return false
	}
	return opts.KeepFrom == "start" || opts.KeepFrom == "end"
}

// recordMaskedIfEnabled reports one field_rule masked value under category (the Object Field
// Rules taxonomy, e.g. "email_fields" — distinct from Presidio's entity types).
func (p *PathOverlay) recordMaskedIfEnabled(category string, byteCount int) {
	if p.metrics == nil {
		return
	}
	p.metrics.RecordMasked(p.connectionKey, category, byteCount, "field_rule")
}

func isConfirmed(s label.Source) bool {
	return s == label.SourceManual || s == label.SourcePlatform
}

// typeValidPlaceholder maps a TypeKind to a replacement value that parses under every driver's
// decoder for that type, per docs/PATH_LABEL_IDENTITY_GAPS_DESIGN.md's Gap B — substituting the
// string "[redacted]" into a typed wire slot corrupts the client's type decoder rather than just
// masking the value, so a confirmed label's redaction on a typed column needs a type-valid value
// instead. Only consulted for FreeText==false columns with a non-zero TypeKind (see MaskRow); a
// TypeKind this map has no entry for (a future addition to the enum without a placeholder yet)
// falls back to profileAction's own default of leaving the column unmasked — never a string
// token that would corrupt it.
//
// TypeKindObjectID's entry is a placeholder for the redact/don't-redact *signal* only — a caller in
// this map's own package (a hypothetical SQL binary-uuid column) would need a real substitute
// value here, but Mongo's bsonMasker (internal/wire/mongo) discards this string entirely and
// substitutes its own fixed-width, zero-valued 12-byte BSON encoding instead, since a BSON
// ObjectID's wire representation is never a plain string this map's shape can express — see
// mongo.maskScalar's doc comment for why.
var typeValidPlaceholder = map[TypeKind]string{
	TypeKindDate:        "0001-01-01",
	TypeKindNumeric:     "0",
	TypeKindBool:        "false",
	TypeKindUUID:        "00000000-0000-0000-0000-000000000000",
	TypeKindObjectID:    "000000000000000000000000",
	TypeKindSQLDate:     "2000-01-01",
	TypeKindSQLDateTime: "2000-01-01 00:00:00",
	TypeKindSQLTime:     "00:00:00",
	TypeKindSQLTimeTZ:   "00:00:00+00",
	TypeKindBytes:       "",
}

// labelAction selects what applyProfile does for a confirmed label's Profile.
type labelAction int

const (
	// actionNone means "confirmed label present, but explicitly not masked" (do_not_mask, or an
	// unmappable typed-column TypeKind).
	actionNone labelAction = iota
	// actionToken means substitute a fixed token/placeholder (see profileAction's tok return).
	actionToken
	// actionPartial means keep the value's last few characters, masking the rest (partialMask) —
	// only ever returned for a free-text column; typed columns always get actionToken/actionNone,
	// per docs/PATH_LABEL_IDENTITY_GAPS_DESIGN.md's Gap B non-goal.
	actionPartial
)

// profileAction maps a Label's Profile to an action, per label's vendor-agnostic three-way split
// (full_redact / partial_mask / do_not_mask), accounting for the column's type shape. For a
// free-text column (freeText==true), an empty or unknown Profile is treated as full_redact
// (Category alone — "this path is labelled" — is already a stronger signal than an unlabelled path,
// so the safe default is to act on it), and partial_mask applies a partial-mask transform
// to the value (see partialMask).
//
// For a typed, non-free-text column, a confirmed redaction request must use a type-valid
// placeholder instead of a string token (see typeValidPlaceholder) — and partial_mask has no
// defined meaning for a typed value yet (docs/PATH_LABEL_IDENTITY_GAPS_DESIGN.md's Gap B
// non-goals), so it's treated the same as full_redact here rather than silently doing nothing or
// applying a string-shaped token that would corrupt the column. A TypeKind with no
// typeValidPlaceholder entry has no safe substitute value, so it's left unmasked (actionNone)
// rather than guessing — the same fail-safe-toward-not-corrupting posture the original FreeText
// guard had.
func profileAction(profile string, freeText bool, kind TypeKind) (labelAction, string) {
	if kind == TypeKindJSON {
		if profile == "do_not_mask" {
			return actionNone, ""
		}
		return actionToken, "null"
	}
	if freeText {
		switch profile {
		case "do_not_mask":
			return actionNone, ""
		case "partial_mask":
			return actionPartial, ""
		default:
			return actionToken, "[redacted]"
		}
	}
	if profile == "do_not_mask" {
		return actionNone, ""
	}
	tok, ok := typeValidPlaceholder[kind]
	if !ok {
		return actionNone, ""
	}
	return actionToken, tok
}

var _ Masker = (*PathOverlay)(nil)
