package mask

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Strategy is one entity masking strategy from mask.rules[] /
// masking.rules[]. Kind is redact (default), partial, hash, or mask.
// Unknown kinds and out-of-bounds options are rejected at config
// load (fail closed); a malformed strategy that still reaches the
// engine falls back to full redaction, never to the raw value.
type Strategy struct {
	Kind     string // redact | partial | hash | mask ("" = redact)
	KeepLast *int   // partial only; nil = 4, bounds 0..64
	MaskChar string // partial/mask only; "" = "*", exactly one rune
	Salt     string // hash only; resolved secret, never logged
}

const (
	maxKeepLast    = 64
	defaultKeep    = 4
	defaultMaskCh  = "*"
	strategyMarker = "curlix_strategy"
)

// Validate rejects unknown strategies and invalid options.
func (s Strategy) Validate() error {
	kind := strings.ToLower(strings.TrimSpace(s.Kind))
	if kind == "" {
		kind = "redact"
	}
	switch kind {
	case "redact", "partial", "hash", "mask":
	default:
		return fmt.Errorf("unsupported strategy %q (want redact, partial, hash, or mask)", s.Kind)
	}
	if s.KeepLast != nil {
		if kind != "partial" {
			return fmt.Errorf("keep_last is only valid with strategy partial")
		}
		if *s.KeepLast < 0 || *s.KeepLast > maxKeepLast {
			return fmt.Errorf("keep_last %d out of bounds (want 0..%d)", *s.KeepLast, maxKeepLast)
		}
	}
	if s.MaskChar != "" {
		if kind != "partial" && kind != "mask" {
			return fmt.Errorf("mask_char is only valid with strategy partial or mask")
		}
		if err := validateMaskChar(s.MaskChar); err != nil {
			return err
		}
	}
	if s.Salt != "" && kind != "hash" {
		return fmt.Errorf("salt is only valid with strategy hash")
	}
	return nil
}

func validateMaskChar(c string) error {
	if utf8.RuneCountInString(c) != 1 {
		return fmt.Errorf("mask_char %q must be a single character", c)
	}
	r, _ := utf8.DecodeRuneInString(c)
	if unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.IsSpace(r) || unicode.IsControl(r) {
		return fmt.Errorf("mask_char %q must be a punctuation/symbol character", c)
	}
	return nil
}

func (s Strategy) kind() string {
	k := strings.ToLower(strings.TrimSpace(s.Kind))
	if k == "" {
		return "redact"
	}
	return k
}

func (s Strategy) keepLast() int {
	if s.KeepLast == nil {
		return defaultKeep
	}
	return *s.KeepLast
}

func (s Strategy) maskChar() string {
	if s.MaskChar == "" {
		return defaultMaskCh
	}
	return s.MaskChar
}

// Apply transforms one detected value. Invalid strategies redact.
func (s Strategy) Apply(entity, value string) string {
	if err := s.Validate(); err != nil {
		return redactToken(entity)
	}
	switch s.kind() {
	case "partial":
		return applyPartial(value, s.keepLast(), s.maskChar())
	case "mask":
		return strings.Repeat(s.maskChar(), utf8.RuneCountInString(value))
	case "hash":
		return applyHash(value, s.Salt)
	default: // redact
		return redactToken(entity)
	}
}

func redactToken(entity string) string { return Label(entity) }

// applyPartial keeps the last keep runes; a value no longer than
// keep is fully masked so a short secret is never revealed whole.
func applyPartial(value string, keep int, maskChar string) string {
	runes := []rune(value)
	if keep <= 0 || len(runes) <= keep {
		return strings.Repeat(maskChar, len(runes))
	}
	return strings.Repeat(maskChar, len(runes)-keep) + string(runes[len(runes)-keep:])
}

// applyHash is deterministic: plain SHA-256, or HMAC-SHA-256 keyed
// by the salt when one is configured. One-way either way.
func applyHash(value, salt string) string {
	if salt == "" {
		sum := sha256.Sum256([]byte(value))
		return "sha256:" + hex.EncodeToString(sum[:])
	}
	mac := hmac.New(sha256.New, []byte(salt))
	mac.Write([]byte(value))
	return "sha256:" + hex.EncodeToString(mac.Sum(nil))
}

// AnonymizerOp encodes the strategy as an anonymizers-map entry so
// it travels through the existing config plumbing to every governed
// path (native, HTTP, MCP, gRPC, SQL listeners). The marker tells
// the remote path to apply it locally: the salt must never be sent
// to a remote anonymize service.
func (s Strategy) AnonymizerOp(entity string) map[string]any {
	op := map[string]any{strategyMarker: true}
	switch s.kind() {
	case "partial":
		op["type"] = "partial"
		op["keep_last"] = s.keepLast()
		op["mask_char"] = s.maskChar()
	case "mask":
		op["type"] = "mask_all"
		op["mask_char"] = s.maskChar()
	case "hash":
		op["type"] = "hash"
		if s.Salt != "" {
			op["salt"] = s.Salt
		}
	default:
		op["type"] = "replace"
		op["new_value"] = redactToken(entity)
	}
	return op
}

// strategyFromOp decodes a marked anonymizer op. ok=false for
// plain (unmarked) anonymizer ops.
func strategyFromOp(op map[string]any) (Strategy, bool, error) {
	if op == nil {
		return Strategy{}, false, nil
	}
	marked, _ := op[strategyMarker].(bool)
	typ, _ := op["type"].(string)
	if !marked && typ != "partial" && typ != "mask_all" {
		return Strategy{}, false, nil
	}
	var s Strategy
	switch typ {
	case "partial":
		s.Kind = "partial"
		if v, present := op["keep_last"]; present {
			n, err := opInt(v)
			if err != nil {
				return Strategy{}, true, fmt.Errorf("keep_last: %w", err)
			}
			s.KeepLast = &n
		}
		s.MaskChar, _ = op["mask_char"].(string)
		if _, present := op["mask_char"]; present && s.MaskChar == "" {
			return Strategy{}, true, fmt.Errorf("mask_char must be a string")
		}
	case "mask_all":
		s.Kind = "mask"
		s.MaskChar, _ = op["mask_char"].(string)
		if _, present := op["mask_char"]; present && s.MaskChar == "" {
			return Strategy{}, true, fmt.Errorf("mask_char must be a string")
		}
	case "hash":
		s.Kind = "hash"
		s.Salt, _ = op["salt"].(string)
		if _, present := op["salt"]; present && s.Salt == "" {
			return Strategy{}, true, fmt.Errorf("salt must be a non-empty string")
		}
	case "replace":
		s.Kind = "redact"
	default:
		return Strategy{}, true, fmt.Errorf("unsupported strategy type %q", typ)
	}
	if err := s.Validate(); err != nil {
		return Strategy{}, true, err
	}
	return s, true, nil
}

func opInt(v any) (int, error) {
	switch n := v.(type) {
	case int:
		return n, nil
	case int64:
		return int(n), nil
	case float64:
		if n != float64(int(n)) {
			return 0, fmt.Errorf("must be an integer")
		}
		return int(n), nil
	default:
		return 0, fmt.Errorf("must be an integer")
	}
}

// ValidateAnonymizers checks every marked strategy op in an
// anonymizers map (listener JSON / env form). Unmarked plain ops
// keep their existing semantics; unknown plain types are rejected
// here so listener config fails closed at startup.
func ValidateAnonymizers(anonymizers map[string]any) error {
	for entity, raw := range anonymizers {
		op, ok := raw.(map[string]any)
		if !ok {
			return fmt.Errorf("masking anonymizer %q must be an object", entity)
		}
		if _, marked, err := strategyFromOp(op); err != nil {
			return fmt.Errorf("masking anonymizer %q: %w", entity, err)
		} else if marked {
			continue
		}
		switch op["type"] {
		case "replace", "redact", "hash", "mask":
		default:
			return fmt.Errorf("masking anonymizer %q: unsupported type %v", entity, op["type"])
		}
	}
	return nil
}

// applyAnonymizerOp is the shared replacement logic for Local and
// for Remote spans whose strategy must be applied locally.
func applyAnonymizerOp(anonymizers map[string]any, entity, value string) string {
	op, _ := anonymizers[entity].(map[string]any)
	if op == nil {
		op, _ = anonymizers["DEFAULT"].(map[string]any)
	}
	if op == nil {
		return redactToken(entity)
	}
	if s, marked, err := strategyFromOp(op); marked {
		if err != nil {
			return redactToken(entity) // malformed strategy: fail closed
		}
		if s.kind() == "redact" {
			if nv, ok := op["new_value"].(string); ok && nv != "" {
				if normalized, isToken := NormalizeToken(nv); isToken {
					return normalized
				}
				return nv
			}
		}
		return s.Apply(entity, value)
	}
	switch op["type"] {
	case "replace":
		if nv, ok := op["new_value"].(string); ok {
			if normalized, isToken := NormalizeToken(nv); isToken {
				return normalized
			}
			return nv
		}
		return redactToken(entity)
	case "redact":
		return ""
	case "hash":
		sum := sha256.Sum256([]byte(value))
		return hex.EncodeToString(sum[:])
	case "mask":
		return string(partialMask([]byte(value)))
	default:
		return redactToken(entity)
	}
}

// hasStrategyOp reports whether any span's anonymizer is a marked
// strategy op that must be applied locally (salt stays in-process).
func hasStrategyOp(anonymizers map[string]any, spans []detectedSpan) bool {
	for _, s := range spans {
		op, _ := anonymizers[s.EntityType].(map[string]any)
		if op == nil {
			op, _ = anonymizers["DEFAULT"].(map[string]any)
		}
		if _, marked, _ := strategyFromOp(op); marked {
			return true
		}
	}
	return false
}

// applySpansLocally rewrites text spans with applyAnonymizerOp.
// Spans must be in-bounds and non-overlapping; anything else is
// ok=false so strict callers fail closed.
func applySpansLocally(anonymizers map[string]any, text string, spans []detectedSpan) (string, bool) {
	var b strings.Builder
	pos := 0
	for _, s := range spans {
		if s.Start < pos || s.End > len(text) || s.Start >= s.End {
			return "", false
		}
		b.WriteString(text[pos:s.Start])
		b.WriteString(applyAnonymizerOp(anonymizers, s.EntityType, text[s.Start:s.End]))
		pos = s.End
	}
	b.WriteString(text[pos:])
	return b.String(), true
}
