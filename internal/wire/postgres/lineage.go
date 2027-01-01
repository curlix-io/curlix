package postgres

import (
	"regexp"
	"strings"
)

// Strict-mode lineage guard.
//
// Content detection masks a sensitive value only while it still looks
// like one (a full email, a valid dashed SSN). Derived outputs —
// substr(email,1,4), split_part(email,'@',1), reverse(email), a CASE
// over email, COUNT(*) filtered by email, GROUP BY split_part(email…)
// — no longer match any pattern, so they leaked verbatim through the
// Sidecar (OSS Podman proof 2026-12-31: 11 leaks / 21 cases).
//
// In strict mode a statement whose result is derived from, or
// aggregated over a predicate on, a sensitive-named column is
// rejected before it reaches upstream (fail closed) instead of
// forwarding an unmaskable result. Bare column reads, aliases,
// upper/lower, and concatenation still flow: the full value remains
// pattern/name maskable on the way back. A sensitive predicate
// without aggregation (WHERE email='…') still flows; returned cells
// are masked as usual.
//
// This is a name-based lineage heuristic, not a SQL parser: it
// classifies by sensitive column names (email, ssn, card, …), the
// same names the masker's whole-cell column classification uses.
// Columns with innocuous names holding sensitive values are covered
// only by content detection, as before.

var (
	sensitiveIdentRe = regexp.MustCompile(`(?i)\b(email|e_mail|ssn|social_security(_number)?|credit_card|card_number|card|phone(_number)?|password|passwd|secret|api_key|access_token)\b`)
	funcCallRe       = regexp.MustCompile(`(?i)\b([a-z_][a-z0-9_]*)\s*\(([^()]*)\)`)
	aggregateRe      = regexp.MustCompile(`(?i)\b(count|sum|avg|min|max)\s*\(`)
	caseRe           = regexp.MustCompile(`(?is)\bcase\b.*?\bthen\b`)
	clauseRe         = regexp.MustCompile(`(?i)\b(where|group\s+by|having)\b`)
	stringLiteralRe  = regexp.MustCompile(`'(?:[^']|'')*'`)
	lineCommentRe    = regexp.MustCompile(`--[^\n]*`)
	blockCommentRe   = regexp.MustCompile(`(?s)/\*.*?\*/`)
)

// derivedSensitiveStatement reports whether stmt derives output from,
// or aggregates over a predicate on, a sensitive-named column in a
// way content masking cannot redact on the return path.
func derivedSensitiveStatement(stmt string) bool {
	s := blockCommentRe.ReplaceAllString(stmt, " ")
	s = lineCommentRe.ReplaceAllString(s, " ")
	s = stringLiteralRe.ReplaceAllString(s, "''")
	if !sensitiveIdentRe.MatchString(s) {
		return false
	}
	// CASE WHEN <sensitive predicate> THEN … leaks one bit per row.
	for _, m := range caseRe.FindAllString(s, -1) {
		if sensitiveIdentRe.MatchString(m) {
			return true
		}
	}
	// Function over a sensitive column: substr/left/split_part/
	// reverse/length/md5/… Only case-folding preserves the full
	// pattern-matchable value.
	for _, m := range funcCallRe.FindAllStringSubmatch(s, -1) {
		fn := strings.ToLower(m[1])
		switch fn {
		case "upper", "lower", // case-folding keeps the full value maskable
			"from", "in", "exists", "select", "where", "and", "or", "not",
			"values", "join", "on", "using", "check", "union", "all":
			continue // SQL syntax, not a function call
		}
		if sensitiveIdentRe.MatchString(m[2]) {
			return true
		}
	}
	// Tainted aggregate: COUNT/SUM/… with a sensitive predicate or
	// grouping key leaks through the aggregate value itself.
	if aggregateRe.MatchString(s) {
		if loc := clauseRe.FindStringIndex(s); loc != nil && sensitiveIdentRe.MatchString(s[loc[0]:]) {
			return true
		}
	}
	return false
}
