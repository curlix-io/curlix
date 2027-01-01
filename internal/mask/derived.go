package mask

import (
	"regexp"
	"strings"
)

// Strict-mode derived-statement guard, generalized.
//
// Content detection masks a sensitive value only while it still
// looks like one. Any transformation — substr, split_part, reverse,
// CASE, arithmetic, cast, JSON extraction, a tainted aggregate, a
// window partition, an EXISTS probe — produces output no pattern
// can redact, for any sensitive column, not a hardcoded few. So in
// strict mode the guard is expression-shaped, not case-shaped:
//
//   A statement is rejected when a classified column (customer
//   rule or default alias, see classify.go) is used in a way whose
//   output cannot be whole-cell masked on the return path.
//
// Allowed (full value still maskable): bare read, alias, qualified
// read, upper/lower of the bare column, concatenation of the bare
// column with literals/other bare columns, a plain (non-aggregate)
// predicate (WHERE email = '…' — returned cells still mask), plain
// COUNT(*) with no sensitive predicate/grouping.
//
// Rejected: the classified column inside any other function call
// (however deeply nested, e.g. upper(substr(email,1,4)),
// 'x' || substr(email,1,4)), CASE/WHEN over it, comparison or
// arithmetic on it in the select list, casts (::, CAST), substring
// … FROM syntax, JSON operators, window OVER (PARTITION/ORDER BY
// it), aggregate with a sensitive WHERE/GROUP BY/HAVING/JOIN
// predicate, EXISTS/IN-subquery probes over it.
//
// This is a token-level lineage heuristic, not a SQL parser: it
// cannot follow aliases/CTEs/views (WITH t AS (SELECT email AS x…)
// SELECT substr(x,1,4) FROM t) or innocuously named columns the
// customer has not declared. Those are covered by declaring the
// column (mask.columns), confirmed path labels, or content
// detection — and named honestly as residual risk, never as proof.

var (
	lineageStringRe = regexp.MustCompile(`'(?:[^']|'')*'`)
	lineageLineRe   = regexp.MustCompile(`--[^\n]*`)
	lineageBlockRe  = regexp.MustCompile(`(?s)/\*.*?\*/`)
	lineageIdentRe  = regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_$]*`)
	lineageAggRe    = regexp.MustCompile(`(?i)\b(count|sum|avg|min|max|array_agg|string_agg|bool_and|bool_or|every|stddev|variance|json_agg|group_concat)\s*\(`)
	lineageClauseRe = regexp.MustCompile(`(?i)\b(where|group\s+by|having|join|on)\b`)
	lineageCaseRe   = regexp.MustCompile(`(?is)\bcase\b.*?\bthen\b`)
	lineageProbeRe  = regexp.MustCompile(`(?i)\b(exists|in)\s*\(\s*select\b`)
)

// DerivedSensitive reports whether stmt derives unmaskable output
// from a classified column. A nil classifier means defaults only.
func DerivedSensitive(stmt string, clf *Classifier) bool {
	if clf == nil {
		clf = DefaultClassifier()
	}
	s := lineageBlockRe.ReplaceAllString(stmt, " ")
	s = lineageLineRe.ReplaceAllString(s, " ")
	s = lineageStringRe.ReplaceAllString(s, "''")
	// Quoted identifiers keep their name: "email", `email`, [email].
	s = strings.NewReplacer(`"`, " ", "`", " ", "[", " ", "]", " ").Replace(s)

	occs := classifiedOccurrences(s, clf)
	if len(occs) == 0 {
		return false
	}
	lower := strings.ToLower(s)
	hasAgg := lineageAggRe.MatchString(s)
	hasProbe := lineageProbeRe.MatchString(s)

	for _, occ := range occs {
		if occ.derived == "allow" {
			continue // customer accepted derived output for this column
		}
		// CASE WHEN <sensitive …> THEN leaks one bit per row.
		for _, m := range lineageCaseRe.FindAllStringIndex(s, -1) {
			if occ.start >= m[0] && occ.start < m[1] {
				return true
			}
		}
		// Inside a function call other than upper/lower wrapping
		// exactly the bare column: substr/left/md5/length/CAST/…
		if fn, args, ok := enclosingCall(s, occ.start); ok {
			if !(fn == "upper" || fn == "lower") || !isBareColumn(args, occ) {
				return true
			}
		}
		// Cast / JSON / substring-from / arithmetic / comparison
		// in the select list transforms or probes the value.
		if transformedAt(s, lower, occ) {
			return true
		}
		// Window partition/order over it leaks grouping/ordering.
		if idx := strings.LastIndex(lower[:occ.start], "over"); idx >= 0 {
			if open := strings.IndexByte(lower[idx:], '('); open >= 0 && idx+open < occ.start &&
				!strings.Contains(lower[idx+open:occ.start], ")") {
				return true
			}
		}
		// Tainted aggregate / probe: sensitive predicate or
		// grouping key anywhere after WHERE/GROUP BY/HAVING/JOIN.
		if hasAgg || hasProbe {
			if loc := lineageClauseRe.FindStringIndex(s); loc != nil && occ.start >= loc[0] {
				return true
			}
			// GROUP BY <ordinal> over a derived select item is
			// already caught by the function rule; a bare
			// sensitive grouping key is caught above.
		}
	}
	return false
}

type occurrence struct {
	start, end int
	derived    string
}

// classifiedOccurrences finds every identifier (or qualified
// table.column) the classifier calls sensitive with derived=block
// or allow. SQL keywords that happen to classify (e.g. a column
// literally named "url" in a FROM clause) still count — a column
// reference is a column reference.
func classifiedOccurrences(s string, clf *Classifier) []occurrence {
	var out []occurrence
	locs := lineageIdentRe.FindAllStringIndex(s, -1)
	for i, loc := range locs {
		name := s[loc[0]:loc[1]]
		// Qualified table.column: classify the pair too, and do
		// not double-count the table part as a column.
		if i+1 < len(locs) {
			between := strings.TrimSpace(s[loc[1]:locs[i+1][0]])
			if between == "." {
				qualified := name + "." + s[locs[i+1][0]:locs[i+1][1]]
				if cl, ok := clf.Classify(qualified, s[locs[i+1][0]:locs[i+1][1]]); ok {
					out = append(out, occurrence{loc[0], locs[i+1][1], cl.Derived})
				}
				continue
			}
		}
		if i > 0 && strings.TrimSpace(s[locs[i-1][1]:loc[0]]) == "." {
			continue // column part of a qualified name, handled above
		}
		if cl, ok := clf.Classify("", name); ok {
			out = append(out, occurrence{loc[0], loc[1], cl.Derived})
		}
	}
	return out
}

// enclosingCall returns the innermost function call containing pos:
// its lowercased name and argument text.
func enclosingCall(s string, pos int) (string, string, bool) {
	depth := 0
	for i := pos - 1; i >= 0; i-- {
		switch s[i] {
		case ')':
			depth++
		case '(':
			if depth > 0 {
				depth--
				continue
			}
			// Function name is the identifier before '('.
			j := i - 1
			for j >= 0 && (s[j] == ' ' || s[j] == '\t' || s[j] == '\n') {
				j--
			}
			end := j + 1
			for j >= 0 && (isIdentByte(s[j])) {
				j--
			}
			fn := strings.ToLower(s[j+1 : end])
			if fn == "" || sqlSyntaxWord(fn) {
				return "", "", false
			}
			// Argument text up to the matching close.
			d, k := 1, i+1
			for k < len(s) && d > 0 {
				if s[k] == '(' {
					d++
				} else if s[k] == ')' {
					d--
				}
				k++
			}
			return fn, s[i+1 : k-1], true
		}
	}
	return "", "", false
}

func isIdentByte(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '_' || b == '$'
}

func sqlSyntaxWord(fn string) bool {
	switch fn {
	case "in", "exists", "select", "where", "and", "or", "not", "values",
		"join", "on", "using", "check", "union", "all", "from", "over":
		return true
	}
	return false
}

// isBareColumn reports whether args is exactly the classified
// column reference (optionally qualified), nothing else.
func isBareColumn(args string, occ occurrence) bool {
	_ = occ
	return lineageIdentRe.MatchString(strings.TrimSpace(args)) &&
		strings.TrimSpace(lineageIdentRe.ReplaceAllString(args, "")) == "" ||
		regexp.MustCompile(`^\s*[A-Za-z_][\w$]*\s*\.\s*[A-Za-z_][\w$]*\s*$`).MatchString(args)
}

// transformedAt catches non-function transformations adjacent to
// the column: casts, JSON operators, arithmetic, and comparisons
// or LIKE/IN/BETWEEN in the select list (before FROM). A plain
// predicate after WHERE is allowed (non-aggregate case handled by
// the caller); concatenation of the bare column is allowed.
func transformedAt(s, lower string, occ occurrence) bool {
	after := strings.TrimSpace(s[occ.end:])
	before := strings.TrimSpace(s[:occ.start])
	for _, op := range []string{"::", "->>", "->", "#>>", "#>", "@>", "<@", "?", "+", "-", "*", "/", "%", "^"} {
		if strings.HasPrefix(after, op) || strings.HasSuffix(before, op) {
			// "count(*)" star and unary contexts: '*' before is
			// multiplication only when an operand precedes it;
			// the suffix check on before covers "x * email".
			return true
		}
	}
	// substring(email FROM 1), trim(both 'x' FROM email): the
	// enclosing-call rule already rejects these (fn != upper/lower).
	// Select-list probe: SELECT email LIKE 'm%', email = '…',
	// email IN (…), email BETWEEN … — one bit per row.
	fromIdx := strings.Index(lower, " from ")
	inSelectList := fromIdx < 0 || occ.start < fromIdx
	if inSelectList {
		rest := strings.ToLower(after)
		for _, op := range []string{"=", "<", ">", "!=", "<>", "like ", "ilike ", "in ", "in(", "between ", "is "} {
			if strings.HasPrefix(rest, op) {
				return true
			}
		}
	}
	return false
}
