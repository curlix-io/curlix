// Package analyzer scores the risk of one statement or request with
// deterministic local rules. It runs in-process in the Agent: no model
// call, no network, and findings never carry payload text, so a score is
// safe to audit and to show an approver.
//
// The score advises; it does not replace deterministic policy. Callers
// keep their safety rules as the floor and may additionally hold or block
// when a score crosses configured thresholds (see Thresholds.Decide).
// An optional model score layers on behind the same Result shape
// (see CombineModel); rules alone are the floor and a model score
// can only raise it, never lower it.
package analyzer

import (
	"regexp"
	"sort"
	"strings"
)

// Action is what a caller should do with a scored statement/request.
type Action string

const (
	ActionAllow Action = "allow"
	ActionHold  Action = "hold"  // wait for a human approver
	ActionBlock Action = "block" // never execute
)

// Finding is one rule that fired. Detail is a fixed rule description;
// it never contains statement, path, or payload text.
type Finding struct {
	Rule   string `json:"rule"`
	Points int    `json:"points"`
	Detail string `json:"detail"`
}

// Result is the risk verdict for one statement/request.
type Result struct {
	Score    int       `json:"score"` // 0..100, capped
	Level    string    `json:"level"` // low | medium | high | critical
	Findings []Finding `json:"findings,omitempty"`
}

// Rules returns the fired rule names, sorted, for compact audit records.
func (r Result) Rules() []string {
	names := make([]string, 0, len(r.Findings))
	for _, f := range r.Findings {
		names = append(names, f.Rule)
	}
	sort.Strings(names)
	return names
}

// Thresholds maps a score to an action. A zero threshold disables that
// action, so the zero value is audit-only scoring with no enforcement.
type Thresholds struct {
	HoldAt  int `json:"holdAt,omitempty"`
	BlockAt int `json:"blockAt,omitempty"`
}

// Validate reports whether the thresholds are usable (1..100, and
// hold strictly below block when both are set).
func (t Thresholds) Validate() bool {
	if t.HoldAt < 0 || t.HoldAt > 100 || t.BlockAt < 0 || t.BlockAt > 100 {
		return false
	}
	if t.HoldAt > 0 && t.BlockAt > 0 && t.HoldAt >= t.BlockAt {
		return false
	}
	return true
}

// Decide applies the thresholds. Block wins over hold.
func (t Thresholds) Decide(score int) Action {
	if t.BlockAt > 0 && score >= t.BlockAt {
		return ActionBlock
	}
	if t.HoldAt > 0 && score >= t.HoldAt {
		return ActionHold
	}
	return ActionAllow
}

func levelFor(score int) string {
	switch {
	case score >= 80:
		return "critical"
	case score >= 50:
		return "high"
	case score >= 25:
		return "medium"
	}
	return "low"
}

func finish(findings []Finding) Result {
	score := 0
	for _, f := range findings {
		score += f.Points
	}
	if score > 100 {
		score = 100
	}
	level := levelFor(score)
	sort.Slice(findings, func(i, j int) bool {
		if findings[i].Points != findings[j].Points {
			return findings[i].Points > findings[j].Points
		}
		return findings[i].Rule < findings[j].Rule
	})
	return Result{Score: score, Level: level, Findings: findings}
}

type rule struct {
	name    string
	points  int
	detail  string
	pattern string
	re      *regexp.Regexp
}

func compile(rules []rule) []rule {
	for i := range rules {
		rules[i].re = regexp.MustCompile(rules[i].pattern)
	}
	return rules
}

var sqlRules = compile([]rule{
	{name: "destructive_ddl", points: 60, detail: "drops or truncates a database object", pattern: `\b(drop\s+(table|database|schema|index|view)|truncate)\b`},
	{name: "privilege_change", points: 55, detail: "changes database privileges or users", pattern: `\b(grant|revoke|create\s+user|alter\s+user|create\s+role)\b`},
	{name: "schema_change", points: 40, detail: "changes database schema", pattern: `\b(alter\s+table|create\s+table|create\s+index)\b`},
	{name: "external_program", points: 60, detail: "runs or loads an external program/file", pattern: `\b(copy\b[^;]*\bprogram\b|load\s+data\b|into\s+(outfile|dumpfile)\b|xp_cmdshell\b)`},
	{name: "bulk_export", points: 35, detail: "exports data out of the database", pattern: `\b(copy\b[^;]*\bto\b|into\s+outfile\b)`},
	{name: "union_select", points: 30, detail: "combines result sets (common exfiltration shape)", pattern: `\bunion\s+(all\s+)?select\b`},
	{name: "time_delay_probe", points: 30, detail: "uses a time-delay function (blind probe shape)", pattern: `\b(pg_sleep|sleep|benchmark|waitfor\s+delay)\s*\(`},
	{name: "comment_obfuscation", points: 15, detail: "embeds SQL comments inside the statement", pattern: `(--|/\*|#)`},
	{name: "select_star", points: 10, detail: "reads every column", pattern: `\bselect\s+\*`},
	{name: "sensitive_object", points: 25, detail: "touches a credential or identity object", pattern: `\b(password|passwd|secret|token|ssn|credit_card|api_key|private_key)\b`},
})

var (
	sqlWriteRe   = regexp.MustCompile(`^\s*(insert|update|delete|merge|replace)\b`)
	sqlWhereRe   = regexp.MustCompile(`\bwhere\b`)
	sqlLimitRe   = regexp.MustCompile(`\blimit\b`)
	sqlSelectRe  = regexp.MustCompile(`^\s*(select|with)\b`)
	sqlMultiRe   = regexp.MustCompile(`;\s*\S`)
	sqlLiteralRe = regexp.MustCompile(`'(?:[^']|'')*'`)
)

// AnalyzeSQL scores one SQL statement. String literals are blanked
// before matching so data values cannot fire (or hide) rules.
func AnalyzeSQL(statement string) Result {
	s := strings.ToLower(sqlLiteralRe.ReplaceAllString(statement, "''"))
	var findings []Finding
	for _, r := range sqlRules {
		if r.re.MatchString(s) {
			findings = append(findings, Finding{Rule: r.name, Points: r.points, Detail: r.detail})
		}
	}
	if sqlWriteRe.MatchString(s) {
		findings = append(findings, Finding{Rule: "write_statement", Points: 20, Detail: "writes data"})
		if (strings.HasPrefix(strings.TrimSpace(s), "update") || strings.HasPrefix(strings.TrimSpace(s), "delete")) && !sqlWhereRe.MatchString(s) {
			findings = append(findings, Finding{Rule: "unbounded_write", Points: 45, Detail: "updates or deletes without a WHERE clause"})
		}
	}
	if sqlSelectRe.MatchString(s) && !sqlLimitRe.MatchString(s) && !sqlWhereRe.MatchString(s) {
		findings = append(findings, Finding{Rule: "unbounded_read", Points: 15, Detail: "reads without WHERE or LIMIT"})
	}
	if sqlMultiRe.MatchString(strings.TrimSuffix(strings.TrimSpace(s), ";")) {
		findings = append(findings, Finding{Rule: "multiple_statements", Points: 25, Detail: "contains more than one statement"})
	}
	return finish(findings)
}

var httpPathRules = compile([]rule{
	{name: "admin_path", points: 35, detail: "targets an admin or settings path", pattern: `/(admin|settings|config|internal)(/|$)`},
	{name: "credential_path", points: 40, detail: "targets a credential or key path", pattern: `/(keys?|tokens?|secrets?|passwords?|credentials?)(/|$)`},
	{name: "bulk_export_path", points: 35, detail: "targets an export or bulk-download path", pattern: `/(export|download|dump|backup|bulk)(/|$)`},
	{name: "sensitive_path", points: 20, detail: "targets a sensitive-data path", pattern: `/(users?|customers?|accounts?|payments?|billing)(/|$)`},
})

// AnalyzeHTTP scores one HTTP request by method and path only. The body
// and query string are never inspected or recorded.
func AnalyzeHTTP(method, path string) Result {
	p := strings.ToLower(path)
	var findings []Finding
	switch strings.ToUpper(method) {
	case "GET", "HEAD", "OPTIONS":
	case "DELETE":
		findings = append(findings, Finding{Rule: "delete_method", Points: 45, Detail: "deletes a resource"})
	case "POST", "PUT", "PATCH":
		findings = append(findings, Finding{Rule: "write_method", Points: 20, Detail: "writes a resource"})
	default:
		findings = append(findings, Finding{Rule: "unusual_method", Points: 25, Detail: "uses a non-standard method"})
	}
	for _, r := range httpPathRules {
		if r.re.MatchString(p) {
			findings = append(findings, Finding{Rule: r.name, Points: r.points, Detail: r.detail})
		}
	}
	return finish(findings)
}
