package analyzer

import "strings"

// ToolCallInput is the payload-free shape scored for one MCP tool call.
// StringValues are inspected in-process only: findings carry fixed rule
// names/details, never argument keys' values or any payload text.
type ToolCallInput struct {
	Tool         string
	ArgumentKeys []string
	StringValues []string
}

var toolNameRules = compile([]rule{
	{name: "destructive_tool", points: 55, detail: "tool name implies deletion or destruction", pattern: `(delete|drop|truncate|purge|wipe|destroy|remove_all)`},
	{name: "privilege_tool", points: 45, detail: "tool name implies privilege or permission change", pattern: `(grant|revoke|permission|role|admin)`},
	{name: "shell_tool", points: 50, detail: "tool name implies shell or command execution", pattern: `(shell|exec|run_command|terminal)`},
	{name: "export_tool", points: 35, detail: "tool name implies bulk export or download", pattern: `(export|download|dump|backup)`},
	{name: "outbound_tool", points: 30, detail: "tool name implies sending data or value out", pattern: `(send|publish|transfer|pay|email|webhook)`},
	{name: "write_tool", points: 20, detail: "tool name implies a write", pattern: `(create|update|insert|write|upsert|modify)`},
})

var sensitiveKeyRe = compile([]rule{
	{name: "sensitive_argument_key", points: 25, detail: "argument key names a credential or sensitive field", pattern: `(password|passwd|secret|token|ssn|credit_card|api_key|private_key)`},
	{name: "bulk_argument_key", points: 15, detail: "argument key implies bulk scope", pattern: `^(all|records|rows|ids|customers|users)$`},
})

// AnalyzeToolCall scores one MCP tool call from its tool name, argument
// key names, and string argument values (inspected locally, never
// recorded). It is the deterministic floor: a model score may only
// raise it (see CombineModel), and safety rule policy may only tighten
// the resulting action.
func AnalyzeToolCall(in ToolCallInput) Result {
	var findings []Finding
	tool := strings.ToLower(in.Tool)
	for _, r := range toolNameRules {
		if r.re.MatchString(tool) {
			findings = append(findings, Finding{Rule: r.name, Points: r.points, Detail: r.detail})
		}
	}
	seenKeyRule := map[string]bool{}
	for _, key := range in.ArgumentKeys {
		k := strings.ToLower(strings.TrimSpace(key))
		for _, r := range sensitiveKeyRe {
			if !seenKeyRule[r.name] && r.re.MatchString(k) {
				seenKeyRule[r.name] = true
				findings = append(findings, Finding{Rule: r.name, Points: r.points, Detail: r.detail})
			}
		}
	}
	sqlScore, shell, external, unbounded := 0, false, false, false
	for _, v := range in.StringValues {
		lower := strings.ToLower(strings.TrimSpace(v))
		if lower == "*" || lower == "all" {
			unbounded = true
		}
		if strings.Contains(lower, "http://") || strings.Contains(lower, "https://") {
			external = true
		}
		if strings.ContainsAny(v, ";|`") || strings.Contains(v, "&&") || strings.Contains(v, "$(") {
			shell = true
		}
		if s := AnalyzeSQL(v).Score; s > sqlScore {
			sqlScore = s
		}
	}
	if sqlScore >= 25 {
		points := sqlScore
		if points > 60 {
			points = 60
		}
		findings = append(findings, Finding{Rule: "sql_in_argument", Points: points, Detail: "string argument carries a risky SQL statement"})
	}
	if shell {
		findings = append(findings, Finding{Rule: "shell_metacharacters", Points: 30, Detail: "string argument carries shell metacharacters"})
	}
	if external {
		findings = append(findings, Finding{Rule: "external_url_argument", Points: 20, Detail: "string argument carries an external URL"})
	}
	if unbounded {
		findings = append(findings, Finding{Rule: "unbounded_scope_argument", Points: 25, Detail: "string argument selects an unbounded scope"})
	}
	return finish(findings)
}
