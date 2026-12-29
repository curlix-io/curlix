package analyzer

import (
	"regexp"
	"strings"
)

// Shell command rules for SSH exec / interactive lines. Same contract
// as the SQL rules: deterministic, in-process, findings carry fixed
// descriptions only, never command text.
var shellRules = compile([]rule{
	{name: "destructive_fs", points: 70, detail: "recursively deletes or overwrites a filesystem", pattern: `\brm\s+(-[a-z]*[rf][a-z]*\s+)+(/|~|\$home|\*)|\bmkfs(\.\w+)?\b|\bdd\s+[^|]*\bof=/dev/`},
	{name: "power_control", points: 60, detail: "shuts down or reboots the host", pattern: `\b(shutdown|reboot|poweroff|halt|init\s+[06])\b`},
	{name: "privilege_escalation", points: 45, detail: "escalates privilege or edits sudo policy", pattern: `\b(sudo|su\s+-|doas)\b|/etc/sudoers`},
	{name: "credential_access", points: 55, detail: "reads credential or key material", pattern: `(/etc/shadow|\.ssh/id_|private[_-]?key|\.aws/credentials|\.kube/config)`},
	{name: "remote_code_exec", points: 65, detail: "pipes downloaded code into a shell", pattern: `\b(curl|wget)\b[^|]*\|\s*(sudo\s+)?(sh|bash|zsh|python\d?|perl)\b`},
	{name: "network_scan", points: 35, detail: "scans or probes the network", pattern: `\b(nmap|masscan|nc\s+-[a-z]*z|netcat\s+-[a-z]*z)\b`},
	{name: "reverse_shell", points: 80, detail: "opens a reverse shell", pattern: `(/dev/tcp/|bash\s+-i\s+>&|nc\s+[^|]*\s-e\s|mkfifo[^|]*\|\s*(sh|bash))`},
	{name: "permission_widening", points: 40, detail: "makes files world-writable or setuid", pattern: `\bchmod\s+(-[a-z]+\s+)*(777|a\+rwx|\+s|u\+s)\b|\bchown\s+(-[a-z]+\s+)*root\b`},
	{name: "service_control", points: 30, detail: "stops or disables a system service", pattern: `\b(systemctl\s+(stop|disable|mask)|service\s+\S+\s+stop)\b`},
	{name: "history_tamper", points: 35, detail: "clears shell history or audit logs", pattern: `(history\s+-c|>\s*~?/?.bash_history|rm\s+[^|]*\.(bash_history|zsh_history)|>\s*/var/log/)`},
	{name: "encoded_payload", points: 30, detail: "decodes an encoded payload for execution", pattern: `\bbase64\s+(-d|--decode)\b[^|]*\|\s*(sh|bash)`},
	{name: "process_kill_all", points: 40, detail: "kills processes indiscriminately", pattern: `\b(killall|pkill\s+-9|kill\s+-9\s+-1)\b`},
})

var (
	shellWriteRedirectRe = regexp.MustCompile(`>\s*/(etc|usr|bin|sbin|boot|sys)/`)
	shellPipeShellRe     = regexp.MustCompile(`\|\s*(sudo\s+)?(sh|bash|zsh)\b`)
)

// AnalyzeCommand scores one shell command line (SSH exec payload or
// one interactive line). Quoted strings are kept: shell quoting does
// not make a destructive verb safe, and blanking would hide shapes
// like sh -c "rm -rf /".
func AnalyzeCommand(command string) Result {
	s := strings.ToLower(strings.TrimSpace(command))
	var findings []Finding
	for _, r := range shellRules {
		if r.re.MatchString(s) {
			findings = append(findings, Finding{Rule: r.name, Points: r.points, Detail: r.detail})
		}
	}
	if shellWriteRedirectRe.MatchString(s) {
		findings = append(findings, Finding{Rule: "system_path_write", Points: 45, Detail: "redirects output into a system path"})
	}
	if shellPipeShellRe.MatchString(s) && !hasFinding(findings, "remote_code_exec") && !hasFinding(findings, "encoded_payload") {
		findings = append(findings, Finding{Rule: "pipe_to_shell", Points: 35, Detail: "pipes output into a shell interpreter"})
	}
	return finish(findings)
}

func hasFinding(findings []Finding, name string) bool {
	for _, f := range findings {
		if f.Rule == name {
			return true
		}
	}
	return false
}
