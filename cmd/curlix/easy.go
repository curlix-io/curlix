package main

import (
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/curlix-io/curlix/internal/analyzer"
	"github.com/curlix-io/curlix/internal/mask"
)

// easy.go is the first-run path: `curlix demo` (zero config, in-process,
// dummy data) and `curlix init` (write the simple curlix.yaml). Errors
// here name the fix, not just the failure, so a new user is never stuck
// reading a stack of usage text.

const demoHelpText = `curlix demo — see masking and approval holds in one command.

Usage:
  curlix demo

No config, no database, no key, no network. Runs the real in-process
masking and risk scoring on dummy data, prints what a client would
see, and exits. Next step for your own database: curlix init
`

const initHelpText = `curlix init — write a simple curlix.yaml for the Sidecar.

Usage:
  curlix init [--protocol postgres|mysql|mongodb|mssql]
              [--upstream host:port] [--listen host:port]
              [--out curlix.yaml] [--force]

Defaults point at db.internal; edit upstream (or pass --upstream) to
your real database. The approver token is an env reference, never a
value in the file: export CURLIX_APPROVER_TOKEN before validating.
`

// demoMaskText is a seam so tests can prove the demo fails closed
// (clear error, no raw values) when masking is unavailable.
var demoMaskText = func(text string) (string, error) {
	return mask.NewLocal(mask.LocalConfig{
		Entities: []string{"EMAIL_ADDRESS", "US_SSN", "CREDIT_CARD"},
	}).MaskText(text)
}

func runDemo(args []string) int {
	fs := flag.NewFlagSet("demo", flag.ContinueOnError)
	fs.SetOutput(stderr)
	help := fs.Bool("help", false, "print demo help and exit")
	fs.BoolVar(help, "h", false, "alias for -help")
	if err := fs.Parse(args); err != nil {
		fmt.Fprintln(stderr, "fix: run `curlix demo` with no arguments, or `curlix demo --help`")
		return 2
	}
	if *help {
		fmt.Fprint(stdout, demoHelpText)
		return 0
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "curlix demo: unexpected argument %q\nfix: run `curlix demo` with no arguments\n", fs.Arg(0))
		return 2
	}

	// Dummy data only. The raw values must never reach stdout: the
	// demo prints the masked form and asserts the raw form is gone.
	const raw = "Maya Patel maya.patel@example.com 123-45-6789"
	masked, err := demoMaskText(raw)
	if err != nil || strings.Contains(masked, "maya.patel@example.com") || strings.Contains(masked, "123-45-6789") {
		fmt.Fprintln(stderr, "curlix demo: masking unavailable, refusing to print unmasked data (fail closed)")
		fmt.Fprintln(stderr, "fix: this is a bug — please report it at https://github.com/curlix-io/curlix/issues")
		return 2
	}

	read := analyzer.AnalyzeSQL("SELECT name, email AS contact, ssn AS tax_id FROM customers LIMIT 3")
	write := analyzer.AnalyzeSQL("DELETE FROM customers")
	thresholds := analyzer.Thresholds{HoldAt: 50, BlockAt: 90}

	fmt.Fprintln(stdout, "Curlix demo — dummy data, real masking and risk scoring, nothing leaves this machine")
	fmt.Fprintln(stdout)
	fmt.Fprintf(stdout, "1. Read runs masked (risk %d, %s):\n", read.Score, thresholds.Decide(read.Score))
	fmt.Fprintln(stdout, "   SELECT name, email AS contact, ssn AS tax_id FROM customers LIMIT 3;")
	fmt.Fprintf(stdout, "   %s\n", masked)
	fmt.Fprintln(stdout)
	fmt.Fprintf(stdout, "2. Risky write waits for a human (risk %d, %s):\n", write.Score, thresholds.Decide(write.Score))
	fmt.Fprintln(stdout, "   DELETE FROM customers;  -- no WHERE: held, not executed, until an approver approves this exact statement")
	fmt.Fprintln(stdout)
	fmt.Fprintln(stdout, "3. Audit record (no raw values):")
	fmt.Fprintf(stdout, "   {\"action\":\"hold\",\"score\":%d,\"rules\":%q,\"masked\":[\"EMAIL_ADDRESS\",\"US_SSN\"]}\n", write.Score, strings.Join(write.Rules(), ","))
	fmt.Fprintln(stdout)
	fmt.Fprintln(stdout, "Next, your own database (Sidecar, no Gateway or control plane):")
	fmt.Fprintln(stdout, "   curlix init --upstream db.internal:5432")
	fmt.Fprintln(stdout, "   export CURLIX_APPROVER_TOKEN=\"$(openssl rand -hex 32)\"")
	fmt.Fprintln(stdout, "   curlix sidecar --config curlix.yaml --validate")
	fmt.Fprintln(stdout, "   curlix sidecar --config curlix.yaml")
	return 0
}

type initDefaults struct {
	listen   string
	upstream string
	approver string
}

var initProtocols = map[string]initDefaults{
	"postgres": {listen: "127.0.0.1:15432", upstream: "db.internal:5432", approver: "127.0.0.1:18091"},
	"mysql":    {listen: "127.0.0.1:13306", upstream: "db.internal:3306", approver: "127.0.0.1:18092"},
	"mongodb":  {listen: "127.0.0.1:27018", upstream: "db.internal:27017", approver: "127.0.0.1:18093"},
	"mssql":    {listen: "127.0.0.1:11433", upstream: "db.internal:1433", approver: "127.0.0.1:18094"},
}

// checkHostPort validates host:port with a fix-it message.
func checkHostPort(flagName, value string) error {
	host, port, err := net.SplitHostPort(value)
	if err != nil || host == "" {
		return fmt.Errorf("--%s %q is not host:port (example: db.internal:5432)", flagName, value)
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("--%s %q has an invalid port (want 1-65535, example: db.internal:5432)", flagName, value)
	}
	return nil
}

func runInit(args []string) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	help := fs.Bool("help", false, "print init help and exit")
	fs.BoolVar(help, "h", false, "alias for -help")
	protocol := fs.String("protocol", "postgres", "postgres | mysql | mongodb | mssql")
	upstream := fs.String("upstream", "", "your real database host:port")
	listen := fs.String("listen", "", "where clients connect, host:port")
	out := fs.String("out", "curlix.yaml", "config file to write")
	force := fs.Bool("force", false, "overwrite an existing file")
	if err := fs.Parse(args); err != nil {
		fmt.Fprintln(stderr, "fix: run `curlix init --help` for the exact flags")
		return 2
	}
	if *help {
		fmt.Fprint(stdout, initHelpText)
		return 0
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "curlix init: unexpected argument %q\nfix: use flags, for example `curlix init --upstream db.internal:5432`\n", fs.Arg(0))
		return 2
	}
	defaults, ok := initProtocols[strings.ToLower(*protocol)]
	if !ok {
		fmt.Fprintf(stderr, "curlix init: unknown protocol %q\nfix: use one of postgres, mysql, mongodb, mssql (example: curlix init --protocol mysql)\n", *protocol)
		return 2
	}
	if *upstream == "" {
		*upstream = defaults.upstream
	}
	if *listen == "" {
		*listen = defaults.listen
	}
	for _, check := range []struct{ name, value string }{
		{"upstream", *upstream}, {"listen", *listen},
	} {
		if err := checkHostPort(check.name, check.value); err != nil {
			fmt.Fprintf(stderr, "curlix init: %v\nfix: use host:port, for example db.internal:5432\n", err)
			return 2
		}
	}

	content := fmt.Sprintf(`# Curlix Sidecar — one listener, masking and holds inline.
# Clients connect to listen with their usual driver and credentials;
# only host and port change. Keep direct database access closed.
log_level: info

mask:
  mode: strict
  entities: [EMAIL_ADDRESS, US_SSN, CREDIT_CARD]

policy:
  hold_at: 50
  block_at: 90
  approver_token: {env: CURLIX_APPROVER_TOKEN}
  approver_listen: %s

listeners:
  - name: localdb
    protocol: %s
    listen: %s
    upstream: %s
`, defaults.approver, strings.ToLower(*protocol), *listen, *upstream)

	if err := writeInitConfig(*out, content, *force); err != nil {
		if errors.Is(err, os.ErrExist) {
			fmt.Fprintf(stderr, "curlix init: %s already exists, not overwriting\nfix: edit it, or rerun with --force to replace it\n", *out)
		} else {
			fmt.Fprintf(stderr, "curlix init: cannot write %s: %v\nfix: check the directory exists and is writable, or pass --out <path>\n", *out, err)
		}
		return 2
	}

	fmt.Fprintf(stdout, "Wrote %s (%s: clients -> %s -> %s)\n", *out, strings.ToLower(*protocol), *listen, *upstream)
	if *upstream == defaults.upstream {
		fmt.Fprintf(stdout, "Edit upstream in %s to your real database, then:\n", filepath.Base(*out))
	} else {
		fmt.Fprintln(stdout, "Next:")
	}
	fmt.Fprintln(stdout, "   export CURLIX_APPROVER_TOKEN=\"$(openssl rand -hex 32)\"")
	fmt.Fprintf(stdout, "   curlix sidecar --config %s --validate\n", *out)
	fmt.Fprintf(stdout, "   curlix sidecar --config %s\n", *out)
	return 0
}

// writeInitConfig writes the generated config mode 600, refusing to
// overwrite unless force. Seam so tests can prove write failures are
// clear errors, not partial success.
var writeInitConfig = func(out, content string, force bool) error {
	flags := os.O_WRONLY | os.O_CREATE | os.O_EXCL
	if force {
		flags = os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	}
	f, err := os.OpenFile(out, flags, 0o600)
	if err != nil {
		return err
	}
	_, writeErr := f.WriteString(content)
	if closeErr := f.Close(); writeErr == nil {
		writeErr = closeErr
	}
	return writeErr
}

// suggestCommand returns the closest known command for a typo, or "".
func suggestCommand(input string) string {
	known := []string{"demo", "init", "sidecar", "agent", "gateway", "config", "recording", "grants"}
	best, bestDist := "", 3 // only suggest within edit distance 2
	for _, k := range known {
		if d := editDistance(strings.ToLower(input), k); d < bestDist {
			best, bestDist = k, d
		}
	}
	return best
}

func editDistance(a, b string) int {
	prev := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur := make([]int, len(b)+1)
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = min(cur[j-1]+1, prev[j]+1, prev[j-1]+cost)
		}
		prev = cur
	}
	return prev[len(b)]
}

// printConfigError prints a config failure plus the fix, in plain
// words. The original error stays first (it carries the file/line);
// the hint says what to do next.
func printConfigError(err error) {
	fmt.Fprintf(stderr, "curlix: %v\n", err)
	msg := err.Error()
	switch {
	case strings.Contains(msg, "no such file"):
		fmt.Fprintln(stderr, "fix: create it with `curlix init --upstream db.internal:5432`, or check the --config path")
	case strings.Contains(msg, "unknown top-level field"), strings.Contains(msg, "field ") && strings.Contains(msg, "not found"):
		fmt.Fprintln(stderr, "fix: check the spelling — simple config fields are log_level, mask, policy, listeners (see `curlix init`)")
	case strings.Contains(msg, "secret env var") && strings.Contains(msg, "is not set"):
		fmt.Fprintln(stderr, "fix: export it first, for example: export CURLIX_APPROVER_TOKEN=\"$(openssl rand -hex 32)\"")
	case strings.Contains(msg, "yaml:"):
		fmt.Fprintln(stderr, "fix: the YAML does not parse — check indentation (spaces, not tabs) at the line named above")
	default:
		fmt.Fprintln(stderr, "fix: run `curlix demo` to see a working setup, or `curlix init` to write a fresh curlix.yaml")
	}
}
