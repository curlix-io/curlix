package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"

	"github.com/curlix-io/curlix/internal/config"
)

// Set by goreleaser ldflags (-X main.version / -X main.commit).
var (
	version = "dev"
	commit  = ""
)

// Seams for tests: process I/O, exit, argv, and signal context. Production
// values are the real os/signal functions; tests substitute buffers, a
// recording exit, fixed argv, and a cancellable context so run() and the
// role runners can be exercised without exiting or signalling the test
// process.
var (
	stdout        io.Writer = os.Stdout
	stderr        io.Writer = os.Stderr
	exitProcess             = os.Exit
	osArgs                  = os.Args
	notifyContext           = signal.NotifyContext
)

const usage = `curlix — Curlix Sidecar (default, next to the resource),
Curlix Agent (customer network), and Curlix Gateway (central) for governed
native database, Kubernetes, HTTP API, SSH, and MCP access. Curlix Cloud is
the separate managed service; it is not required for Sidecar.

Usage:
  curlix demo                          one-command demo, no config
  curlix login                         sign in to Curlix Cloud (browser)
  curlix connect <name> [--duration 2h] [--open]
                                       connect to a resource by name
  curlix access list                   resources you can connect to
  curlix logout | whoami               session
  curlix init [--upstream host:port]   write a simple curlix.yaml
  curlix sidecar --config curlix.yaml [--validate | --print-effective-config]
  curlix agent --config curlix.yaml [--validate]
  curlix gateway --config curlix.yaml [--validate]
  curlix config print [--config <file>] [--role <role>]
  curlix recording list|show <session>|verify <session>|prune [--config <file>] [--dir <dir>]
  curlix grants list|show <id>|request|approve <id>|reject <id>|revoke <id> [--config <file>] [--dir <dir>]
  curlix --version

Roles:
  sidecar  Curlix Sidecar (default): local listeners next to the resource;
           Safety Rules, masking, and approvals inline; no Gateway,
           Agent call-home, or control plane required
  agent    Curlix Agent: call-home + k8s tool exec + optional native proxy
  gateway  Curlix Gateway: agent/dispatch gRPC + native protocol proxy
           (Agent+Gateway is the fallback for human identity/access
           requests, session replay/runbooks, RDP, generic TCP/web
           terminal, and managed credentials)

Configuration precedence: CLI flags > CURLIX_AGENT_*/CURLIX_GATEWAY_* env
> YAML config file (--config or CURLIX_AGENT_CONFIG/CURLIX_GATEWAY_CONFIG)
> defaults. Run "curlix <role> --help" for role-specific configuration,
"curlix sidecar --config curlix.yaml --validate" to check configuration
and exit, and "curlix config print --redacted" to see resolved values
and their sources.
`

func main() {
	exitProcess(run(osArgs[1:]))
}

// run is main's body, returning the process exit code instead of calling
// os.Exit so every dispatch path is testable.
func run(args []string) int {
	globalConfig := ""
	for len(args) >= 2 && (args[0] == "--config" || args[0] == "-config") {
		globalConfig, args = args[1], args[2:]
	}
	if len(args) < 1 {
		fmt.Fprint(stderr, usage)
		return 1
	}
	switch args[0] {
	case "-h", "--help", "help":
		fmt.Fprint(stdout, usage)
		return 0
	case "-version", "--version", "version":
		if commit != "" {
			fmt.Fprintf(stdout, "curlix %s (%s)\n", version, commit)
		} else {
			fmt.Fprintf(stdout, "curlix %s\n", version)
		}
		return 0
	case "demo":
		return runDemo(args[1:])
	case "init":
		return runInit(args[1:])
	case "config":
		return runConfigCommand(args[1:], globalConfig)
	case "recording":
		return runRecordingCommand(args[1:], globalConfig)
	case "grants":
		return runGrantsCommand(args[1:], globalConfig)
	case "login":
		return runCloudLogin(args[1:])
	case "logout":
		return runCloudLogout(args[1:])
	case "whoami":
		return runCloudWhoami(args[1:])
	case "connect":
		return runCloudConnect(args[1:])
	case "access":
		return runCloudAccess(args[1:])
	}
	role, ok := config.NormalizeRole(args[0])
	if !ok {
		fmt.Fprintf(stderr, "curlix: unknown command %q\n", args[0])
		if suggestion := suggestCommand(args[0]); suggestion != "" {
			fmt.Fprintf(stderr, "fix: did you mean `curlix %s`?\n", suggestion)
		} else {
			fmt.Fprintln(stderr, "fix: start with `curlix demo`, then `curlix init`; `curlix --help` lists every command")
		}
		return 1
	}
	rest := args[1:]
	if globalConfig != "" {
		rest = append([]string{"--config", globalConfig}, rest...)
	}
	switch role {
	case config.RoleSidecar:
		return runSidecar(rest)
	case config.RoleAgent:
		return runAgent(rest)
	}
	return runGateway(rest)
}

// prepareConfig loads the YAML config file (flag wins over
// CURLIX_AGENT_CONFIG), installs CLI overrides, and prints
// configuration warnings once. A startup
// configuration error is returned for the caller to report with exit code 2.
func prepareConfig(configPath string, overrides map[string]string, sources map[string]string) error {
	if configPath == "" {
		configPath = config.ConfigFileFromEnv()
	}
	if configPath != "" {
		if err := config.LoadConfigFile(configPath); err != nil {
			return err
		}
	}
	config.SetCLIOverrides(overrides, sources)
	for _, w := range config.ConfigWarnings() {
		fmt.Fprintf(stderr, "curlix: warning: %s\n", w)
	}
	return nil
}

func loadForInspection(configPath, roleFlag string) (string, error) {
	if configPath == "" {
		configPath = config.ConfigFileFromEnv()
	}
	if configPath != "" {
		if err := config.LoadConfigFile(configPath); err != nil {
			return "", err
		}
	}
	role := roleFlag
	if role == "" {
		role = config.YAMLRole()
	}
	if role == "" && (config.LookupEnv("CURLIX_AGENT_KEY") != "" || config.LookupEnv("CURLIX_AGENT_GATEWAY") != "") {
		role = config.RoleAgent
	}
	if role == "" {
		role = config.RoleSidecar
	}
	canonical, ok := config.NormalizeRole(role)
	if !ok {
		return "", fmt.Errorf("unknown role %q (want sidecar, agent, or gateway)", role)
	}
	return canonical, nil
}

func runConfigCommand(args []string, globalConfig string) int {
	if len(args) < 1 || args[0] != "print" {
		fmt.Fprintln(stderr, "usage: curlix config print [--config <file>] [--role <role>] [--redacted]")
		return 1
	}
	fs := flag.NewFlagSet("config "+args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", globalConfig, "YAML config file")
	roleFlag := fs.String("role", "", "sidecar, agent, or gateway (default: from YAML, else sidecar)")
	redacted := fs.Bool("redacted", false, "redact secrets (always on; accepted for explicitness)")
	if err := fs.Parse(args[1:]); err != nil {
		return 1
	}
	_ = *redacted // secrets are never printed, with or without the flag
	role, err := loadForInspection(*configPath, *roleFlag)
	if err != nil {
		printConfigError(err)
		return 2
	}
	fmt.Fprintf(stdout, "# curlix resolved configuration (role: %s, secrets redacted)\n", role)
	fmt.Fprintln(stdout, "# precedence: cli > env > yaml > default")
	for _, f := range config.ResolvedFields() {
		fmt.Fprintf(stdout, "%s=%s  # source: %s\n", f.Name, f.Value, f.Source)
	}
	for _, w := range config.ConfigWarnings() {
		fmt.Fprintf(stdout, "# warning: %s\n", w)
	}
	return 0
}

func printChecks(role string) int {
	failed := false
	for _, c := range config.Doctor(role) {
		mark := map[string]string{"ok": "ok  ", "warn": "warn", "error": "FAIL"}[c.Status]
		if c.Status == "error" {
			failed = true
		}
		fmt.Fprintf(stdout, "[%s] %s: %s\n", mark, c.Name, c.Detail)
	}
	if failed {
		fmt.Fprintln(stdout, "config is NOT valid")
		return 2
	}
	fmt.Fprintln(stdout, "config is valid")
	return 0
}
