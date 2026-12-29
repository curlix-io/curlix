package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"time"

	"github.com/curlix-io/curlix/internal/accessgrant"
	"github.com/curlix-io/curlix/internal/config"
	"github.com/curlix-io/curlix/internal/recording"
)

// Local CLI for session recording replay and access grants. These
// operate directly on the configured store directories: filesystem
// access to the directory is the trust boundary (the network path
// is the token-guarded admin API the agent serves). Config comes
// from --config YAML / CURLIX_AGENT_* env, or --dir alone.

// parseInterspersed lets flags appear before or after positional
// arguments (curlix grants approve <id> --config curlix.yaml), which
// the standard flag package does not allow. valueFlags names the
// flags that consume the following argument.
func parseInterspersed(fs *flag.FlagSet, args []string, valueFlags ...string) error {
	values := map[string]bool{}
	for _, name := range valueFlags {
		values[name] = true
	}
	var flags, positional []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if len(arg) > 1 && arg[0] == '-' {
			flags = append(flags, arg)
			name := arg
			for len(name) > 0 && name[0] == '-' {
				name = name[1:]
			}
			if eq := indexByte(name, '='); eq >= 0 {
				name = name[:eq]
			} else if values[name] && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
			continue
		}
		positional = append(positional, arg)
	}
	return fs.Parse(append(append(flags, "--"), positional...))
}

func indexByte(s string, c byte) int {
	for i := 0; i < len(s); i++ {
		if s[i] == c {
			return i
		}
	}
	return -1
}

func printJSON(v any) int {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		fmt.Fprintf(stderr, "curlix: encode output: %v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, string(raw))
	return 0
}

func loadCLIConfig(configPath string) error {
	if configPath == "" {
		configPath = config.ConfigFileFromEnv()
	}
	if configPath == "" {
		return nil
	}
	return config.LoadConfigFile(configPath)
}

func resolveRecorder(configPath, dir string) (*recording.Store, error) {
	if err := loadCLIConfig(configPath); err != nil {
		return nil, err
	}
	cfg, err := recording.ParseConfig(config.LookupEnv("CURLIX_AGENT_RECORDING"))
	if err != nil {
		return nil, err
	}
	if dir != "" {
		if cfg == nil {
			cfg = &recording.Config{Enabled: true}
		}
		cfg.Dir = dir
		cfg.Enabled = true
	}
	if cfg == nil {
		return nil, fmt.Errorf("recording is not configured (set agent.recording in --config or pass --dir)")
	}
	return recording.NewStore(*cfg, nil)
}

func resolveGrants(configPath, dir string) (*accessgrant.Service, error) {
	if err := loadCLIConfig(configPath); err != nil {
		return nil, err
	}
	cfg, err := accessgrant.ParseConfig(config.LookupEnv("CURLIX_AGENT_ACCESS_GRANTS"))
	if err != nil {
		return nil, err
	}
	if dir != "" {
		if cfg == nil {
			// Dir-only local mode: filesystem access is the trust
			// boundary, so no token or allowlist is enforced here.
			cfg = &accessgrant.Config{
				Enabled: true, Listen: "127.0.0.1:0",
				ApproverToken: "cli-local-access-0123456789",
				Resources:     []string{"*"},
			}
		}
		cfg.Dir = dir
		cfg.Enabled = true
	}
	if cfg == nil {
		return nil, fmt.Errorf("access grants are not configured (set agent.accessGrants in --config or pass --dir)")
	}
	recorder, _ := resolveRecorder("", "") // replay API is agent-side; CLI grants work without it
	// Transition audit goes to stderr so stdout stays machine-readable JSON.
	audit := slog.New(slog.NewJSONHandler(stderr, nil)).With("component", "curlix-access-grants")
	return accessgrant.New(*cfg, accessgrant.Options{Audit: audit, Recorder: recorder})
}

const recordingUsage = "usage: curlix recording list|show <session>|verify <session>|prune [--config <file>] [--dir <dir>]"

func runRecordingCommand(args []string, globalConfig string) int {
	if len(args) < 1 {
		fmt.Fprintln(stderr, recordingUsage)
		return 1
	}
	sub := args[0]
	fs := flag.NewFlagSet("recording "+sub, flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", globalConfig, "YAML config file")
	dir := fs.String("dir", "", "recording directory (overrides config)")
	if err := parseInterspersed(fs, args[1:], "config", "dir"); err != nil {
		return 1
	}
	store, err := resolveRecorder(*configPath, *dir)
	if err != nil {
		fmt.Fprintf(stderr, "curlix recording: %v\n", err)
		return 2
	}
	switch sub {
	case "list":
		sessions, err := store.List()
		if err != nil {
			fmt.Fprintf(stderr, "curlix recording list: %v\n", err)
			return 1
		}
		if sessions == nil {
			sessions = []recording.SessionInfo{}
		}
		return printJSON(map[string]any{"sessions": sessions})
	case "show", "verify":
		if fs.NArg() != 1 {
			fmt.Fprintln(stderr, recordingUsage)
			return 1
		}
		events, err := store.Replay(fs.Arg(0))
		if err != nil {
			fmt.Fprintf(stderr, "curlix recording %s: %v\n", sub, err)
			return 1
		}
		if sub == "verify" {
			return printJSON(map[string]any{"sessionId": fs.Arg(0), "events": len(events), "integrity": "ok"})
		}
		return printJSON(map[string]any{"sessionId": fs.Arg(0), "events": events})
	case "prune":
		removed, err := store.Prune()
		if err != nil {
			fmt.Fprintf(stderr, "curlix recording prune: %v\n", err)
			return 1
		}
		return printJSON(map[string]any{"sessionsRemoved": removed})
	default:
		fmt.Fprintln(stderr, recordingUsage)
		return 1
	}
}

const grantsUsage = "usage: curlix grants list|show <id>|request|approve <id>|reject <id>|revoke <id> [--config <file>] [--dir <dir>] [--actor <a> --resource <r> --reason <text> --ttl <dur>] [--by <approver>] [--status <s>]"

func runGrantsCommand(args []string, globalConfig string) int {
	if len(args) < 1 {
		fmt.Fprintln(stderr, grantsUsage)
		return 1
	}
	sub := args[0]
	fs := flag.NewFlagSet("grants "+sub, flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", globalConfig, "YAML config file")
	dir := fs.String("dir", "", "grant store directory (overrides config)")
	actor := fs.String("actor", "", "requesting actor (request)")
	resource := fs.String("resource", "", "resource name (request)")
	reason := fs.String("reason", "", "request reason (request)")
	ttlFlag := fs.String("ttl", "", "grant lifetime, e.g. 2h (request)")
	by := fs.String("by", "cli", "approver identity (approve/reject/revoke)")
	status := fs.String("status", "", "status filter (list)")
	if err := parseInterspersed(fs, args[1:], "config", "dir", "actor", "resource", "reason", "ttl", "by", "status"); err != nil {
		return 1
	}
	svc, err := resolveGrants(*configPath, *dir)
	if err != nil {
		fmt.Fprintf(stderr, "curlix grants: %v\n", err)
		return 2
	}
	switch sub {
	case "list":
		grants, err := svc.List(*status)
		if err != nil {
			fmt.Fprintf(stderr, "curlix grants list: %v\n", err)
			return 1
		}
		return printJSON(map[string]any{"grants": grants})
	case "show":
		if fs.NArg() != 1 {
			fmt.Fprintln(stderr, grantsUsage)
			return 1
		}
		grant, err := svc.Get(fs.Arg(0))
		if err != nil {
			fmt.Fprintf(stderr, "curlix grants show: %v\n", err)
			return 1
		}
		return printJSON(grant)
	case "request":
		var ttl time.Duration
		if *ttlFlag != "" {
			d, err := time.ParseDuration(*ttlFlag)
			if err != nil {
				fmt.Fprintf(stderr, "curlix grants request: ttl: %v\n", err)
				return 1
			}
			ttl = d
		}
		grant, err := svc.Request(*actor, *resource, *reason, ttl)
		if err != nil {
			fmt.Fprintf(stderr, "curlix grants request: %v\n", err)
			return 1
		}
		return printJSON(grant)
	case "approve", "reject", "revoke":
		if fs.NArg() != 1 {
			fmt.Fprintln(stderr, grantsUsage)
			return 1
		}
		var grant accessgrant.Grant
		var err error
		switch sub {
		case "approve":
			grant, err = svc.Approve(fs.Arg(0), *by)
		case "reject":
			grant, err = svc.Reject(fs.Arg(0), *by)
		case "revoke":
			grant, err = svc.Revoke(fs.Arg(0), *by)
		}
		if err != nil {
			fmt.Fprintf(stderr, "curlix grants %s: %v\n", sub, err)
			return 1
		}
		return printJSON(grant)
	default:
		fmt.Fprintln(stderr, grantsUsage)
		return 1
	}
}
