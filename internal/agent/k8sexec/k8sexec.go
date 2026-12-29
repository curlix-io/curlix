package k8sexec

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/curlix-io/curlix/internal/agent"
	"github.com/curlix-io/curlix/internal/k8smask"
	"gopkg.in/yaml.v3"
)

// ToolKubectl is the control-plane-side tool name this package handles — MUST match whatever
// name your dispatcher uses for this tool.
const ToolKubectl = "kubectl_exec"

// Options configures the agent kubectl executor.
type Options struct {
	Kubeconfig string        // path to a kubeconfig file (default: kubectl's own default resolution)
	Context    string        // kubeconfig context to use (optional)
	KubectlBin string        // path to the kubectl binary (default "kubectl")
	CLITimeout time.Duration // per-invocation timeout (default 30s)
	MaxStdout  int           // stdout cap in bytes (default 200000 — cluster JSON can be large)
	MaxStderr  int           // stderr cap in bytes (default 4000)
}

func (o Options) withDefaults() Options {
	if o.KubectlBin == "" {
		o.KubectlBin = "kubectl"
	}
	if o.CLITimeout <= 0 {
		o.CLITimeout = 30 * time.Second
	}
	if o.MaxStdout <= 0 {
		o.MaxStdout = 200_000
	}
	if o.MaxStderr <= 0 {
		o.MaxStderr = 4000
	}
	return o
}

// Executor runs the agent kubectl tool with a fixed set of options.
type Executor struct {
	opts Options
}

// New builds an Executor with defaults applied.
func New(opts Options) Executor {
	return Executor{opts: opts.withDefaults()}
}

// Register wires kubectl_exec into the agent registry.
func Register(reg *agent.Registry, opts Options) {
	e := New(opts)
	reg.Register(ToolKubectl, e.run)
}

func (e Executor) run(ctx context.Context, args map[string]any) (agent.Result, error) {
	command := strArg(args, "command")

	allowed, reason, parsed := ValidateKubectlCommand(command)
	if !allowed {
		return agent.Result{"ok": false, "tool": ToolKubectl, "command": clip(k8smask.MaskText(command), 500), "error": "Command rejected by policy: " + reason}, nil
	}

	argv, err := shlexSplit(strings.TrimSpace(command))
	if err != nil || len(argv) < 2 || argv[0] != "kubectl" {
		return agent.Result{"ok": false, "tool": ToolKubectl, "command": clip(k8smask.MaskText(command), 500), "error": "could not parse command"}, nil
	}
	kubectlArgs := argv[1:]
	if e.opts.Kubeconfig != "" {
		kubectlArgs = append([]string{"--kubeconfig", e.opts.Kubeconfig}, kubectlArgs...)
	}
	if e.opts.Context != "" {
		kubectlArgs = append([]string{"--context", e.opts.Context}, kubectlArgs...)
	}

	runCtx, cancel := context.WithTimeout(ctx, e.opts.CLITimeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, e.opts.KubectlBin, kubectlArgs...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	runErr := cmd.Run()
	timedOut := runCtx.Err() == context.DeadlineExceeded
	exitCode := 0
	if ee, ok := runErr.(*exec.ExitError); ok {
		exitCode = ee.ExitCode()
	} else if runErr != nil && !timedOut {
		return agent.Result{"ok": false, "tool": ToolKubectl, "command": clip(k8smask.MaskText(command), 500), "error": "execution failed: " + runErr.Error()}, nil
	}

	ok := exitCode == 0 && !timedOut
	result := agent.Result{
		"ok":        ok,
		"tool":      ToolKubectl,
		"command":   clip(k8smask.MaskText(command), 500),
		"verb":      parsed.Verb,
		"resource":  parsed.Resource,
		"read_only": parsed.ReadOnly,
		"exit_code": exitCode,
		"timed_out": timedOut,
		"stderr":    clip(k8smask.MaskText(stderr.String()), e.opts.MaxStderr),
	}
	if !ok {
		return result, nil
	}
	// Output is masked by format, fail-closed: structured output that
	// cannot be parsed/masked is withheld (never raw), plain text
	// (logs/describe/table) is credential-pattern redacted. Field-extraction
	// formats (jsonpath/template/custom-columns) are rejected in policy.
	format := outputFormat(kubectlArgs)
	forceKind := resourceKindHint(kubectlArgs)
	trimmed := strings.TrimSpace(stdout.String())
	switch {
	case format == "json" || (format == "" && (strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "["))):
		payload, ok := maskedJSONOutputAs(stdout.String(), forceKind)
		if !ok {
			result["ok"] = false
			result["error"] = "output withheld: structured output could not be masked"
			return result, nil
		}
		result["output"] = payload
	case format == "yaml":
		payload, ok := maskedYAMLOutputAs(stdout.String(), forceKind)
		if !ok {
			result["ok"] = false
			result["error"] = "output withheld: structured output could not be masked"
			return result, nil
		}
		result["output"] = payload
	default:
		result["output"] = clip(k8smask.MaskText(stdout.String()), e.opts.MaxStdout)
	}
	return result, nil
}

// wantsYAMLOutput reports whether argv requested YAML output via
// -o/--output, in any accepted spelling (see outputFormat).
func wantsYAMLOutput(argv []string) bool { return outputFormat(argv) == "yaml" }

// resourceKindHint returns the kind to mask output as when the command names
// a Secret/ConfigMap resource (secret, secrets/name, configmap, cm, ...),
// even if the output omits "kind".
func resourceKindHint(argv []string) string {
	for _, tok := range argv {
		res := strings.ToLower(strings.SplitN(tok, "/", 2)[0])
		switch res {
		case "secret", "secrets":
			return "Secret"
		case "configmap", "configmaps", "cm":
			return "ConfigMap"
		}
	}
	return ""
}

// maskedJSONOutput masks JSON stdout with the shared rule set
// (internal/k8smask). Returns nil when stdout isn't JSON; run() uses
// maskedJSONOutputAs so requested-but-unparseable JSON fails closed.
func maskedJSONOutput(raw string) any {
	payload, _ := maskedJSONOutputAs(raw, "")
	return payload
}

func maskedJSONOutputAs(raw, forceKind string) (any, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || (trimmed[0] != '{' && trimmed[0] != '[') {
		return nil, false
	}
	var payload any
	if err := json.Unmarshal([]byte(trimmed), &payload); err != nil {
		return nil, false
	}
	return k8smask.MaskValueAs(payload, forceKind), true
}

// maskedYAMLOutput is maskedJSONOutput's counterpart for `kubectl ... -o yaml`.
// Only called when the command explicitly asked for YAML — never by sniffing
// arbitrary stdout — so plain-text table output is never misparsed.
func maskedYAMLOutput(raw string) any {
	payload, _ := maskedYAMLOutputAs(raw, "")
	return payload
}

func maskedYAMLOutputAs(raw, forceKind string) (any, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, false
	}
	var payload any
	if err := yaml.Unmarshal([]byte(trimmed), &payload); err != nil {
		return nil, false
	}
	switch payload.(type) {
	case map[string]any, []any:
		return k8smask.MaskValueAs(payload, forceKind), true
	default:
		// Requested YAML but got a bare scalar: not a maskable document.
		// run() withholds it rather than surfacing it raw.
		return nil, false
	}
}

const redacted = k8smask.Redacted

// maskSecretFields applies the shared k8smask rule set (Secret/ConfigMap
// payload, sensitive keys/env values, credential patterns in strings).
// Plain-text output (logs/describe/table) and stderr are pattern-redacted
// with k8smask.MaskText at the call sites above, so a log line carrying api_key=/password= does not leak.
func maskSecretFields(payload any) any {
	return k8smask.MaskValue(payload)
}

func strArg(args map[string]any, key string) string {
	v, ok := args[key]
	if !ok || v == nil {
		return ""
	}
	return strings.TrimSpace(fmt.Sprint(v))
}

func clip(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	return s[:max]
}
