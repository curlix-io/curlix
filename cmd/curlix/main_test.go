package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/curlix-io/curlix/internal/config"
)

// syncBuffer is a goroutine-safe output sink: subsystem goroutines log
// while the test goroutine reads.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) Reset() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.buf.Reset()
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// cmdEnv is the isolated process state one test runs against.
type cmdEnv struct {
	out *syncBuffer
	err *syncBuffer
}

// setupCmdTest clears every CURLIX_*/JWT_SECRET variable, resets config
// resolution, points stdout/stderr at buffers, and restores every seam
// (including any a test overrides) afterwards. Tests must not run parallel:
// the seams and config resolution are process-global by design.
func setupCmdTest(t *testing.T) *cmdEnv {
	t.Helper()
	savedEnv := map[string]string{}
	for _, kv := range os.Environ() {
		name, value, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(name, "CURLIX_") || name == "JWT_SECRET" {
			savedEnv[name] = value
			os.Unsetenv(name)
		}
	}
	config.ResetResolutionForTest()
	env := &cmdEnv{out: &syncBuffer{}, err: &syncBuffer{}}
	saved := struct {
		stdout, stderr  interface{ Write([]byte) (int, error) }
		exitProcess     func(int)
		osArgs          []string
		notifyContext   func(context.Context, ...os.Signal) (context.Context, context.CancelFunc)
		version, commit string
	}{stdout, stderr, exitProcess, osArgs, notifyContext, version, commit}
	origLabeller, origTunnel, origListener := labellerRun, nativeTunnelRun, nativeListenerRun
	origK8s, origHTTP, origGRPC, origSQL := k8sAPIListenerRun, httpListenersRun, grpcListenersRun, sqlListenersRun
	origMCP := mcpListenersRun
	origSSH, origRDP, origPlugins := sshListenersRun, rdpListenersRun, pluginsLoad
	origGrants := grantsServe
	origAuth := authServerRun
	origQuery, origAgent := newQueryTransport, newAgentTransport
	origDispatchCfg, origDispatchStore, origStart := dispatchLoadConfig, dispatchNewStore, startDispatch
	origGenCert, origTLS := generateServerCert, serverTLSConfig
	origListenAgents, origListenClients := listenAgents, listenClients
	stdout, stderr = env.out, env.err
	t.Cleanup(func() {
		stdout, stderr = saved.stdout, saved.stderr
		exitProcess, osArgs, notifyContext = saved.exitProcess, saved.osArgs, saved.notifyContext
		version, commit = saved.version, saved.commit
		labellerRun, nativeTunnelRun, nativeListenerRun = origLabeller, origTunnel, origListener
		k8sAPIListenerRun, httpListenersRun, grpcListenersRun, sqlListenersRun = origK8s, origHTTP, origGRPC, origSQL
		mcpListenersRun = origMCP
		sshListenersRun, rdpListenersRun, pluginsLoad = origSSH, origRDP, origPlugins
		grantsServe = origGrants
		authServerRun = origAuth
		newQueryTransport, newAgentTransport = origQuery, origAgent
		dispatchLoadConfig, dispatchNewStore, startDispatch = origDispatchCfg, origDispatchStore, origStart
		generateServerCert, serverTLSConfig = origGenCert, origTLS
		listenAgents, listenClients = origListenAgents, origListenClients
		config.ResetResolutionForTest()
		for _, kv := range os.Environ() {
			name, _, _ := strings.Cut(kv, "=")
			if strings.HasPrefix(name, "CURLIX_") || name == "JWT_SECRET" {
				os.Unsetenv(name)
			}
		}
		for name, value := range savedEnv {
			os.Setenv(name, value)
		}
	})
	return env
}

// installNotify replaces the signal context with a plain cancellable one.
// Each run gets a fresh context (runAgent/runGateway defer-stop theirs);
// the returned cancel func cancels whichever context is current, so fakes
// can trigger "SIGTERM" mid-run.
func installNotify(t *testing.T) context.CancelFunc {
	t.Helper()
	var mu sync.Mutex
	var current context.CancelFunc
	notifyContext = func(context.Context, ...os.Signal) (context.Context, context.CancelFunc) {
		ctx, cancel := context.WithCancel(context.Background())
		mu.Lock()
		current = cancel
		mu.Unlock()
		return ctx, cancel
	}
	cancel := func() {
		mu.Lock()
		defer mu.Unlock()
		if current != nil {
			current()
		}
	}
	t.Cleanup(cancel)
	return cancel
}

func writeConfigFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "curlix.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func requireCode(t *testing.T, got, want int, env *cmdEnv) {
	t.Helper()
	if got != want {
		t.Fatalf("exit code = %d, want %d\nstdout:\n%s\nstderr:\n%s", got, want, env.out, env.err)
	}
}

func requireContains(t *testing.T, haystack, needle, what string) {
	t.Helper()
	if !strings.Contains(haystack, needle) {
		t.Fatalf("%s does not contain %q:\n%s", what, needle, haystack)
	}
}

func requireNotContains(t *testing.T, haystack, needle, what string) {
	t.Helper()
	if strings.Contains(haystack, needle) {
		t.Fatalf("%s must not contain %q:\n%s", what, needle, haystack)
	}
}

// waitForLog polls until needle appears in buf (subsystem goroutines log
// asynchronously) or the deadline passes.
func waitForLog(t *testing.T, buf *syncBuffer, needle string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(buf.String(), needle) {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %q in log:\n%s", needle, buf)
}

func TestRunDispatchHelpVersionAndErrors(t *testing.T) {
	env := setupCmdTest(t)

	requireCode(t, run(nil), 1, env)
	requireContains(t, env.err.String(), "Usage:", "stderr for no args")

	for _, arg := range []string{"-h", "--help", "help"} {
		env.out.Reset()
		requireCode(t, run([]string{arg}), 0, env)
		requireContains(t, env.out.String(), "curlix — Curlix Sidecar (next to the resource)", "stdout for "+arg)
	}

	version, commit = "1.2.3", ""
	env.out.Reset()
	requireCode(t, run([]string{"--version"}), 0, env)
	if got := env.out.String(); got != "curlix 1.2.3\n" {
		t.Fatalf("version output = %q", got)
	}
	commit = "abc123"
	env.out.Reset()
	requireCode(t, run([]string{"version"}), 0, env)
	if got := env.out.String(); got != "curlix 1.2.3 (abc123)\n" {
		t.Fatalf("version+commit output = %q", got)
	}

	env.err.Reset()
	requireCode(t, run([]string{"bogus-role"}), 1, env)
	requireContains(t, env.err.String(), `unknown command "bogus-role"`, "stderr for unknown role")

	// A dangling --config with no value/role is an unknown role, and
	// --config <file> with no role is the no-args usage error.
	requireCode(t, run([]string{"--config"}), 1, env)
	requireCode(t, run([]string{"--config", "whatever.yaml"}), 1, env)
	requireCode(t, run([]string{"-config", "whatever.yaml"}), 1, env)
}

func TestRunDispatchRolesAndGlobalConfig(t *testing.T) {
	env := setupCmdTest(t)

	env.out.Reset()
	requireCode(t, run([]string{"agent", "--help"}), 0, env)
	requireContains(t, env.out.String(), "CURLIX_AGENT_KEY", "agent help")

	env.out.Reset()
	env.err.Reset()
	// Canonical roles only.
	requireCode(t, run([]string{"worker", "--help"}), 1, env)
	requireContains(t, env.err.String(), `unknown command "worker"`, "unknown role rejected")

	env.out.Reset()
	requireCode(t, run([]string{"gateway", "--help"}), 0, env)
	requireContains(t, env.out.String(), "CURLIX_GATEWAY_AGENT_LISTEN", "gateway help")

	// Global --config is forwarded to the role: a YAML org id shows up in
	// the agent's validate line via the resolved gateway address.
	path := writeConfigFile(t, "gateway:\n  addr: enroll.example.com:8010\n")
	env.out.Reset()
	requireCode(t, run([]string{"--config", path, "agent", "--validate"}), 0, env)
	requireContains(t, env.out.String(), "gateway=enroll.example.com:8010", "validate with global config")

	// Repeated global --config: the last one wins.
	env.out.Reset()
	requireCode(t, run([]string{"--config", "/nonexistent.yaml", "-config", path, "agent", "--validate"}), 0, env)

	// Global --config pointing nowhere fails in the role with exit 2.
	requireCode(t, run([]string{"--config", "/nonexistent.yaml", "gateway", "--help"}), 0, env) // help short-circuits config
	requireCode(t, run([]string{"--config", "/nonexistent.yaml", "agent", "--validate"}), 2, env)
}

func TestMainUsesExitProcessAndArgs(t *testing.T) {
	env := setupCmdTest(t)
	var codes []int
	exitProcess = func(code int) { codes = append(codes, code) }
	osArgs = []string{"curlix", "--version"}
	main()
	osArgs = []string{"curlix", "nope"}
	main()
	if len(codes) != 2 || codes[0] != 0 || codes[1] != 1 {
		t.Fatalf("main exit codes = %v, want [0 1]; stderr:\n%s", codes, env.err)
	}
}

func TestRunConfigCommand(t *testing.T) {
	env := setupCmdTest(t)

	requireCode(t, run([]string{"config"}), 1, env)
	requireContains(t, env.err.String(), "usage: curlix config print", "config usage")
	requireCode(t, run([]string{"config", "bogus"}), 1, env)
	requireCode(t, run([]string{"config", "print", "--bogus-flag"}), 1, env)
	requireCode(t, run([]string{"config", "print", "--role", "bogus"}), 2, env)
	requireContains(t, env.err.String(), `unknown role "bogus"`, "config print bad role")
	requireCode(t, run([]string{"agent", "--config", "/nonexistent.yaml", "--validate"}), 2, env)

	// Clean agent config validates; ok checks other than the config file
	// are suppressed in validate mode.
	env.out.Reset()
	requireCode(t, run([]string{"agent", "--validate"}), 0, env)
	requireContains(t, env.out.String(), "[ok  ] config file:", "validate output")
	requireContains(t, env.out.String(), "config is valid", "validate output")
	requireContains(t, env.out.String(), "agent mode", "validate output shows checks")

	// A bad enum is a FAIL and exit 2.
	t.Setenv("CURLIX_AGENT_MODE", "bogus")
	env.out.Reset()
	requireCode(t, run([]string{"agent", "--validate"}), 2, env)
	requireContains(t, env.out.String(), "[FAIL] agent mode:", "validate failure output")
	requireContains(t, env.out.String(), "config is NOT valid", "validate failure output")
	os.Unsetenv("CURLIX_AGENT_MODE")

	// Gateway role from YAML validates too (warnings do not fail).
	path := writeConfigFile(t, "")
	env.out.Reset()
	requireCode(t, run([]string{"gateway", "--config", path, "--validate"}), 0, env)
	requireContains(t, env.out.String(), "config is valid", "gateway validate output")
	config.ResetResolutionForTest()

	// Print: resolved fields with sources, secrets redacted,
	// config warning appended.
	t.Setenv("CURLIX_AGENT_ORG_ID", "org-9")
	t.Setenv("CURLIX_AGENT_KEY", "curlix://org-9:topsecret@enroll.example.com:8010")
	t.Setenv("CURLIX_AGENT_LOG_LEVEL", "debug")
	env.out.Reset()
	requireCode(t, run([]string{"config", "print", "--redacted"}), 0, env)
	out := env.out.String()
	requireContains(t, out, "resolved configuration (role: agent, secrets redacted)", "config print")
	requireContains(t, out, "org-9", "config print org")
	requireNotContains(t, out, "topsecret", "config print must redact the key")

	// A YAML file with an inline env: secret prints a warning line.
	flat := writeConfigFile(t, "env:\n  CURLIX_AGENT_TOKEN: flatsecret\n")
	env.out.Reset()
	requireCode(t, run([]string{"config", "print", "--config", flat}), 0, env)
	requireContains(t, env.out.String(), "# warning:", "config print yaml warning")
	requireNotContains(t, env.out.String(), "flatsecret", "config print must redact env secret")
}

func TestRemovedDoctorAndConfigValidate(t *testing.T) {
	env := setupCmdTest(t)
	requireCode(t, run([]string{"doctor"}), 1, env)
	requireContains(t, env.err.String(), `unknown command "doctor"`, "doctor removed")
	requireCode(t, run([]string{"config", "validate"}), 1, env)
	requireContains(t, env.err.String(), "usage: curlix config print", "config validate removed")
	env.out.Reset()
	requireCode(t, run([]string{"gateway", "--validate"}), 0, env)
	requireContains(t, env.out.String(), "[ok  ] agent listen: :8010", "gateway validate listen")
	requireContains(t, env.out.String(), "config is valid", "gateway validate verdict")
}

func TestPrepareConfigAndLoadForInspection(t *testing.T) {
	env := setupCmdTest(t)

	if err := prepareConfig("/nonexistent.yaml", nil, nil); err == nil {
		t.Fatal("prepareConfig with missing file must error")
	}

	// Config path from env, CLI override wins.
	path := writeConfigFile(t, "identity:\n  orgId: yaml-org\n")
	t.Setenv("CURLIX_AGENT_CONFIG", path)
	t.Setenv("CURLIX_AGENT_LOG_LEVEL", "debug")
	env.err.Reset()
	if err := prepareConfig("", map[string]string{"CURLIX_AGENT_ORG_ID": "cli-org"},
		map[string]string{"CURLIX_AGENT_ORG_ID": "cli --org-id"}); err != nil {
		t.Fatalf("prepareConfig: %v", err)
	}
	if got := config.LookupEnv("CURLIX_AGENT_ORG_ID"); got != "cli-org" {
		t.Fatalf("CLI override = %q, want cli-org", got)
	}
	// A YAML file with an inline env: secret warns through prepareConfig.
	flat := writeConfigFile(t, "env:\n  CURLIX_AGENT_TOKEN: flatsecret\n")
	env.err.Reset()
	if err := prepareConfig(flat, nil, nil); err != nil {
		t.Fatalf("prepareConfig env secret: %v", err)
	}
	requireContains(t, env.err.String(), "curlix: warning:", "prepareConfig yaml warning")

	// loadForInspection: YAML role, explicit role, unknown role,
	// missing file, env conflict.
	config.ResetResolutionForTest()
	role, err := loadForInspection(path, "")
	if err != nil || role != config.RoleAgent {
		t.Fatalf("loadForInspection yaml role = %q, %v", role, err)
	}
	role, err = loadForInspection("", "gateway")
	if err != nil || role != config.RoleGateway {
		t.Fatalf("loadForInspection alias = %q, %v", role, err)
	}
	if _, err := loadForInspection("", "bogus"); err == nil {
		t.Fatal("loadForInspection unknown role must error")
	}
	if _, err := loadForInspection("/nonexistent.yaml", ""); err == nil {
		t.Fatal("loadForInspection missing file must error")
	}
}
