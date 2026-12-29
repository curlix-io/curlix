package main

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/curlix-io/curlix/internal/agent"
	"github.com/curlix-io/curlix/internal/agent/nativeproxy"
	"github.com/curlix-io/curlix/internal/agent/querytransport"
	"github.com/curlix-io/curlix/internal/agent/transport"
	"github.com/curlix-io/curlix/internal/config"
	"github.com/curlix-io/curlix/internal/grpclistener"
	"github.com/curlix-io/curlix/internal/httplistener"
	"github.com/curlix-io/curlix/internal/wasmplugin"
)

type fakeRunner struct {
	run func(context.Context) error
}

func (f fakeRunner) Run(ctx context.Context) error { return f.run(ctx) }

// stubAgentTransport installs a fake call-home transport and returns a
// pointer to the config/registry it was constructed with.
func stubAgentTransport(t *testing.T, run func(context.Context) error) (*transport.Config, **agent.Registry) {
	t.Helper()
	var gotCfg transport.Config
	var gotReg *agent.Registry
	newAgentTransport = func(cfg transport.Config, reg *agent.Registry, logger *slog.Logger) runner {
		gotCfg, gotReg = cfg, reg
		return fakeRunner{run: run}
	}
	return &gotCfg, &gotReg
}

const validHTTPListeners = `[{"name":"api","listen":"127.0.0.1:18080","upstream":"https://api.internal:8443","callers":[{"name":"svc","token":"0123456789abcdef"}]}]`

func TestRunAgentHelpFlagAndConfigErrors(t *testing.T) {
	env := setupCmdTest(t)
	installNotify(t)

	for _, arg := range []string{"--help", "-h"} {
		env.out.Reset()
		requireCode(t, runAgent([]string{arg}), 0, env)
		requireContains(t, env.out.String(), "curlix agent", "agent help "+arg)
	}
	requireCode(t, runAgent([]string{"--bogus-flag"}), 2, env)
	requireCode(t, runAgent([]string{"--config", "/nonexistent.yaml"}), 2, env)
	requireContains(t, env.err.String(), "curlix:", "agent config error")

	t.Setenv("CURLIX_AGENT_HTTP_LISTENERS", "{not json")
	requireCode(t, runAgent(nil), 2, env)
	requireContains(t, env.err.String(), "curlix agent:", "agent http listeners error")
}

func TestRunAgentValidate(t *testing.T) {
	env := setupCmdTest(t)
	installNotify(t)

	env.out.Reset()
	requireCode(t, runAgent([]string{"--validate"}), 0, env)
	requireContains(t, env.out.String(),
		"valid agent config: gateway=(not configured) native_proxy=false mask_mode=strict http_listeners=0 grpc_listeners=0 mcp_listeners=0 sql_listeners=0 ssh_listeners=0 rdp_listeners=0 plugins=0",
		"validate defaults")

	t.Setenv("CURLIX_AGENT_HTTP_LISTENERS", validHTTPListeners)
	env.out.Reset()
	requireCode(t, runAgent([]string{
		"--validate", "--org-id", "org-1", "--agent-id", "agent-1",
		"--gateway-addr", "enroll.example.com:8010", "--listen", "127.0.0.1:15432",
		"--upstream", "db.internal:5432", "--db-type", "postgres",
		"--mode", "listener", "--mask-mode", "best-effort", "--log-level", "debug",
	}), 0, env)
	requireContains(t, env.out.String(),
		"valid agent config: gateway=enroll.example.com:8010 native_proxy=true mask_mode=best-effort http_listeners=1 grpc_listeners=0 mcp_listeners=0 sql_listeners=0 ssh_listeners=0 rdp_listeners=0 plugins=0",
		"validate with CLI flags")
	// CLI overrides landed in config resolution.
	if got := config.LookupEnv("CURLIX_AGENT_ORG_ID"); got != "org-1" {
		t.Fatalf("org override = %q", got)
	}
}

func TestRunAgentNoGatewayNoSubsystems(t *testing.T) {
	env := setupCmdTest(t)
	installNotify(t)
	requireCode(t, runAgent(nil), 1, env)
	requireContains(t, env.err.String(), "set CURLIX_AGENT_KEY", "no-gateway error")
	requireContains(t, env.err.String(), "agent call-home", "connectivity summary")
}

func TestRunAgentTransportOutcomes(t *testing.T) {
	env := setupCmdTest(t)
	cancel := installNotify(t)
	t.Setenv("CURLIX_AGENT_GATEWAY", "enroll.example.com:8010")
	t.Setenv("CURLIX_AGENT_ORG_ID", "org-1")
	t.Setenv("CURLIX_AGENT_ID", "agent-1")

	// Clean transport exit: config wired through, db tools registered,
	// no k8s tools without kubeconfig/context.
	cfg, reg := stubAgentTransport(t, func(context.Context) error { return nil })
	requireCode(t, runAgent(nil), 0, env)
	if cfg.Target != "enroll.example.com:8010" || cfg.TenantID != "org-1" ||
		cfg.AgentID != "agent-1" || !cfg.Reconnect {
		t.Fatalf("transport config = %+v", *cfg)
	}
	for _, tool := range []string{"db_query_postgres", "db_exec_migration"} {
		if !(*reg).Has(tool) {
			t.Fatalf("registry missing %q, has %v", tool, (*reg).Names())
		}
	}
	if (*reg).Has("kubectl_exec") {
		t.Fatal("kubectl_exec must not register without kubeconfig/context")
	}

	// Transport failure is exit 1 with the error logged.
	stubAgentTransport(t, func(context.Context) error { return errors.New("dial boom") })
	env.err.Reset()
	requireCode(t, runAgent(nil), 1, env)
	requireContains(t, env.err.String(), "dial boom", "transport error log")

	// Transport failure after shutdown began is a clean exit.
	stubAgentTransport(t, func(ctx context.Context) error {
		cancel()
		return ctx.Err()
	})
	env.err.Reset()
	requireCode(t, runAgent(nil), 0, env)
	requireNotContains(t, env.err.String(), "context canceled", "shutdown transport error must not log as failure")
}

func TestRunAgentK8sToolsOptIn(t *testing.T) {
	env := setupCmdTest(t)
	installNotify(t)
	t.Setenv("CURLIX_AGENT_GATEWAY", "enroll.example.com:8010")
	t.Setenv("CURLIX_AGENT_K8S_CONTEXT", "prod-cluster")
	_, reg := stubAgentTransport(t, func(context.Context) error { return nil })
	requireCode(t, runAgent(nil), 0, env)
	for _, tool := range []string{"kubectl_exec", "k8s_token_request"} {
		if !(*reg).Has(tool) {
			t.Fatalf("registry missing %q, has %v", tool, (*reg).Names())
		}
	}
}

// subsystemCase drives one optional subsystem to failure while the
// call-home transport waits for its log line, proving the goroutine
// wiring and error logging for that subsystem.
func TestRunAgentSubsystemFailuresLog(t *testing.T) {
	cases := []struct {
		name    string
		env     map[string]string
		install func(t *testing.T)
		logLine string
	}{
		{
			name: "labeller",
			env: map[string]string{
				"CURLIX_AGENT_LABELLER_DSN":          "postgres://ro@db/appdb",
				"CURLIX_AGENT_LABELLER_LLM_ENDPOINT": "https://llm.internal",
				"CURLIX_AGENT_PATH_LABEL_URL":        "https://labels.internal",
			},
			install: func(t *testing.T) {
				labellerRun = func(_ context.Context, cfg config.Labeller, _ *slog.Logger) error {
					if cfg.DSN == "" || cfg.LLMEndpoint == "" || cfg.PathLabelURL == "" {
						t.Errorf("labeller config not wired: %+v", cfg)
					}
					return errors.New("labeller boom")
				}
			},
			logLine: "path labelling ended",
		},
		{
			name: "native listener",
			env:  map[string]string{"CURLIX_AGENT_UPSTREAM": "db.internal:5432"},
			install: func(t *testing.T) {
				nativeListenerRun = func(_ context.Context, cfg config.NativeProxy, _ *slog.Logger, _ *wasmplugin.Set) error {
					if cfg.UpstreamAddr != "db.internal:5432" {
						t.Errorf("native listener upstream = %q", cfg.UpstreamAddr)
					}
					return errors.New("listener boom")
				}
			},
			logLine: "wire proxy ended",
		},
		{
			name: "native tunnel",
			env: map[string]string{
				"CURLIX_AGENT_MODE":           "tunnel",
				"CURLIX_AGENT_NATIVE_GATEWAY": "wire.example.com:8010",
			},
			install: func(t *testing.T) {
				nativeTunnelRun = func(_ context.Context, cfg config.NativeProxy, _ *slog.Logger, _ *wasmplugin.Set) error {
					if cfg.GatewayAddr != "wire.example.com:8010" {
						t.Errorf("native tunnel gateway = %q", cfg.GatewayAddr)
					}
					return errors.New("tunnel boom")
				}
			},
			logLine: "wire proxy ended",
		},
		{
			name: "k8s api listener",
			env:  map[string]string{"CURLIX_AGENT_K8S_API_LISTEN_ADDR": "127.0.0.1:18443"},
			install: func(t *testing.T) {
				k8sAPIListenerRun = func(_ context.Context, cfg config.NativeProxy, _ *slog.Logger) error {
					if cfg.K8sAPIListenAddr != "127.0.0.1:18443" {
						t.Errorf("k8s api listen = %q", cfg.K8sAPIListenAddr)
					}
					return errors.New("k8s boom")
				}
			},
			logLine: "k8s API listener ended",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := setupCmdTest(t)
			installNotify(t)
			t.Setenv("CURLIX_AGENT_GATEWAY", "enroll.example.com:8010")
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			tc.install(t)
			stubAgentTransport(t, func(context.Context) error {
				waitForLog(t, env.err, tc.logLine)
				return nil
			})
			requireCode(t, runAgent(nil), 0, env)
			requireContains(t, env.err.String(), "boom", tc.name+" error detail")
		})
	}
}

func TestRunAgentSubsystemCleanAndCancelledExits(t *testing.T) {
	env := setupCmdTest(t)
	cancel := installNotify(t)
	t.Setenv("CURLIX_AGENT_GATEWAY", "enroll.example.com:8010")
	t.Setenv("CURLIX_AGENT_UPSTREAM", "db.internal:5432")
	t.Setenv("CURLIX_AGENT_LABELLER_DSN", "postgres://ro@db/appdb")
	t.Setenv("CURLIX_AGENT_LABELLER_LLM_ENDPOINT", "https://llm.internal")
	t.Setenv("CURLIX_AGENT_PATH_LABEL_URL", "https://labels.internal")

	var labellerDone, nativeDone atomic.Bool
	labellerRun = func(context.Context, config.Labeller, *slog.Logger) error {
		labellerDone.Store(true)
		return nil
	}
	nativeListenerRun = func(ctx context.Context, _ config.NativeProxy, _ *slog.Logger, _ *wasmplugin.Set) error {
		<-ctx.Done()
		nativeDone.Store(true)
		return ctx.Err() // cancelled: must not log as failure
	}
	stubAgentTransport(t, func(context.Context) error {
		deadline := time.Now().Add(5 * time.Second)
		for !labellerDone.Load() && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		cancel()
		deadline = time.Now().Add(5 * time.Second)
		for !nativeDone.Load() && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		// Give the goroutine a beat to (not) log.
		time.Sleep(20 * time.Millisecond)
		return nil
	})
	requireCode(t, runAgent(nil), 0, env)
	requireNotContains(t, env.err.String(), "wire proxy ended", "cancelled native proxy")
	requireNotContains(t, env.err.String(), "path labelling ended", "clean labeller")
}

func TestRunAgentHTTPListenerFailureStopsAgent(t *testing.T) {
	env := setupCmdTest(t)
	installNotify(t)
	t.Setenv("CURLIX_AGENT_GATEWAY", "enroll.example.com:8010")
	t.Setenv("CURLIX_AGENT_HTTP_LISTENERS", validHTTPListeners)

	httpListenersRun = func(_ context.Context, cfgs []httplistener.Config, opts httplistener.Options) error {
		if len(cfgs) != 1 || cfgs[0].Name != "api" || opts.Audit == nil {
			t.Errorf("http listener wiring: cfgs=%+v opts=%+v", cfgs, opts)
		}
		return errors.New("http boom")
	}
	// Transport blocks until the http failure stops the agent.
	stubAgentTransport(t, func(ctx context.Context) error {
		<-ctx.Done()
		return ctx.Err()
	})
	requireCode(t, runAgent(nil), 0, env)
	requireContains(t, env.err.String(), "http listener ended", "http failure log")
	requireContains(t, env.err.String(), "http boom", "http failure detail")
}

func TestRunAgentStandaloneSubsystemModes(t *testing.T) {
	// No call-home gateway: a native-proxy-only agent blocks until
	// shutdown and exits cleanly.
	t.Run("native only", func(t *testing.T) {
		env := setupCmdTest(t)
		cancel := installNotify(t)
		t.Setenv("CURLIX_AGENT_UPSTREAM", "db.internal:5432")
		nativeListenerRun = func(ctx context.Context, _ config.NativeProxy, _ *slog.Logger, _ *wasmplugin.Set) error {
			cancel()
			return nil
		}
		requireCode(t, runAgent(nil), 0, env)
	})
	// Query-only: registerQuery's goroutine is the subsystem
	// keeping the process alive.
	t.Run("query only", func(t *testing.T) {
		env := setupCmdTest(t)
		cancel := installNotify(t)
		t.Setenv("CURLIX_AGENT_GATEWAY_ADDR", "gateway.example.com:7200")
		newQueryTransport = func(cfg querytransport.Config, _ *slog.Logger) runner {
			if cfg.Target != "gateway.example.com:7200" {
				t.Errorf("query target = %q", cfg.Target)
			}
			return fakeRunner{run: func(context.Context) error {
				cancel()
				return nil
			}}
		}
		requireCode(t, runAgent(nil), 0, env)
		requireContains(t, env.err.String(), "query call-home", "query connectivity summary")
	})
	// HTTP-listener-only: its failure stops the agent (exit 0 via ctx).
	t.Run("http only", func(t *testing.T) {
		env := setupCmdTest(t)
		installNotify(t)
		t.Setenv("CURLIX_AGENT_HTTP_LISTENERS", validHTTPListeners)
		httpListenersRun = func(context.Context, []httplistener.Config, httplistener.Options) error {
			return errors.New("http boom")
		}
		requireCode(t, runAgent(nil), 0, env)
		requireContains(t, env.err.String(), "http listener ended", "http-only failure log")
	})
}

func TestRegisterQuery(t *testing.T) {
	env := setupCmdTest(t)
	logger := slog.New(slog.NewTextHandler(env.err, nil))
	masker := nativeproxy.BuildMasker(config.NativeProxy{})

	// Disabled: db tools registered, no query dial.
	called := false
	newQueryTransport = func(querytransport.Config, *slog.Logger) runner {
		called = true
		return fakeRunner{run: func(context.Context) error { return nil }}
	}
	reg := agent.NewRegistry()
	registerQuery(context.Background(), config.Agent{}, nil, reg, masker, logger)
	if called {
		t.Fatal("query transport must not start when QueryGateway is empty")
	}
	if !reg.Has("db_query_postgres") || !reg.Has("db_exec_migration") {
		t.Fatalf("db tools not registered: %v", reg.Names())
	}

	// Enabled with fallbacks: TLSDir/EnrollToken inherit the agent's.
	var got querytransport.Config
	newQueryTransport = func(cfg querytransport.Config, _ *slog.Logger) runner {
		got = cfg
		return fakeRunner{run: func(context.Context) error { return errors.New("query boom") }}
	}
	cfg := config.Agent{
		QueryGateway: "gateway.example.com:7200", QueryAgentID: "agent-1",
		TenantID: "org-1", TLSDir: "/tls/agent", EnrollToken: "enroll-1",
	}
	registerQuery(context.Background(), cfg, nil, agent.NewRegistry(), masker, logger)
	waitForLog(t, env.err, "query gateway ended")
	if got.Target != "gateway.example.com:7200" || got.TenantID != "org-1" ||
		got.AgentID != "agent-1" || !got.Reconnect {
		t.Fatalf("query config = %+v", got)
	}
	if got.TLSDir != "/tls/agent" || got.EnrollToken != "enroll-1" {
		t.Fatalf("query fallbacks not applied: TLSDir=%q EnrollToken=%q", got.TLSDir, got.EnrollToken)
	}

	// Enabled with explicit query TLS/token: no fallback overwrite, and
	// a clean exit logs nothing.
	env.err.Reset()
	cfg.QueryTLSDir, cfg.QueryEnrollmentToken = "/tls/query", "query-enroll"
	constructed := make(chan struct{})
	newQueryTransport = func(c querytransport.Config, _ *slog.Logger) runner {
		got = c
		close(constructed)
		return fakeRunner{run: func(context.Context) error { return nil }}
	}
	registerQuery(context.Background(), cfg, nil, agent.NewRegistry(), masker, logger)
	<-constructed
	if got.TLSDir != "/tls/query" || got.EnrollToken != "query-enroll" {
		t.Fatalf("explicit query config overwritten: TLSDir=%q EnrollToken=%q", got.TLSDir, got.EnrollToken)
	}
	// Let the goroutine finish, then confirm no failure was logged.
	time.Sleep(20 * time.Millisecond)
	if strings.Contains(env.err.String(), "query gateway ended") {
		t.Fatalf("clean query exit logged a failure:\n%s", env.err)
	}
}

func TestAgentDefaultSeams(t *testing.T) {
	env := setupCmdTest(t)
	logger := slog.New(slog.NewTextHandler(env.err, nil))

	// The tunnel seam forwards to the real RunTunnel, which rejects a
	// missing gateway address immediately.
	if err := nativeTunnelRun(context.Background(), config.NativeProxy{}, logger, nil); err == nil ||
		!strings.Contains(err.Error(), "CURLIX_AGENT_NATIVE_GATEWAY") {
		t.Fatalf("nativeTunnelRun default = %v", err)
	}
	// The listener seam forwards to the real RunListener, which
	// rejects a missing upstream immediately.
	if err := nativeListenerRun(context.Background(), config.NativeProxy{}, logger, nil); err == nil ||
		!strings.Contains(err.Error(), "CURLIX_AGENT_UPSTREAM") {
		t.Fatalf("nativeListenerRun default = %v", err)
	}
	// Transport constructors build real clients (not run here).
	if r := newAgentTransport(transport.Config{Target: "127.0.0.1:1"}, agent.NewRegistry(), logger); r == nil {
		t.Fatal("newAgentTransport default returned nil")
	}
	if r := newQueryTransport(querytransport.Config{Target: "127.0.0.1:1"}, logger); r == nil {
		t.Fatal("newQueryTransport default returned nil")
	}
}

const validGRPCListeners = `[{"name":"api","listen":"127.0.0.1:18082","upstream":"127.0.0.1:50051","callers":[{"name":"svc","token":"0123456789abcdef"}]}]`

func TestRunAgentGRPCListenerWiring(t *testing.T) {
	env := setupCmdTest(t)
	installNotify(t)
	// Invalid gRPC listener config is a startup error.
	t.Setenv("CURLIX_AGENT_GRPC_LISTENERS", "{not json")
	requireCode(t, runAgent(nil), 2, env)
	requireContains(t, env.err.String(), "curlix agent:", "agent grpc listeners error")
	// Valid config validates and counts listeners.
	t.Setenv("CURLIX_AGENT_GRPC_LISTENERS", validGRPCListeners)
	requireCode(t, runAgent([]string{"--validate"}), 0, env)
	requireContains(t, env.out.String(), "grpc_listeners=1", "validate counts grpc listeners")
	// Listener failure stops the agent (grpc-only mode).
	grpcListenersRun = func(_ context.Context, cfgs []grpclistener.Config, opts grpclistener.Options) error {
		if len(cfgs) != 1 || cfgs[0].Name != "api" || opts.Audit == nil {
			t.Errorf("grpc listener wiring: cfgs=%+v audit=%v", cfgs, opts.Audit)
		}
		return errors.New("grpc boom")
	}
	requireCode(t, runAgent(nil), 0, env)
	requireContains(t, env.err.String(), "grpc listener ended", "grpc failure log")
	requireContains(t, env.err.String(), "grpc boom", "grpc failure detail")
}
