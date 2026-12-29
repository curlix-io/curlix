package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/curlix-io/curlix/internal/dispatch"
	"github.com/curlix-io/curlix/internal/gateway"
	"github.com/curlix-io/curlix/internal/wiremtls"
)

// setGatewayCA generates a real self-signed cert and installs it as the
// gateway's mTLS CA bundle (and, optionally, its server cert/key).
func setGatewayCA(t *testing.T, withServerCert bool) {
	t.Helper()
	certPEM, keyPEM, err := wiremtls.GenerateSelfSignedServerCert()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("CURLIX_GATEWAY_MTLS_CA_BUNDLE_PEM", string(certPEM))
	if withServerCert {
		t.Setenv("CURLIX_GATEWAY_MTLS_SERVER_CERT_PEM", string(certPEM))
		t.Setenv("CURLIX_GATEWAY_MTLS_SERVER_KEY_PEM", string(keyPEM))
	}
	t.Setenv("CURLIX_GATEWAY_AGENT_LISTEN", "127.0.0.1:0")
}

type fakeStopper struct{ stopped atomic.Bool }

func (f *fakeStopper) Stop() { f.stopped.Store(true) }

func (f *fakeStopper) requireStopped(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if f.stopped.Load() {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("dispatch servers were not stopped on shutdown")
}

func TestRunGatewayHelpFlagAndConfigErrors(t *testing.T) {
	env := setupCmdTest(t)
	installNotify(t)
	for _, arg := range []string{"--help", "-h"} {
		env.out.Reset()
		requireCode(t, runGateway([]string{arg}), 0, env)
		requireContains(t, env.out.String(), "curlix gateway", "gateway help "+arg)
	}
	requireCode(t, runGateway([]string{"--bogus-flag"}), 2, env)
	requireCode(t, runGateway([]string{"--config", "/nonexistent.yaml"}), 2, env)
}

func TestRunGatewayControlPlaneAndLimiters(t *testing.T) {
	env := setupCmdTest(t)
	installNotify(t)
	t.Setenv("CURLIX_GATEWAY_SNI_ORG_RESOLUTION", "1")
	t.Setenv("CURLIX_GATEWAY_CLIENT_CONN_PER_MIN", "10")
	t.Setenv("CURLIX_GATEWAY_ORG_CONN_PER_MIN", "20")
	t.Setenv("CURLIX_GATEWAY_ORG_MAX_CONCURRENT_CLIENTS", "30")
	t.Setenv("CURLIX_GATEWAY_AGENT_CONN_PER_MIN", "40")

	// Control-plane URL without a token refuses to start.
	requireCode(t, runGateway([]string{"--control-plane-url", "https://cp.example.com"}), 1, env)
	errOut := env.err.String()
	for _, want := range []string{
		"per-connection org resolution from client SNI",
		"client conn limits ip=10/min org=20/min",
		"org concurrent connection ceiling=30",
		"agent registration attempt limit=40/min",
		"CURLIX_GATEWAY_CONTROL_PLANE_TOKEN is required",
	} {
		requireContains(t, errOut, want, "gateway startup log")
	}

	// With a token, the control-plane clients are wired (logged), then
	// startup fails later on the missing mTLS CA bundle.
	t.Setenv("CURLIX_GATEWAY_CONTROL_PLANE_TOKEN", "cp-secret")
	env.err.Reset()
	requireCode(t, runGateway([]string{"--control-plane-url", "https://cp.example.com"}), 1, env)
	errOut = env.err.String()
	for _, want := range []string{
		"session recording -> https://cp.example.com",
		"wire IP admission -> https://cp.example.com",
		"wire target resolution -> https://cp.example.com",
		"agent bearer-token verification -> https://cp.example.com",
		"CURLIX_GATEWAY_REDIS_URL unset",
		"CURLIX_GATEWAY_MTLS_CA_BUNDLE_PEM is required",
	} {
		requireContains(t, errOut, want, "gateway control-plane log")
	}
	requireNotContains(t, errOut, "cp-secret", "gateway log must not leak the token")
}

func TestRunGatewayNoControlPlaneNoCA(t *testing.T) {
	env := setupCmdTest(t)
	installNotify(t)
	requireCode(t, runGateway(nil), 1, env)
	requireContains(t, env.err.String(), "no CURLIX_GATEWAY_CONTROL_PLANE_URL", "no-CP warning")
	requireContains(t, env.err.String(), "CURLIX_GATEWAY_MTLS_CA_BUNDLE_PEM is required", "missing CA")
}

func TestRunGatewayDispatchStorePaths(t *testing.T) {
	t.Run("redis store error", func(t *testing.T) {
		env := setupCmdTest(t)
		installNotify(t)
		dispatchLoadConfig = func() dispatch.Config {
			return dispatch.Config{RedisURL: "redis://127.0.0.1:6379"}
		}
		dispatchNewStore = func(dispatch.Config) (dispatch.Store, error) {
			return nil, errors.New("redis boom")
		}
		requireCode(t, runGateway(nil), 1, env)
		requireContains(t, env.err.String(), "redis boom", "redis store error")
	})
	t.Run("redis store ok, dispatch disabled", func(t *testing.T) {
		env := setupCmdTest(t)
		installNotify(t)
		dispatchLoadConfig = func() dispatch.Config {
			return dispatch.Config{RedisURL: "redis://127.0.0.1:6379"}
		}
		dispatchNewStore = func(dispatch.Config) (dispatch.Store, error) {
			return dispatch.NewMemoryStore(), nil
		}
		// Fails later on missing CA, after revocation wiring.
		requireCode(t, runGateway(nil), 1, env)
		requireContains(t, env.err.String(), "native agent revocation enforced", "revocation log")
	})
	t.Run("enabled store error without redis", func(t *testing.T) {
		env := setupCmdTest(t)
		installNotify(t)
		dispatchLoadConfig = func() dispatch.Config {
			return dispatch.Config{AgentBearerPort: 7102}
		}
		dispatchNewStore = func(dispatch.Config) (dispatch.Store, error) {
			return nil, errors.New("store boom")
		}
		requireCode(t, runGateway(nil), 1, env)
		requireContains(t, env.err.String(), "store boom", "enabled store error")
	})
	t.Run("dispatch start error", func(t *testing.T) {
		env := setupCmdTest(t)
		installNotify(t)
		dispatchLoadConfig = func() dispatch.Config {
			return dispatch.Config{AgentBearerPort: 7102}
		}
		startDispatch = func(context.Context, *dispatch.Service) (dispatchStopper, error) {
			return nil, errors.New("dispatch boom")
		}
		requireCode(t, runGateway(nil), 1, env)
		requireContains(t, env.err.String(), "dispatch boom", "dispatch start error")
	})
	t.Run("mux port conflict via CLI flags", func(t *testing.T) {
		env := setupCmdTest(t)
		installNotify(t)
		// Real dispatch config: --mux-listen feeds it through CLI
		// overrides, and the same port as --agent-listen is refused.
		requireCode(t, runGateway([]string{
			"--agent-listen", "127.0.0.1:18010", "--mux-listen", ":18010", "--log-level", "debug",
		}), 1, env)
		requireContains(t, env.err.String(), "conflicts with", "mux conflict")
	})
}

func TestRunGatewayDispatchEnabledShutdown(t *testing.T) {
	env := setupCmdTest(t)
	cancel := installNotify(t)
	setGatewayCA(t, true)

	stopper := &fakeStopper{}
	storeCalls := 0
	dispatchLoadConfig = func() dispatch.Config {
		return dispatch.Config{
			RedisURL:  "redis://127.0.0.1:6379",
			MuxListen: "127.0.0.1:19090",
		}
	}
	dispatchNewStore = func(dispatch.Config) (dispatch.Store, error) {
		storeCalls++
		return dispatch.NewMemoryStore(), nil
	}
	startDispatch = func(_ context.Context, svc *dispatch.Service) (dispatchStopper, error) {
		if svc == nil {
			t.Error("dispatch service is nil")
		}
		return stopper, nil
	}
	listenAgents = func(ctx context.Context, _ *gateway.Gateway, ln net.Listener) error {
		defer ln.Close()
		cancel()
		<-ctx.Done()
		return nil
	}
	requireCode(t, runGateway(nil), 0, env)
	if storeCalls != 1 {
		t.Fatalf("dispatch store built %d times, want 1 (redis store reused for dispatch)", storeCalls)
	}
	stopper.requireStopped(t)
	requireContains(t, env.err.String(), "agent endpoint 127.0.0.1:0", "agent endpoint log")
	requireContains(t, env.err.String(), "no CURLIX_GATEWAY_CLIENTS configured", "no clients warning")
}

func TestRunGatewayListenerFailures(t *testing.T) {
	t.Run("agent listen address in use", func(t *testing.T) {
		env := setupCmdTest(t)
		installNotify(t)
		setGatewayCA(t, true)
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		requireCode(t, runGateway([]string{"--agent-listen", ln.Addr().String()}), 1, env)
		requireContains(t, env.err.String(), "address already in use", "agent listen error")
	})
	t.Run("generate server cert error", func(t *testing.T) {
		env := setupCmdTest(t)
		installNotify(t)
		setGatewayCA(t, false)
		generateServerCert = func() ([]byte, []byte, error) {
			return nil, nil, errors.New("cert boom")
		}
		requireCode(t, runGateway(nil), 1, env)
		requireContains(t, env.err.String(), "generating self-signed wire mTLS server cert: cert boom", "cert error")
	})
	t.Run("invalid CA bundle", func(t *testing.T) {
		env := setupCmdTest(t)
		installNotify(t)
		setGatewayCA(t, true)
		t.Setenv("CURLIX_GATEWAY_MTLS_CA_BUNDLE_PEM", "not a pem")
		requireCode(t, runGateway(nil), 1, env)
		requireContains(t, env.err.String(), "wire mTLS server config:", "TLS config error")
	})
	t.Run("client listener missing fields", func(t *testing.T) {
		env := setupCmdTest(t)
		installNotify(t)
		setGatewayCA(t, true)
		t.Setenv("CURLIX_GATEWAY_CLIENTS", `[{"addr":"127.0.0.1:0","org_id":"","target":"postgres"}]`)
		listenAgents = func(_ context.Context, _ *gateway.Gateway, ln net.Listener) error {
			defer ln.Close()
			return nil
		}
		requireCode(t, runGateway(nil), 1, env)
		requireContains(t, env.err.String(), "client listener missing addr/org_id/target", "client fields error")
	})
	t.Run("client listen address in use", func(t *testing.T) {
		env := setupCmdTest(t)
		installNotify(t)
		setGatewayCA(t, true)
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		t.Setenv("CURLIX_GATEWAY_CLIENTS",
			`[{"addr":"`+ln.Addr().String()+`","org_id":"org-1","target":"postgres"}]`)
		listenAgents = func(_ context.Context, _ *gateway.Gateway, aln net.Listener) error {
			defer aln.Close()
			return nil
		}
		requireCode(t, runGateway(nil), 1, env)
		requireContains(t, env.err.String(), "address already in use", "client listen error")
	})
}

func TestRunGatewayServingOutcomes(t *testing.T) {
	t.Run("ephemeral cert, agent listener error", func(t *testing.T) {
		env := setupCmdTest(t)
		installNotify(t)
		setGatewayCA(t, false) // no server cert: ephemeral self-signed
		listenAgents = func(_ context.Context, _ *gateway.Gateway, ln net.Listener) error {
			defer ln.Close()
			return errors.New("accept boom")
		}
		requireCode(t, runGateway(nil), 1, env)
		requireContains(t, env.err.String(), "EPHEMERAL self-signed", "ephemeral cert warning")
		requireContains(t, env.err.String(), "accept boom", "agent listener error")
	})
	t.Run("agent listener closed", func(t *testing.T) {
		env := setupCmdTest(t)
		installNotify(t)
		setGatewayCA(t, true)
		listenAgents = func(_ context.Context, _ *gateway.Gateway, ln net.Listener) error {
			defer ln.Close()
			return net.ErrClosed
		}
		requireCode(t, runGateway(nil), 0, env)
		requireNotContains(t, env.err.String(), "EPHEMERAL", "provided cert must not warn ephemeral")
	})
	t.Run("agent listener error after shutdown", func(t *testing.T) {
		env := setupCmdTest(t)
		cancel := installNotify(t)
		setGatewayCA(t, true)
		listenAgents = func(_ context.Context, _ *gateway.Gateway, ln net.Listener) error {
			defer ln.Close()
			cancel()
			return errors.New("late boom")
		}
		requireCode(t, runGateway(nil), 0, env)
	})
	t.Run("client listener with proxy protocol", func(t *testing.T) {
		env := setupCmdTest(t)
		installNotify(t)
		setGatewayCA(t, true)
		t.Setenv("CURLIX_GATEWAY_CLIENTS", `[{"addr":"127.0.0.1:0","org_id":"org-1","target":"postgres"}]`)
		t.Setenv("CURLIX_GATEWAY_CLIENT_PROXY_PROTOCOL", "1")
		agentStarted := make(chan struct{})
		listenAgents = func(ctx context.Context, _ *gateway.Gateway, ln net.Listener) error {
			defer ln.Close()
			close(agentStarted)
			<-ctx.Done()
			return nil
		}
		var gotOrg, gotTarget string
		listenClients = func(_ context.Context, _ *gateway.Gateway, ln net.Listener, orgID, target string) error {
			defer ln.Close()
			<-agentStarted
			gotOrg, gotTarget = orgID, target
			return nil // clean listener exit ends the gateway with 0
		}
		requireCode(t, runGateway(nil), 0, env)
		if gotOrg != "org-1" || gotTarget != "postgres" {
			t.Fatalf("client listener org/target = %q/%q", gotOrg, gotTarget)
		}
		requireContains(t, env.err.String(), "expects PROXY protocol", "proxy protocol log")
		requireContains(t, env.err.String(), `client listener 127.0.0.1:0 -> org`, "client listener log")
	})
}

func TestSameListenPort(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{":8010", "127.0.0.1:8010", true},
		{"[::]:8010", "0.0.0.0:8010", true},
		{":8010", ":18010", false},
		{"8010", "8010", true},
		{"8010", "18010", false},
	}
	for _, tc := range cases {
		if got := sameListenPort(tc.a, tc.b); got != tc.want {
			t.Errorf("sameListenPort(%q, %q) = %v, want %v", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestRevocationChecker(t *testing.T) {
	setupCmdTest(t)
	store := dispatch.NewMemoryStore()
	checker := revocationChecker(store)
	ctx := context.Background()
	revoked, err := checker.Revoked(ctx, "org-1", "agent-1")
	if err != nil || revoked {
		t.Fatalf("not revoked: %v, %v", revoked, err)
	}
	if err := store.HSet(ctx, dispatch.RevokedHashKey, "org-1/agent-1", `{"at":"2026-12-27"}`); err != nil {
		t.Fatal(err)
	}
	revoked, err = checker.Revoked(ctx, "org-1", "agent-1")
	if err != nil || !revoked {
		t.Fatalf("revoked: %v, %v", revoked, err)
	}
	if _, err := revocationChecker(nil).Revoked(ctx, "org-1", "agent-1"); err == nil {
		t.Fatal("nil store must fail closed")
	}
}

func TestGatewayDefaultSeams(t *testing.T) {
	env := setupCmdTest(t)
	logger := slog.New(slog.NewTextHandler(env.err, nil))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	// startDispatch forwards to the real dispatch.Start; a disabled
	// config starts no listeners and stops cleanly.
	servers, err := startDispatch(ctx, dispatch.NewService(dispatch.Config{}, dispatch.NewMemoryStore(), logger))
	if err != nil || servers == nil {
		t.Fatalf("startDispatch default = %v, %v", servers, err)
	}
	servers.Stop()

	// listenAgents/listenClients forward to the real gateway loops,
	// which return nil once ctx is done.
	gw := gateway.New(logger)
	for name, listen := range map[string]func(net.Listener) error{
		"agents":  func(ln net.Listener) error { return listenAgents(ctx, gw, ln) },
		"clients": func(ln net.Listener) error { return listenClients(ctx, gw, ln, "org-1", "postgres") },
	} {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- listen(ln) }()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("listen %s default = %v", name, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("listen %s default did not return on cancelled ctx", name)
		}
		ln.Close()
	}
}
