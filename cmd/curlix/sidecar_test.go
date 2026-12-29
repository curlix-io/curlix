package main

import (
	"context"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/curlix-io/curlix/internal/agent"
	"github.com/curlix-io/curlix/internal/agent/transport"
	"github.com/curlix-io/curlix/internal/config"
	"github.com/curlix-io/curlix/internal/wasmplugin"
)

const sidecarYAML = `
log_level: info
mask:
  mode: strict
  entities: [EMAIL_ADDRESS, US_SSN]
policy:
  hold_at: 50
  block_at: 90
listeners:
  - name: localdb
    protocol: postgres
    listen: 127.0.0.1:15432
    upstream: db.internal:5432
`

func TestSidecarHelpAndValidate(t *testing.T) {
	env := setupCmdTest(t)

	requireCode(t, run([]string{"--help"}), 0, env)
	requireContains(t, env.out.String(), "curlix sidecar --config curlix.yaml", "top-level help lists sidecar first")
	requireContains(t, env.out.String(), "sidecar  Curlix Sidecar (default)", "top-level help role table")

	env.out.Reset()
	requireCode(t, run([]string{"sidecar", "--help"}), 0, env)
	requireContains(t, env.out.String(), "No Curlix Gateway, no Agent call-home, no", "sidecar help")
	requireContains(t, env.out.String(), "curlix agent (customer network,", "sidecar help names fallback")

	// Validate: postgres listener config passes with no gateway/key.
	path := writeConfigFile(t, sidecarYAML)
	env.out.Reset()
	requireCode(t, run([]string{"sidecar", "--config", path, "--validate"}), 0, env)
	requireContains(t, env.out.String(), "valid sidecar config: gateway=(not configured)", "sidecar validate")
	requireContains(t, env.out.String(), "config is valid", "sidecar validate verdict")
	config.ResetResolutionForTest()

	// Validate fails closed when gateway identity sneaks in via env,
	// and never prints the secret.
	t.Setenv("CURLIX_AGENT_KEY", "curlix://org1:topsecret@enroll.example.com:8010?agent_id=a1")
	env.out.Reset()
	env.err.Reset()
	requireCode(t, run([]string{"sidecar", "--config", path, "--validate"}), 2, env)
	requireContains(t, env.err.String(), "curlix sidecar: gateway identity:", "sidecar rejects key")
	requireNotContains(t, env.err.String()+env.out.String(), "topsecret", "sidecar must not print secrets")
	config.ResetResolutionForTest()
	os.Unsetenv("CURLIX_AGENT_KEY")

	// No listener: fail closed instead of idling.
	empty := writeConfigFile(t, "log_level: info\n")
	env.err.Reset()
	requireCode(t, run([]string{"sidecar", "--config", empty, "--validate"}), 2, env)
	requireContains(t, env.err.String(), "sidecar needs at least one listener", "sidecar requires listener")
	config.ResetResolutionForTest()

	// config print infers sidecar from a listener-only YAML.
	env.out.Reset()
	requireCode(t, run([]string{"config", "print", "--config", path}), 0, env)
	requireContains(t, env.out.String(), "resolved configuration (role: sidecar,", "config print sidecar inference")
	config.ResetResolutionForTest()

	// config print defaults: env gateway identity infers agent,
	// otherwise sidecar.
	t.Setenv("CURLIX_AGENT_GATEWAY", "enroll.example.com:8010")
	if role, err := loadForInspection("", ""); err != nil || role != config.RoleAgent {
		t.Fatalf("loadForInspection env gateway = %q, %v", role, err)
	}
	os.Unsetenv("CURLIX_AGENT_GATEWAY")
	config.ResetResolutionForTest()
	if role, err := loadForInspection("", ""); err != nil || role != config.RoleSidecar {
		t.Fatalf("loadForInspection default = %q, %v", role, err)
	}
}

// TestSidecarStartsListenerWithoutGateway proves the regression that
// matters: sidecar binds its local listener path and never dials a
// Gateway / control plane (no agent transport is constructed).
func TestSidecarStartsListenerWithoutGateway(t *testing.T) {
	env := setupCmdTest(t)
	cancel := installNotify(t)

	started := make(chan config.NativeProxy, 1)
	nativeListenerRun = func(ctx context.Context, cfg config.NativeProxy, _ *slog.Logger, _ *wasmplugin.Set) error {
		started <- cfg
		<-ctx.Done()
		return nil
	}
	nativeTunnelRun = func(context.Context, config.NativeProxy, *slog.Logger, *wasmplugin.Set) error {
		t.Error("sidecar must never run the gateway tunnel")
		return nil
	}
	newAgentTransport = func(transport.Config, *agent.Registry, *slog.Logger) runner {
		t.Error("sidecar must never construct the gateway call-home transport")
		return nil
	}

	path := writeConfigFile(t, sidecarYAML)
	done := make(chan int, 1)
	go func() { done <- run([]string{"sidecar", "--config", path}) }()

	select {
	case cfg := <-started:
		if cfg.DBType != "postgres" || cfg.ListenAddr != "127.0.0.1:15432" || cfg.UpstreamAddr != "db.internal:5432" {
			t.Fatalf("listener cfg = %+v", cfg)
		}
		if cfg.GatewayAddr != "" || cfg.AgentKey != "" {
			t.Fatalf("sidecar listener must carry no gateway identity: %+v", cfg)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("sidecar listener did not start\nstdout:\n%s\nstderr:\n%s", env.out, env.err)
	}
	cancel()
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("sidecar exit = %d\nstdout:\n%s\nstderr:\n%s", code, env.out, env.err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("sidecar did not stop on cancel")
	}
	if strings.Contains(env.err.String(), "call-home") && strings.Contains(env.err.String(), "enroll") {
		t.Fatalf("sidecar logged a gateway call-home: %s", env.err)
	}
}
