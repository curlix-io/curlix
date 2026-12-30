package main

import (
	"context"
	"errors"
	"log/slog"
	"testing"

	"github.com/curlix-io/curlix/internal/config"
	"github.com/curlix-io/curlix/internal/sqllistener"

	"github.com/curlix-io/curlix/internal/rdpproxy"
	"github.com/curlix-io/curlix/internal/sshproxy"
	"github.com/curlix-io/curlix/internal/wasmplugin"
)

const validSSHListeners = `[{"name":"bastion","listen":"127.0.0.1:12222","upstream":"host.internal:22","upstreamUser":"svc","upstreamPassword":"upstream-secret","upstreamHostKey":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl","callers":[{"name":"alice","password":"alice-secret"}]}]`
const validRDPListeners = `[{"name":"desktop","listen":"127.0.0.1:13389","upstream":"desktop.internal:3389","requireNla":true}]`
const validPlugins = `[{"name":"guard","module":"/etc/curlix/guard.wasm","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","hooks":["safety-rule","mask"],"enforced":true}]`

func TestRunAgentSSHRDPPlugins(t *testing.T) {
	env := setupCmdTest(t)
	installNotify(t)

	requireCode(t, runAgent([]string{"--help"}), 0, env)
	requireContains(t, env.out.String(), "agent.sshListeners", "agent help ssh")
	requireContains(t, env.out.String(), "docs/ssh-rdp-wasm.md", "agent help ssh docs")

	for key := range map[string]string{
		"CURLIX_AGENT_SSH_LISTENERS": "{not json",
		"CURLIX_AGENT_RDP_LISTENERS": "{not json",
		"CURLIX_AGENT_PLUGINS":       "{not json",
	} {
		t.Setenv(key, "{not json")
		requireCode(t, runAgent(nil), 2, env)
		t.Setenv(key, "")
	}

	t.Setenv("CURLIX_AGENT_SSH_LISTENERS", validSSHListeners)
	t.Setenv("CURLIX_AGENT_RDP_LISTENERS", validRDPListeners)
	t.Setenv("CURLIX_AGENT_PLUGINS", validPlugins)
	env.out.Reset()
	requireCode(t, runAgent([]string{"--validate"}), 0, env)
	requireContains(t, env.out.String(), "ssh_listeners=1 rdp_listeners=1 plugins=1", "validate ssh/rdp/plugin counts")
}

func TestRunAgentSSHListenerFailureStopsAgent(t *testing.T) {
	env := setupCmdTest(t)
	installNotify(t)
	t.Setenv("CURLIX_AGENT_SSH_LISTENERS", validSSHListeners)
	t.Setenv("CURLIX_AGENT_PLUGINS", validPlugins)
	pluginsLoad = func(_ context.Context, cfgs []wasmplugin.Config) (*wasmplugin.Set, error) {
		if len(cfgs) != 1 || cfgs[0].Name != "guard" {
			t.Errorf("plugin wiring: %+v", cfgs)
		}
		return &wasmplugin.Set{}, nil
	}
	sshListenersRun = func(_ context.Context, cfgs []sshproxy.Config, opts sshproxy.Options) error {
		if len(cfgs) != 1 || cfgs[0].Name != "bastion" || opts.Audit == nil || opts.Plugins == nil {
			t.Errorf("ssh wiring: cfgs=%+v opts=%+v", cfgs, opts)
		}
		return errors.New("ssh boom")
	}
	requireCode(t, runAgent(nil), 0, env)
	requireContains(t, env.err.String(), "ssh listener ended", "ssh failure log")
}

func TestRunAgentRDPListenerFailureStopsAgent(t *testing.T) {
	env := setupCmdTest(t)
	installNotify(t)
	t.Setenv("CURLIX_AGENT_RDP_LISTENERS", validRDPListeners)
	rdpListenersRun = func(_ context.Context, cfgs []rdpproxy.Config, opts rdpproxy.Options) error {
		if len(cfgs) != 1 || cfgs[0].Name != "desktop" || opts.Audit == nil {
			t.Errorf("rdp wiring: cfgs=%+v opts=%+v", cfgs, opts)
		}
		return errors.New("rdp boom")
	}
	requireCode(t, runAgent(nil), 0, env)
	requireContains(t, env.err.String(), "rdp listener ended", "rdp failure log")
}

func TestRunAgentPluginLoadFailure(t *testing.T) {
	env := setupCmdTest(t)
	installNotify(t)
	t.Setenv("CURLIX_AGENT_PLUGINS", validPlugins)
	t.Setenv("CURLIX_AGENT_SSH_LISTENERS", validSSHListeners)
	pluginsLoad = func(_ context.Context, _ []wasmplugin.Config) (*wasmplugin.Set, error) {
		return nil, errors.New("plugin compile boom")
	}
	requireCode(t, runAgent(nil), 2, env)
	requireContains(t, env.err.String(), "plugin compile boom", "plugin load error")
}

func TestRunAgentPluginsWiredToDatabasePaths(t *testing.T) {
	// SQL listeners receive the loaded plugin set.
	env := setupCmdTest(t)
	installNotify(t)
	t.Setenv("CURLIX_AGENT_GATEWAY", "enroll.example.com:8010")
	t.Setenv("CURLIX_AGENT_PLUGINS", validPlugins)
	t.Setenv("CURLIX_AGENT_SQL_LISTENERS", validSQLListeners)
	pluginsLoad = func(_ context.Context, _ []wasmplugin.Config) (*wasmplugin.Set, error) {
		return &wasmplugin.Set{}, nil
	}
	sqlListenersRun = func(_ context.Context, _ []sqllistener.Config, opts sqllistener.Options) error {
		if opts.Plugins == nil {
			t.Errorf("sql listener plugins not wired")
		}
		return errors.New("sql boom")
	}
	stubAgentTransport(t, func(ctx context.Context) error {
		<-ctx.Done()
		return ctx.Err()
	})
	requireCode(t, runAgent(nil), 0, env)
	requireContains(t, env.err.String(), "sql listener ended", "sql failure log")
}

func TestRunAgentPluginsWiredToNativeProxy(t *testing.T) {
	env := setupCmdTest(t)
	installNotify(t)
	t.Setenv("CURLIX_AGENT_GATEWAY", "enroll.example.com:8010")
	t.Setenv("CURLIX_AGENT_PLUGINS", validPlugins)
	t.Setenv("CURLIX_AGENT_UPSTREAM", "db.internal:5432")
	pluginsLoad = func(_ context.Context, _ []wasmplugin.Config) (*wasmplugin.Set, error) {
		return &wasmplugin.Set{}, nil
	}
	nativeListenerRun = func(_ context.Context, _ config.NativeProxy, _ *slog.Logger, plugins *wasmplugin.Set) error {
		if plugins == nil {
			t.Errorf("native proxy plugins not wired")
		}
		return errors.New("listener boom")
	}
	stubAgentTransport(t, func(context.Context) error {
		waitForLog(t, env.err, "wire proxy ended")
		return nil
	})
	requireCode(t, runAgent(nil), 0, env)
}
