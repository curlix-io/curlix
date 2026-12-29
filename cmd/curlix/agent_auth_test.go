package main

import (
	"context"
	"errors"
	"log/slog"
	"testing"

	"github.com/curlix-io/curlix/internal/identity"
)

const validAuthConfig = `{"listen":"127.0.0.1:18090","scim":{"token":"scim-token-1234567890"}}`

func TestRunAgentAuthConfigErrorsAndValidate(t *testing.T) {
	env := setupCmdTest(t)
	installNotify(t)
	t.Setenv("CURLIX_AGENT_AUTH", "{not json")
	requireCode(t, runAgent(nil), 2, env)
	requireContains(t, env.err.String(), "curlix agent:", "auth config error")

	t.Setenv("CURLIX_AGENT_AUTH", validAuthConfig)
	env.out.Reset()
	requireCode(t, runAgent([]string{"--validate"}), 0, env)
	requireContains(t, env.out.String(), "auth=true", "validate with auth")
}

func TestRunAgentAuthOnlyFailureStopsAgent(t *testing.T) {
	env := setupCmdTest(t)
	installNotify(t)
	t.Setenv("CURLIX_AGENT_AUTH", validAuthConfig)
	authServerRun = func(_ context.Context, cfg identity.AuthConfig, audit *slog.Logger) error {
		if cfg.Listen != "127.0.0.1:18090" || cfg.SCIM == nil || audit == nil {
			t.Errorf("auth wiring: cfg=%+v audit=%v", cfg, audit)
		}
		return errors.New("auth boom")
	}
	requireCode(t, runAgent(nil), 0, env)
	requireContains(t, env.err.String(), "identity auth ended", "auth failure log")
	requireContains(t, env.err.String(), "auth boom", "auth failure detail")
}
