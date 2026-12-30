package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/curlix-io/curlix/internal/config"
	"github.com/curlix-io/curlix/internal/fleet"
)

func TestPrintEffectiveConfig(t *testing.T) {
	env := setupCmdTest(t)
	path := writeConfigFile(t, `
mask: {mode: strict, entities: [EMAIL_ADDRESS]}
policy: {hold_at: 50, block_at: 90, approver_token: {env: CURLIX_APPROVER_TOKEN}}
listeners:
  - {name: db, protocol: postgres, listen: 127.0.0.1:15432, upstream: db.internal:5432}
control_plane:
  url: https://fleet.example.com
  enrollment_token: {env: CURLIX_FLEET_ENROLLMENT_TOKEN}
`)
	centralPath := filepath.Join(t.TempDir(), "central.json")
	if err := os.WriteFile(centralPath,
		[]byte(`{"version":"v3","mask_entities":["PERSON"],"hold_at":30,"deny_words":["drop"]}`), 0o600); err != nil {
		t.Fatal(err)
	}

	requireCode(t, run([]string{"sidecar", "--config", path,
		"--print-effective-config", "--central-config", centralPath}), 0, env)
	out := env.out.String()
	for _, want := range []string{
		"central: version v3",
		"merged: [EMAIL_ADDRESS, PERSON]",
		"policy.hold_at | local YAML: 50 | central: 30 | merged: 30",
		"policy.approver_token = {env: CURLIX_APPROVER_TOKEN}",
		"control_plane.enrollment_token = {env: CURLIX_FLEET_ENROLLMENT_TOKEN}",
	} {
		requireContains(t, out, want, "print-effective-config")
	}
	config.ResetResolutionForTest()

	// Central config carrying an endpoint/secret field is refused
	// whole, and the planted value is never echoed.
	badPath := filepath.Join(t.TempDir(), "bad-central.json")
	if err := os.WriteFile(badPath,
		[]byte(`{"version":"v4","llm_endpoint":"https://evil.example","api_key":"planted-key-123"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	env.out.Reset()
	env.err.Reset()
	requireCode(t, run([]string{"sidecar", "--config", path,
		"--print-effective-config", "--central-config", badPath}), 2, env)
	requireContains(t, env.err.String(), "YAML-only", "endpoint field rejection")
	if strings.Contains(env.err.String()+env.out.String(), "planted-key-123") {
		t.Fatal("rejection echoed the planted secret")
	}
	config.ResetResolutionForTest()

	// Sidecar-only, and a config file is required.
	env.err.Reset()
	requireCode(t, run([]string{"agent", "--config", path, "--print-effective-config"}), 2, env)
	requireContains(t, env.err.String(), "Sidecar flag", "agent rejects print-effective-config")
	config.ResetResolutionForTest()
	env.err.Reset()
	requireCode(t, run([]string{"sidecar", "--print-effective-config"}), 2, env)
	requireContains(t, env.err.String(), "needs --config", "missing config")
	config.ResetResolutionForTest()
}

func TestPrintEffectiveConfigErrors(t *testing.T) {
	env := setupCmdTest(t)
	path := writeConfigFile(t, "log_level: info\n")
	requireCode(t, run([]string{"sidecar", "--config", path + ".missing", "--print-effective-config"}), 2, env)
	requireContains(t, env.err.String(), "read config file", "missing yaml")
	config.ResetResolutionForTest()
	env.err.Reset()
	requireCode(t, run([]string{"sidecar", "--config", path, "--print-effective-config",
		"--central-config", path + ".missing.json"}), 2, env)
	requireContains(t, env.err.String(), "read central config file", "missing central")
	config.ResetResolutionForTest()
	bad := writeConfigFile(t, "mask: [unclosed")
	env.err.Reset()
	requireCode(t, run([]string{"sidecar", "--config", bad, "--print-effective-config"}), 2, env)
	requireContains(t, env.err.String(), "parse config YAML", "invalid yaml")
	config.ResetResolutionForTest()
}

func TestPrintEffectiveConfigUsesAppliedCentral(t *testing.T) {
	env := setupCmdTest(t)
	fleet.ResetForTest()
	defer fleet.ResetForTest()
	central := fleet.CentralConfig{Version: "v11", MaskEntities: []string{"PERSON"}, HoldAt: 30}
	fleet.SetAppliedCentral(fleet.MergeTightenOnly(fleet.LocalFloor{HoldAt: 50}, central), central)
	path := writeConfigFile(t, `
mask: {mode: strict, entities: [EMAIL_ADDRESS]}
policy: {hold_at: 50, block_at: 90}
listeners:
  - {name: db, protocol: postgres, listen: 127.0.0.1:15432, upstream: db.internal:5432}
`)
	requireCode(t, run([]string{"sidecar", "--config", path, "--print-effective-config"}), 0, env)
	out := env.out.String()
	for _, want := range []string{"central: version v11", "merged: [EMAIL_ADDRESS, PERSON]"} {
		requireContains(t, out, want, "applied central print")
	}
	config.ResetResolutionForTest()
}
