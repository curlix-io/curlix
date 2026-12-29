package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDemoOneCommand(t *testing.T) {
	env := setupCmdTest(t)
	requireCode(t, run([]string{"demo"}), 0, env)
	out := env.out.String()
	requireContains(t, out, "[REDACTED:EMAIL_ADDRESS]", "demo masks email")
	requireContains(t, out, "[REDACTED:US_SSN]", "demo masks ssn")
	requireContains(t, out, "held, not executed", "demo holds delete")
	requireContains(t, out, "curlix init", "demo names next step")
	requireNotContains(t, out, "maya.patel@example.com", "demo never prints raw email")
	requireNotContains(t, out, "123-45-6789", "demo never prints raw ssn")

	env.out.Reset()
	requireCode(t, run([]string{"demo", "--help"}), 0, env)
	requireContains(t, env.out.String(), "curlix demo", "demo help")

	env.err.Reset()
	requireCode(t, run([]string{"demo", "extra"}), 2, env)
	requireContains(t, env.err.String(), "fix:", "demo extra arg fix")

	env.err.Reset()
	requireCode(t, run([]string{"demo", "--bogus"}), 2, env)
	requireContains(t, env.err.String(), "fix:", "demo bad flag fix")
}

func TestDemoFailsClosedWhenMaskingUnavailable(t *testing.T) {
	env := setupCmdTest(t)
	orig := demoMaskText
	t.Cleanup(func() { demoMaskText = orig })

	demoMaskText = func(string) (string, error) { return "", errors.New("boom") }
	requireCode(t, run([]string{"demo"}), 2, env)
	requireContains(t, env.err.String(), "fail closed", "demo masking error")
	requireNotContains(t, env.out.String()+env.err.String(), "maya.patel@example.com", "no raw on failure")

	// A masker that returns raw values is treated the same way.
	env.err.Reset()
	demoMaskText = func(text string) (string, error) { return text, nil }
	requireCode(t, run([]string{"demo"}), 2, env)
	requireContains(t, env.err.String(), "refusing to print unmasked", "demo raw return refused")
}

func TestInitWritesSimpleConfig(t *testing.T) {
	env := setupCmdTest(t)
	out := filepath.Join(t.TempDir(), "curlix.yaml")
	requireCode(t, run([]string{"init", "--upstream", "db.example.com:5432", "--out", out}), 0, env)
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"protocol: postgres", "upstream: db.example.com:5432",
		"listen: 127.0.0.1:15432", "approver_token: {env: CURLIX_APPROVER_TOKEN}",
		"hold_at: 50", "mode: strict"} {
		requireContains(t, string(raw), want, "init config")
	}
	info, err := os.Stat(out)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("config mode = %v, want 600", info.Mode().Perm())
	}
	requireContains(t, env.out.String(), "--validate", "init next steps")

	// The generated file validates as a Sidecar config.
	t.Setenv("CURLIX_APPROVER_TOKEN", "approver-token-1234567890")
	env.out.Reset()
	requireCode(t, run([]string{"sidecar", "--config", out, "--validate"}), 0, env)
	requireContains(t, env.out.String(), "config is valid", "init output validates")
}

func TestInitDefaultsAndProtocols(t *testing.T) {
	env := setupCmdTest(t)
	for protocol, want := range map[string]string{
		"postgres": "db.internal:5432", "mysql": "db.internal:3306",
		"mongodb": "db.internal:27017", "mssql": "db.internal:1433",
	} {
		out := filepath.Join(t.TempDir(), "curlix.yaml")
		env.out.Reset()
		requireCode(t, run([]string{"init", "--protocol", protocol, "--out", out}), 0, env)
		raw, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		requireContains(t, string(raw), "upstream: "+want, protocol+" default upstream")
		requireContains(t, env.out.String(), "Edit upstream", protocol+" edit hint")
	}

	// Custom listen is honored.
	out := filepath.Join(t.TempDir(), "curlix.yaml")
	requireCode(t, run([]string{"init", "--listen", "127.0.0.1:9999", "--out", out}), 0, env)
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	requireContains(t, string(raw), "listen: 127.0.0.1:9999", "custom listen")

	env.out.Reset()
	requireCode(t, run([]string{"init", "--help"}), 0, env)
	requireContains(t, env.out.String(), "curlix init", "init help")
}

func TestInitClearErrors(t *testing.T) {
	env := setupCmdTest(t)
	dir := t.TempDir()
	out := filepath.Join(dir, "curlix.yaml")
	requireCode(t, run([]string{"init", "--out", out}), 0, env)

	// Existing file: refuse, name the fix; --force replaces.
	env.err.Reset()
	requireCode(t, run([]string{"init", "--out", out}), 2, env)
	requireContains(t, env.err.String(), "already exists", "init exists")
	requireContains(t, env.err.String(), "--force", "init exists fix")
	requireCode(t, run([]string{"init", "--out", out, "--force"}), 0, env)

	cases := []struct {
		args []string
		want string
	}{
		{[]string{"init", "--protocol", "oracle"}, "unknown protocol"},
		{[]string{"init", "--upstream", "db.internal"}, "not host:port"},
		{[]string{"init", "--upstream", "db.internal:99999"}, "invalid port"},
		{[]string{"init", "--listen", ":15432"}, "not host:port"},
		{[]string{"init", "postgres"}, "unexpected argument"},
		{[]string{"init", "--bogus"}, "fix:"},
		{[]string{"init", "--out", filepath.Join(dir, "nope", "curlix.yaml")}, "cannot write"},
	}
	for _, c := range cases {
		env.err.Reset()
		requireCode(t, run(c.args), 2, env)
		requireContains(t, env.err.String(), c.want, strings.Join(c.args, " "))
		requireContains(t, env.err.String(), "fix:", strings.Join(c.args, " ")+" fix")
	}

	// Write failure is a clear error too, never partial success.
	orig := writeInitConfig
	t.Cleanup(func() { writeInitConfig = orig })
	writeInitConfig = func(string, string, bool) error { return errors.New("disk full") }
	env.err.Reset()
	requireCode(t, run([]string{"init", "--out", filepath.Join(dir, "x.yaml")}), 2, env)
	requireContains(t, env.err.String(), "cannot write", "init write failure")
	requireContains(t, env.err.String(), "fix:", "init write failure fix")
}

func TestUnknownCommandSuggestsFix(t *testing.T) {
	env := setupCmdTest(t)
	requireCode(t, run([]string{"sidecr"}), 1, env)
	requireContains(t, env.err.String(), "did you mean `curlix sidecar`", "typo suggestion")

	env.err.Reset()
	requireCode(t, run([]string{"dem"}), 1, env)
	requireContains(t, env.err.String(), "did you mean `curlix demo`", "demo suggestion")

	env.err.Reset()
	requireCode(t, run([]string{"zzzzzz"}), 1, env)
	requireContains(t, env.err.String(), "start with `curlix demo`", "unknown fix")

	if got := editDistance("demo", "demo"); got != 0 {
		t.Errorf("editDistance same = %d", got)
	}
	if got := suggestCommand("INIT"); got != "init" {
		t.Errorf("suggestCommand case = %q", got)
	}
}

func TestConfigErrorsNameTheFix(t *testing.T) {
	env := setupCmdTest(t)

	// Missing file.
	requireCode(t, run([]string{"sidecar", "--config", filepath.Join(t.TempDir(), "nope.yaml"), "--validate"}), 2, env)
	requireContains(t, env.err.String(), "curlix init", "missing config fix")

	// Typo'd top-level field.
	env.err.Reset()
	typo := writeConfigFile(t, "lstenerz: []\n")
	requireCode(t, run([]string{"sidecar", "--config", typo, "--validate"}), 2, env)
	requireContains(t, env.err.String(), "check the spelling", "typo field fix")

	// Approver token env not set.
	env.err.Reset()
	needsToken := writeConfigFile(t, "policy:\n  approver_token: {env: CURLIX_TEST_UNSET_TOKEN}\nlisteners:\n  - {protocol: postgres, listen: 127.0.0.1:15432, upstream: db.internal:5432}\n")
	requireCode(t, run([]string{"sidecar", "--config", needsToken, "--validate"}), 2, env)
	requireContains(t, env.err.String(), "export CURLIX_APPROVER_TOKEN", "token fix")

	// Unparseable YAML.
	env.err.Reset()
	bad := writeConfigFile(t, "listeners: [unclosed\n")
	requireCode(t, run([]string{"sidecar", "--config", bad, "--validate"}), 2, env)
	requireContains(t, env.err.String(), "does not parse", "yaml fix")

	// Generic config error still gets a next step.
	env.err.Reset()
	printConfigError(errors.New("something else broke"))
	requireContains(t, env.err.String(), "curlix demo", "generic fix")

	// Nested unknown field (yaml KnownFields wording).
	env.err.Reset()
	printConfigError(errors.New("yaml: unmarshal errors:\n  line 2: field bogus not found in type config.nestedConfig"))
	requireContains(t, env.err.String(), "check the spelling", "nested field fix")
}
