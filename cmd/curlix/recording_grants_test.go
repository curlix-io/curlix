package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/curlix-io/curlix/internal/accessgrant"
	"github.com/curlix-io/curlix/internal/httplistener"
	"github.com/curlix-io/curlix/internal/recording"
)

func seedRecording(t *testing.T, dir string) {
	t.Helper()
	store, err := recording.NewStore(recording.Config{Dir: dir}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Record(recording.Input{
		SessionID: "sess-1", Actor: "reader-agent", Resource: "demo-api",
		Protocol: "http", Action: "GET /customers", Decision: "allow", Status: 200,
	}); err != nil {
		t.Fatal(err)
	}
}

func TestRecordingCLI(t *testing.T) {
	env := setupCmdTest(t)
	dir := t.TempDir()
	seedRecording(t, dir)

	requireCode(t, run([]string{"recording"}), 1, env)
	requireCode(t, run([]string{"recording", "list", "--bogus"}), 1, env)
	requireCode(t, run([]string{"recording", "list"}), 2, env) // not configured
	requireCode(t, run([]string{"recording", "list", "--dir", dir}), 0, env)
	requireContains(t, env.out.String(), "sess-1", "list output")
	env.out.Reset()
	requireCode(t, run([]string{"recording", "show", "--dir", dir}), 1, env)
	requireCode(t, run([]string{"recording", "show", "--dir", dir, "sess-1"}), 0, env)
	requireContains(t, env.out.String(), `"decision": "allow"`, "show output")
	env.out.Reset()
	requireCode(t, run([]string{"recording", "verify", "--dir", dir, "sess-1"}), 0, env)
	requireContains(t, env.out.String(), `"integrity": "ok"`, "verify output")
	requireCode(t, run([]string{"recording", "show", "--dir", dir, "missing"}), 1, env)
	requireCode(t, run([]string{"recording", "prune", "--dir", dir}), 0, env)
	requireCode(t, run([]string{"recording", "bogus", "--dir", dir}), 1, env)
	// Empty dir lists as [].
	empty := t.TempDir()
	env.out.Reset()
	requireCode(t, run([]string{"recording", "list", "--dir", empty}), 0, env)
	requireContains(t, env.out.String(), `"sessions": []`, "empty list")
	// Corrupt session: list and prune fail.
	if err := os.WriteFile(filepath.Join(dir, "bad.jsonl"), []byte("{bad}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	requireCode(t, run([]string{"recording", "list", "--dir", dir}), 1, env)
	requireCode(t, run([]string{"recording", "prune", "--dir", dir}), 1, env)
	// Bad config path and bad env JSON.
	requireCode(t, run([]string{"recording", "list", "--config", filepath.Join(dir, "nope.yaml")}), 2, env)
	t.Setenv("CURLIX_AGENT_RECORDING", "{bad")
	requireCode(t, run([]string{"recording", "list"}), 2, env)
}

func TestRecordingCLIViaConfigYAML(t *testing.T) {
	env := setupCmdTest(t)
	dir := t.TempDir()
	seedRecording(t, dir)
	cfgPath := filepath.Join(t.TempDir(), "curlix.yaml")
	yaml := "agent:\n  recording:\n    dir: " + dir + "\n    retention: 720h\n"
	if err := os.WriteFile(cfgPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	requireCode(t, run([]string{"--config", cfgPath, "recording", "list"}), 0, env)
	requireContains(t, env.out.String(), "sess-1", "yaml list")
	// Env-configured recording, dir override wins.
	t.Setenv("CURLIX_AGENT_RECORDING", `{"enabled":true,"dir":"/nonexistent-recording-dir"}`)
	env.out.Reset()
	requireCode(t, run([]string{"recording", "list", "--dir", dir}), 0, env)
	requireContains(t, env.out.String(), "sess-1", "dir override")
}

func TestGrantsCLI(t *testing.T) {
	env := setupCmdTest(t)
	dir := t.TempDir()
	requireCode(t, run([]string{"grants"}), 1, env)
	requireCode(t, run([]string{"grants", "list", "--bogus"}), 1, env)
	requireCode(t, run([]string{"grants", "list"}), 2, env) // not configured
	requireCode(t, run([]string{"grants", "request", "--dir", dir,
		"--actor", "reader-agent", "--resource", "demo-api",
		"--reason", "debug ada@example.com", "--ttl", "2h"}), 0, env)
	var created map[string]any
	if err := json.Unmarshal([]byte(env.out.String()), &created); err != nil {
		t.Fatal(err)
	}
	id, _ := created["id"].(string)
	if id == "" || strings.Contains(env.out.String(), "ada@example.com") {
		t.Fatalf("created %s", env.out)
	}
	env.out.Reset()
	requireCode(t, run([]string{"grants", "list", "--dir", dir, "--status", "pending"}), 0, env)
	requireContains(t, env.out.String(), id, "list")
	requireCode(t, run([]string{"grants", "show", "--dir", dir}), 1, env)
	requireCode(t, run([]string{"grants", "show", "--dir", dir, id}), 0, env)
	requireCode(t, run([]string{"grants", "show", "--dir", dir, "grant_nope"}), 1, env)
	requireCode(t, run([]string{"grants", "request", "--dir", dir,
		"--actor", "a", "--resource", "r", "--reason", "x", "--ttl", "nope"}), 1, env)
	requireCode(t, run([]string{"grants", "request", "--dir", dir}), 1, env)
	requireCode(t, run([]string{"grants", "approve", "--dir", dir}), 1, env)
	requireCode(t, run([]string{"grants", "approve", "--dir", dir, "--by", "alice", id}), 0, env)
	requireCode(t, run([]string{"grants", "approve", "--dir", dir, id}), 1, env) // conflict
	requireCode(t, run([]string{"grants", "revoke", "--dir", dir, id}), 0, env)
	// Reject path.
	env.out.Reset()
	requireCode(t, run([]string{"grants", "request", "--dir", dir,
		"--actor", "writer-agent", "--resource", "demo-api", "--reason", "x"}), 0, env)
	_ = json.Unmarshal([]byte(env.out.String()), &created)
	id2, _ := created["id"].(string)
	requireCode(t, run([]string{"grants", "reject", "--dir", dir, id2}), 0, env)
	requireCode(t, run([]string{"grants", "bogus", "--dir", dir}), 1, env)
	// Corrupt store.
	if err := os.WriteFile(filepath.Join(dir, "grants.json"), []byte("{bad"), 0o600); err != nil {
		t.Fatal(err)
	}
	requireCode(t, run([]string{"grants", "list", "--dir", dir}), 1, env)
	// Bad config / bad env JSON.
	requireCode(t, run([]string{"grants", "list", "--config", filepath.Join(dir, "nope.yaml")}), 2, env)
	t.Setenv("CURLIX_AGENT_ACCESS_GRANTS", "{bad")
	requireCode(t, run([]string{"grants", "list"}), 2, env)
}

func TestGrantsCLIViaConfigYAML(t *testing.T) {
	env := setupCmdTest(t)
	dir := t.TempDir()
	t.Setenv("DEMO_APPROVER_TOKEN", "approver-token-0123456789abcd")
	cfgPath := filepath.Join(t.TempDir(), "curlix.yaml")
	yaml := "agent:\n  accessGrants:\n    listen: \"127.0.0.1:18091\"\n    dir: " + dir +
		"\n    approverToken: {env: DEMO_APPROVER_TOKEN}\n    resources: [demo-api]\n"
	if err := os.WriteFile(cfgPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	requireCode(t, run([]string{"--config", cfgPath, "grants", "request",
		"--actor", "reader-agent", "--resource", "demo-api", "--reason", "debug"}), 0, env)
	// Allowlist from config is enforced via CLI too.
	requireCode(t, run([]string{"--config", cfgPath, "grants", "request",
		"--actor", "reader-agent", "--resource", "other-api", "--reason", "debug"}), 1, env)
	// Recording configured alongside grants resolves for the replay API.
	recDir := t.TempDir()
	yaml2 := "agent:\n  recording:\n    dir: " + recDir +
		"\n  accessGrants:\n    listen: \"127.0.0.1:18091\"\n    dir: " + dir +
		"\n    approverToken: {env: DEMO_APPROVER_TOKEN}\n    resources: [demo-api]\n"
	if err := os.WriteFile(cfgPath, []byte(yaml2), 0o600); err != nil {
		t.Fatal(err)
	}
	requireCode(t, run([]string{"--config", cfgPath, "grants", "list"}), 0, env)
	// Config path from env.
	t.Setenv("CURLIX_AGENT_CONFIG", cfgPath)
	requireCode(t, run([]string{"grants", "list"}), 0, env)
	// Dir override with configured grants keeps allowlist.
	other := t.TempDir()
	requireCode(t, run([]string{"--config", cfgPath, "grants", "list", "--dir", other}), 0, env)
}

func TestPrintJSONError(t *testing.T) {
	env := setupCmdTest(t)
	if code := printJSON(map[string]any{"fn": func() {}}); code != 1 {
		t.Fatalf("printJSON code %d", code)
	}
	requireContains(t, env.err.String(), "encode output", "printJSON error")
}

func TestBuildRecordingAndGrants(t *testing.T) {
	setupCmdTest(t)
	recorder, grants, err := buildRecordingAndGrants(nil)
	if err != nil || recorder != nil || grants != nil {
		t.Fatalf("disabled %v %v %v", recorder, grants, err)
	}
	t.Setenv("CURLIX_AGENT_RECORDING", "{bad")
	if _, _, err := buildRecordingAndGrants(nil); err == nil {
		t.Fatal("bad recording json")
	}
	t.Setenv("CURLIX_AGENT_RECORDING", `{"enabled":true,"dir":"`+filepath.Join(t.TempDir(), "rec")+`"}`)
	t.Setenv("CURLIX_AGENT_ACCESS_GRANTS", "{bad")
	if _, _, err := buildRecordingAndGrants(nil); err == nil {
		t.Fatal("bad grants json")
	}
	// Recording dir under a file: store creation fails.
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CURLIX_AGENT_RECORDING", `{"enabled":true,"dir":"`+filepath.Join(file, "rec")+`"}`)
	t.Setenv("CURLIX_AGENT_ACCESS_GRANTS", "")
	if _, _, err := buildRecordingAndGrants(nil); err == nil {
		t.Fatal("recording dir under file")
	}
	// Grants dir under a file.
	t.Setenv("CURLIX_AGENT_RECORDING", "")
	t.Setenv("CURLIX_AGENT_ACCESS_GRANTS", `{"enabled":true,"listen":"127.0.0.1:1","dir":"`+
		filepath.Join(file, "grants")+`","approverToken":"approver-token-0123456789abcd","resources":["demo-api"]}`)
	if _, _, err := buildRecordingAndGrants(nil); err == nil {
		t.Fatal("grants dir under file")
	}
	// Both enabled.
	t.Setenv("CURLIX_AGENT_RECORDING", `{"enabled":true,"dir":"`+t.TempDir()+`"}`)
	t.Setenv("CURLIX_AGENT_ACCESS_GRANTS", `{"enabled":true,"listen":"127.0.0.1:1","dir":"`+t.TempDir()+
		`","approverToken":"approver-token-0123456789abcd","resources":["demo-api"]}`)
	recorder, grants, err = buildRecordingAndGrants(nil)
	if err != nil || recorder == nil || grants == nil {
		t.Fatalf("enabled %v %v %v", recorder, grants, err)
	}
}

func TestRunAgentRecordingGrantsValidateAndServe(t *testing.T) {
	env := setupCmdTest(t)
	installNotify(t)
	recDir, grantDir := t.TempDir(), t.TempDir()
	t.Setenv("CURLIX_AGENT_RECORDING", `{"enabled":true,"dir":"`+recDir+`"}`)
	t.Setenv("CURLIX_AGENT_ACCESS_GRANTS", `{"enabled":true,"listen":"127.0.0.1:0","dir":"`+grantDir+
		`","approverToken":"approver-token-0123456789abcd","resources":["demo-api"]}`)
	requireCode(t, runAgent([]string{"--validate"}), 0, env)
	requireContains(t, env.out.String(), "recording=true access_grants=true", "validate output")
	// Bad recording config is a startup error.
	t.Setenv("CURLIX_AGENT_RECORDING", "{bad")
	requireCode(t, runAgent([]string{"--validate"}), 2, env)
	t.Setenv("CURLIX_AGENT_RECORDING", `{"enabled":true,"dir":"`+recDir+`"}`)
	// Retention prune on startup: old session removed, corrupt kept+logged.
	oldStore, err := recording.NewStore(recording.Config{Dir: recDir, Retention: "1h"},
		func() time.Time { return time.Now().Add(-2 * time.Hour) })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := oldStore.Record(recording.Input{
		SessionID: "old-sess", Actor: "a", Resource: "demo-api",
		Protocol: "http", Action: "GET /", Decision: "allow",
	}); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CURLIX_AGENT_RECORDING", `{"enabled":true,"dir":"`+recDir+`","retention":"1h"}`)
	grantsServe = func(context.Context, *accessgrant.Service) error {
		return errors.New("grants boom")
	}
	requireCode(t, runAgent(nil), 0, env)
	requireContains(t, env.err.String(), "retention pruned", "prune log")
	if err := os.WriteFile(filepath.Join(recDir, "bad.jsonl"), []byte("{bad}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	requireCode(t, runAgent(nil), 0, env)
	requireContains(t, env.err.String(), "retention prune failed", "prune error log")
	// Standalone grants-only agent: serve failure stops the agent.
	grantsServe = func(context.Context, *accessgrant.Service) error {
		return errors.New("grants boom")
	}
	requireCode(t, runAgent(nil), 0, env)
	requireContains(t, env.err.String(), "access grant admin api ended", "grants failure log")
}

func TestAgentSeamDefaults(t *testing.T) {
	setupCmdTest(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := httpListenersRun(ctx, nil, httplistener.Options{}); err != nil {
		t.Fatal(err)
	}
	svc, err := accessgrant.New(accessgrant.Config{
		Listen: "127.0.0.1:0", Dir: t.TempDir(),
		ApproverToken: "approver-token-0123456789abcd", Resources: []string{"demo-api"},
	}, accessgrant.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := grantsServe(ctx, svc); err != nil {
		t.Fatal(err)
	}
}

func TestCLIFlagsAfterPositional(t *testing.T) {
	env := setupCmdTest(t)
	dir := t.TempDir()
	seedRecording(t, dir)
	requireCode(t, run([]string{"recording", "show", "sess-1", "--dir", dir}), 0, env)
	requireCode(t, run([]string{"recording", "verify", "sess-1", "--dir=" + dir}), 0, env)
	grantDir := t.TempDir()
	env.out.Reset()
	requireCode(t, run([]string{"grants", "request", "--dir", grantDir,
		"--actor", "reader-agent", "--resource", "demo-api", "--reason", "x"}), 0, env)
	var created map[string]any
	_ = json.Unmarshal([]byte(env.out.String()), &created)
	id, _ := created["id"].(string)
	env.out.Reset()
	requireCode(t, run([]string{"grants", "approve", id, "--dir", grantDir, "--by", "alice"}), 0, env)
	requireContains(t, env.out.String(), `"status": "approved"`, "approve flags after id")
}
