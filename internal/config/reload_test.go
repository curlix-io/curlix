package config

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeConfig(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// Hot reload: reloadable-only change swaps; bad file and
// restart-required change keep the last-good snapshot whole.
func TestReloadConfigFile(t *testing.T) {
	ResetResolutionForTest()
	t.Cleanup(ResetResolutionForTest)
	path := filepath.Join(t.TempDir(), "curlix.yaml")
	writeConfig(t, path, "log_level: info\nmask:\n  mode: strict\n")
	if err := LoadConfigFile(path); err != nil {
		t.Fatal(err)
	}
	if ConfigPath() != path {
		t.Fatalf("ConfigPath=%q", ConfigPath())
	}
	// Unchanged.
	if ev := ReloadConfigFile(path); ev.Outcome != ReloadUnchanged {
		t.Fatalf("unchanged: %+v", ev)
	}
	// Reloadable: log_level applies live.
	writeConfig(t, path, "log_level: debug\nmask:\n  mode: strict\n")
	ev := ReloadConfigFile(path)
	if ev.Outcome != ReloadApplied || LookupEnv("CURLIX_AGENT_LOG_LEVEL") != "debug" {
		t.Fatalf("applied: %+v log=%q", ev, LookupEnv("CURLIX_AGENT_LOG_LEVEL"))
	}
	// Bad file: rejected, last-good kept.
	writeConfig(t, path, "log_level: [broken\n")
	ev = ReloadConfigFile(path)
	if ev.Outcome != ReloadRejected || LookupEnv("CURLIX_AGENT_LOG_LEVEL") != "debug" {
		t.Fatalf("rejected: %+v log=%q", ev, LookupEnv("CURLIX_AGENT_LOG_LEVEL"))
	}
	// Unknown field: rejected too (strict on reload).
	writeConfig(t, path, "log_level: error\nbogus: 1\n")
	if ev = ReloadConfigFile(path); ev.Outcome != ReloadRejected ||
		LookupEnv("CURLIX_AGENT_LOG_LEVEL") != "debug" {
		t.Fatalf("strict rejected: %+v", ev)
	}
	// Restart-required (mask mode) mixed with reloadable: nothing
	// swaps, event names the restart key, values never appear.
	writeConfig(t, path, "log_level: error\nmask:\n  mode: off\n")
	ev = ReloadConfigFile(path)
	if ev.Outcome != ReloadRestartRequired {
		t.Fatalf("restart: %+v", ev)
	}
	if LookupEnv("CURLIX_AGENT_LOG_LEVEL") != "debug" || LookupEnv("CURLIX_AGENT_MASK_MODE") != "strict" {
		t.Fatalf("partial apply: log=%q mask=%q",
			LookupEnv("CURLIX_AGENT_LOG_LEVEL"), LookupEnv("CURLIX_AGENT_MASK_MODE"))
	}
	if len(ev.RestartKeys) != 1 || ev.RestartKeys[0] != "CURLIX_AGENT_MASK_MODE" {
		t.Fatalf("restart keys=%v", ev.RestartKeys)
	}
	// Role change needs restart.
	writeConfig(t, path, "identity:\n  orgId: org1\n")
	if ev = ReloadConfigFile(path); ev.Outcome != ReloadRestartRequired {
		t.Fatalf("role change: %+v", ev)
	}
	// Missing file: rejected, last-good kept.
	if ev = ReloadConfigFile(filepath.Join(t.TempDir(), "gone.yaml")); ev.Outcome != ReloadRejected {
		t.Fatalf("missing: %+v", ev)
	}
	if !IsReloadableKey("CURLIX_AGENT_LOG_LEVEL") || IsReloadableKey("CURLIX_AGENT_MASK_MODE") {
		t.Fatal("reloadable classification wrong")
	}
}

func TestWatchConfigFile(t *testing.T) {
	ResetResolutionForTest()
	t.Cleanup(ResetResolutionForTest)
	path := filepath.Join(t.TempDir(), "curlix.yaml")
	writeConfig(t, path, "log_level: info\n")
	if err := LoadConfigFile(path); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	events := make(chan ReloadEvent, 8)
	go WatchConfigFile(ctx, path, 10*time.Millisecond, LoadedConfigHash(), func(ev ReloadEvent) { events <- ev })
	writeConfig(t, path, "log_level: debug\n")
	select {
	case ev := <-events:
		if ev.Outcome != ReloadApplied {
			t.Fatalf("event=%+v", ev)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no reload event")
	}
	// Same bad content reported once.
	writeConfig(t, path, "bogus: 1\n")
	select {
	case ev := <-events:
		if ev.Outcome != ReloadRejected || !strings.Contains(ev.Error, "bogus") {
			t.Fatalf("event=%+v", ev)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no rejected event")
	}
	select {
	case ev := <-events:
		t.Fatalf("duplicate event for same bad content: %+v", ev)
	case <-time.After(150 * time.Millisecond):
	}
	// Deletion reported once, last-good kept.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	select {
	case ev := <-events:
		if ev.Outcome != ReloadRejected {
			t.Fatalf("delete event=%+v", ev)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no delete event")
	}
	if LookupEnv("CURLIX_AGENT_LOG_LEVEL") != "debug" {
		t.Fatal("last-good lost on delete")
	}
}

func TestLoadReloadSettings(t *testing.T) {
	ResetResolutionForTest()
	t.Cleanup(ResetResolutionForTest)
	if s := LoadReloadSettings(); !s.Enabled || s.PollSeconds != 2 {
		t.Fatalf("defaults=%+v", s)
	}
	t.Setenv("CURLIX_AGENT_CONFIG_RELOAD_ENABLED", "false")
	t.Setenv("CURLIX_AGENT_CONFIG_RELOAD_POLL_SECONDS", "9")
	if s := LoadReloadSettings(); s.Enabled || s.PollSeconds != 9 {
		t.Fatalf("env=%+v", s)
	}
	t.Setenv("CURLIX_AGENT_CONFIG_RELOAD_POLL_SECONDS", "999")
	if s := LoadReloadSettings(); s.PollSeconds != 2 {
		t.Fatalf("out of range must fall back: %+v", s)
	}
}

func TestWatchDefaultsAndUnchangedSuppressed(t *testing.T) {
	ResetResolutionForTest()
	t.Cleanup(ResetResolutionForTest)
	path := filepath.Join(t.TempDir(), "curlix.yaml")
	writeConfig(t, path, "log_level: info\n")
	if err := LoadConfigFile(path); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	events := make(chan ReloadEvent, 4)
	go WatchConfigFile(ctx, path, 0, "", func(ev ReloadEvent) { events <- ev })
	// Reformatted but same resolved values: unchanged, no event.
	writeConfig(t, path, "log_level: info # comment\n")
	time.Sleep(100 * time.Millisecond)
	cancel()
	select {
	case ev := <-events:
		t.Fatalf("unexpected event %+v", ev)
	default:
	}
}
