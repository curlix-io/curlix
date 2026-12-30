package main

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/curlix-io/curlix/internal/config"
)

// End to end: config file with telemetry + reload; a log_level edit
// applies live and is audited + exported; a mask edit is
// restart-required and changes nothing live.
func TestStartLiveConfigReloadAndTelemetry(t *testing.T) {
	config.ResetResolutionForTest()
	t.Cleanup(config.ResetResolutionForTest)
	var mu sync.Mutex
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	t.Setenv("OTEL_AUTH_CMD", "Bearer secret-token-value")
	path := filepath.Join(t.TempDir(), "curlix.yaml")
	content := "log_level: info\n" +
		"reload:\n  poll_seconds: 1\n" +
		"telemetry:\n  endpoint: " + srv.URL + "\n  sample_ratio: 1\n" +
		"  headers:\n    Authorization: {env: OTEL_AUTH_CMD}\n" +
		"listeners:\n  - {name: a, protocol: postgres, listen: 127.0.0.1:15432, upstream: db:5432}\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := config.LoadConfigFile(path); err != nil {
		t.Fatal(err)
	}
	if err := validateLiveConfig(); err != nil {
		t.Fatal(err)
	}
	var logBuf, auditBuf bytes.Buffer
	var bufMu sync.Mutex
	logger := slog.New(slog.NewTextHandler(&lockedWriter{mu: &bufMu, buf: &logBuf}, nil))
	audit := slog.New(slog.NewJSONHandler(&lockedWriter{mu: &bufMu, buf: &auditBuf}, nil))
	levelVar := &slog.LevelVar{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := startLiveConfig(ctx, config.RoleSidecar, logger, audit, levelVar); err != nil {
		t.Fatal(err)
	}
	// Reloadable edit applies.
	if err := os.WriteFile(path, []byte(strings.Replace(content, "log_level: info", "log_level: debug", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for levelVar.Level() != slog.LevelDebug {
		if time.Now().After(deadline) {
			bufMu.Lock()
			defer bufMu.Unlock()
			t.Fatalf("log level not reloaded; logs=%s audit=%s", logBuf.String(), auditBuf.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
	// Restart-required edit: audited, nothing changes live.
	restart := strings.Replace(content, "log_level: info", "log_level: error\nmask:\n  mode: off", 1)
	if err := os.WriteFile(path, []byte(restart), 0o600); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(10 * time.Second)
	for {
		bufMu.Lock()
		auditText := auditBuf.String()
		bufMu.Unlock()
		if strings.Contains(auditText, "restart_required") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no restart_required audit event: %s", auditText)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if levelVar.Level() != slog.LevelDebug {
		t.Fatal("restart-required change partially applied")
	}
	bufMu.Lock()
	auditText, logText := auditBuf.String(), logBuf.String()
	bufMu.Unlock()
	if !strings.Contains(auditText, "config_reload") || strings.Contains(auditText+logText, "secret-token-value") {
		t.Fatalf("audit/log wrong or leaked secret:\naudit=%s\nlog=%s", auditText, logText)
	}
	cancel()
	// Exporter flushes on shutdown: metrics+traces reached collector.
	deadline = time.Now().Add(5 * time.Second)
	for {
		mu.Lock()
		got := append([]string{}, paths...)
		mu.Unlock()
		joined := strings.Join(got, ",")
		if strings.Contains(joined, "/v1/metrics") && strings.Contains(joined, "/v1/traces") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("telemetry paths=%v", got)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

type lockedWriter struct {
	mu  *sync.Mutex
	buf *bytes.Buffer
}

func (w *lockedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}

func TestValidateLiveConfigRejectsBadEnv(t *testing.T) {
	config.ResetResolutionForTest()
	t.Cleanup(config.ResetResolutionForTest)
	t.Setenv("CURLIX_AGENT_TELEMETRY_OTLP_ENDPOINT", "http://otel.internal:4318")
	if err := validateLiveConfig(); err == nil {
		t.Fatal("remote http telemetry endpoint accepted via env")
	}
}

func TestApplyReloadEventBranches(t *testing.T) {
	config.ResetResolutionForTest()
	t.Cleanup(config.ResetResolutionForTest)
	var logBuf, auditBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, nil))
	audit := slog.New(slog.NewJSONHandler(&auditBuf, nil))
	levelVar := &slog.LevelVar{}
	applyReloadEvent(config.ReloadEvent{Outcome: config.ReloadRejected, Path: "curlix.yaml",
		Error: "unknown top-level field \"bogus\"", Warnings: []string{"w1"}}, logger, audit, levelVar, nil)
	applyReloadEvent(config.ReloadEvent{Outcome: config.ReloadRestartRequired, Path: "curlix.yaml",
		ChangedKeys: []string{"CURLIX_AGENT_MASK_MODE"}, RestartKeys: []string{"CURLIX_AGENT_MASK_MODE"}},
		logger, audit, levelVar, nil)
	if !strings.Contains(auditBuf.String(), "rejected") ||
		!strings.Contains(auditBuf.String(), "restart_required") ||
		!strings.Contains(logBuf.String(), "w1") {
		t.Fatalf("audit=%s log=%s", auditBuf.String(), logBuf.String())
	}
	// No config file / telemetry: startLiveConfig is a no-op.
	if err := startLiveConfig(context.Background(), config.RoleSidecar, logger, audit, levelVar); err != nil {
		t.Fatal(err)
	}
	// Bad telemetry env fails startup.
	t.Setenv("CURLIX_AGENT_TELEMETRY_OTLP_ENDPOINT", "http://otel.internal:4318")
	if err := startLiveConfig(context.Background(), config.RoleSidecar, logger, audit, levelVar); err == nil {
		t.Fatal("bad telemetry endpoint accepted at startup")
	}
}
