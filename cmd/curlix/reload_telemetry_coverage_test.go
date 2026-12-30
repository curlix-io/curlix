package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/curlix-io/curlix/internal/config"
	"github.com/curlix-io/curlix/internal/telemetry"
)

// startLiveConfig failure branches: bad trust bundle, exporter
// construction failure (seam), and the export-error log callback
// when the collector is unreachable at shutdown flush.
func TestStartLiveConfigFailureBranches(t *testing.T) {
	config.ResetResolutionForTest()
	t.Cleanup(config.ResetResolutionForTest)
	var buf bytes.Buffer
	var mu sync.Mutex
	logger := slog.New(slog.NewTextHandler(&lockedWriter{mu: &mu, buf: &buf}, nil))
	levelVar := &slog.LevelVar{}

	// Telemetry on + garbage trust bundle: startup error.
	t.Setenv("CURLIX_AGENT_TELEMETRY_OTLP_ENDPOINT", "https://otel.internal:4318")
	t.Setenv("CURLIX_AGENT_TRUST_CA_PEM", "garbage")
	if err := startLiveConfig(context.Background(), config.RoleSidecar, logger, logger, levelVar); err == nil {
		t.Fatal("garbage trust bundle accepted")
	}
	t.Setenv("CURLIX_AGENT_TRUST_CA_PEM", "")

	// Exporter construction failure propagates (defensive seam).
	old := newExporter
	newExporter = func(telemetry.Config) (*telemetry.Exporter, error) {
		return nil, errors.New("exporter boom")
	}
	if err := startLiveConfig(context.Background(), config.RoleSidecar, logger, logger, levelVar); err == nil {
		t.Fatal("exporter failure swallowed")
	}
	newExporter = old

	// Dead loopback collector: cancel triggers the final flush,
	// whose failure is logged, never fatal.
	t.Setenv("CURLIX_AGENT_TELEMETRY_OTLP_ENDPOINT", "http://127.0.0.1:1")
	ctx, cancel := context.WithCancel(context.Background())
	if err := startLiveConfig(ctx, config.RoleSidecar, logger, logger, levelVar); err != nil {
		t.Fatal(err)
	}
	cancel()
	deadline := time.Now().Add(5 * time.Second)
	for {
		mu.Lock()
		logged := strings.Contains(buf.String(), "telemetry export failed")
		mu.Unlock()
		if logged {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("export failure not logged: %s", buf.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
}
