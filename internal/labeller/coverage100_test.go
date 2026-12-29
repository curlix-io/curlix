package labeller

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"
)

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) count(substr string) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return strings.Count(b.buf.String(), substr)
}

// A Mongo-backed run scans on the initial cycle and again on the ticker,
// logging (not failing) each cycle's unreachable-server column lookup, and
// returns cleanly on cancellation — disconnecting the client on the way out.
func TestRunMongoTickerCyclesCoverage100(t *testing.T) {
	cfg := validLabellerConfig()
	cfg.DBType = "mongo"
	cfg.DSN = "mongodb://127.0.0.1:1/appdb?serverSelectionTimeoutMS=100&connectTimeoutMS=100"
	cfg.ScanIntervalSeconds = 1

	logs := &lockedBuffer{}
	logger := slog.New(slog.NewTextHandler(logs, nil))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Run(ctx, cfg, logger) }()

	deadline := time.Now().Add(10 * time.Second)
	for logs.count("scanned") < 2 {
		if time.Now().After(deadline) {
			cancel()
			t.Fatalf("scan cycles logged = %d, want the ticker to drive a second cycle", logs.count("scanned"))
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run returned %v after cancellation, want nil", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return after cancellation")
	}
}

// A failure opening the SQL sampling connection is a startup error.
func TestRunSQLOpenErrorCoverage100(t *testing.T) {
	orig := sqlOpen
	sqlOpen = func(string, string) (*sql.DB, error) { return nil, errors.New("open failed") }
	defer func() { sqlOpen = orig }()

	err := Run(context.Background(), validLabellerConfig(), nil)
	if err == nil || !strings.Contains(err.Error(), "opening sampling connection") {
		t.Fatalf("Run error = %v, want an opening-connection error", err)
	}
}
