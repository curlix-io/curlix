package labeller

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/curlix-io/curlix/internal/pathlabel/aiclassifier"
	"github.com/curlix-io/curlix/internal/pathlabel/label"
)

var errBoom = errors.New("boom")

func discardLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func emptyScanner(fl *errLister) *aiclassifier.Scanner {
	return aiclassifier.NewScanner(aiclassifier.ScannerConfig{Classifier: fakeClassifier{}, Sampler: fl, Store: label.NewMemStore()})
}

func TestRunUnsupportedDBTypeFailsFast(t *testing.T) {
	cfg := validLabellerConfig()
	cfg.DBType = "oracle"
	err := Run(context.Background(), cfg, nil)
	if err == nil || !strings.Contains(err.Error(), "unsupported") {
		t.Fatalf("err=%v", err)
	}
}

func TestRunMongoBadURI(t *testing.T) {
	cfg := validLabellerConfig()
	cfg.DBType = "mongodb"
	cfg.DSN = "://not-a-uri"
	err := Run(context.Background(), cfg, nil)
	if err == nil || !strings.Contains(err.Error(), "opening sampling connection") {
		t.Fatalf("err=%v", err)
	}
}

func TestRunCancelledContextReturnsAfterFirstCycle(t *testing.T) {
	cfg := validLabellerConfig()
	cfg.DSN = "postgres://u:p@127.0.0.1:1/appdb?connect_timeout=1"
	cfg.ScanIntervalSeconds = 3600
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan error, 1)
	go func() { done <- Run(ctx, cfg, nil) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("cancelled run err=%v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("Run did not return on cancelled context")
	}
}

func TestRunOnceListTablesErrorSkipsCycle(t *testing.T) {
	cfg := validLabellerConfig()
	cfg.Tables = nil
	fl := &errLister{}
	runOnce(context.Background(), cfg, fl, emptyScanner(fl), newScheduler(), discardLogger())
	if fl.listTablesN != 1 {
		t.Fatalf("listTables calls=%d", fl.listTablesN)
	}
}

func TestRunOnceListColumnsErrorSkipsTableButMarksScanned(t *testing.T) {
	cfg := validLabellerConfig()
	fl := &errLister{columnsErr: true}
	sched := newScheduler()
	// Scanner is nil-safe here only if no fields are collected; the column
	// error path must collect none. Use a real scanner via runOnce contract:
	// fields empty -> ScanFields on nil scanner would panic, so assert the
	// error path with a scanner built in the helper below.
	runOnce(context.Background(), cfg, fl, emptyScanner(fl), sched, discardLogger())
	if _, ok := sched.lastScanned["users"]; !ok {
		t.Fatal("selected table not marked scanned")
	}
}

type errLister struct {
	listTablesN int
	columnsErr  bool
}

func (e *errLister) ListTables(ctx context.Context, schema string) ([]string, error) {
	e.listTablesN++
	return nil, errBoom
}
func (e *errLister) ListColumns(ctx context.Context, schema, table string) ([]string, error) {
	if e.columnsErr {
		return nil, errBoom
	}
	return nil, nil
}
func (e *errLister) Sample(ctx context.Context, objectID, fieldPath string, maxSamples int) ([]string, bool) {
	return nil, false
}

func TestRunBadLLMTimeoutFailsFast(t *testing.T) {
	for _, timeout := range []string{"soon", "-5s", "0s"} {
		cfg := validLabellerConfig()
		cfg.LLMTimeout = timeout
		err := Run(context.Background(), cfg, discardLogger())
		if err == nil || !strings.Contains(err.Error(), "LLM_TIMEOUT") {
			t.Fatalf("timeout %q: err=%v", timeout, err)
		}
	}
}

func TestRunValidLLMTimeoutCancelledContext(t *testing.T) {
	cfg := validLabellerConfig()
	cfg.DSN = "postgres://u:p@127.0.0.1:1/appdb?connect_timeout=1"
	cfg.ScanIntervalSeconds = 3600
	cfg.LLMTimeout = "10s"
	cfg.LLMModel = "label-model-1"
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan error, 1)
	go func() { done <- Run(ctx, cfg, discardLogger()) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("cancelled run err=%v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("Run did not return on cancelled context")
	}
}
