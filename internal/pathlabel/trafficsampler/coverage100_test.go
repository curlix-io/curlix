package trafficsampler

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/curlix-io/curlix/internal/pathlabel/aiclassifier"
	"github.com/curlix-io/curlix/internal/pathlabel/label"
)

type countingClassifier struct{ calls atomic.Int32 }

func (c *countingClassifier) Classify(_ context.Context, _, _ string, samples []string) (string, string, float64, bool) {
	c.calls.Add(1)
	if len(samples) == 0 {
		return "", "", 0, false
	}
	return "email", "contact", 0.9, true
}

func scannerFor(buf *Buffer, classifier *countingClassifier) *aiclassifier.Scanner {
	return aiclassifier.NewScanner(aiclassifier.ScannerConfig{
		Classifier: classifier,
		Sampler:    buf,
		Store:      label.NewMemStore(),
	})
}

// A non-positive interval falls back to the default instead of panicking in
// time.NewTicker; the initial scan still runs and shutdown is prompt.
func TestRunDefaultIntervalCoverage100(t *testing.T) {
	buf := New(10, 5)
	classifier := &countingClassifier{}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	Run(ctx, RunnerConfig{Buffer: buf, Scanner: scannerFor(buf, classifier), ScanIntervalSeconds: 0}, nil)
	if classifier.calls.Load() != 0 {
		t.Fatalf("empty buffer classified %d times, want 0", classifier.calls.Load())
	}
}

// After the initial scan, the ticker drives further scan cycles until the
// context is cancelled.
func TestRunTickerRescansCoverage100(t *testing.T) {
	buf := New(10, 5)
	buf.Observe("org1:postgres:app:users", "email", "a@example.com")
	classifier := &countingClassifier{}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		Run(ctx, RunnerConfig{Buffer: buf, Scanner: scannerFor(buf, classifier), ScanIntervalSeconds: 1}, nil)
	}()

	deadline := time.Now().Add(5 * time.Second)
	for classifier.calls.Load() < 2 {
		if time.Now().After(deadline) {
			cancel()
			t.Fatalf("classifier calls = %d after 5s, want the ticker to rescan", classifier.calls.Load())
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after cancellation")
	}
}

func TestEvictOldestEmptyAndSplitFieldKeyCoverage100(t *testing.T) {
	buf := New(2, 2)
	buf.evictOldest() // empty buffer: a no-op, not a panic
	if len(buf.samples) != 0 {
		t.Fatalf("samples = %v, want empty", buf.samples)
	}
	objectID, fieldPath := splitFieldKey("no-separator")
	if objectID != "no-separator" || fieldPath != "" {
		t.Fatalf("splitFieldKey(no separator) = %q, %q", objectID, fieldPath)
	}
}
