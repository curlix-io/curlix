package telemetry

import (
	"context"
	"crypto/x509"
	"errors"
	"strings"
	"testing"
	"time"
)

// RootCAs wiring, sampling of a non-hex trace ID, the crypto/rand
// failure fallback, spans-only flush failure, unmarshalable payload,
// and an unbuildable request URL all stay off the governed path.
func TestExporterCoverageEdges(t *testing.T) {
	e, err := New(Config{
		Endpoint: "https://otel.internal:4318", SampleRatio: 1,
		RootCAs: x509.NewCertPool(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if e.client.Transport == nil {
		t.Fatal("transport not built")
	}
	if sampled("zzzzzzzz", 0.5) {
		t.Fatal("non-hex trace id sampled in")
	}
	// crypto/rand failure: IDs derive from time, never panic/empty.
	old := randRead
	randRead = func([]byte) (int, error) { return 0, errors.New("rand boom") }
	defer func() { randRead = old }()
	if id := randomHex(16); len(id) != 32 {
		t.Fatalf("fallback id %q", id)
	}
	randRead = old

	// Spans-only flush against a dead collector reports the traces
	// error (metrics path has nothing to send).
	dead, err := New(Config{Endpoint: "http://127.0.0.1:1", SampleRatio: 1, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	dead.RecordSpan(Span{Operation: "config.reload", Outcome: "applied"})
	if err := dead.Flush(context.Background()); err == nil {
		t.Fatal("spans-only flush to dead collector succeeded")
	}
	// Unmarshalable payload is an export error, not a panic.
	if err := dead.post(context.Background(), "/v1/metrics", func() {}); err == nil {
		t.Fatal("unmarshalable payload accepted")
	}
	// Endpoint that cannot form a request URL is an export error.
	bad, err := New(Config{Endpoint: "http://exa mple.invalid", SampleRatio: 1})
	if err != nil {
		t.Fatal(err)
	}
	bad.RecordReload("applied")
	if err := bad.Flush(context.Background()); err == nil ||
		!strings.Contains(err.Error(), "telemetry export") {
		t.Fatalf("bad endpoint flush err=%v", err)
	}
	// Run's final flush on ctx cancel reports via onError.
	run, err := New(Config{Endpoint: "http://127.0.0.1:1", SampleRatio: 1,
		Timeout: time.Second, FlushEvery: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	run.RecordReload("applied")
	ctx, cancel := context.WithCancel(context.Background())
	errs := make(chan error, 1)
	done := make(chan struct{})
	go func() { run.Run(ctx, func(err error) { errs <- err }); close(done) }()
	cancel()
	select {
	case <-errs:
	case <-time.After(5 * time.Second):
		t.Fatal("final flush error not reported")
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not stop")
	}
}
