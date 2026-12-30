package telemetry

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type capture struct {
	mu     sync.Mutex
	paths  []string
	bodies []string
	auth   string
	status int
}

func (c *capture) handler(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	c.mu.Lock()
	c.paths = append(c.paths, r.URL.Path)
	c.bodies = append(c.bodies, string(body))
	c.auth = r.Header.Get("Authorization")
	c.mu.Unlock()
	if c.status != 0 {
		w.WriteHeader(c.status)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func TestExporterOTLPHTTPJSON(t *testing.T) {
	cap := &capture{}
	srv := httptest.NewServer(http.HandlerFunc(cap.handler))
	defer srv.Close()
	e, err := New(Config{
		Endpoint: srv.URL, ServiceName: "curlix-sidecar", SampleRatio: 1,
		Headers: map[string]string{"Authorization": "Bearer secret-token-value"},
	})
	if err != nil {
		t.Fatal(err)
	}
	e.RecordReload("applied")
	e.RecordReload("rejected")
	e.RecordSpan(Span{Operation: "config.reload", Protocol: "sidecar", Outcome: "applied",
		Start: time.Unix(1700000000, 0), Duration: time.Millisecond})
	// Labels with payload-shaped content are dropped to "other".
	e.RecordSpan(Span{Operation: "SELECT * FROM users WHERE ssn='123-45-6789'",
		Protocol: "postgres", Outcome: "ok"})
	if err := e.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	cap.mu.Lock()
	defer cap.mu.Unlock()
	if len(cap.paths) != 2 || cap.paths[0] != "/v1/metrics" || cap.paths[1] != "/v1/traces" {
		t.Fatalf("paths=%v", cap.paths)
	}
	if cap.auth != "Bearer secret-token-value" {
		t.Fatalf("auth header not sent: %q", cap.auth)
	}
	joined := strings.Join(cap.bodies, "\n")
	for _, want := range []string{"curlix.config.reloads", "resourceMetrics", "resourceSpans",
		"service.name", "curlix-sidecar", "config.reload", `"outcome"`} {
		if !strings.Contains(joined, want) {
			t.Errorf("payload missing %q", want)
		}
	}
	for _, banned := range []string{"SELECT", "123-45-6789", "secret-token-value", "ssn"} {
		if strings.Contains(joined, banned) {
			t.Errorf("payload leaked %q", banned)
		}
	}
	var metrics map[string]any
	if err := json.Unmarshal([]byte(cap.bodies[0]), &metrics); err != nil {
		t.Fatalf("metrics not JSON: %v", err)
	}
	// Empty flush is a no-op.
	if err := e.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestExporterSamplingAndErrors(t *testing.T) {
	cap := &capture{status: http.StatusInternalServerError}
	srv := httptest.NewServer(http.HandlerFunc(cap.handler))
	defer srv.Close()
	e, err := New(Config{Endpoint: srv.URL + "/", SampleRatio: 0})
	if err != nil {
		t.Fatal(err)
	}
	e.RecordSpan(Span{Operation: "config.reload", Outcome: "applied"})
	e.mu.Lock()
	n := len(e.spans)
	e.mu.Unlock()
	if n != 0 {
		t.Fatal("ratio 0 must sample out every span")
	}
	e.SetSampleRatio(1)
	e.RecordReload("applied")
	err = e.Flush(context.Background())
	if err == nil || !strings.Contains(err.Error(), "500") {
		t.Fatalf("flush err=%v", err)
	}
	if strings.Contains(err.Error(), "secret") {
		t.Fatalf("error leaked: %v", err)
	}
	// Deterministic sampling boundaries.
	if sampled("00000000000000000000000000000000", 0.5) != true {
		t.Fatal("low trace id should sample in at 0.5")
	}
	if sampled("ffffffffffffffffffffffffffffffff", 0.5) != false {
		t.Fatal("high trace id should sample out at 0.5")
	}
	if _, err := New(Config{}); err == nil {
		t.Fatal("empty endpoint accepted")
	}
	if _, err := New(Config{Endpoint: srv.URL, SampleRatio: 2}); err == nil {
		t.Fatal("ratio >1 accepted")
	}
}

func TestExporterBufferCapAndRun(t *testing.T) {
	cap := &capture{}
	srv := httptest.NewServer(http.HandlerFunc(cap.handler))
	defer srv.Close()
	e, err := New(Config{Endpoint: srv.URL, SampleRatio: 1, FlushEvery: 10 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < maxBuffered+5; i++ {
		e.RecordReload("applied")
	}
	if e.Dropped() != 5 {
		t.Fatalf("dropped=%d", e.Dropped())
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.Run(ctx, nil); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		cap.mu.Lock()
		n := len(cap.bodies)
		cap.mu.Unlock()
		if n > 0 || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not stop")
	}
	cap.mu.Lock()
	defer cap.mu.Unlock()
	if len(cap.bodies) == 0 || !strings.Contains(strings.Join(cap.bodies, ""), "curlix.telemetry.dropped") {
		t.Fatalf("dropped metric not exported: %v", cap.paths)
	}
}

func TestExporterBranches(t *testing.T) {
	e, err := New(Config{Endpoint: "http://127.0.0.1:1", SampleRatio: 1})
	if err != nil {
		t.Fatal(err)
	}
	e.SetSampleRatio(-1)
	if e.sampleRatio() != 0 {
		t.Fatal("clamp low")
	}
	e.SetSampleRatio(2)
	if e.sampleRatio() != 1 {
		t.Fatal("clamp high")
	}
	if sampled("zz", 0.5) {
		t.Fatal("bad trace id sampled in")
	}
	// Transport error names endpoint, not headers.
	e.cfg.Headers = map[string]string{"Authorization": "Bearer secret-token-value"}
	e.RecordReload("applied")
	e.RecordSpan(Span{Operation: "config.reload", Outcome: "rejected", Error: true})
	if err := e.Flush(context.Background()); err == nil ||
		strings.Contains(err.Error(), "secret-token-value") {
		t.Fatalf("flush err=%v", err)
	}
	// Span buffer cap.
	for i := 0; i < maxBuffered+3; i++ {
		e.RecordSpan(Span{Operation: "config.reload", Outcome: "applied"})
	}
	if e.Dropped() != 3 {
		t.Fatalf("dropped=%d", e.Dropped())
	}
	// Run reports export errors via onError and stops on cancel.
	e2, _ := New(Config{Endpoint: "http://127.0.0.1:1", SampleRatio: 1, FlushEvery: 10 * time.Millisecond})
	e2.RecordReload("applied")
	ctx, cancel := context.WithCancel(context.Background())
	errs := make(chan error, 4)
	done := make(chan struct{})
	go func() { e2.Run(ctx, func(err error) { errs <- err }); close(done) }()
	select {
	case <-errs:
	case <-time.After(5 * time.Second):
		t.Fatal("no onError")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not stop")
	}
}
