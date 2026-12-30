package analyzer

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// Remaining branches: cache defaults, exclude dimensions, table-only
// trigger match, sleep cancellation, anthropic sampling fields,
// thinking budgets, request/read errors.
func TestRuntimeCoverageBranches(t *testing.T) {
	cfg := RuntimeConfig{Cache: CacheConfig{Enabled: true}}
	b := cfg.budget()
	if b.CacheTTL != 5*time.Minute || b.CacheMaxEntries != 1024 {
		t.Fatalf("cache defaults = %+v", b)
	}
	cfg.Cache = CacheConfig{Enabled: true, TTL: "1m", MaxEntries: 8}
	if b := cfg.budget(); b.CacheTTL != time.Minute || b.CacheMaxEntries != 8 {
		t.Fatalf("cache explicit = %+v", b)
	}

	srv, _ := mockModel(t, chatReply("10"))
	rt := baseRuntime(t, srv.URL, func(c *RuntimeConfig) {
		c.Trigger = &Trigger{
			Tables:  []string{"payments_*"},
			Exclude: &TriggerExclude{Operations: []string{"select"}, Resources: []string{"archive_db"}},
		}
	})
	if rt.ShouldScore("localdb", "select", []string{"payments_2026"}) {
		t.Error("excluded operation scored")
	}
	if rt.ShouldScore("archive_db", "delete", []string{"payments_2026"}) {
		t.Error("excluded resource scored")
	}
	if !rt.ShouldScore("localdb", "delete", []string{"payments_2026"}) {
		t.Error("table-only match did not score")
	}
	if rt.ShouldScore("localdb", "delete", []string{"orders"}) {
		t.Error("non-matching table scored")
	}
	noTrigger := baseRuntime(t, srv.URL, nil)
	if !noTrigger.ShouldScore("any", "select", nil) {
		t.Error("no trigger must score all")
	}

	// Retry sleep honours context cancellation (default sleep).
	downSrv, _ := mockModel(t, func(_ int32, w http.ResponseWriter) {
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	retry := baseRuntime(t, downSrv.URL, func(c *RuntimeConfig) {
		c.Tuning = &Tuning{MaxRetries: iptr(2)}
	})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := retry.ScoreModel(ctx, stmtInput()); err == nil {
		t.Fatal("cancelled retry must error")
	}
	// Default sleep completes normally too.
	if err := retry.sleep(context.Background(), time.Millisecond); err != nil {
		t.Fatal(err)
	}

	// Anthropic temperature/top_p + thinking budgets.
	anthSrv, cap := mockModel(t, func(_ int32, w http.ResponseWriter) {
		_, _ = io.WriteString(w, `{"content":[{"type":"text","text":"{\"score\": 20}"}]}`)
	})
	anth := baseRuntime(t, anthSrv.URL, func(c *RuntimeConfig) {
		c.Provider = "anthropic"
		c.Tuning = &Tuning{Temperature: f64(0.1), TopP: f64(0.5), Thinking: "high"}
	})
	if _, err := anth.ScoreModel(context.Background(), stmtInput()); err != nil {
		t.Fatal(err)
	}
	thinking, _ := cap.body["thinking"].(map[string]any)
	if cap.body["temperature"] != 0.1 || cap.body["top_p"] != 0.5 ||
		thinking["budget_tokens"] != 16384.0 {
		t.Fatalf("anthropic body = %v", cap.body)
	}
	if budget, ok := thinkingBudget("medium"); !ok || budget != 4096 {
		t.Fatalf("medium budget = %d %v", budget, ok)
	}
	if _, ok := thinkingBudget("off"); ok {
		t.Fatal("off must have no budget")
	}

	// Request construction error (endpoint bypassing validation).
	broken := &Runtime{cfg: RuntimeConfig{Provider: "custom", Model: "m", Endpoint: "http://exa mple.invalid"}}
	if _, _, err := broken.callOnce(context.Background(), stmtInput()); err == nil ||
		!strings.Contains(err.Error(), "endpoint request") {
		t.Fatalf("request err = %v", err)
	}
	// Response body read error.
	readFail := baseRuntime(t, srv.URL, nil)
	readFail.client = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(errReader{}),
			Header:     http.Header{},
		}, nil
	})}
	if _, err := readFail.ScoreModel(context.Background(), stmtInput()); err == nil ||
		!strings.Contains(err.Error(), "unreadable") {
		t.Fatalf("read err = %v", err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("boom") }

// Invalid score body from a 200 reply is a model error.
func TestRuntimeInvalidScoreBody(t *testing.T) {
	srv, _ := mockModel(t, func(_ int32, w http.ResponseWriter) {
		_, _ = io.WriteString(w, `{"score": 999}`)
	})
	rt := baseRuntime(t, srv.URL, func(c *RuntimeConfig) { c.Provider = "custom" })
	if _, err := rt.ScoreModel(context.Background(), stmtInput()); err == nil {
		t.Fatal("out-of-range score accepted")
	}
}
