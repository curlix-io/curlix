package analyzer

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func f64(v float64) *float64 { return &v }
func iptr(v int) *int        { return &v }
func i64(v int64) *int64     { return &v }

type captured struct {
	path   string
	header http.Header
	body   map[string]any
	calls  atomic.Int32
}

func mockModel(t *testing.T, reply func(call int32, w http.ResponseWriter)) (*httptest.Server, *captured) {
	t.Helper()
	cap := &captured{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		cap.path, cap.header = r.URL.Path, r.Header.Clone()
		_ = json.Unmarshal(raw, &cap.body)
		reply(cap.calls.Add(1), w)
	}))
	t.Cleanup(srv.Close)
	return srv, cap
}

func chatReply(score string) func(int32, http.ResponseWriter) {
	return func(_ int32, w http.ResponseWriter) {
		_, _ = io.WriteString(w, `{"choices":[{"message":{"content":"{\"score\": `+score+`}"}}]}`)
	}
}

func baseRuntime(t *testing.T, endpoint string, mutate func(*RuntimeConfig)) *Runtime {
	t.Helper()
	cfg := RuntimeConfig{
		Provider: "openai-compatible", Model: "risk-1", Endpoint: endpoint,
		Timeout: "5s", Actions: Actions{}.WithDefaults(),
	}
	if mutate != nil {
		mutate(&cfg)
	}
	rt, err := NewRuntime(cfg, "test-key-value")
	if err != nil {
		t.Fatal(err)
	}
	return rt
}

func stmtInput() ModelInput {
	return ModelInput{
		Kind: "statement", Name: "delete", Resource: "localdb", Operation: "delete",
		Tables: []string{"payments"}, Floor: Result{Score: 20, Level: "low"},
	}
}

// The wired call: provider path, secret-ref key as header, tuning in
// provider spelling, labels-only prompt, score parsed and folded in.
func TestRuntimeCallOpenAICompatible(t *testing.T) {
	srv, cap := mockModel(t, chatReply("72"))
	rt := baseRuntime(t, srv.URL+"/v1", func(c *RuntimeConfig) {
		c.Tuning = &Tuning{
			Temperature: f64(0), TopP: f64(0.9), Seed: i64(7),
			MaxOutputTokens: iptr(128), Effort: "medium",
		}
	})
	risk, action := rt.Evaluate(context.Background(), ActionAllow, stmtInput())
	if risk.Score != 72 || risk.Level != "high" || action != ActionHold {
		t.Fatalf("evaluate = %+v %s, want 72/high/hold (default high action)", risk, action)
	}
	if cap.path != "/v1/chat/completions" {
		t.Errorf("path = %s", cap.path)
	}
	if cap.header.Get("Authorization") != "Bearer test-key-value" {
		t.Errorf("auth header = %q", cap.header.Get("Authorization"))
	}
	if cap.body["model"] != "risk-1" || cap.body["temperature"] != 0.0 ||
		cap.body["top_p"] != 0.9 || cap.body["seed"] != 7.0 ||
		cap.body["max_tokens"] != 128.0 || cap.body["reasoning_effort"] != "medium" {
		t.Errorf("body tuning = %v", cap.body)
	}
	msgs, _ := cap.body["messages"].([]any)
	prompt := msgs[0].(map[string]any)["content"].(string)
	for _, want := range []string{"delete", "localdb", "payments", "score=20"} {
		if !strings.Contains(prompt, want) {
			t.Errorf("prompt missing %q: %s", want, prompt)
		}
	}
	if rt.FailOpen() {
		t.Error("fail_open must default false")
	}
	if rt.Actions().High != RiskRequireApproval {
		t.Errorf("actions = %+v", rt.Actions())
	}
}

// Provider payload shapes: anthropic headers/thinking, ollama
// options, custom prompt+tuning; endpoint path conventions.
func TestRuntimeProviderShapes(t *testing.T) {
	t.Run("anthropic", func(t *testing.T) {
		srv, cap := mockModel(t, func(_ int32, w http.ResponseWriter) {
			_, _ = io.WriteString(w, `{"content":[{"type":"thinking","thinking":"x"},{"type":"text","text":"{\"score\": 30}"}]}`)
		})
		rt := baseRuntime(t, srv.URL+"/v1", func(c *RuntimeConfig) {
			c.Provider = "anthropic"
			c.Tuning = &Tuning{TopK: iptr(40), Thinking: "low", MaxOutputTokens: iptr(64)}
		})
		score, err := rt.ScoreModel(context.Background(), stmtInput())
		if err != nil || score != 30 {
			t.Fatalf("score = %d %v", score, err)
		}
		if cap.path != "/v1/messages" || cap.header.Get("x-api-key") != "test-key-value" ||
			cap.header.Get("anthropic-version") != "2023-06-01" {
			t.Errorf("path/headers = %s %v", cap.path, cap.header)
		}
		thinking, _ := cap.body["thinking"].(map[string]any)
		if cap.body["top_k"] != 40.0 || thinking["budget_tokens"] != 1024.0 ||
			cap.body["max_tokens"] != 1280.0 {
			t.Errorf("body = %v", cap.body)
		}
	})
	t.Run("ollama", func(t *testing.T) {
		srv, cap := mockModel(t, func(_ int32, w http.ResponseWriter) {
			_, _ = io.WriteString(w, `{"message":{"content":"55"}}`)
		})
		rt := baseRuntime(t, srv.URL, func(c *RuntimeConfig) {
			c.Provider = "ollama"
			c.Tuning = &Tuning{Temperature: f64(0.2), TopP: f64(0.8), TopK: iptr(10),
				Seed: i64(3), MaxOutputTokens: iptr(99), Thinking: "off"}
		})
		score, err := rt.ScoreModel(context.Background(), stmtInput())
		if err != nil || score != 55 {
			t.Fatalf("score = %d %v", score, err)
		}
		opts, _ := cap.body["options"].(map[string]any)
		if cap.path != "/api/chat" || cap.body["stream"] != false || cap.body["think"] != false ||
			opts["num_predict"] != 99.0 || opts["seed"] != 3.0 {
			t.Errorf("path/body = %s %v", cap.path, cap.body)
		}
	})
	t.Run("custom", func(t *testing.T) {
		srv, cap := mockModel(t, func(_ int32, w http.ResponseWriter) {
			_, _ = io.WriteString(w, `{"score": 12}`)
		})
		rt := baseRuntime(t, srv.URL+"/score", func(c *RuntimeConfig) {
			c.Provider = "custom"
			c.PromptTemplate = "check {{operation}} on {{resource}}"
			c.Tuning = &Tuning{Effort: "high"}
		})
		score, err := rt.ScoreModel(context.Background(), stmtInput())
		if err != nil || score != 12 {
			t.Fatalf("score = %d %v", score, err)
		}
		if cap.path != "/score" || cap.body["prompt"] != "check delete on localdb" {
			t.Errorf("path/body = %s %v", cap.path, cap.body)
		}
		tuning, _ := cap.body["tuning"].(map[string]any)
		if tuning["effort"] != "high" {
			t.Errorf("tuning = %v", tuning)
		}
	})
	// Explicit full paths are used as configured.
	for provider, path := range map[string]string{
		"openai-compatible": "/v1/chat/completions",
		"anthropic":         "/v1/messages",
		"ollama":            "/api/chat",
		"custom":            "/anything",
	} {
		rt := baseRuntime(t, "http://model.internal:8080"+path, func(c *RuntimeConfig) { c.Provider = provider })
		if got := rt.endpointURL(); got != "http://model.internal:8080"+path {
			t.Errorf("%s endpoint = %s", provider, got)
		}
	}
}

// resource_check narrows what leaves the process; excluded fields
// render empty even when the template names them.
func TestRuntimeResourceCheckNarrowsPrompt(t *testing.T) {
	srv, cap := mockModel(t, chatReply("10"))
	rt := baseRuntime(t, srv.URL, func(c *RuntimeConfig) {
		c.ResourceCheck = &ResourceCheck{Fields: []string{"operation"}}
		c.PromptTemplate = "op={{operation}} res={{resource}} tables={{tables}} floor={{floor_score}}"
	})
	if _, err := rt.ScoreModel(context.Background(), stmtInput()); err != nil {
		t.Fatal(err)
	}
	msgs, _ := cap.body["messages"].([]any)
	prompt := msgs[0].(map[string]any)["content"].(string)
	if prompt != "op=delete res= tables= floor=" {
		t.Fatalf("prompt = %q", prompt)
	}
}

// Trigger (global + per-listener override + exclude) decides whether
// the model is called at all; untriggered calls keep the floor.
func TestRuntimeTriggerAndActions(t *testing.T) {
	srv, cap := mockModel(t, chatReply("90"))
	rt := baseRuntime(t, srv.URL, func(c *RuntimeConfig) {
		c.Actions = Actions{High: RiskBlock, Medium: RiskRequireApproval, Low: RiskWarn}
		c.Trigger = &Trigger{Operations: []string{"delete"}, Exclude: &TriggerExclude{Tables: []string{"payments_archive"}}}
		c.Triggers = map[string]*Trigger{"otherdb": {Any: true}}
	})
	// Untriggered operation: no call, floor stands.
	in := stmtInput()
	in.Operation, in.Name = "select", "select"
	risk, action := rt.Evaluate(context.Background(), ActionAllow, in)
	if risk.Score != 20 || action != ActionAllow || cap.calls.Load() != 0 {
		t.Fatalf("untriggered = %+v %s calls=%d", risk, action, cap.calls.Load())
	}
	// Excluded table wins over a matching operation.
	in = stmtInput()
	in.Tables = []string{"payments_archive"}
	if _, action := rt.Evaluate(context.Background(), ActionAllow, in); action != ActionAllow || cap.calls.Load() != 0 {
		t.Fatalf("excluded = %s calls=%d", action, cap.calls.Load())
	}
	// Triggered, high score, high action block.
	if _, action := rt.Evaluate(context.Background(), ActionAllow, stmtInput()); action != ActionBlock {
		t.Fatalf("triggered high = %s", action)
	}
	// Per-listener override scores every operation on that listener.
	in = stmtInput()
	in.Resource, in.Operation = "otherdb", "select"
	if _, action := rt.Evaluate(context.Background(), ActionAllow, in); action != ActionBlock {
		t.Fatalf("override = %s", action)
	}
	if rt.TriggerFor("localdb") != rt.cfg.Trigger || rt.TriggerFor("otherdb") == rt.cfg.Trigger {
		t.Fatal("TriggerFor override broken")
	}
	// Model can never lower a floor hold/block.
	lowSrv, _ := mockModel(t, chatReply("5"))
	low := baseRuntime(t, lowSrv.URL, nil)
	if _, action := low.Evaluate(context.Background(), ActionHold, stmtInput()); action != ActionHold {
		t.Fatalf("floor hold lowered to %s", action)
	}
	if _, action := low.Evaluate(context.Background(), ActionBlock, stmtInput()); action != ActionBlock {
		t.Fatalf("floor block lowered to %s", action)
	}
	// Medium/low actions.
	medSrv, _ := mockModel(t, chatReply("40"))
	med := baseRuntime(t, medSrv.URL, nil)
	if _, action := med.Evaluate(context.Background(), ActionAllow, stmtInput()); action != ActionWarn {
		t.Fatalf("medium default = %s, want warn", action)
	}
}

// Model failure: fail closed by default, floor-only with fail_open;
// budget, rate, cache, timeout, and retries are enforced.
func TestRuntimeFailureBudgetCacheRetry(t *testing.T) {
	downSrv, _ := mockModel(t, func(_ int32, w http.ResponseWriter) {
		w.WriteHeader(http.StatusBadGateway)
	})
	down := baseRuntime(t, downSrv.URL, nil)
	risk, action := down.Evaluate(context.Background(), ActionAllow, stmtInput())
	if action != ActionBlock || risk.Score < 80 {
		t.Fatalf("model down = %+v %s, want fail-closed block", risk, action)
	}
	open := baseRuntime(t, downSrv.URL, func(c *RuntimeConfig) { c.FailOpen = true })
	risk, action = open.Evaluate(context.Background(), ActionHold, stmtInput())
	if action != ActionHold || risk.Score != 20 {
		t.Fatalf("fail_open = %+v %s, want floor hold", risk, action)
	}

	// max_calls cap: second distinct call is refused without a request.
	srv, cap := mockModel(t, chatReply("10"))
	capped := baseRuntime(t, srv.URL, func(c *RuntimeConfig) { c.MaxCalls = 1 })
	if _, err := capped.ScoreModel(context.Background(), stmtInput()); err != nil {
		t.Fatal(err)
	}
	other := stmtInput()
	other.Tables = []string{"orders"}
	if _, err := capped.ScoreModel(context.Background(), other); err == nil ||
		!strings.Contains(err.Error(), "budget exhausted") || cap.calls.Load() != 1 {
		t.Fatalf("cap err = %v calls=%d", err, cap.calls.Load())
	}
	// Rate cap.
	rated := baseRuntime(t, srv.URL, func(c *RuntimeConfig) { c.RatePerMinute = 1 })
	if _, err := rated.ScoreModel(context.Background(), stmtInput()); err != nil {
		t.Fatal(err)
	}
	if _, err := rated.ScoreModel(context.Background(), other); err == nil {
		t.Fatal("rate cap not enforced")
	}
	// Cache: identical labels hit the cache, no second request.
	cached := baseRuntime(t, srv.URL, func(c *RuntimeConfig) {
		c.Cache = CacheConfig{Enabled: true, TTL: "5m", MaxEntries: 16}
	})
	before := cap.calls.Load()
	for i := 0; i < 2; i++ {
		if _, err := cached.ScoreModel(context.Background(), stmtInput()); err != nil {
			t.Fatal(err)
		}
	}
	if got := cap.calls.Load() - before; got != 1 {
		t.Fatalf("cache requests = %d, want 1", got)
	}
	// Retries: 503 then success, within max_retries; each attempt counts.
	flakySrv, flakyCap := mockModel(t, func(call int32, w http.ResponseWriter) {
		if call == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = io.WriteString(w, `{"score": 44}`)
	})
	flaky := baseRuntime(t, flakySrv.URL, func(c *RuntimeConfig) {
		c.Provider = "custom"
		c.Tuning = &Tuning{MaxRetries: iptr(2)}
	})
	flaky.sleep = func(context.Context, time.Duration) error { return nil }
	if score, err := flaky.ScoreModel(context.Background(), stmtInput()); err != nil || score != 44 || flakyCap.calls.Load() != 2 {
		t.Fatalf("retry = %d %v calls=%d", score, err, flakyCap.calls.Load())
	}
	// Non-retryable 400 is not retried and the key never leaks.
	badSrv, badCap := mockModel(t, func(_ int32, w http.ResponseWriter) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, "test-key-value")
	})
	bad := baseRuntime(t, badSrv.URL, func(c *RuntimeConfig) {
		c.Tuning = &Tuning{MaxRetries: iptr(3)}
	})
	bad.sleep = func(context.Context, time.Duration) error { return nil }
	_, err := bad.ScoreModel(context.Background(), stmtInput())
	if err == nil || badCap.calls.Load() != 1 || strings.Contains(err.Error(), "test-key-value") {
		t.Fatalf("400 err = %v calls=%d", err, badCap.calls.Load())
	}
	// Timeout bounds a hanging endpoint.
	release := make(chan struct{})
	hangSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer close(release)
	t.Cleanup(hangSrv.Close)
	slow := baseRuntime(t, hangSrv.URL, func(c *RuntimeConfig) { c.Timeout = "50ms" })
	start := time.Now()
	if _, err := slow.ScoreModel(context.Background(), stmtInput()); err == nil {
		t.Fatal("hanging endpoint must error")
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("timeout not enforced")
	}
	// Redirects are refused, not followed with the key.
	redirSrv, _ := mockModel(t, func(_ int32, w http.ResponseWriter) {
		w.Header().Set("Location", "http://169.254.169.254/latest/meta-data")
		w.WriteHeader(http.StatusFound)
	})
	redir := baseRuntime(t, redirSrv.URL, nil)
	if _, err := redir.ScoreModel(context.Background(), stmtInput()); err == nil ||
		!strings.Contains(err.Error(), "HTTP 302") {
		t.Fatalf("redirect err = %v", err)
	}
}

// Score parsing shapes and invalid replies fail, never guess.
func TestParseScoreResponse(t *testing.T) {
	for raw, want := range map[string]int{
		`{"score": 0}`: 0, `{"score": 100}`: 100, `{"score": 41.6}`: 42,
		`{"choices":[{"text":"{\"score\": 33}"}]}`:                           33,
		`{"content":[{"type":"text","text":"score is {\"score\": 61} ok"}]}`: 61,
		`{"message":{"content":"7"}}`:                                        7,
		`{"response":"{\"score\": 88}"}`:                                     88,
		`{"output":"{\"score\": 3}"}`:                                        3,
	} {
		if got, err := parseScoreResponse([]byte(raw)); err != nil || got != want {
			t.Errorf("%s = %d %v, want %d", raw, got, err, want)
		}
	}
	for _, raw := range []string{
		`not json`, `{"score": 101}`, `{"score": -1}`, `{"score": "high"}`,
		`{}`, `{"choices":[{"message":{"content":"looks fine"}}]}`,
		`{"choices":[{"message":{"content":"{\"score\": 999}"}}]}`,
	} {
		if _, err := parseScoreResponse([]byte(raw)); err == nil {
			t.Errorf("%s must error", raw)
		}
	}
}

// Validation: no hosted default, endpoint guards, tuning ranges,
// prompt placeholders, resource-check allowlist.
func TestRuntimeConfigValidate(t *testing.T) {
	valid := RuntimeConfig{Provider: "custom", Model: "m", Endpoint: "http://model.internal:8080/score"}
	if err := valid.Validate(); err != nil {
		t.Fatal(err)
	}
	bad := []func(*RuntimeConfig){
		func(c *RuntimeConfig) { c.Provider = "" },
		func(c *RuntimeConfig) { c.Provider = "hosted" },
		func(c *RuntimeConfig) { c.Model = " " },
		func(c *RuntimeConfig) { c.Endpoint = "" },
		func(c *RuntimeConfig) { c.Endpoint = "ftp://x" },
		func(c *RuntimeConfig) { c.Endpoint = "http://user:pass@model.internal" },
		func(c *RuntimeConfig) { c.Endpoint = "http://model.internal/#frag" },
		func(c *RuntimeConfig) { c.Endpoint = "http://169.254.169.254/latest" },
		func(c *RuntimeConfig) { c.Endpoint = "http://metadata.google.internal/" },
		func(c *RuntimeConfig) { c.Timeout = "6m" },
		func(c *RuntimeConfig) { c.Timeout = "soon" },
		func(c *RuntimeConfig) { c.MaxCalls = -1 },
		func(c *RuntimeConfig) { c.RatePerMinute = -1 },
		func(c *RuntimeConfig) { c.Cache = CacheConfig{Enabled: true, TTL: "25h"} },
		func(c *RuntimeConfig) { c.Cache = CacheConfig{Enabled: true, MaxEntries: -1} },
		func(c *RuntimeConfig) { c.Actions = Actions{High: "maybe"} },
		func(c *RuntimeConfig) { c.Actions = Actions{High: RiskAllow, Medium: RiskBlock} },
		func(c *RuntimeConfig) { c.PromptTemplate = strings.Repeat("x", 8001) },
		func(c *RuntimeConfig) { c.PromptTemplate = "judge {{statement}}" },
		func(c *RuntimeConfig) { c.ResourceCheck = &ResourceCheck{} },
		func(c *RuntimeConfig) { c.ResourceCheck = &ResourceCheck{Fields: []string{"statement"}} },
		func(c *RuntimeConfig) { c.Tuning = &Tuning{Temperature: f64(2.1)} },
		func(c *RuntimeConfig) { c.Tuning = &Tuning{TopP: f64(0)} },
		func(c *RuntimeConfig) { c.Tuning = &Tuning{TopK: iptr(0)} },
		func(c *RuntimeConfig) { c.Tuning = &Tuning{MaxOutputTokens: iptr(100001)} },
		func(c *RuntimeConfig) { c.Tuning = &Tuning{MaxRetries: iptr(6)} },
		func(c *RuntimeConfig) { c.Tuning = &Tuning{Thinking: "deep"} },
		func(c *RuntimeConfig) { c.Tuning = &Tuning{Effort: "max"} },
	}
	for i, mutate := range bad {
		cfg := valid
		mutate(&cfg)
		if err := cfg.Validate(); err == nil {
			t.Errorf("bad[%d] accepted: %+v", i, cfg)
		}
		if _, err := NewRuntime(cfg, "k"); err == nil {
			t.Errorf("bad[%d] NewRuntime accepted", i)
		}
	}
	// ParseRuntimeConfig: empty = off, malformed/invalid = error.
	if rt, err := ParseRuntimeConfig("", "k"); rt != nil || err != nil {
		t.Fatalf("empty = %v %v", rt, err)
	}
	if _, err := ParseRuntimeConfig("{nope", "k"); err == nil {
		t.Fatal("malformed JSON accepted")
	}
	if _, err := ParseRuntimeConfig(`{"provider":"custom","model":"m","endpoint":"http://x","bogus":1}`, "k"); err == nil {
		t.Fatal("unknown field accepted")
	}
	rt, err := ParseRuntimeConfig(`{"provider":"custom","model":"m","endpoint":"http://model.internal/score","timeout":"5s","actions":{"high":"block","medium":"warn","low":"allow"}}`, "k")
	if err != nil || rt == nil || rt.cfg.timeout() != 5*time.Second {
		t.Fatalf("parse = %v %v", rt, err)
	}
	if (RuntimeConfig{}).timeout() != 10*time.Second {
		t.Fatal("default timeout must be 10s")
	}
}
