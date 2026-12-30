package statementgate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/curlix-io/curlix/internal/analyzer"
	"github.com/curlix-io/curlix/internal/approver"
	"github.com/curlix-io/curlix/internal/safetyrules"
)

func modelServer(t *testing.T, score string, calls *atomic.Int32) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), "secret_literal") {
			t.Errorf("statement literal reached model endpoint: %s", body)
		}
		_, _ = io.WriteString(w, `{"choices":[{"message":{"content":"{\"score\": `+score+`}"}}]}`)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func gateWithModel(t *testing.T, endpoint string, audit *bytes.Buffer, mutate func(*analyzer.RuntimeConfig)) *Gate {
	t.Helper()
	g, err := New(Config{
		HoldAt: 95, BlockAt: 99, ApproverToken: "approver-token-123456",
		ApproverListen: "127.0.0.1:0", ApprovalTTL: "5s",
	}, slog.New(slog.NewJSONHandler(audit, nil)), nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg := analyzer.RuntimeConfig{
		Provider: "openai-compatible", Model: "risk-1", Endpoint: endpoint,
		Timeout: "5s", Actions: analyzer.Actions{}.WithDefaults(),
	}
	if mutate != nil {
		mutate(&cfg)
	}
	rt, err := analyzer.NewRuntime(cfg, "test-key-value")
	if err != nil {
		t.Fatal(err)
	}
	g.SetModel(rt)
	return g
}

// Model high score holds a statement the floor would allow; the
// approver sees routing, only a routed human candidate decides, and
// no statement literal reaches the model endpoint.
func TestGateModelHoldAndApproverRouting(t *testing.T) {
	var calls atomic.Int32
	srv := modelServer(t, "72", &calls)
	audit := &bytes.Buffer{}
	g := gateWithModel(t, srv.URL+"/v1", audit, nil)
	routing, err := approver.ParseConfig(`{"groups":[
		{"name":"dba","candidates":["alice"]},
		{"name":"model-review","kind":"ai"}],
		"routes":[{"risk":"high","groups":["model-review","dba"]}],
		"defaultGroup":"dba"}`)
	if err != nil {
		t.Fatal(err)
	}
	g.SetApproverRouting(routing)

	done := make(chan error, 1)
	go func() {
		done <- g.Check(context.Background(), "postgres",
			"UPDATE payments SET note = 'secret_literal' WHERE id = 1")
	}()
	deadline := time.Now().Add(2 * time.Second)
	for g.PendingCount() != 1 {
		if time.Now().After(deadline) {
			t.Fatalf("model-high statement not held; audit=%s", audit.String())
		}
		time.Sleep(5 * time.Millisecond)
	}
	if calls.Load() != 1 {
		t.Fatalf("model calls = %d", calls.Load())
	}
	req := httptest.NewRequest(http.MethodGet, "/_curlix/statements", nil)
	req.Header.Set("Authorization", "Bearer approver-token-123456")
	rec := httptest.NewRecorder()
	g.Handler().ServeHTTP(rec, req)
	var body struct {
		Pending []struct {
			ID                 string   `json:"approval_id"`
			ApproverGroups     []string `json:"approver_groups"`
			ApproverCandidates []string `json:"approver_candidates"`
			AdvisoryGroups     []string `json:"advisory_groups"`
		} `json:"pending"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || len(body.Pending) != 1 {
		t.Fatalf("list = %s %v", rec.Body.String(), err)
	}
	p := body.Pending[0]
	if len(p.ApproverCandidates) != 1 || p.ApproverCandidates[0] != "alice" ||
		len(p.AdvisoryGroups) != 1 {
		t.Fatalf("routing view = %+v", p)
	}
	decide := func(approverID string) int {
		req := httptest.NewRequest(http.MethodPost, "/_curlix/statements/"+p.ID+"/approve", nil)
		req.Header.Set("Authorization", "Bearer approver-token-123456")
		if approverID != "" {
			req.Header.Set("X-Curlix-Approver-Id", approverID)
		}
		rec := httptest.NewRecorder()
		g.Handler().ServeHTTP(rec, req)
		return rec.Code
	}
	// No id, the AI group, and a stranger cannot decide.
	for _, id := range []string{"", "model-review", "mallory"} {
		if code := decide(id); code != http.StatusForbidden {
			t.Fatalf("decide as %q = %d, want 403", id, code)
		}
	}
	if code := decide("alice"); code != http.StatusOK {
		t.Fatalf("decide as alice = %d", code)
	}
	if err := <-done; err != nil {
		t.Fatalf("approved statement must execute: %v", err)
	}
	if !strings.Contains(audit.String(), `"approver_candidates":"alice"`) {
		t.Fatalf("audit missing routing: %s", audit.String())
	}
}

// Trigger excludes reads; medium warns and proceeds; model outage
// blocks by default and falls back to the floor with fail_open.
func TestGateModelTriggerWarnAndOutage(t *testing.T) {
	var calls atomic.Int32
	srv := modelServer(t, "40", &calls)
	audit := &bytes.Buffer{}
	g := gateWithModel(t, srv.URL, audit, func(c *analyzer.RuntimeConfig) {
		c.Trigger = &analyzer.Trigger{Operations: []string{"update", "delete"}}
	})
	if err := g.Check(context.Background(), "postgres",
		"SELECT id FROM payments WHERE id = 1"); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 0 {
		t.Fatal("untriggered select called the model")
	}
	// Medium score -> warn action -> proceeds, audit-marked.
	if err := g.Check(context.Background(), "postgres",
		"UPDATE payments SET x = 1 WHERE id = 1"); err != nil {
		t.Fatalf("warn must proceed: %v", err)
	}
	if calls.Load() != 1 || !strings.Contains(audit.String(), `"decision":"warn"`) {
		t.Fatalf("calls=%d audit=%s", calls.Load(), audit.String())
	}

	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	t.Cleanup(down.Close)
	g = gateWithModel(t, down.URL, &bytes.Buffer{}, nil)
	err := g.Check(context.Background(), "postgres", "SELECT id FROM t WHERE id = 1")
	if !errors.Is(err, ErrBlocked) {
		t.Fatalf("model outage must block (fail_open false), got %v", err)
	}
	g = gateWithModel(t, down.URL, &bytes.Buffer{}, func(c *analyzer.RuntimeConfig) {
		c.FailOpen = true
	})
	if err := g.Check(context.Background(), "postgres", "SELECT id FROM t WHERE id = 1"); err != nil {
		t.Fatalf("fail_open must fall back to floor: %v", err)
	}
}

// Route fallback: resource label misses, protocol matches. Caller
// table list feeds the model trigger/prompt.
func TestGateRouteFallbackAndCallerTables(t *testing.T) {
	var calls atomic.Int32
	srv := modelServer(t, "72", &calls)
	g := gateWithModel(t, srv.URL, &bytes.Buffer{}, nil)
	routing, err := approver.ParseConfig(`{"groups":[{"name":"dba","candidates":["alice"]}],
		"routes":[{"risk":"high","resource":"postgres","groups":["dba"]}]}`)
	if err != nil {
		t.Fatal(err)
	}
	g.SetApproverRouting(routing)
	done := make(chan error, 1)
	go func() {
		done <- g.CheckRequest(context.Background(), Request{
			Protocol: "postgres", Summary: "update payments", Hash: "abc",
			Risk: analyzer.Result{Score: 20, Level: "low"}, Resource: "localdb",
			Operation: "update",
			Tables:    []safetyrules.TableRef{{Name: "payments", Access: "write"}},
		})
	}()
	deadline := time.Now().Add(2 * time.Second)
	for g.PendingCount() != 1 {
		if time.Now().After(deadline) {
			t.Fatal("not held")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !g.routeCanDecide(firstPendingID(g), "alice") {
		t.Fatal("protocol fallback route did not match alice")
	}
	g.decide(firstPendingID(g), "approved")
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func firstPendingID(g *Gate) string {
	g.mu.Lock()
	defer g.mu.Unlock()
	for id := range g.pending {
		return id
	}
	return ""
}
