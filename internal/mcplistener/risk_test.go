package mcplistener

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/curlix-io/curlix/internal/analyzer"
)

// A risky allow-listed call is held by the analyzer floor; approval
// arms exactly one identical retry (the exact-call permit), a changed
// retry is held again, and the permit cannot be replayed.
func TestRiskHoldsAllowedCallExactPermitOnce(t *testing.T) {
	ts := newTestServer(t, func(c *Config) {
		c.Analyzer = analyzer.Thresholds{HoldAt: 50, BlockAt: 95}
	})
	args := `{"query":"DELETE FROM customers","scope":"all"}`
	rec := ts.do(http.MethodPost, "/mcp", callerToken, toolCall("read_customers", args))
	st := structured(t, rec)
	if st["status"] != "pending_approval" || ts.upstream.count() != 0 {
		t.Fatalf("risky allowed call not held: %v upstream=%d", st, ts.upstream.count())
	}
	if score, _ := st["risk_score"].(float64); score < 50 {
		t.Fatalf("risk_score = %v", st["risk_score"])
	}
	id, _ := st["approval_id"].(string)
	if id == "" {
		t.Fatal("no approval id")
	}
	// Approver sees risk, never arguments.
	rec = ts.do(http.MethodGet, "/_curlix/approvals/"+id, approverToken, "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"risk_score"`) ||
		strings.Contains(rec.Body.String(), "DELETE FROM") {
		t.Fatalf("approver view: %d %s", rec.Code, rec.Body.String())
	}
	rec = ts.do(http.MethodPost, "/_curlix/approvals/"+id+"/approve", approverToken, "")
	if rec.Code != http.StatusOK || ts.upstream.count() != 0 {
		t.Fatalf("approve executed or failed: %d upstream=%d", rec.Code, ts.upstream.count())
	}
	// Changed retry: new call, held again, permit not consumed by it.
	rec = ts.do(http.MethodPost, "/mcp", callerToken,
		toolCall("read_customers", `{"query":"DELETE FROM orders","scope":"all"}`))
	if structured(t, rec)["status"] != "pending_approval" || ts.upstream.count() != 0 {
		t.Fatalf("changed retry not held: %s", rec.Body.String())
	}
	// Identical retry runs once; replay is held again (permit spent).
	rec = ts.do(http.MethodPost, "/mcp", callerToken, toolCall("read_customers", args))
	if rec.Code != http.StatusOK || ts.upstream.count() != 1 {
		t.Fatalf("identical retry: %d upstream=%d body=%s", rec.Code, ts.upstream.count(), rec.Body.String())
	}
	rec = ts.do(http.MethodPost, "/mcp", callerToken, toolCall("read_customers", args))
	if structured(t, rec)["status"] != "pending_approval" || ts.upstream.count() != 1 {
		t.Fatalf("permit replay not held: %s upstream=%d", rec.Body.String(), ts.upstream.count())
	}
	if strings.Contains(ts.audit.String(), "DELETE FROM") ||
		!strings.Contains(ts.audit.String(), `"risk_score"`) {
		t.Fatalf("audit must carry risk, never payload: %s", ts.audit.String())
	}
}

// Risk at/above blockAt blocks even an allow-listed tool, and policy
// block/hold are never loosened by a low score.
func TestRiskBlocksAndNeverLoosensPolicy(t *testing.T) {
	ts := newTestServer(t, func(c *Config) {
		c.Analyzer = analyzer.Thresholds{HoldAt: 50, BlockAt: 80}
	})
	rec := ts.do(http.MethodPost, "/mcp", callerToken,
		toolCall("read_customers", `{"query":"DROP TABLE customers; DELETE FROM customers","scope":"all","ssn":"x"}`))
	if structured(t, rec)["status"] != "blocked_by_policy" || ts.upstream.count() != 0 {
		t.Fatalf("critical risk not blocked: %s", rec.Body.String())
	}
	// Low-risk blocked/hold tools keep their policy action.
	if got := ts.srv.judgedAction("delete_customer", analyzer.Result{Score: 0}); got != ActionBlock {
		t.Fatalf("judged delete = %s", got)
	}
	if got := ts.srv.judgedAction("export_customer", analyzer.Result{Score: 0}); got != ActionHold {
		t.Fatalf("judged export = %s", got)
	}
	if got := ts.srv.judgedAction("export_customer", analyzer.Result{Score: 99}); got != ActionBlock {
		t.Fatalf("judged export critical = %s", got)
	}
	// Invalid thresholds are a startup error.
	cfg := baseConfig("https://tools.internal/mcp")
	cfg.Analyzer = analyzer.Thresholds{HoldAt: 90, BlockAt: 50}
	if err := cfg.Validate(); err == nil {
		t.Fatal("invalid analyzer thresholds accepted")
	}
}

type stubModel struct {
	score int
	err   error
	seen  analyzer.ModelInput
}

func (m *stubModel) ScoreModel(_ context.Context, in analyzer.ModelInput) (int, error) {
	m.seen = in
	return m.score, m.err
}

// Inference advises only: a model score can hold a low-risk allowed
// call for a human, can never lower the floor, receives labels only,
// and an unavailable model fails closed.
func TestModelScoreRaisesOnlyAndFailsClosed(t *testing.T) {
	up := &fakeUpstream{}
	cfg := baseConfig("https://tools.internal/mcp")
	cfg.Analyzer = analyzer.Thresholds{HoldAt: 50, BlockAt: 95}
	_ = up
	for _, tc := range []struct {
		name  string
		model *stubModel
		held  bool
	}{
		{"raises to hold", &stubModel{score: 70}, true},
		{"cannot lower floor", &stubModel{score: 0}, false},
		{"unavailable fails closed", &stubModel{err: errors.New("down")}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts := newTestServer(t, func(c *Config) { c.Analyzer = cfg.Analyzer })
			ts.srv.modelScorer = tc.model
			args := `{"id":1}`
			if tc.name == "cannot lower floor" {
				args = `{"query":"DELETE FROM customers","scope":"all"}`
				tc.held = true // floor alone holds despite model 0
			}
			rec := ts.do(http.MethodPost, "/mcp", callerToken, toolCall("read_customer", args))
			held := strings.Contains(rec.Body.String(), "pending_approval")
			if held != tc.held {
				t.Fatalf("held=%v want %v body=%s", held, tc.held, rec.Body.String())
			}
			// Labels only: no argument values reach the model input.
			blob, _ := json.Marshal(tc.model.seen)
			if strings.Contains(string(blob), "DELETE FROM") {
				t.Fatalf("model input leaked values: %s", blob)
			}
			if tc.model.seen.Kind != "mcp_tool_call" || tc.model.seen.Name != "read_customer" {
				t.Fatalf("model input = %+v", tc.model.seen)
			}
		})
	}
	// argumentShape: nested keys/values, empty and malformed input.
	keys, values := argumentShape(json.RawMessage(`{"a":{"b":"x"},"c":["y",1]}`))
	if strings.Join(keys, ",") != "a,b,c" || strings.Join(values, ",") != "x,y" {
		t.Fatalf("shape keys=%v values=%v", keys, values)
	}
	if k, v := argumentShape(nil); k != nil || v != nil {
		t.Fatal("empty shape not nil")
	}
	if k, v := argumentShape(json.RawMessage(`{bad`)); k != nil || v != nil {
		t.Fatal("malformed shape not nil")
	}
}
