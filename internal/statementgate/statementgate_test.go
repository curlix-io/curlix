package statementgate

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func testGate(t *testing.T) *Gate {
	t.Helper()
	g, err := New(Config{HoldAt: 25, BlockAt: 90, ApproverToken: "approver-token-123456", ApproverListen: "127.0.0.1:0", ApprovalTTL: "5s"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func TestAllowAndBlock(t *testing.T) {
	g := testGate(t)
	if err := g.Check(context.Background(), "postgres", "SELECT id FROM t WHERE id = 1 LIMIT 1"); err != nil {
		t.Fatalf("low risk must allow: %v", err)
	}
	err := g.Check(context.Background(), "postgres", "DROP TABLE users; GRANT ALL ON users TO x")
	if !errors.Is(err, ErrBlocked) {
		t.Fatalf("critical must block, got %v", err)
	}
	var nilGate *Gate
	if err := nilGate.Check(context.Background(), "postgres", "DROP TABLE users"); err != nil {
		t.Fatal("nil gate is disabled")
	}
}

func TestHoldApproveAndReject(t *testing.T) {
	for _, action := range []string{"approve", "reject"} {
		g := testGate(t)
		done := make(chan error, 1)
		go func() { done <- g.Check(context.Background(), "mysql", "DELETE FROM orders") }()
		deadline := time.Now().Add(2 * time.Second)
		for g.PendingCount() != 1 {
			if time.Now().After(deadline) {
				t.Fatal("statement was not held")
			}
			time.Sleep(5 * time.Millisecond)
		}
		// Approver API requires the token and shows the statement.
		req := httptest.NewRequest(http.MethodGet, "/_curlix/statements", nil)
		rec := httptest.NewRecorder()
		g.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("unauthenticated list = %d", rec.Code)
		}
		req.Header.Set("Authorization", "Bearer approver-token-123456")
		rec = httptest.NewRecorder()
		g.Handler().ServeHTTP(rec, req)
		var body struct {
			Pending []map[string]any `json:"pending"`
		}
		if err := json.NewDecoder(rec.Body).Decode(&body); err != nil || len(body.Pending) != 1 {
			t.Fatalf("list pending: %v %+v", err, body)
		}
		if body.Pending[0]["statement"] != "DELETE FROM orders" {
			t.Fatalf("approver must see statement: %+v", body.Pending[0])
		}
		id := body.Pending[0]["approval_id"].(string)
		req = httptest.NewRequest(http.MethodPost, "/_curlix/statements/"+id+"/"+action, nil)
		req.Header.Set("X-Curlix-Approver-Token", "approver-token-123456")
		rec = httptest.NewRecorder()
		g.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s = %d %s", action, rec.Code, rec.Body.String())
		}
		err := <-done
		if action == "approve" && err != nil {
			t.Fatalf("approved must allow: %v", err)
		}
		if action == "reject" && !errors.Is(err, ErrBlocked) {
			t.Fatalf("rejected must block: %v", err)
		}
		// Second decision conflicts.
		req = httptest.NewRequest(http.MethodPost, "/_curlix/statements/"+id+"/approve", nil)
		req.Header.Set("Authorization", "Bearer approver-token-123456")
		rec = httptest.NewRecorder()
		g.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusConflict {
			t.Fatalf("second decision = %d", rec.Code)
		}
	}
}

func TestHoldExpiryFailsClosed(t *testing.T) {
	g, err := New(Config{HoldAt: 25, ApproverToken: "approver-token-123456", ApproverListen: "127.0.0.1:0", ApprovalTTL: "30ms"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := g.Check(context.Background(), "postgres", "DELETE FROM orders"); !errors.Is(err, ErrBlocked) {
		t.Fatalf("expired hold must block, got %v", err)
	}
}

func TestConfigValidation(t *testing.T) {
	if _, err := ParseConfig(""); err != nil {
		t.Fatal(err)
	}
	if c, err := ParseConfig(`{"blockAt":80}`); err != nil || c.BlockAt != 80 {
		t.Fatalf("block-only config: %+v %v", c, err)
	}
	for _, raw := range []string{`{}`, `{"holdAt":50}`, `{"holdAt":90,"blockAt":50,"approverToken":"approver-token-123456","approverListen":"127.0.0.1:1"}`, `{"bogus":1}`} {
		if _, err := ParseConfig(raw); err == nil {
			t.Errorf("config %s must fail", raw)
		}
	}
	if !strings.Contains(ErrBlocked.Error(), "blocked") {
		t.Fatal("error text")
	}
}
