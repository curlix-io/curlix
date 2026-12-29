package statementgate

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

const cov100Token = "approver-token-123456"

func cov100Gate(t *testing.T, cfg Config) *Gate {
	t.Helper()
	if cfg.ApproverToken == "" {
		cfg.ApproverToken = cov100Token
	}
	if cfg.ApproverListen == "" {
		cfg.ApproverListen = "127.0.0.1:0"
	}
	g, err := New(cfg, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func cov100WaitPending(t *testing.T, g *Gate, n int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for g.PendingCount() != n {
		if time.Now().After(deadline) {
			t.Fatalf("pending = %d, want %d", g.PendingCount(), n)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func cov100List(t *testing.T, g *Gate) []map[string]any {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/_curlix/statements", nil)
	req.Header.Set("Authorization", "Bearer "+cov100Token)
	rec := httptest.NewRecorder()
	g.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("list = %d %s", rec.Code, rec.Body.String())
	}
	var body struct {
		Pending []map[string]any `json:"pending"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	return body.Pending
}

func cov100Decide(t *testing.T, g *Gate, id, action string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/_curlix/statements/"+id+"/"+action, nil)
	req.Header.Set("Authorization", "Bearer "+cov100Token)
	rec := httptest.NewRecorder()
	g.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("%s %s = %d %s", action, id, rec.Code, rec.Body.String())
	}
}

func TestValidateAndTTL100(t *testing.T) {
	// Hold without a listen address: nobody could ever approve.
	if err := (Config{HoldAt: 25, ApproverToken: cov100Token}).Validate(); err == nil ||
		!strings.Contains(err.Error(), "approverListen") {
		t.Fatalf("missing listen must fail, got %v", err)
	}
	if err := (Config{HoldAt: 25, ApproverToken: cov100Token, ApproverListen: "  "}).Validate(); err == nil {
		t.Fatal("blank listen must fail")
	}
	// Unparseable TTL is a startup error, via Validate and ParseConfig.
	if err := (Config{BlockAt: 80, ApprovalTTL: "soon"}).Validate(); err == nil ||
		!strings.Contains(err.Error(), "approvalTtl") {
		t.Fatalf("bad ttl must fail, got %v", err)
	}
	if _, err := ParseConfig(`{"blockAt":80,"approvalTtl":"-5x"}`); err == nil {
		t.Fatal("bad ttl in JSON must fail")
	}
	// New surfaces the same validation error and builds no gate.
	if g, err := New(Config{}, nil, nil); err == nil || g != nil {
		t.Fatalf("New with empty config = %v, %v", g, err)
	}
	// ttl(): unset, zero, negative, and garbage all fall back to 15m;
	// a positive duration is honored.
	for _, raw := range []string{"", "0s", "-1m", "garbage"} {
		if got := (Config{ApprovalTTL: raw}).ttl(); got != 15*time.Minute {
			t.Errorf("ttl(%q) = %v, want 15m default", raw, got)
		}
	}
	if got := (Config{ApprovalTTL: "90s"}).ttl(); got != 90*time.Second {
		t.Errorf("ttl(90s) = %v", got)
	}
}

func TestQueueFullFailsClosed100(t *testing.T) {
	g := cov100Gate(t, Config{HoldAt: 25, ApprovalTTL: "5s", MaxPending: 1})
	done := make(chan error, 1)
	go func() { done <- g.Check(context.Background(), "postgres", "DELETE FROM orders") }()
	cov100WaitPending(t, g, 1)

	// Second held statement exceeds MaxPending: denied, never queued.
	err := g.Check(context.Background(), "postgres", "DELETE FROM invoices")
	if !errors.Is(err, ErrBlocked) || !strings.Contains(err.Error(), "too many pending") {
		t.Fatalf("queue-full check = %v", err)
	}
	if g.PendingCount() != 1 {
		t.Fatalf("pending = %d, want still 1", g.PendingCount())
	}

	pending := cov100List(t, g)
	cov100Decide(t, g, pending[0]["approval_id"].(string), "approve")
	if err := <-done; err != nil {
		t.Fatalf("approved first statement must allow: %v", err)
	}
}

func TestContextCancelWhileHeld100(t *testing.T) {
	g := cov100Gate(t, Config{HoldAt: 25, ApprovalTTL: "5s"})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- g.Check(ctx, "mysql", "DELETE FROM orders") }()
	cov100WaitPending(t, g, 1)
	cancel()
	err := <-done
	if !errors.Is(err, ErrBlocked) || !strings.Contains(err.Error(), "session ended") {
		t.Fatalf("cancelled hold = %v", err)
	}
	// The cancelled hold is decided, so it leaves the pending list.
	if g.PendingCount() != 0 || len(cov100List(t, g)) != 0 {
		t.Fatal("cancelled hold must not stay pending")
	}
}

func TestExpireLockedViaClock100(t *testing.T) {
	var mu sync.Mutex
	now := time.Now()
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	g, err := New(Config{HoldAt: 25, ApproverToken: cov100Token, ApproverListen: "127.0.0.1:0", ApprovalTTL: "1m"}, nil, clock)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- g.Check(context.Background(), "postgres", "DELETE FROM orders") }()
	cov100WaitPending(t, g, 1)

	// Advance past the TTL: the next touch expires the hold and the
	// waiting Check fails closed as expired (real timer is 1m away).
	mu.Lock()
	now = now.Add(2 * time.Minute)
	mu.Unlock()
	if g.PendingCount() != 0 {
		t.Fatal("expired hold must not count as pending")
	}
	select {
	case err := <-done:
		if !errors.Is(err, ErrBlocked) || !strings.Contains(err.Error(), "expired") {
			t.Fatalf("expired hold = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Check did not return after expiry")
	}
	// Expired entries are skipped by the approver list.
	if len(cov100List(t, g)) != 0 {
		t.Fatal("expired hold must not be listed")
	}
}

func TestHandlerListSortSkipAnd404100(t *testing.T) {
	g := cov100Gate(t, Config{HoldAt: 25, ApprovalTTL: "5s"})

	// Empty queue lists as [] (not null) so approvers can iterate.
	req := httptest.NewRequest(http.MethodGet, "/_curlix/statements", nil)
	req.Header.Set("Authorization", "Bearer "+cov100Token)
	rec := httptest.NewRecorder()
	g.Handler().ServeHTTP(rec, req)
	if !strings.Contains(rec.Body.String(), `"pending":[]`) {
		t.Fatalf("empty list body = %s", rec.Body.String())
	}

	done := make(chan error, 2)
	go func() { done <- g.Check(context.Background(), "postgres", "DELETE FROM orders") }()
	go func() { done <- g.Check(context.Background(), "mysql", "DELETE FROM invoices") }()
	cov100WaitPending(t, g, 2)

	pending := cov100List(t, g)
	if len(pending) != 2 {
		t.Fatalf("pending = %d, want 2", len(pending))
	}
	first := pending[0]["approval_id"].(string)
	second := pending[1]["approval_id"].(string)
	if first >= second {
		t.Fatalf("list not sorted by approval_id: %s >= %s", first, second)
	}

	// Deciding one removes it from the list; the other stays.
	cov100Decide(t, g, first, "reject")
	pending = cov100List(t, g)
	if len(pending) != 1 || pending[0]["approval_id"] != second {
		t.Fatalf("after reject, pending = %+v", pending)
	}
	cov100Decide(t, g, second, "approve")
	for i := 0; i < 2; i++ {
		<-done
	}

	// Unknown routes and wrong methods 404 (after auth).
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/_curlix/other"},
		{http.MethodPost, "/_curlix/statements"},
		{http.MethodGet, "/_curlix/statements/stmt_x/approve"},
		{http.MethodPost, "/_curlix/statements/stmt_x/dance"},
		{http.MethodPost, "/_curlix/statements/a/b/c"},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		req.Header.Set("Authorization", "Bearer "+cov100Token)
		rec := httptest.NewRecorder()
		g.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Errorf("%s %s = %d, want 404", tc.method, tc.path, rec.Code)
		}
	}
}

func TestRandFailureFailsClosed100(t *testing.T) {
	orig := randRead
	randRead = func([]byte) (int, error) { return 0, errors.New("entropy unavailable") }
	defer func() { randRead = orig }()

	g := cov100Gate(t, Config{HoldAt: 25, ApprovalTTL: "5s"})
	err := g.Check(context.Background(), "postgres", "DELETE FROM orders")
	if !errors.Is(err, ErrBlocked) || !strings.Contains(err.Error(), "entropy unavailable") {
		t.Fatalf("rand failure check = %v", err)
	}
	if g.PendingCount() != 0 {
		t.Fatal("nothing may be queued when id generation fails")
	}
}

func TestServeApprover100(t *testing.T) {
	// Unbindable address: ListenAndServe error is returned, not swallowed.
	bad := cov100Gate(t, Config{HoldAt: 25, ApproverListen: "256.256.256.256:99999"})
	if err := bad.ServeApprover(context.Background()); err == nil {
		t.Fatal("bad listen address must error")
	}

	// Real server on a free port: serves the approver API until ctx ends.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	g := cov100Gate(t, Config{HoldAt: 25, ApproverListen: addr, ApprovalTTL: "5s"})
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- g.ServeApprover(ctx) }()

	client := &http.Client{Timeout: 2 * time.Second}
	deadline := time.Now().Add(3 * time.Second)
	var resp *http.Response
	for {
		req, _ := http.NewRequest(http.MethodGet, "http://"+addr+"/_curlix/statements", nil)
		req.Header.Set("Authorization", "Bearer "+cov100Token)
		resp, err = client.Do(req)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("approver server never came up: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"pending":[]`) {
		t.Fatalf("approver list over HTTP = %d %s", resp.StatusCode, body)
	}

	cancel()
	select {
	case err := <-served:
		if err != nil {
			t.Fatalf("ServeApprover after cancel = %v, want nil", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("ServeApprover did not stop on ctx cancel")
	}
}
