package statementgate

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/curlix-io/curlix/internal/analyzer"
)

func TestCheckRequestForceHoldApproveRejectExpire(t *testing.T) {
	for _, action := range []string{"approve", "reject"} {
		g := testGate(t)
		done := make(chan error, 1)
		go func() {
			done <- g.CheckRequest(context.Background(), Request{
				Protocol: "mongodb", Summary: "mongodb delete app.users documents=1",
				Hash: HashBytes([]byte("raw")), Risk: analyzer.AnalyzeMongo(analyzer.MongoShape{Name: "delete"}),
				Force: analyzer.ActionHold,
			})
		}()
		deadline := time.Now().Add(2 * time.Second)
		for g.PendingCount() != 1 {
			if time.Now().After(deadline) {
				t.Fatal("request was not held")
			}
			time.Sleep(5 * time.Millisecond)
		}
		g.mu.Lock()
		var id string
		for k := range g.pending {
			id = k
		}
		g.mu.Unlock()
		if !g.decide(id, map[string]string{"approve": "approved", "reject": "rejected"}[action]) {
			t.Fatal("decide failed")
		}
		err := <-done
		if action == "approve" && err != nil {
			t.Fatalf("approved must allow: %v", err)
		}
		if action == "reject" && !errors.Is(err, ErrBlocked) {
			t.Fatalf("rejected must block: %v", err)
		}
	}
}

func TestCheckRequestForceBlockAndNoApprover(t *testing.T) {
	g := testGate(t)
	err := g.CheckRequest(context.Background(), Request{
		Protocol: "grpc", Summary: "grpc /a.B/DeleteC", Hash: "abc",
		Risk: analyzer.Result{Score: 10, Level: "low"}, Force: analyzer.ActionBlock,
	})
	if !errors.Is(err, ErrBlocked) {
		t.Fatalf("force block: %v", err)
	}
	// BlockAt wins over a forced hold.
	err = g.CheckRequest(context.Background(), Request{
		Protocol: "grpc", Summary: "x", Hash: "abc",
		Risk: analyzer.Result{Score: 95, Level: "critical"}, Force: analyzer.ActionHold,
	})
	if !errors.Is(err, ErrBlocked) || g.PendingCount() != 0 {
		t.Fatalf("blockAt must win over force hold: %v pending=%d", err, g.PendingCount())
	}
	// Hold with no approver configured fails closed immediately.
	noApprover, err := New(Config{BlockAt: 90}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	err = noApprover.CheckRequest(context.Background(), Request{
		Protocol: "mongodb", Summary: "mongodb insert app.users", Hash: "abc",
		Risk: analyzer.Result{Score: 25, Level: "medium"}, Force: analyzer.ActionHold,
	})
	if !errors.Is(err, ErrBlocked) {
		t.Fatalf("hold without approver must fail closed: %v", err)
	}
	var nilGate *Gate
	if err := nilGate.CheckRequest(context.Background(), Request{Force: analyzer.ActionBlock}); err != nil {
		t.Fatal("nil gate is disabled")
	}
}

func TestCheckRequestAuditHasNoPayload(t *testing.T) {
	var buf bytes.Buffer
	g, err := New(Config{HoldAt: 25, BlockAt: 90, ApproverToken: "approver-token-123456", ApproverListen: "127.0.0.1:0"},
		slog.New(slog.NewJSONHandler(&buf, nil)), nil)
	if err != nil {
		t.Fatal(err)
	}
	secret := "person@example.com"
	err = g.CheckRequest(context.Background(), Request{
		Protocol: "mongodb", Summary: "mongodb find app.users",
		Hash: HashBytes([]byte(secret)), Risk: analyzer.Result{Score: 5, Level: "low"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), secret) {
		t.Fatalf("audit leaked payload: %s", buf.String())
	}
	if !strings.Contains(buf.String(), HashBytes([]byte(secret))) {
		t.Fatalf("audit missing hash: %s", buf.String())
	}
}

func TestAllowForceOnlyValidation(t *testing.T) {
	if _, err := New(Config{AllowForceOnly: true}, nil, nil); err == nil {
		t.Fatal("force-only gate without approver must fail validation")
	}
	g, err := New(Config{AllowForceOnly: true, ApproverToken: "approver-token-123456", ApproverListen: "127.0.0.1:0"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := g.CheckRequest(context.Background(), Request{Protocol: "grpc", Summary: "x", Hash: "h"}); err != nil {
		t.Fatalf("no force + no thresholds must allow: %v", err)
	}
}
