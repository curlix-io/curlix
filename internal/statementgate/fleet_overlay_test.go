package statementgate

import (
	"context"
	"errors"
	"testing"

	"github.com/curlix-io/curlix/internal/analyzer"
	"github.com/curlix-io/curlix/internal/fleet"
)

func TestFleetOverlayTightensGateLive(t *testing.T) {
	fleet.ResetForTest()
	defer fleet.ResetForTest()
	// Local gate: block-only at 90, no approver.
	g, err := New(Config{BlockAt: 90}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	req := func(score int, summary string) Request {
		return Request{Protocol: "postgres", Summary: summary, Hash: "abc",
			Risk: analyzer.Result{Score: score}}
	}
	if err := g.CheckRequest(context.Background(), req(50, "SELECT 1")); err != nil {
		t.Fatalf("score 50 under local block 90 must allow: %v", err)
	}
	// Central config tightens block to 40 and denies a word: live.
	fleet.SetApplied(fleet.Effective{BlockAt: 40, DenyWords: []string{"vacuum"}}, "v1")
	if err := g.CheckRequest(context.Background(), req(50, "SELECT 1")); !errors.Is(err, ErrBlocked) {
		t.Fatalf("fleet block_at 40 must block score 50: %v", err)
	}
	if err := g.CheckRequest(context.Background(), req(0, "VACUUM ANALYZE t")); !errors.Is(err, ErrBlocked) {
		t.Fatalf("fleet deny word must block: %v", err)
	}
	// PluginText is judged when present (SQL path), summary otherwise.
	r := req(0, "value-free summary")
	r.PluginText = "select * from t; vacuum"
	if err := g.CheckRequest(context.Background(), r); !errors.Is(err, ErrBlocked) {
		t.Fatalf("deny word in PluginText must block: %v", err)
	}
	if err := g.CheckRequest(context.Background(), req(10, "SELECT 1")); err != nil {
		t.Fatalf("below tightened block must allow: %v", err)
	}
	// Central hold with no approver fails closed.
	fleet.SetApplied(fleet.Effective{HoldAt: 10}, "v2")
	if err := g.CheckRequest(context.Background(), req(20, "SELECT 1")); !errors.Is(err, ErrBlocked) {
		t.Fatalf("fleet hold without approver must fail closed: %v", err)
	}
	// Never loosens: overlay weaker than local leaves local in force.
	fleet.SetApplied(fleet.Effective{BlockAt: 99, HoldAt: 95}, "v3")
	if err := g.CheckRequest(context.Background(), req(92, "SELECT 1")); !errors.Is(err, ErrBlocked) {
		t.Fatalf("local block 90 must still block score 92: %v", err)
	}
}

func TestFleetOverlayGovernsRecordOnlyGate(t *testing.T) {
	fleet.ResetForTest()
	defer fleet.ResetForTest()
	g, err := New(Config{AllowForceOnly: true, ForceOnlyNoApprover: true, RecordOnly: true}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	req := Request{Protocol: "postgres", Summary: "SELECT 1", Hash: "abc",
		Risk: analyzer.Result{Score: 50}}
	if err := g.CheckRequest(context.Background(), req); err != nil {
		t.Fatalf("record-only without fleet must allow: %v", err)
	}
	fleet.SetApplied(fleet.Effective{BlockAt: 40}, "v1")
	if err := g.CheckRequest(context.Background(), req); !errors.Is(err, ErrBlocked) {
		t.Fatalf("fleet overlay must govern record-only gate: %v", err)
	}
}
