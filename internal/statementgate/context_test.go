package statementgate

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/curlix-io/curlix/internal/analyzer"
	"github.com/curlix-io/curlix/internal/safetyrules"
)

func TestGateRuleContextTypes(t *testing.T) {
	var audit bytes.Buffer
	g := rulesGate(t, Config{Rules: []safetyrules.Rule{
		{Name: "tool", Type: safetyrules.TypeMCPTool, Tool: "delete_*"},
		{Name: "ssh", Type: safetyrules.TypeSSHCommand, Command: "sudo *"},
		{Name: "k8s", Type: safetyrules.TypeKubernetes, Verb: "delete", Namespace: "prod"},
		{Name: "label", Type: safetyrules.TypeMetadata, Key: "env", Value: "prod"},
	}}, &audit)
	ctx := context.Background()
	req := func(c safetyrules.Context) Request {
		return Request{Protocol: "test", Summary: "summary", Hash: "h", RuleContext: c}
	}
	if err := g.CheckRequest(ctx, req(safetyrules.Context{Tool: "delete_user"})); !errors.Is(err, ErrBlocked) {
		t.Fatalf("tool deny: %v", err)
	}
	if err := g.CheckRequest(ctx, req(safetyrules.Context{Tool: "read_user"})); err != nil {
		t.Fatalf("tool allow: %v", err)
	}
	if err := g.CheckRequest(ctx, req(safetyrules.Context{Command: "sudo reboot"})); !errors.Is(err, ErrBlocked) {
		t.Fatalf("ssh deny: %v", err)
	}
	if strings.Contains(audit.String(), "sudo reboot") {
		t.Fatal("audit leaks command")
	}
	if err := g.CheckRequest(ctx, req(safetyrules.Context{Kubernetes: true, Verb: "delete", Resource: "pods", Namespace: "prod"})); !errors.Is(err, ErrBlocked) {
		t.Fatalf("k8s deny: %v", err)
	}
	// Labels feed metadata rules; caller metadata cannot spoof protocol.
	r := req(safetyrules.Context{})
	r.Labels = map[string]string{"env": "prod"}
	r.Metadata = map[string]string{"protocol": "spoofed"}
	if err := g.CheckRequest(ctx, r); !errors.Is(err, ErrBlocked) {
		t.Fatalf("label deny: %v", err)
	}
	// Per-request override: additive deny; loosening observe rejected.
	r = req(safetyrules.Context{Tool: "read_user"})
	r.PolicyOverride = &safetyrules.Policy{Rules: []safetyrules.Rule{
		{Name: "extra", Type: safetyrules.TypeMCPTool, Tool: "read_*"}}}
	if err := g.CheckRequest(ctx, r); !errors.Is(err, ErrBlocked) {
		t.Fatalf("override deny: %v", err)
	}
	r.PolicyOverride = &safetyrules.Policy{Mode: safetyrules.ModeObserve, Rules: []safetyrules.Rule{
		{Name: "extra", Type: safetyrules.TypeMCPTool, Tool: "read_*"}}}
	if err := g.CheckRequest(ctx, r); !errors.Is(err, ErrBlocked) {
		t.Fatalf("loosening override must fail closed: %v", err)
	}
}

func TestGateObserveNewTypes(t *testing.T) {
	var audit bytes.Buffer
	g := rulesGate(t, Config{Mode: safetyrules.ModeObserve, Rules: []safetyrules.Rule{
		{Name: "tool", Type: safetyrules.TypeMCPTool, Tool: "delete_*"},
		{Name: "ssh-hold", Type: safetyrules.TypeSSHCommand, Command: "sudo *", Action: safetyrules.ActionHold},
	}}, &audit)
	if err := g.CheckRequest(context.Background(), Request{
		Protocol: "mcp", Summary: "s", Hash: "h",
		RuleContext: safetyrules.Context{Tool: "delete_x"},
	}); err != nil {
		t.Fatalf("observe forwards: %v", err)
	}
	if !strings.Contains(audit.String(), `"decision":"would_deny"`) {
		t.Fatalf("audit %s", audit.String())
	}
}

func TestGateWithListenerClone(t *testing.T) {
	var audit bytes.Buffer
	g := rulesGate(t, Config{
		Rules:         []safetyrules.Rule{{Name: "g", Type: safetyrules.TypeTable, Table: "payments"}},
		ApproverToken: "approver-token-123456", ApproverListen: "127.0.0.1:0", ApprovalTTL: "5s",
	}, &audit)
	override := &safetyrules.Policy{Rules: []safetyrules.Rule{
		{Name: "o", Type: safetyrules.TypeSSHCommand, Command: "sudo *", Action: safetyrules.ActionHold}}}
	clone, err := g.WithListener(override, map[string]string{"env": "prod"}, Config{})
	if err != nil {
		t.Fatal(err)
	}
	if clone.Labels()["env"] != "prod" || g.Labels() != nil {
		t.Fatal("labels")
	}
	// Hold via clone is decidable through the parent approver state.
	done := make(chan error, 1)
	go func() {
		done <- clone.CheckRequest(context.Background(), Request{
			Protocol: "ssh", Summary: "ssh exec", Hash: "h1",
			Risk: analyzer.Result{}, RuleContext: safetyrules.Context{Command: "sudo ls"},
		})
	}()
	deadline := time.Now().Add(2 * time.Second)
	for g.PendingCount() != 1 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if g.PendingCount() != 1 {
		t.Fatal("clone hold not visible to parent")
	}
	g.mu.Lock()
	var id string
	for k := range g.pending {
		id = k
	}
	g.mu.Unlock()
	if !g.decide(id, "approved") {
		t.Fatal("decide")
	}
	if err := <-done; err != nil {
		t.Fatalf("approved hold: %v", err)
	}
	if !strings.Contains(audit.String(), `"env":"prod"`) {
		t.Fatalf("audit labels missing: %s", audit.String())
	}
	// Global rule still applies on clone; override does not leak to parent.
	if err := clone.Check(context.Background(), "postgres", "SELECT * FROM payments"); !errors.Is(err, ErrBlocked) {
		t.Fatalf("global on clone: %v", err)
	}
	if err := g.CheckRequest(context.Background(), Request{
		Protocol: "ssh", Summary: "s", Hash: "h",
		RuleContext: safetyrules.Context{Command: "sudo ls"},
	}); err != nil {
		t.Fatalf("override leaked to parent: %v", err)
	}
	// Loosening / redefining overrides are startup errors.
	if _, err := g.WithListener(&safetyrules.Policy{Mode: safetyrules.ModeObserve, Rules: override.Rules}, nil, Config{}); err == nil {
		t.Fatal("observe override")
	}
	if _, err := g.WithListener(&safetyrules.Policy{Rules: []safetyrules.Rule{
		{Name: "g", Type: safetyrules.TypeTable, Table: "x"}}}, nil, Config{}); err == nil {
		t.Fatal("redefine override")
	}
	// No override: clone shares everything, labels only.
	plain, err := g.WithListener(nil, map[string]string{"env": "dev"}, Config{})
	if err != nil || plain.Labels()["env"] != "dev" {
		t.Fatalf("plain clone %v %v", plain, err)
	}
}

func TestGateWithListenerNilGate(t *testing.T) {
	var g *Gate
	clone, err := g.WithListener(nil, nil, Config{})
	if clone != nil || err != nil {
		t.Fatalf("nil/no override: %v %v", clone, err)
	}
	deny := &safetyrules.Policy{Rules: []safetyrules.Rule{
		{Name: "d", Type: safetyrules.TypeKubernetes, Verb: "delete"}}}
	clone, err = g.WithListener(deny, map[string]string{"env": "prod"}, Config{})
	if err != nil || clone == nil {
		t.Fatalf("nil/deny: %v %v", clone, err)
	}
	if err := clone.CheckRequest(context.Background(), Request{
		Protocol: "kubernetes", Summary: "s", Hash: "h",
		RuleContext: safetyrules.Context{Kubernetes: true, Verb: "delete", Resource: "pods"},
	}); !errors.Is(err, ErrBlocked) {
		t.Fatalf("built gate deny: %v", err)
	}
	// Hold override with no approver in base: startup error.
	hold := &safetyrules.Policy{Rules: []safetyrules.Rule{
		{Name: "h", Type: safetyrules.TypeSSHCommand, Command: "sudo *", Action: safetyrules.ActionHold}}}
	if _, err := g.WithListener(hold, nil, Config{}); err == nil {
		t.Fatal("hold without approver")
	}
	clone, err = g.WithListener(hold, nil, Config{
		ApproverToken: "approver-token-123456", ApproverListen: "127.0.0.1:0"})
	if err != nil || !clone.HasApprover() {
		t.Fatalf("hold with approver: %v", err)
	}
	// Hold override on a gate without approver: startup error.
	noApprover := rulesGate(t, Config{Rules: []safetyrules.Rule{
		{Name: "g", Type: safetyrules.TypeTable, Table: "t"}}}, nil)
	if _, err := noApprover.WithListener(hold, nil, Config{}); err == nil {
		t.Fatal("clone hold without approver")
	}
}

func TestGateLabelsNilAndRuleContextMetadata(t *testing.T) {
	var nilGate *Gate
	if nilGate.Labels() != nil {
		t.Fatal("nil gate labels")
	}
	g, err := New(Config{
		ApproverToken: "approver-token-123456", ApproverListen: "127.0.0.1:0",
		Rules: []safetyrules.Rule{{Name: "m", Type: safetyrules.TypeMetadata, Key: "env", Value: "prod"}},
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	err = g.CheckRequest(context.Background(), Request{
		Protocol: "postgres", Summary: "SELECT 1", Hash: "h",
		RuleContext: safetyrules.Context{Metadata: map[string]string{"env": "prod"}},
	})
	if err == nil {
		t.Fatal("rule-context metadata must deny")
	}
	// Nil gate + observe override loosening an enforced base policy.
	base := Config{Rules: []safetyrules.Rule{{Name: "g", Type: safetyrules.TypeTable, Table: "payments"}}}
	loose := &safetyrules.Policy{Mode: safetyrules.ModeObserve,
		Rules: []safetyrules.Rule{{Name: "o", Type: safetyrules.TypeTable, Table: "orders"}}}
	if _, err := nilGate.WithListener(loose, nil, base); err == nil {
		t.Fatal("loosening override on nil gate must fail")
	}
}
