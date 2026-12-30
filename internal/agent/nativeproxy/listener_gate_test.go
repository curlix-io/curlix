package nativeproxy

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/curlix-io/curlix/internal/config"
	"github.com/curlix-io/curlix/internal/identity"
	"github.com/curlix-io/curlix/internal/listeneropts"
	"github.com/curlix-io/curlix/internal/safetyrules"
	"github.com/curlix-io/curlix/internal/statementgate"
	"github.com/curlix-io/curlix/internal/tunnel"
	"github.com/curlix-io/curlix/internal/wire"
	"github.com/curlix-io/curlix/internal/wire/k8sapi"
)

func TestRejectHTTPOnlyOpts(t *testing.T) {
	if err := rejectHTTPOnlyOpts("db", listeneropts.Options{
		Labels: map[string]string{"env": "prod"},
	}); err != nil {
		t.Fatal(err)
	}
	for i, opts := range []listeneropts.Options{
		{IdentityHeader: "X-User"},
		{GoogleIdentity: &identity.GoogleConfig{Audience: "x"}},
		{MaskOverride: &listeneropts.MaskOverride{Entities: []string{"EMAIL_ADDRESS"}}},
		{CredentialPool: &listeneropts.PoolConfig{Credentials: []listeneropts.PoolCredential{
			{Name: "a", Token: "x"}, {Name: "b", Token: "y"}}}},
	} {
		if err := rejectHTTPOnlyOpts("db", opts); err == nil {
			t.Errorf("bad %d", i)
		}
	}
}

func TestListenerGateCloneAndBuild(t *testing.T) {
	ctx := context.Background()
	cfg := config.NativeProxy{StatementGateJSON: `{"approverToken":"approver-token-123456","approverListen":"127.0.0.1:0","rules":[{"name":"g","type":"table","table":"payments"}]}`}
	gate, err := statementgate.ParseConfig(cfg.StatementGateJSON)
	if err != nil {
		t.Fatal(err)
	}
	shared, err := statementgate.New(*gate, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	override := &safetyrules.Policy{Rules: []safetyrules.Rule{
		{Name: "o", Type: safetyrules.TypeTable, Table: "orders"}}}
	clone, built, err := listenerGate(ctx, shared, cfg, listeneropts.Options{
		PolicyOverride: override, Labels: map[string]string{"env": "prod"}}, nil)
	if err != nil || built || clone == nil {
		t.Fatalf("clone %v %v %v", clone, built, err)
	}
	if err := clone.Check(ctx, "postgres", "SELECT * FROM orders"); err == nil {
		t.Fatal("override rule must deny on clone")
	}
	if err := shared.Check(ctx, "postgres", "SELECT * FROM orders"); err != nil {
		t.Fatalf("override leaked: %v", err)
	}
	// No override/labels: shared gate as-is.
	same, built, err := listenerGate(ctx, shared, cfg, listeneropts.Options{}, nil)
	if err != nil || built || same != shared {
		t.Fatal("passthrough")
	}
	// Nil shared gate + override builds from global approver fields.
	builtGate, built, err := listenerGate(ctx, nil, cfg, listeneropts.Options{
		PolicyOverride: override}, nil)
	if err != nil || !built || builtGate == nil || !builtGate.HasApprover() {
		t.Fatalf("built %v %v %v", builtGate, built, err)
	}
	serveBuiltApprover(ctx, builtGate, nil)
	serveBuiltApprover(ctx, nil, nil)
	// Loosening override is an error.
	loose := &safetyrules.Policy{Mode: safetyrules.ModeObserve, Rules: override.Rules}
	if _, _, err := listenerGate(ctx, shared, cfg, listeneropts.Options{PolicyOverride: loose}, nil); err == nil {
		t.Fatal("loosening override")
	}
	// Effective policy merge + bad JSON.
	policy, err := effectiveListenerPolicy(cfg, listeneropts.Options{PolicyOverride: override})
	if err != nil || len(policy.Rules) != 2 {
		t.Fatalf("effective %+v %v", policy, err)
	}
	if _, err := effectiveListenerPolicy(config.NativeProxy{StatementGateJSON: "{"}, listeneropts.Options{}); err == nil {
		t.Fatal("bad gate JSON")
	}
	if _, _, err := listenerGate(ctx, nil, config.NativeProxy{StatementGateJSON: "{"},
		listeneropts.Options{PolicyOverride: override}, nil); err == nil {
		t.Fatal("bad gate JSON build")
	}
}

func TestRunListenerRejectsPoolOnDatabase(t *testing.T) {
	cfg := config.NativeProxy{
		DBType: "postgres", ListenAddr: "127.0.0.1:0", UpstreamAddr: "db:5432",
		ListenerOptions: map[string]listeneropts.Options{
			"postgres": {CredentialPool: &listeneropts.PoolConfig{Credentials: []listeneropts.PoolCredential{
				{Name: "a", Token: "x"}, {Name: "b", Token: "y"}}}},
		},
	}
	err := RunListener(context.Background(), cfg, nil)
	if err == nil || !strings.Contains(err.Error(), "credential_pool") {
		t.Fatalf("pool on db = %v", err)
	}
}

func TestPrepareK8sGateBuiltOnceShared(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cfg := config.NativeProxy{
		StatementGateJSON: `{"approverToken":"approver-token-123456","approverListen":"127.0.0.1:0"}`,
		ListenerOptions: map[string]listeneropts.Options{
			"kubernetes": {
				Labels: map[string]string{"env": "prod"},
				PolicyOverride: &safetyrules.Policy{Rules: []safetyrules.Rule{
					{Name: "hold-secrets", Type: safetyrules.TypeKubernetes, Verb: "get", Resource: "secrets", Action: safetyrules.ActionHold}}},
			},
		},
	}
	gate, policy, err := prepareK8sGate(ctx, cfg, nil, nil, nil)
	if err != nil || gate == nil || !gate.HasApprover() || len(policy.Rules) != 1 {
		t.Fatalf("prepare %v %+v %v", gate, policy, err)
	}
	// Attaching the prepared gate to many engines never rebuilds
	// or re-merges (which would reject the override rule name).
	for i := 0; i < 3; i++ {
		engine := k8sapi.New(nil)
		if err := attachK8sPolicy(engine, cfg, gate); err != nil {
			t.Fatalf("attach %d: %v", i, err)
		}
	}
	// Policy-free listener: nil gate, no error.
	gate, policy, err = prepareK8sGate(ctx, config.NativeProxy{}, nil, nil, nil)
	if err != nil || gate != nil || !policy.Empty() {
		t.Fatalf("policy-free %v %+v %v", gate, policy, err)
	}
	// Pool on kubernetes rejected at prepare time.
	bad := config.NativeProxy{ListenerOptions: map[string]listeneropts.Options{
		"kubernetes": {CredentialPool: &listeneropts.PoolConfig{Credentials: []listeneropts.PoolCredential{
			{Name: "a", Token: "x"}, {Name: "b", Token: "y"}}}}}}
	if _, _, err := prepareK8sGate(ctx, bad, nil, nil, nil); err == nil {
		t.Fatal("pool on kubernetes must fail")
	}
}

func TestListenerGateLabelsOnlyAndLogger(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// Labels only, no shared gate, no override: nil gate.
	gate, built, err := listenerGate(ctx, nil, config.NativeProxy{},
		listeneropts.Options{Labels: map[string]string{"env": "prod"}}, nil)
	if err != nil || built || gate != nil {
		t.Fatalf("labels only %v %v %v", gate, built, err)
	}
	// Built gate with a logger.
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := config.NativeProxy{StatementGateJSON: `{"approverToken":"approver-token-123456","approverListen":"127.0.0.1:0"}`}
	gate, built, err = listenerGate(ctx, nil, cfg, listeneropts.Options{
		PolicyOverride: &safetyrules.Policy{Rules: []safetyrules.Rule{
			{Name: "o", Type: safetyrules.TypeTable, Table: "orders"}}}}, logger)
	if err != nil || !built || gate == nil {
		t.Fatalf("built with logger %v %v %v", gate, built, err)
	}
	// Approver bind failure is logged, not fatal to the caller.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	busy, err := statementgate.New(statementgate.Config{
		ApproverToken: "approver-token-123456", ApproverListen: ln.Addr().String(),
		AllowForceOnly: true,
		Rules:          []safetyrules.Rule{{Name: "o", Type: safetyrules.TypeTable, Table: "orders"}},
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var buf bytes.Buffer
	serveBuiltApprover(ctx, busy, slog.New(slog.NewTextHandler(&lockedBuffer{mu: &mu, buf: &buf}, nil)))
	deadline := time.Now().Add(2 * time.Second)
	for {
		mu.Lock()
		logged := strings.Contains(buf.String(), "approver API failed")
		mu.Unlock()
		if logged || time.Now().After(deadline) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if !strings.Contains(buf.String(), "approver API failed") {
		t.Fatalf("bind failure not logged: %s", buf.String())
	}
}

func TestPrepareK8sGateErrors(t *testing.T) {
	ctx := context.Background()
	override := &safetyrules.Policy{Rules: []safetyrules.Rule{
		{Name: "k", Type: safetyrules.TypeKubernetes, Verb: "delete", Resource: "secrets"}}}
	withOverride := func(gateJSON string) config.NativeProxy {
		return config.NativeProxy{StatementGateJSON: gateJSON,
			ListenerOptions: map[string]listeneropts.Options{"kubernetes": {PolicyOverride: override}}}
	}
	// Bad gate JSON: effective policy fails.
	if _, _, err := prepareK8sGate(ctx, withOverride("{"), nil, nil, nil); err == nil {
		t.Fatal("bad JSON")
	}
	// Global hold rule with no approver: shared-gate build fails.
	holdJSON := `{"rules":[{"name":"h","type":"kubernetes","verb":"delete","action":"hold"}]}`
	if _, _, err := prepareK8sGate(ctx, withOverride(holdJSON), nil, nil, nil); err == nil {
		t.Fatal("hold without approver")
	}
	// Loosening override against a shared enforced gate.
	shared, err := statementgate.New(statementgate.Config{
		ApproverToken: "approver-token-123456", ApproverListen: "127.0.0.1:0",
		Rules: []safetyrules.Rule{{Name: "g", Type: safetyrules.TypeKubernetes, Verb: "delete"}},
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	loose := config.NativeProxy{ListenerOptions: map[string]listeneropts.Options{
		"kubernetes": {PolicyOverride: &safetyrules.Policy{Mode: safetyrules.ModeObserve, Rules: override.Rules}}}}
	if _, _, err := prepareK8sGate(ctx, loose, shared, nil, nil); err == nil {
		t.Fatal("loosening override")
	}
	// Attach with a loosening override fails closed.
	if err := attachK8sPolicy(k8sapi.New(nil), config.NativeProxy{
		StatementGateJSON: `{"rules":[{"name":"g","type":"kubernetes","verb":"delete"}]}`,
		ListenerOptions:   loose.ListenerOptions,
	}, nil); err == nil {
		t.Fatal("attach loosening override")
	}
	// Bad fleet settings env.
	t.Setenv(config.FleetEnvKey, "{")
	if _, _, err := prepareK8sGate(ctx, withOverride(`{"approverToken":"approver-token-123456","approverListen":"127.0.0.1:0"}`), nil, nil, nil); err == nil ||
		!strings.Contains(err.Error(), config.FleetEnvKey) {
		t.Fatalf("bad fleet settings err=%v", err)
	}
}

func TestRunTunnelK8sGateErrorAndRunListenerOverride(t *testing.T) {
	// Tunnel: pool on kubernetes fails startup via prepareK8sGate.
	cfg := config.NativeProxy{GatewayAddr: "127.0.0.1:1",
		ListenerOptions: map[string]listeneropts.Options{
			"kubernetes": {CredentialPool: &listeneropts.PoolConfig{Credentials: []listeneropts.PoolCredential{
				{Name: "a", Token: "x"}, {Name: "b", Token: "y"}}}}}}
	if err := RunTunnel(context.Background(), cfg, Deps{Engine: func(string) (wire.Engine, error) { return nil, nil }}, nil); err == nil {
		t.Fatal("tunnel k8s pool must fail")
	}
	// Listener: override-only gate is built and its approver served.
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- RunListener(ctx, config.NativeProxy{
			DBType: "postgres", ListenAddr: "127.0.0.1:0", UpstreamAddr: "db.internal:5432",
			StatementGateJSON: `{"approverToken":"approver-token-123456","approverListen":"127.0.0.1:0"}`,
			ListenerOptions: map[string]listeneropts.Options{
				"postgres": {Labels: map[string]string{"env": "prod"},
					PolicyOverride: &safetyrules.Policy{Rules: []safetyrules.Rule{
						{Name: "o", Type: safetyrules.TypeTable, Table: "orders"}}}}},
		}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	}()
	time.Sleep(200 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("RunListener override = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("RunListener did not stop")
	}
	// Listener: loosening override fails startup.
	err := RunListener(context.Background(), config.NativeProxy{
		DBType: "postgres", ListenAddr: "127.0.0.1:0", UpstreamAddr: "db.internal:5432",
		StatementGateJSON: `{"approverToken":"approver-token-123456","approverListen":"127.0.0.1:0","rules":[{"name":"g","type":"table","table":"payments"}]}`,
		ListenerOptions: map[string]listeneropts.Options{
			"postgres": {PolicyOverride: &safetyrules.Policy{Mode: safetyrules.ModeObserve,
				Rules: []safetyrules.Rule{{Name: "o", Type: safetyrules.TypeTable, Table: "orders"}}}}},
	}, nil)
	if err == nil {
		t.Fatal("loosening listener override must fail")
	}
}

func TestRunK8sListenerPrepareErrorAndListenerGateLoosening(t *testing.T) {
	certPEM, keyPEM, err := selfSignedCertPEMForTest(t)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.NativeProxy{
		K8sAPIListenAddr: "127.0.0.1:0", K8sClientTLSCertPEM: certPEM, K8sClientTLSKeyPEM: keyPEM,
		K8sCredentialExchangeURL: "http://127.0.0.1:0",
		StatementGateJSON:        `{"approverToken":"approver-token-123456","approverListen":"127.0.0.1:0","rules":[{"name":"g","type":"kubernetes","verb":"delete"}]}`,
		ListenerOptions: map[string]listeneropts.Options{
			"kubernetes": {PolicyOverride: &safetyrules.Policy{Mode: safetyrules.ModeObserve,
				Rules: []safetyrules.Rule{{Name: "o", Type: safetyrules.TypeKubernetes, Verb: "get"}}}}},
	}
	if err := RunK8sAPIListener(context.Background(), cfg, nil); err == nil {
		t.Fatal("loosening k8s override must fail startup")
	}
	// listenerGate with no shared gate: loosening vs global base.
	if _, _, err := listenerGate(context.Background(), nil, cfg,
		cfg.ListenerOptions["kubernetes"], nil); err == nil {
		t.Fatal("listenerGate loosening must fail")
	}
}

func TestServeK8sStreamAttachPolicyError(t *testing.T) {
	certPEM, keyPEM, err := selfSignedCertPEMForTest(t)
	if err != nil {
		t.Fatal(err)
	}
	upstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	go func() {
		for {
			conn, err := upstream.Accept()
			if err != nil {
				return
			}
			conn.Close()
		}
	}()
	st, cleanup := openK8sStream(t)
	defer cleanup()
	cfg := config.NativeProxy{
		K8sClientTLSCertPEM: certPEM, K8sClientTLSKeyPEM: keyPEM,
		K8sCredentialExchangeURL: "http://127.0.0.1:0",
		StatementGateJSON:        `{"rules":[{"name":"g","type":"kubernetes","verb":"delete"}]}`,
		ListenerOptions: map[string]listeneropts.Options{
			"kubernetes": {PolicyOverride: &safetyrules.Policy{Mode: safetyrules.ModeObserve,
				Rules: []safetyrules.Rule{{Name: "o", Type: safetyrules.TypeKubernetes, Verb: "get"}}}}},
	}
	// serveK8sStream handles the connection in a goroutine; wait
	// for its log line with a synchronized buffer.
	var mu sync.Mutex
	var buf bytes.Buffer
	serveK8sStream(context.Background(), st, nil,
		tunnel.OpenMeta{Target: "cluster", Addr: upstream.Addr().String()}, cfg,
		slog.New(slog.NewTextHandler(&lockedBuffer{mu: &mu, buf: &buf}, nil)))
	deadline := time.Now().Add(5 * time.Second)
	for {
		mu.Lock()
		logged := strings.Contains(buf.String(), "kubernetes Safety Rules")
		mu.Unlock()
		if logged {
			break
		}
		if time.Now().After(deadline) {
			mu.Lock()
			defer mu.Unlock()
			t.Fatalf("attach error log: %s", buf.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

type lockedBuffer struct {
	mu  *sync.Mutex
	buf *bytes.Buffer
}

func (w *lockedBuffer) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}

// Per-connection attach failure in the standalone listener fails
// closed: the connection is dropped, never proxied ungoverned.
func TestRunK8sAPIListenerAttachErrorFailsClosed(t *testing.T) {
	certPEM, keyPEM, err := selfSignedCertPEMForTest(t)
	if err != nil {
		t.Fatal(err)
	}
	upstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	go func() {
		for {
			conn, err := upstream.Accept()
			if err != nil {
				return
			}
			conn.Close()
		}
	}()
	old := attachK8sPolicyFn
	attachK8sPolicyFn = func(*k8sapi.Engine, config.NativeProxy, *statementgate.Gate) error {
		return errors.New("attach boom")
	}
	defer func() { attachK8sPolicyFn = old }()
	buf := &syncBuffer{}
	cfg := config.NativeProxy{
		K8sAPIListenAddr:         freeTCPAddr(t),
		K8sAPIUpstreamAddr:       upstream.Addr().String(),
		K8sClientTLSCertPEM:      certPEM,
		K8sClientTLSKeyPEM:       keyPEM,
		K8sCredentialExchangeURL: "http://127.0.0.1:0",
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- RunK8sAPIListener(ctx, cfg, slog.New(slog.NewTextHandler(buf, nil))) }()
	covWaitFor(t, "listener startup", func() bool {
		return strings.Contains(buf.String(), "k8s API listener")
	})
	conn, err := net.Dial("tcp", cfg.K8sAPIListenAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	covWaitFor(t, "attach error log", func() bool {
		return strings.Contains(buf.String(), "k8s API proxy Safety Rules: attach boom")
	})
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("listener did not stop")
	}
}
