package transport

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/test/bufconn"

	dispatchv1 "github.com/curlix-io/curlix/internal/genpb/curlix/connector/v1"

	"github.com/curlix-io/curlix/internal/agent"
)

// silentGateway accepts the Connect stream and reads Register, then never sends anything.
// Keepalive would still be acked by the gRPC layer, so only the serve watchdog can end this.
type silentGateway struct {
	dispatchv1.UnimplementedConnectorGatewayServer
	registerFirst bool
}

func (g *silentGateway) Connect(stream dispatchv1.ConnectorGateway_ConnectServer) error {
	if _, err := stream.Recv(); err != nil {
		return err
	}
	if g.registerFirst {
		if err := stream.Send(&dispatchv1.GatewayMessage{
			Msg: &dispatchv1.GatewayMessage_Registered{Registered: &dispatchv1.Registered{SessionId: "sess-1"}},
		}); err != nil {
			return err
		}
	}
	<-stream.Context().Done()
	return stream.Context().Err()
}

func serveAgainstSilentGateway(t *testing.T, registerFirst bool) error {
	t.Helper()
	lis := bufconn.Listen(1024 * 1024)
	srv := grpc.NewServer()
	dispatchv1.RegisterConnectorGatewayServer(srv, &silentGateway{registerFirst: registerFirst})
	go srv.Serve(lis)
	defer srv.Stop()

	conn := dialBufconn(t, srv, lis)
	defer conn.Close()

	c := New(Config{Target: "silent-gateway:8010", TenantID: "org-1", AgentID: "agent-1"},
		agent.NewRegistry(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return c.serve(ctx, dispatchv1.NewConnectorGatewayClient(conn), true, nil)
}

// Regression (2026-12-25 live): agent registered, stream canceled, then silence -- the
// reconnect attempt parked in Recv against an endpoint that never registered it, forever,
// with no log lines. The watchdog must turn that into a bounded, descriptive error so Run
// reconnects with backoff.
func TestServeWatchdogEndsStreamWhenGatewayNeverRegisters(t *testing.T) {
	old := registerTimeout
	registerTimeout = 150 * time.Millisecond
	defer func() { registerTimeout = old }()

	start := time.Now()
	err := serveAgainstSilentGateway(t, false)
	if err == nil || !strings.Contains(err.Error(), "no registration from gateway") {
		t.Fatalf("expected registration watchdog error, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("watchdog took too long: %v", elapsed)
	}
}

func TestServeWatchdogEndsStreamOnGatewaySilenceAfterRegister(t *testing.T) {
	old := gatewaySilenceTimeout
	gatewaySilenceTimeout = 150 * time.Millisecond
	defer func() { gatewaySilenceTimeout = old }()

	start := time.Now()
	err := serveAgainstSilentGateway(t, true)
	if err == nil || !strings.Contains(err.Error(), "no message from gateway") {
		t.Fatalf("expected silence watchdog error, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("watchdog took too long: %v", elapsed)
	}
}

// With Reconnect on, an identity-material failure (CA present, no cert, no enroll token)
// must retry with backoff instead of ending Run: returning drops every other channel in the
// process (main channel) or ends registration permanently (Query goroutine).
func TestRunRetriesIdentityMaterialFailureWhenReconnect(t *testing.T) {
	ca := newTestCA(t)
	c := New(Config{
		Target:      "127.0.0.1:0",
		TenantID:    "org-1",
		AgentID:     "agent-1",
		CABundlePEM: ca.certPEM,
		TLSDir:      t.TempDir(),
		Reconnect:   true,
		MaxBackoff:  5 * time.Millisecond,
	}, agent.NewRegistry(), slog.New(slog.NewTextHandler(io.Discard, nil)))

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	err := c.Run(ctx)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected Run to keep retrying until ctx deadline, got %v", err)
	}
}

// Enroll against a blackholed endpoint (accepts TCP, never speaks -- stale DNS to a dead NLB)
// must fail at enrollTimeout instead of blocking the reconnect loop forever.
func TestEnrollTimesOutOnBlackholedEndpoint(t *testing.T) {
	old := enrollTimeout
	enrollTimeout = 200 * time.Millisecond
	defer func() { enrollTimeout = old }()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			defer conn.Close() // hold open, never respond
		}
	}()

	ca := newTestCA(t)
	c := New(Config{
		Target:       ln.Addr().String(),
		EnrollTarget: ln.Addr().String(),
		TenantID:     "org-1",
		AgentID:      "agent-1",
		CABundlePEM:  ca.certPEM,
	}, agent.NewRegistry(), slog.New(slog.NewTextHandler(io.Discard, nil)))

	start := time.Now()
	if _, err := c.enrollWithToken(context.Background(), "token"); err == nil {
		t.Fatal("expected enroll to fail against blackholed endpoint")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("enroll took too long: %v", elapsed)
	}
}
