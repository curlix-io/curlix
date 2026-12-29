package querytransport

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/test/bufconn"

	queryv1 "github.com/curlix-io/curlix/internal/genpb/curlix/studiogateway/v1"
)

// silentQueryGateway accepts the Connect stream and reads Register, then never sends
// anything. Only the serve watchdog can end this; keepalive is acked by the gRPC layer.
type silentQueryGateway struct {
	queryv1.UnimplementedStudioGatewayServer
	registerFirst bool
}

func (g *silentQueryGateway) Connect(stream queryv1.StudioGateway_ConnectServer) error {
	if _, err := stream.Recv(); err != nil {
		return err
	}
	if g.registerFirst {
		if err := stream.Send(&queryv1.GatewayMessage{
			Msg: &queryv1.GatewayMessage_Registered{Registered: &queryv1.Registered{LeaseId: "lease-1"}},
		}); err != nil {
			return err
		}
	}
	<-stream.Context().Done()
	return stream.Context().Err()
}

func serveAgainstSilentQueryGateway(t *testing.T, registerFirst bool) error {
	t.Helper()
	lis := bufconn.Listen(1024 * 1024)
	srv := grpc.NewServer()
	queryv1.RegisterStudioGatewayServer(srv, &silentQueryGateway{registerFirst: registerFirst})
	go srv.Serve(lis)
	defer srv.Stop()

	conn := dialQueryBufconn(t, lis)
	defer conn.Close()

	c := New(Config{Target: "silent-gateway:8010", TenantID: "org-1", AgentID: "agent-1"},
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return c.serve(ctx, queryv1.NewStudioGatewayClient(conn), true)
}

// Regression (2026-12-25 live): registration lost, then silence with the task still green.
// Mirrors internal/agent/transport's watchdog tests.
func TestServeWatchdogEndsStreamWhenGatewayNeverRegisters(t *testing.T) {
	old := registerTimeout
	registerTimeout = 150 * time.Millisecond
	defer func() { registerTimeout = old }()

	start := time.Now()
	err := serveAgainstSilentQueryGateway(t, false)
	if err == nil || !strings.Contains(err.Error(), "no registration from query gateway") {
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
	err := serveAgainstSilentQueryGateway(t, true)
	if err == nil || !strings.Contains(err.Error(), "no message from query gateway") {
		t.Fatalf("expected silence watchdog error, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("watchdog took too long: %v", elapsed)
	}
}

// Query Run executes in a goroutine: returning on an identity-material failure ends Query
// registration for the life of the process. With Reconnect on it must retry instead.
func TestRunRetriesIdentityMaterialFailureWhenReconnect(t *testing.T) {
	ca := newQueryTestCA(t)
	c := New(Config{
		Target:      "127.0.0.1:0",
		TenantID:    "org-1",
		AgentID:     "agent-1",
		CABundlePEM: ca.pem,
		TLSDir:      t.TempDir(),
		Reconnect:   true,
		MaxBackoff:  5 * time.Millisecond,
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	err := c.Run(ctx)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected Run to keep retrying until ctx deadline, got %v", err)
	}
}
