package nativeproxy

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/curlix-io/curlix/internal/config"
	"github.com/curlix-io/curlix/internal/tunnel"
)

// Regression (2026-12-25 live): agent task green, gateway reporting "no agent
// registered for target", no reconnect log lines. A gateway endpoint that accepts the
// connection and reads the register frame but never acks must not hold the tunnel
// goroutine past tunnelRegisterTimeout -- RunTunnel can only reconnect once
// ServeTunnelConn returns.
func TestServeTunnelConnTimesOutWhenGatewayNeverAcks(t *testing.T) {
	old := tunnelRegisterTimeout
	tunnelRegisterTimeout = 150 * time.Millisecond
	defer func() { tunnelRegisterTimeout = old }()

	agentEnd, gatewayEnd := net.Pipe()
	defer agentEnd.Close()
	defer gatewayEnd.Close()

	gwSess := tunnel.Server(gatewayEnd)
	defer gwSess.Close()
	go func() {
		// Read the register frame, then stay silent: no ack, no heartbeat.
		_, _ = gwSess.NextControl()
	}()

	start := time.Now()
	err := ServeTunnelConn(context.Background(), agentEnd,
		config.NativeProxy{AgentID: "a1", OrgID: "org-1"}, Deps{}, nil)
	if err == nil || !strings.Contains(err.Error(), "did not ack tunnel registration") {
		t.Fatalf("expected registration ack timeout error, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("handshake timeout took too long: %v", elapsed)
	}
}

// A peer that never reads at all (blackholed flow) blocks the register-frame write itself;
// the handshake bound must still return promptly so RunTunnel can redial.
func TestServeTunnelConnTimesOutWhenGatewayNeverReads(t *testing.T) {
	old := tunnelRegisterTimeout
	tunnelRegisterTimeout = 150 * time.Millisecond
	defer func() { tunnelRegisterTimeout = old }()

	agentEnd, gatewayEnd := net.Pipe()
	defer agentEnd.Close()
	defer gatewayEnd.Close()
	// Nobody reads gatewayEnd.

	start := time.Now()
	err := ServeTunnelConn(context.Background(), agentEnd,
		config.NativeProxy{AgentID: "a1", OrgID: "org-1"}, Deps{}, nil)
	if err == nil {
		t.Fatal("expected error when gateway never reads the register frame")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("handshake timeout took too long: %v", elapsed)
	}
}
