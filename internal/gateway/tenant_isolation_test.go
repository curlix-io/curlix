package gateway

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/curlix-io/curlix/internal/tunnel"
)

// Shared (SNI org resolution) listener: absent SNI must fail closed, not
// fall back to the static org — otherwise a client of any tenant could
// have its credentials presented to the static org's agent.
func TestServeClient_SharedListenerRejectsAbsentSNI(t *testing.T) {
	g := New(silentLogger())
	g.SetSNIOrgResolution(true)
	gw, client := net.Pipe()
	defer client.Close()
	go func() { _, _ = client.Write([]byte("plaintext, no tls at all")) }()
	if err := g.ServeClient(gw, "org-1", "db"); !errors.Is(err, ErrSNIOrgRequired) {
		t.Fatalf("want ErrSNIOrgRequired, got %v", err)
	}
}

// Explicit single-tenant listener (SNI resolution off): the static org
// remains authoritative, so the same plaintext client reaches the static
// org's routing (here: no agent) instead of an SNI rejection.
func TestServeClient_SingleTenantStaticOrgPreserved(t *testing.T) {
	g := New(silentLogger())
	gw, client := net.Pipe()
	defer client.Close()
	if err := g.ServeClient(gw, "org-1", "db"); !errors.Is(err, ErrNoAgent) {
		t.Fatalf("want ErrNoAgent for static org, got %v", err)
	}
}

func TestRegister_DuplicateDifferentAgentRejected(t *testing.T) {
	g := New(silentLogger())
	_, gw1 := net.Pipe()
	defer gw1.Close()
	first := &agentConn{id: "a1", orgID: "org1", sess: tunnel.Server(gw1)}
	if _, err := g.register(first); err != nil {
		t.Fatal(err)
	}
	_, gw2 := net.Pipe()
	defer gw2.Close()
	if _, err := g.register(&agentConn{id: "a2", orgID: "org1", sess: tunnel.Server(gw2)}); !errors.Is(err, ErrAgentAlreadyRegistered) {
		t.Fatalf("want ErrAgentAlreadyRegistered, got %v", err)
	}
	if g.orgAgents["org1"] != first {
		t.Fatal("duplicate registration overwrote the serving agent")
	}
	// Same agent id claiming a different org is also rejected.
	if _, err := g.register(&agentConn{id: "a1", orgID: "org2", sess: tunnel.Server(gw2)}); !errors.Is(err, ErrAgentAlreadyRegistered) {
		t.Fatalf("want ErrAgentAlreadyRegistered for cross-org id, got %v", err)
	}
	if _, ok := g.orgAgents["org2"]; ok {
		t.Fatal("cross-org registration installed an agent")
	}
}

func TestRegister_SameAgentReconnectReplaces(t *testing.T) {
	g := New(silentLogger())
	_, gw1 := net.Pipe()
	defer gw1.Close()
	first := &agentConn{id: "a1", orgID: "org1", sess: tunnel.Server(gw1)}
	if _, err := g.register(first); err != nil {
		t.Fatal(err)
	}
	_, gw2 := net.Pipe()
	defer gw2.Close()
	second := &agentConn{id: "a1", orgID: "org1", sess: tunnel.Server(gw2)}
	replaced, err := g.register(second)
	if err != nil {
		t.Fatal(err)
	}
	if replaced != first {
		t.Fatal("same-identity reconnect must return the replaced connection for draining")
	}
	if g.orgAgents["org1"] != second {
		t.Fatal("reconnect did not install the new connection")
	}
	// The replaced connection deregistering must not evict its successor.
	g.deregister(first)
	if g.orgAgents["org1"] != second {
		t.Fatal("stale deregister evicted the successor")
	}
}

func registerViaBearer(t *testing.T, g *Gateway, agentID, orgID, token string) (ack tunnel.Control, errc chan error, local net.Conn) {
	t.Helper()
	gw, local := net.Pipe()
	errc = make(chan error, 1)
	go func() { errc <- g.ServeAgent(gw) }()
	sess := tunnel.Client(local)
	if err := sess.SendControl(tunnel.Control{Kind: tunnel.KindRegister, AgentID: agentID, OrgID: orgID, Token: token}); err != nil {
		t.Fatal(err)
	}
	ack, err := sess.NextControl()
	if err != nil {
		t.Fatal(err)
	}
	return ack, errc, local
}

func tokenVerifier() funcAgentAuthVerifier {
	return func(_ context.Context, token string) (string, string, bool) {
		switch token {
		case "tok-a1":
			return "org1", "a1", true
		case "tok-a2":
			return "org1", "a2", true
		}
		return "", "", false
	}
}

func TestServeAgent_DuplicateOrgRegistrationRejectedLiveKept(t *testing.T) {
	g := New(silentLogger())
	g.SetAgentAuthVerifier(tokenVerifier())
	ack, _, local1 := registerViaBearer(t, g, "a1", "org1", "tok-a1")
	defer local1.Close()
	if !ack.OK {
		t.Fatalf("first registration rejected: %s", ack.Error)
	}
	ack, errc2, local2 := registerViaBearer(t, g, "a2", "org1", "tok-a2")
	defer local2.Close()
	if ack.OK {
		t.Fatal("second, different agent for same org must be rejected, not silently overwrite")
	}
	if err := <-errc2; !errors.Is(err, ErrAgentAlreadyRegistered) {
		t.Fatalf("want ErrAgentAlreadyRegistered, got %v", err)
	}
	if got := g.orgAgents["org1"]; got == nil || got.id != "a1" {
		t.Fatalf("serving agent changed after duplicate attempt: %+v", got)
	}
}

func TestServeAgent_RevokedIdentityRejected(t *testing.T) {
	g := New(silentLogger())
	g.SetAgentAuthVerifier(tokenVerifier())
	g.SetRevocationChecker(RevocationCheckerFunc(func(_ context.Context, orgID, agentID string) (bool, error) {
		return orgID == "org1" && agentID == "a1", nil
	}))
	ack, errc, local := registerViaBearer(t, g, "a1", "org1", "tok-a1")
	defer local.Close()
	if ack.OK {
		t.Fatal("revoked agent must not register on the native path")
	}
	if err := <-errc; !errors.Is(err, ErrAgentRevoked) {
		t.Fatalf("want ErrAgentRevoked, got %v", err)
	}
	if waitForOrgAgentInternal(g, "org1", 100*time.Millisecond) {
		t.Fatal("revoked agent was registered")
	}
}

func TestServeAgent_RevocationCheckErrorFailsClosed(t *testing.T) {
	g := New(silentLogger())
	g.SetAgentAuthVerifier(tokenVerifier())
	g.SetRevocationChecker(RevocationCheckerFunc(func(context.Context, string, string) (bool, error) {
		return false, errors.New("store unavailable")
	}))
	ack, _, local := registerViaBearer(t, g, "a1", "org1", "tok-a1")
	defer local.Close()
	if ack.OK {
		t.Fatal("revocation checker error must fail closed at registration")
	}
}

func TestServeAgent_RevokedLiveTunnelTornDown(t *testing.T) {
	g := New(silentLogger())
	g.SetAgentAuthVerifier(tokenVerifier())
	var revoked atomic.Bool
	g.SetRevocationChecker(RevocationCheckerFunc(func(context.Context, string, string) (bool, error) {
		return revoked.Load(), nil
	}))
	g.SetRevocationCheckInterval(10 * time.Millisecond)
	ack, errc, local := registerViaBearer(t, g, "a1", "org1", "tok-a1")
	defer local.Close()
	if !ack.OK {
		t.Fatalf("registration rejected: %s", ack.Error)
	}
	revoked.Store(true)
	select {
	case <-errc:
	case <-time.After(2 * time.Second):
		t.Fatal("live tunnel was not torn down after revocation")
	}
	if waitForOrgAgentInternal(g, "org1", 100*time.Millisecond) {
		t.Fatal("revoked agent still registered after teardown")
	}
}
