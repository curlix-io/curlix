package dispatch

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	dispatchv1 "github.com/curlix-io/curlix/internal/genpb/curlix/connector/v1"
	queryv1 "github.com/curlix-io/curlix/internal/genpb/curlix/studiogateway/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Cross-tenant isolation on the shared gateway: the same agent id
// registered by two orgs must never resolve across orgs, and work pinned to
// one agent must never land on another agent of the same org.

func TestAgentRegistryCrossTenantIsolation(t *testing.T) {
	r := newAgentRegistry()
	a := &agentSession{tenantID: "tenant-a", agentID: "conn-1"}
	b := &agentSession{tenantID: "tenant-b", agentID: "conn-1"} // same id, other org
	r.register(a)
	r.register(b)
	if r.get("tenant-a", "conn-1") != a || r.get("tenant-b", "conn-1") != b {
		t.Fatal("same agent id in two tenants cross-resolved")
	}
	if r.get("tenant-a", "") != a || r.get("tenant-b", "") != b {
		t.Fatal("sole-session default crossed tenants")
	}
	if r.get("tenant-c", "conn-1") != nil || r.get("tenant-c", "") != nil {
		t.Fatal("unknown tenant resolved to another tenant's agent")
	}
	// Explicit agent that exists only in another tenant: no fallback.
	r.register(&agentSession{tenantID: "tenant-b", agentID: "conn-2"})
	if r.get("tenant-a", "conn-2") != nil {
		t.Fatal("explicit agent fell back across tenants")
	}
	// Unregistering one tenant's session leaves the other's intact.
	r.unregister(a)
	if r.get("tenant-a", "conn-1") != nil || r.get("tenant-b", "conn-1") != b {
		t.Fatal("unregister crossed tenants")
	}
}

func TestQueryRegistryCrossTenantAndAgentIsolation(t *testing.T) {
	r := newQueryRegistry()
	a1 := &querySession{tenantID: "tenant-a", agentID: "agent-1"}
	a2 := &querySession{tenantID: "tenant-a", agentID: "agent-2"}
	b1 := &querySession{tenantID: "tenant-b", agentID: "agent-1"} // same id, other org
	r.register(a1)
	r.register(b1)
	if r.get("tenant-a", "agent-1") != a1 || r.get("tenant-b", "agent-1") != b1 {
		t.Fatal("same agent id in two tenants cross-resolved")
	}
	if r.get("tenant-a", "") != a1 {
		t.Fatal("sole-session default broken")
	}
	if r.get("tenant-c", "agent-1") != nil || r.get("tenant-c", "") != nil {
		t.Fatal("unknown tenant resolved to another tenant's agent")
	}
	// Second agent for tenant-a: explicit pin stays exact, unspecified
	// becomes ambiguous instead of picking the last registrant.
	r.register(a2)
	if r.get("tenant-a", "agent-1") != a1 || r.get("tenant-a", "agent-2") != a2 {
		t.Fatal("explicit agent pin not exact within tenant")
	}
	if r.get("tenant-a", "") != nil {
		t.Fatal("ambiguous unspecified agent must not resolve arbitrarily")
	}
	if r.get("tenant-b", "") != b1 {
		t.Fatal("tenant-b sole session affected by tenant-a ambiguity")
	}
	// Stale unregister must not evict the newer session for the same key,
	// and must not touch the other tenant's same-id session.
	a1b := &querySession{tenantID: "tenant-a", agentID: "agent-1"}
	r.register(a1b)
	r.unregister(a1)
	if r.get("tenant-a", "agent-1") != a1b || r.get("tenant-b", "agent-1") != b1 {
		t.Fatal("stale unregister evicted wrong session")
	}
}

func TestQueryBearerTokenTenantBinding(t *testing.T) {
	store := NewMemoryStore()
	seedBearer(store, true, "tok-a", "tenant-a", "agent-1", 0)
	svc := testService(store)
	id, err := svc.resolveBearer(ctxToken("tok-a"), true, "tenant-a", "agent-1")
	if err != nil || id.TenantID != "tenant-a" || id.ID != "agent-1" {
		t.Fatalf("bound query token: %+v %v", id, err)
	}
	// Tenant-a's token claiming tenant-b (same agent id) is denied, as is
	// claiming a different agent inside its own tenant.
	if _, err := svc.resolveBearer(ctxToken("tok-a"), true, "tenant-b", "agent-1"); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("cross-tenant claim code=%v err=%v", status.Code(err), err)
	}
	if _, err := svc.resolveBearer(ctxToken("tok-a"), true, "tenant-a", "agent-2"); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("cross-agent claim code=%v err=%v", status.Code(err), err)
	}
	// Agent-fleet token is not a query token (separate namespaces).
	seedBearer(store, false, "tok-conn", "tenant-a", "agent-1", 0)
	if _, err := svc.resolveBearer(ctxToken("tok-conn"), true, "tenant-a", "agent-1"); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("cross-fleet token code=%v err=%v", status.Code(err), err)
	}
}

// Work pinned to agent-1 must be delivered only to agent-1's stream even when
// agent-2 (same org) registered later; unpinned work with two agents for the
// org must fail terminally instead of landing on an arbitrary agent.
func TestQueryWorkAgentPinIsolation(t *testing.T) {
	store := NewMemoryStore()
	svc := testService(store)
	ctx := context.Background()
	mk := func(agent string) *querySession {
		s := &querySession{
			tenantID: "tenant-a", agentID: agent, sessionID: "sess-" + agent,
			outbound: make(chan *queryv1.GatewayMessage, 4),
			sessions: map[string]chan *queryv1.ExecuteEvent{},
		}
		svc.query.register(s)
		return s
	}
	a1 := mk("agent-1")
	a2 := mk("agent-2") // registers last; tenant-only keying would steal work

	eventsCh, _ := store.Subscribe(ctx, queryEventsChannel("q-1"))
	svc.handleQueryWork(ctx, svc.signEnvelope("query-work", `{"action":"start","session_id":"q-1","user":{"curlix_organization_id":"tenant-a","agent_id":"agent-1"},"params":{"db_type":"postgres","database_name":"db","query_content":"select 1"}}`))
	select {
	case msg := <-a1.outbound:
		if msg.GetExecuteAssignment() == nil || msg.GetExecuteAssignment().GetSessionId() != "q-1" {
			t.Fatalf("pinned assignment wrong: %v", msg)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("pinned work not delivered to agent-1")
	}
	select {
	case msg := <-a2.outbound:
		t.Fatalf("pinned work leaked to agent-2: %v", msg)
	default:
	}
	// Finish q-1 so the run goroutine exits.
	a1.routeEvent("q-1", &queryv1.ExecuteEvent{Event: &queryv1.ExecuteEvent_Finished{
		Finished: &queryv1.ResultFinished{ResponseJson: `{"rows":[]}`}}})
	select {
	case <-eventsCh:
	case <-time.After(5 * time.Second):
		t.Fatal("no finished event published")
	}

	// Unpinned + two agents = ambiguous: terminal error, neither receives it.
	eventsCh2, _ := store.Subscribe(ctx, queryEventsChannel("q-2"))
	svc.handleQueryWork(ctx, svc.signEnvelope("query-work", `{"action":"start","session_id":"q-2","user":{"curlix_organization_id":"tenant-a"},"params":{"db_type":"postgres","database_name":"db","query_content":"select 1"}}`))
	select {
	case rawPayload := <-eventsCh2:
		payload := svc.verifyEnvelope(rawPayload, "query-events")
		var m map[string]string
		_ = json.Unmarshal([]byte(payload), &m)
		if m["session_id"] != "q-2" || !strings.Contains(payload, "proto_b64") {
			t.Fatalf("terminal event payload=%s", payload)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ambiguous work produced no terminal event")
	}
	for name, s := range map[string]*querySession{"agent-1": a1, "agent-2": a2} {
		select {
		case msg := <-s.outbound:
			t.Fatalf("ambiguous work delivered to %s: %v", name, msg)
		default:
		}
	}

	// Work for another org never reaches tenant-a's agents.
	eventsCh3, _ := store.Subscribe(ctx, queryEventsChannel("q-3"))
	svc.handleQueryWork(ctx, svc.signEnvelope("query-work", `{"action":"start","session_id":"q-3","user":{"curlix_organization_id":"tenant-b","agent_id":"agent-1"},"params":{"db_type":"postgres","database_name":"db","query_content":"select 1"}}`))
	select {
	case <-eventsCh3:
	case <-time.After(5 * time.Second):
		t.Fatal("cross-tenant work produced no terminal event")
	}
	select {
	case msg := <-a1.outbound:
		t.Fatalf("tenant-b work leaked to tenant-an agent-1: %v", msg)
	default:
	}
}

// Enrollment certs must be pinned: a tenant-only token cannot mint a cert
// for an arbitrary agent id in that tenant, and an empty claimed
// id must not yield a generic shared cert identity.
func TestEnrollUnpinnedTokenFailsClosed(t *testing.T) {
	store := NewMemoryStore()
	svc := caService(t, store)
	csr, _ := testCSR(t)
	exp := time.Now().Unix() + 3600

	seedEnroll(store, false, "tok-tenant-only", EnrollRecord{TenantID: "tenant-a", NotAfterUnix: exp})
	if _, err := svc.AgentServer().Enroll(context.Background(), &dispatchv1.EnrollRequest{
		EnrollmentToken: "tok-tenant-only", TenantId: "tenant-a", ConnectorId: "conn-1", CsrPem: csr,
	}); status.Code(err) != codes.PermissionDenied || !strings.Contains(err.Error(), "not pinned") {
		t.Fatalf("tenant-only agent token code=%v err=%v", status.Code(err), err)
	}

	seedEnroll(store, true, "tok-query-tenant-only", EnrollRecord{TenantID: "tenant-a", NotAfterUnix: exp})
	if _, err := svc.QueryServer().Enroll(context.Background(), &queryv1.EnrollRequest{
		EnrollmentToken: "tok-query-tenant-only", TenantId: "tenant-a", AgentId: "agent-1", CsrPem: csr,
	}); status.Code(err) != codes.PermissionDenied || !strings.Contains(err.Error(), "not pinned") {
		t.Fatalf("tenant-only query token code=%v err=%v", status.Code(err), err)
	}

	// Agent-only pin: claimed agent id must equal the pin, not arbitrary.
	seedEnroll(store, false, "tok-agent-pin", EnrollRecord{TenantID: "tenant-a", AgentID: "conn-1", NotAfterUnix: exp})
	if _, err := svc.AgentServer().Enroll(context.Background(), &dispatchv1.EnrollRequest{
		EnrollmentToken: "tok-agent-pin", TenantId: "tenant-a", ConnectorId: "conn-2", CsrPem: csr,
	}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("agent-pin arbitrary agent code=%v err=%v", status.Code(err), err)
	}
	resp, err := svc.AgentServer().Enroll(context.Background(), &dispatchv1.EnrollRequest{
		EnrollmentToken: "tok-agent-pin", TenantId: "tenant-a", ConnectorId: "conn-1", CsrPem: csr,
	})
	if err != nil {
		t.Fatalf("agent-pin matching enroll: %v", err)
	}
	if sans := certSANs(parseCert(t, resp.GetClientCertPem())); len(sans) != 1 ||
		sans[0] != "spiffe://curlix.agent/tenant/tenant-a/agent/conn-1" {
		t.Fatalf("cert SAN not pinned identity: %v", sans)
	}

	// Empty claimed id: no generic cert, token not burned.
	seedEnroll(store, false, "tok-empty-claim", EnrollRecord{TenantID: "tenant-a", AgentID: "conn-1", NotAfterUnix: exp})
	if _, err := svc.AgentServer().Enroll(context.Background(), &dispatchv1.EnrollRequest{
		EnrollmentToken: "tok-empty-claim", TenantId: "tenant-a", CsrPem: csr,
	}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("empty claimed id code=%v err=%v", status.Code(err), err)
	}
	if _, err := svc.AgentServer().Enroll(context.Background(), &dispatchv1.EnrollRequest{
		EnrollmentToken: "tok-empty-claim", TenantId: "tenant-a", ConnectorId: "conn-1", CsrPem: csr,
	}); err != nil {
		t.Fatalf("enroll after empty-claim rejection burned token: %v", err)
	}
}
