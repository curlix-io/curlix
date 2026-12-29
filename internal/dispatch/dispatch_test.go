package dispatch

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	agentv1 "github.com/curlix-io/curlix/internal/genpb/curlix/agent/v1"
	dispatchv1 "github.com/curlix-io/curlix/internal/genpb/curlix/connector/v1"
	queryv1 "github.com/curlix-io/curlix/internal/genpb/curlix/studiogateway/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/proto"
)

func testService(store Store) *Service {
	return NewService(Config{ReplicaID: "test-replica", AgentToken: "flat-conn", QueryToken: "flat-query", JWTSecret: "test-secret-0123456789abcdef0123456789",
		TouchInterval: time.Hour}, store, nil)
}

func seedBearer(store *MemoryStore, query bool, token, tenant, id string, notAfter int64) {
	rec := BearerRecord{TokenHash: tokenHash(token), TenantID: tenant, NotAfterUnix: notAfter, CreatedUnix: 1}
	if query {
		rec.AgentID = id
		store.Set(queryBearerKey(rec.TokenHash), mustJSON(rec))
	} else {
		rec.AgentID = id
		store.Set(agentBearerKey(rec.TokenHash), mustJSON(rec))
	}
}
func mustJSON(v any) string { b, _ := json.Marshal(v); return string(b) }

func ctxToken(token string) context.Context {
	return metadata.NewIncomingContext(context.Background(), metadata.Pairs("authorization", "Bearer "+token))
}

func TestResolveBearerBoundAndMismatch(t *testing.T) {
	store := NewMemoryStore()
	seedBearer(store, false, "tok1", "tenant-a", "conn-1", 0)
	svc := testService(store)
	id, err := svc.resolveBearer(ctxToken("tok1"), false, "tenant-a", "conn-1")
	if err != nil || id.TenantID != "tenant-a" || id.ID != "conn-1" {
		t.Fatalf("bound: %+v %v", id, err)
	}
	if _, err := svc.resolveBearer(ctxToken("tok1"), false, "tenant-b", "conn-1"); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("tenant mismatch code=%v err=%v", status.Code(err), err)
	}
	if _, err := svc.resolveBearer(ctxToken("tok1"), false, "tenant-a", "conn-2"); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("id mismatch code=%v", status.Code(err))
	}
	// expired bound token falls through to flat-secret check -> unauthenticated
	seedBearer(store, false, "tok-old", "tenant-a", "conn-1", time.Now().Unix()-10)
	if _, err := svc.resolveBearer(ctxToken("tok-old"), false, "tenant-a", "conn-1"); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("expired code=%v err=%v", status.Code(err), err)
	}
}

func TestResolveBearerFlatAndFailClosed(t *testing.T) {
	svc := testService(NewMemoryStore())
	if _, err := svc.resolveBearer(ctxToken("flat-conn"), false, "t", "c"); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.resolveBearer(ctxToken("wrong"), false, "t", "c"); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("flat mismatch code=%v", status.Code(err))
	}
	// No flat secret configured: never trust a claimed identity (no open mode),
	// with or without a presented token, for either fleet.
	noFlat := NewService(Config{ReplicaID: "r"}, NewMemoryStore(), nil)
	for _, query := range []bool{false, true} {
		if _, err := noFlat.resolveBearer(context.Background(), query, "t", "c"); status.Code(err) != codes.Unauthenticated {
			t.Fatalf("no token, no flat (query=%v) code=%v err=%v", query, status.Code(err), err)
		}
		if _, err := noFlat.resolveBearer(ctxToken("anything"), query, "t", "c"); status.Code(err) != codes.Unauthenticated {
			t.Fatalf("unknown token, no flat (query=%v) code=%v err=%v", query, status.Code(err), err)
		}
	}
	// Empty token is denied even when a flat secret is configured.
	if _, err := svc.resolveBearer(context.Background(), false, "t", "c"); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("empty token code=%v err=%v", status.Code(err), err)
	}
}

// failingStore simulates a Redis outage for auth lookups.
type failingStore struct{ Store }

func (failingStore) Get(context.Context, string) (string, bool, error) {
	return "", false, errors.New("store down")
}
func (failingStore) HGet(context.Context, string, string) (string, bool, error) {
	return "", false, errors.New("store down")
}

func TestResolveBearerStoreErrorFailsClosed(t *testing.T) {
	// Bound-token lookup error + no flat secret: unavailable, never trusted claim.
	noFlat := NewService(Config{ReplicaID: "r"}, failingStore{NewMemoryStore()}, nil)
	if _, err := noFlat.resolveBearer(ctxToken("tok1"), false, "t", "c"); status.Code(err) != codes.Unavailable {
		t.Fatalf("store error, no flat code=%v err=%v", status.Code(err), err)
	}
	// Store error + wrong flat token: still denied (unavailable).
	svc := testService(failingStore{NewMemoryStore()})
	if _, err := svc.resolveBearer(ctxToken("wrong"), false, "t", "c"); status.Code(err) != codes.Unavailable {
		t.Fatalf("store error, wrong flat code=%v err=%v", status.Code(err), err)
	}
	// Revocation lookup error denies preConnect even with a valid flat token.
	ok, _, _, err := svc.preConnect(ctxToken("flat-conn"), false, "tenant-a", "conn-1")
	if ok || status.Code(err) != codes.Unavailable {
		t.Fatalf("revocation store error ok=%v code=%v err=%v", ok, status.Code(err), err)
	}
}

func TestPreConnectDrainingRevokedMissing(t *testing.T) {
	store := NewMemoryStore()
	svc := testService(store)
	_ = store.HSet(context.Background(), RevokedHashKey, "tenant-a/conn-1", `{"at":"2026-12-23T00:00:00Z","by":"admin"}`)
	ok, retry, _, err := svc.preConnect(ctxToken("flat-conn"), false, "tenant-a", "conn-1")
	if err != nil || ok || retry != 300 {
		t.Fatalf("revoked ok=%v retry=%d err=%v", ok, retry, err)
	}
	_ = store.HSet(context.Background(), RevokedHashKey, "tenant-b/*", "2026-12-23T00:00:00Z")
	ok, retry, _, _ = svc.preConnect(ctxToken("flat-conn"), false, "tenant-b", "any")
	if ok || retry != 300 {
		t.Fatalf("wildcard revoked ok=%v retry=%d", ok, retry)
	}
	ok, retry, _, _ = svc.preConnect(ctxToken("flat-conn"), false, "", "c")
	if ok || retry != 60 {
		t.Fatalf("missing tenant ok=%v retry=%d", ok, retry)
	}
	svc.SetDraining()
	ok, retry, reason, _ := svc.preConnect(ctxToken("flat-conn"), false, "tenant-a", "conn-9")
	if ok || retry != 10 || reason != "gateway draining" {
		t.Fatalf("draining ok=%v retry=%d reason=%q", ok, retry, reason)
	}
}

func TestParseSPIFFE(t *testing.T) {
	id, err := ParseSPIFFE("spiffe://curlix.agent/tenant/t1/agent/c1/agent/ignored")
	if err != nil || id.TenantID != "t1" || id.AgentID != "c1" {
		t.Fatalf("agent spiffe %+v %v", id, err)
	}
	id, err = ParseSPIFFE("spiffe://curlix.query-agent/tenant/t1/agent/a1")
	if err != nil || !id.Query || id.AgentID != "a1" {
		t.Fatalf("query spiffe %+v %v", id, err)
	}
	if _, err := ParseSPIFFE("spiffe://evil/tenant/t/agent/c"); err == nil {
		t.Fatal("unknown trust domain accepted")
	}
}

func TestAgentRegistrySemantics(t *testing.T) {
	r := newAgentRegistry()
	s1 := &agentSession{tenantID: "t", agentID: "c1"}
	r.register(s1)
	if r.get("t", "") != s1 || r.get("t", "c1") != s1 || r.get("t", "other") != nil {
		t.Fatal("sole-session default resolution broken")
	}
	s2 := &agentSession{tenantID: "t", agentID: "c2"}
	r.register(s2)
	if r.get("t", "") != nil {
		t.Fatal("ambiguous unspecified agent must not resolve")
	}
	if got := r.ambiguousAgentIDs("t"); len(got) != 2 || got[0] != "c1" {
		t.Fatalf("ambiguous=%v", got)
	}
	s1b := &agentSession{tenantID: "t", agentID: "c1"}
	r.register(s1b) // last-writer-wins
	if r.get("t", "c1") != s1b {
		t.Fatal("last-writer-wins broken")
	}
	r.unregister(s1) // stale unregister must not evict newer
	if r.get("t", "c1") != s1b {
		t.Fatal("stale unregister evicted newer session")
	}
}

func TestDirectoryGoldenJSON(t *testing.T) {
	cs := &agentSession{tenantID: "t", agentID: "c", sessionID: "s", version: "v1",
		connectedUnix: 100, lastSeenUnix: 120, replicaID: "r1"}
	want := `{"tenant_id":"t","agent_id":"c","session_id":"s","version":"v1","capabilities":[],"connected_unix":100,"last_seen_unix":120,"replica_id":"r1"}`
	if cs.directoryJSON() != want {
		t.Fatalf("agent directory\n got %s\nwant %s", cs.directoryJSON(), want)
	}
	ss := &querySession{tenantID: "t", agentID: "a", sessionID: "s", version: "v1",
		connectedUnix: 100, lastSeenUnix: 120, maxSessions: 4, replicaID: "r1",
		targets: []targetBinding{{"postgres", "123", "db"}}, sessions: map[string]chan *queryv1.ExecuteEvent{}}
	want = `{"tenant_id":"t","agent_id":"a","session_id":"s","version":"v1","connected_unix":100,"last_seen_unix":120,"active_sessions":0,"max_sessions":4,"targets":[{"db_type":"postgres","aws_account_id":"123","database_name":"db"}],"capabilities":[],"replica_id":"r1"}`
	if ss.directoryJSON() != want {
		t.Fatalf("query directory\n got %s\nwant %s", ss.directoryJSON(), want)
	}
}

func TestRESPCodec(t *testing.T) {
	server, client := net.Pipe()
	go func() {
		r := bufio.NewReader(server)
		// read command array then reply bulk + push-style array
		v, _ := respRead(r)
		arr := v.([]any)
		if arr[0] != "GET" {
			t.Errorf("command=%v", arr)
		}
		_, _ = server.Write([]byte("$5\r\nhello\r\n"))
		_, _ = server.Write([]byte("*3\r\n$7\r\nmessage\r\n$4\r\nchan\r\n$3\r\npay\r\n"))
		_, _ = server.Write([]byte("$-1\r\n"))
	}()
	r := bufio.NewReader(client)
	v, err := respDo(client, r, "GET", "k")
	if err != nil || v != "hello" {
		t.Fatalf("bulk v=%v err=%v", v, err)
	}
	v, err = respRead(r)
	if err != nil || v.([]any)[2] != "pay" {
		t.Fatalf("push v=%v err=%v", v, err)
	}
	v, err = respRead(r)
	if err != nil || v != nil {
		t.Fatalf("nil bulk v=%v err=%v", v, err)
	}
}

func bufServer(t *testing.T, svc *Service) *grpc.ClientConn {
	t.Helper()
	lis := bufconn.Listen(1 << 20)
	srv := grpc.NewServer()
	dispatchv1.RegisterConnectorGatewayServer(srv, svc.AgentServer())
	queryv1.RegisterStudioGatewayServer(srv, svc.QueryServer())
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	conn, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

func TestAgentWorkRoundtrip(t *testing.T) {
	store := NewMemoryStore()
	svc := testService(store)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	workCh, _ := store.Subscribe(ctx, agentWorkChannel("test-replica"))
	go func() {
		for raw := range workCh {
			svc.handleAgentWork(ctx, raw)
		}
	}()
	eventsCh, _ := store.Subscribe(ctx, agentEventsChannel("run-1"))

	conn := bufServer(t, svc)
	client := dispatchv1.NewConnectorGatewayClient(conn)
	stream, err := client.Connect(metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer flat-conn"))
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.Send(&dispatchv1.ConnectorMessage{Msg: &dispatchv1.ConnectorMessage_Register{
		Register: &dispatchv1.Register{TenantId: "tenant-a", ConnectorId: "conn-1", Version: "v1"}}}); err != nil {
		t.Fatal(err)
	}
	msg, err := stream.Recv()
	if err != nil || msg.GetRegistered() == nil {
		t.Fatalf("registered msg=%v err=%v", msg, err)
	}
	// directory written with tenant:agent field
	raw, ok, _ := store.HGet(ctx, AgentDirectoryKey, "tenant-a:conn-1")
	if !ok || !strings.Contains(raw, `"replica_id":"test-replica"`) {
		t.Fatalf("directory raw=%q ok=%v", raw, ok)
	}
	_ = store.Publish(ctx, agentWorkChannel("test-replica"),
		svc.signEnvelope("agent-work", `{"action":"start","run_id":"run-1","goal":"do it","max_steps":3,"stream_tokens":true,"user":{"username":"u","curlix_organization_id":"tenant-a","agent_id":"conn-1"}}`))
	msg, err = stream.Recv()
	if err != nil || msg.GetWorkAssignment() == nil || msg.GetWorkAssignment().GetStart().GetGoal() != "do it" ||
		msg.GetWorkAssignment().GetStart().GetIdentity().GetOrganizationId() != "tenant-a" {
		t.Fatalf("assignment msg=%v err=%v", msg, err)
	}
	if err := stream.Send(&dispatchv1.ConnectorMessage{Msg: &dispatchv1.ConnectorMessage_WorkEvent{
		WorkEvent: &dispatchv1.WorkEvent{RunId: "run-1", Event: &agentv1.AgentEvent{
			Event: &agentv1.AgentEvent_Finished{Finished: &agentv1.RunFinished{ResponseJson: `{"final_answer":"ok"}`}}}}}}); err != nil {
		t.Fatal(err)
	}
	select {
	case rawPayload := <-eventsCh:
		payload := svc.verifyEnvelope(rawPayload, "agent-events")
		var env struct{ RunID, ProtoB64 string }
		// json keys are run_id/proto_b64
		var m map[string]string
		_ = json.Unmarshal([]byte(payload), &m)
		env.RunID, env.ProtoB64 = m["run_id"], m["proto_b64"]
		rawEv, _ := base64.StdEncoding.DecodeString(env.ProtoB64)
		var ev agentv1.AgentEvent
		if env.RunID != "run-1" || proto.Unmarshal(rawEv, &ev) != nil || ev.GetFinished().GetResponseJson() != `{"final_answer":"ok"}` {
			t.Fatalf("event env=%+v ev=%v", env, &ev)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no event published")
	}
}

func TestAgentWorkNoAgentTerminalError(t *testing.T) {
	store := NewMemoryStore()
	svc := testService(store)
	ctx := context.Background()
	eventsCh, _ := store.Subscribe(ctx, agentEventsChannel("run-x"))
	svc.handleAgentWork(ctx, svc.signEnvelope("agent-work", `{"action":"start","run_id":"run-x","goal":"g","user":{"organization_id":"nope"}}`))
	select {
	case rawPayload := <-eventsCh:
		payload := svc.verifyEnvelope(rawPayload, "agent-events")
		var m map[string]string
		_ = json.Unmarshal([]byte(payload), &m)
		rawEv, _ := base64.StdEncoding.DecodeString(m["proto_b64"])
		var ev agentv1.AgentEvent
		_ = proto.Unmarshal(rawEv, &ev)
		if ev.GetFinished() == nil || !strings.Contains(ev.GetFinished().GetResponseJson(), `"stopped_reason":"error"`) {
			t.Fatalf("terminal ev=%v", &ev)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no terminal error event")
	}
}

func TestQuerySessionRoundtrip(t *testing.T) {
	store := NewMemoryStore()
	svc := testService(store)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	workCh, _ := store.Subscribe(ctx, queryWorkChannel("test-replica"))
	go func() {
		for raw := range workCh {
			svc.handleQueryWork(ctx, raw)
		}
	}()
	eventsCh, _ := store.Subscribe(ctx, queryEventsChannel("sess-1"))

	conn := bufServer(t, svc)
	client := queryv1.NewStudioGatewayClient(conn)
	stream, err := client.Connect(metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer flat-query"))
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.Send(&queryv1.AgentMessage{Msg: &queryv1.AgentMessage_Register{
		Register: &queryv1.Register{TenantId: "tenant-a", AgentId: "agent-1", Version: "v1", MaxSessions: 2,
			Targets: []*queryv1.TargetBinding{{DbType: "postgres", AwsAccountId: "123", DatabaseName: "db"}}}}}); err != nil {
		t.Fatal(err)
	}
	msg, err := stream.Recv()
	if err != nil || msg.GetRegistered() == nil {
		t.Fatalf("registered msg=%v err=%v", msg, err)
	}
	raw, ok, _ := store.HGet(ctx, QueryDirectoryKey, "tenant-a")
	if !ok || !strings.Contains(raw, `"max_sessions":2`) || !strings.Contains(raw, `"db_type":"postgres"`) {
		t.Fatalf("query directory raw=%q ok=%v", raw, ok)
	}
	_ = store.Publish(ctx, queryWorkChannel("test-replica"),
		svc.signEnvelope("query-work", `{"action":"start","session_id":"sess-1","idempotency_key":"k1","user":{"username":"u","curlix_organization_id":"tenant-a"},"params":{"db_type":"postgres","aws_account_id":"123","database_name":"db","query_content":"select 1","apply_pii_redaction":true}}`))
	msg, err = stream.Recv()
	a := msg.GetExecuteAssignment()
	if err != nil || a == nil || a.GetRequest().GetQueryContent() != "select 1" || !a.GetRequest().GetApplyPiiRedaction() || a.GetIdempotencyKey() != "k1" {
		t.Fatalf("assignment msg=%v err=%v", msg, err)
	}
	if err := stream.Send(&queryv1.AgentMessage{Msg: &queryv1.AgentMessage_SessionEvent{
		SessionEvent: &queryv1.SessionEvent{SessionId: "sess-1", Event: &queryv1.ExecuteEvent{
			Event: &queryv1.ExecuteEvent_Finished{Finished: &queryv1.ResultFinished{ResponseJson: `{"rows":[]}`}}}}}}); err != nil {
		t.Fatal(err)
	}
	select {
	case rawPayload := <-eventsCh:
		payload := svc.verifyEnvelope(rawPayload, "query-events")
		var m map[string]string
		_ = json.Unmarshal([]byte(payload), &m)
		rawEv, _ := base64.StdEncoding.DecodeString(m["proto_b64"])
		var ev queryv1.ExecuteEvent
		if m["session_id"] != "sess-1" || proto.Unmarshal(rawEv, &ev) != nil || ev.GetFinished() == nil {
			t.Fatalf("query event m=%v ev=%v", m, &ev)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no query event")
	}
}

func TestMaskingPlanCapabilityGateHelpers(t *testing.T) {
	classified := `{"version":1,"strict":true,"outputs":[{"name":"x","token":"[email]","source":"email"}],"paths":[],"classified_sources":["email"]}`
	if !maskingPlanJSONRequiresCapability(classified) {
		t.Fatal("classified plan must require capability")
	}
	if maskingPlanJSONRequiresCapability(`{"version":1,"outputs":[],"paths":[],"classified_sources":[]}`) {
		t.Fatal("empty plan must not require capability")
	}
	if !maskingPlanJSONRequiresCapability("{not json") {
		t.Fatal("unparseable plan must fail closed")
	}
	goal := `{"tool":"db_query_postgres","arguments":{"statement":"select email as x","masking_plan":` + classified + `}}`
	if !goalRequiresMaskingPlan(goal) {
		t.Fatal("classified goal must require capability")
	}
	if goalRequiresMaskingPlan(`{"tool":"db_query_postgres","arguments":{"statement":"select 1"}}`) {
		t.Fatal("planless goal must not require capability")
	}
	ss := &querySession{capabilities: []string{"masking_plan_v1"}}
	if !ss.hasCapability(maskingPlanCapability) {
		t.Fatal("query session capability")
	}
	cs := &agentSession{}
	if cs.hasCapability(maskingPlanCapability) {
		t.Fatal("empty capabilities must not pass gate")
	}
	unknown := `{"version":1,"strict":true,"outputs":[],"paths":[],"classified_sources":[],"unknown_outputs":["notes"],"entity_tokens":["[name]"]}`
	if maskingPlanJSONRequiredCapability(unknown) != maskingPlanCapabilityV2 {
		t.Fatal("unknown-output plan must require v2")
	}
	if hasMaskingCapability([]string{"masking_plan_v1"}, maskingPlanCapabilityV2) {
		t.Fatal("v1 must not satisfy v2")
	}
	if !hasMaskingCapability([]string{"masking_plan_v2"}, maskingPlanCapability) {
		t.Fatal("v2 must satisfy v1")
	}
	unknownGoal := `{"arguments":{"masking_plan":` + unknown + `}}`
	if goalRequiredMaskingCapability(unknownGoal) != maskingPlanCapabilityV2 {
		t.Fatal("unknown-output goal must require v2")
	}
	// Classified plan forces redaction on in queryParams.toRequest.
	off := false
	req := queryParams{ApplyPIIRedaction: &off, MaskingPlanJSON: classified}.toRequest()
	if !req.GetApplyPiiRedaction() || req.GetMaskingPlanJson() != classified {
		t.Fatalf("toRequest redact=%v plan=%q", req.GetApplyPiiRedaction(), req.GetMaskingPlanJson())
	}
}
