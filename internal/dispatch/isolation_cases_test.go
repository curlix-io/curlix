package dispatch

import (
	"context"
	"errors"
	"testing"
	"time"

	agentv1 "github.com/curlix-io/curlix/internal/genpb/curlix/agent/v1"
	dispatchv1 "github.com/curlix-io/curlix/internal/genpb/curlix/connector/v1"
	queryv1 "github.com/curlix-io/curlix/internal/genpb/curlix/studiogateway/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// --- bearer parsing / lookup denial cases ---

func TestBearerFromContextCases(t *testing.T) {
	if got := bearerFromContext(context.Background()); got != "" {
		t.Fatalf("no metadata: got %q", got)
	}
	cases := []struct{ header, want string }{
		{"Bearer tok-1", "tok-1"},
		{"bearer tok-1", "tok-1"},
		{"  Bearer   tok-1  ", "tok-1"},
		{"tok-1", "tok-1"},
		{"Bearer ", "Bearer"}, // trailing space trimmed first: raw token, never matches a record
		{"Bearer", "Bearer"},  // no space: not a scheme prefix, treated as raw token
		{"Basic dXNlcjpwYXNz", "Basic dXNlcjpwYXNz"},
	}
	for _, tc := range cases {
		ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs("authorization", tc.header))
		if got := bearerFromContext(ctx); got != tc.want {
			t.Errorf("header %q: got %q want %q", tc.header, got, tc.want)
		}
	}
	// First authorization value wins; a second (valid) one is not consulted.
	ctx := metadata.NewIncomingContext(context.Background(),
		metadata.Pairs("authorization", "Bearer wrong", "authorization", "Bearer flat-conn"))
	svc := testService(NewMemoryStore())
	if _, err := svc.resolveBearer(ctx, false, "tenant-a", "conn-1"); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("second authorization value must not rescue the first, code=%v err=%v", status.Code(err), err)
	}
	// A Basic-scheme header never matches the flat secret.
	ctx = metadata.NewIncomingContext(context.Background(), metadata.Pairs("authorization", "Basic flat-conn"))
	if _, err := svc.resolveBearer(ctx, false, "tenant-a", "conn-1"); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("Basic scheme must not authenticate as bearer, code=%v", status.Code(err))
	}
}

func TestLookupBearerDenialCases(t *testing.T) {
	ctx := context.Background()
	if _, ok, err := lookupBearer(ctx, nil, false, "tok"); ok || err == nil {
		t.Fatalf("nil store must error (fail closed), ok=%v err=%v", ok, err)
	}
	store := NewMemoryStore()
	if _, ok, err := lookupBearer(ctx, store, false, ""); ok || err != nil {
		t.Fatalf("empty token: ok=%v err=%v", ok, err)
	}
	// Malformed JSON record: error, not "unknown token".
	store.Set(agentBearerKey(tokenHash("tok-bad")), "{not json")
	if _, ok, err := lookupBearer(ctx, store, false, "tok-bad"); ok || err == nil {
		t.Fatalf("malformed record must error, ok=%v err=%v", ok, err)
	}
	// Record without tenant: malformed, error.
	store.Set(agentBearerKey(tokenHash("tok-notenant")),
		mustJSON(BearerRecord{TokenHash: tokenHash("tok-notenant"), AgentID: "conn-1"}))
	if _, ok, err := lookupBearer(ctx, store, false, "tok-notenant"); ok || err == nil {
		t.Fatalf("tenant-less record must error, ok=%v err=%v", ok, err)
	}
	// Record whose embedded hash does not match the key it sits under: error
	// (a record copied to another token's key must not authenticate).
	store.Set(agentBearerKey(tokenHash("tok-copied")),
		mustJSON(BearerRecord{TokenHash: tokenHash("other"), TenantID: "tenant-a", AgentID: "conn-1"}))
	if _, ok, err := lookupBearer(ctx, store, false, "tok-copied"); ok || err == nil {
		t.Fatalf("hash-mismatched record must error, ok=%v err=%v", ok, err)
	}
	// Fleet namespaces are separate: an agent record is invisible to query.
	seedBearer(store, false, "tok-fleet", "tenant-a", "conn-1", 0)
	if _, ok, err := lookupBearer(ctx, store, true, "tok-fleet"); ok || err != nil {
		t.Fatalf("agent token resolved in query namespace, ok=%v err=%v", ok, err)
	}
	// Bound record with no bound id: claim supplies the id, tenant stays bound.
	store.Set(agentBearerKey(tokenHash("tok-tenantonly")),
		mustJSON(BearerRecord{TokenHash: tokenHash("tok-tenantonly"), TenantID: "tenant-a"}))
	svc := testService(store)
	id, err := svc.resolveBearer(ctxToken("tok-tenantonly"), false, "", "conn-7")
	if err != nil || id.TenantID != "tenant-a" || id.ID != "conn-7" {
		t.Fatalf("tenant-only bound token: %+v err=%v", id, err)
	}
	if _, err := svc.resolveBearer(ctxToken("tok-tenantonly"), false, "tenant-b", "conn-7"); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("tenant-only token claiming other tenant code=%v", status.Code(err))
	}
}

func TestIsRevokedCases(t *testing.T) {
	ctx := context.Background()
	if _, err := IsRevoked(ctx, nil, "tenant-a", "conn-1"); err == nil {
		t.Fatal("nil revocation store must error (fail closed)")
	}
	store := NewMemoryStore()
	if revoked, err := IsRevoked(ctx, store, "", "conn-1"); revoked || err != nil {
		t.Fatalf("empty tenant: revoked=%v err=%v", revoked, err)
	}
	_ = store.HSet(ctx, RevokedHashKey, "tenant-a/conn-1", "2026-12-25T00:00:00Z")
	_ = store.HSet(ctx, RevokedHashKey, "tenant-b/*", "2026-12-25T00:00:00Z")
	cases := []struct {
		tenant, id string
		want       bool
	}{
		{"tenant-a", "conn-1", true},
		{"tenant-a", "conn-2", false}, // exact revocation does not spread within tenant
		{"tenant-b", "anything", true},
		{"tenant-c", "conn-1", false}, // same id, other tenant
		{"tenant-a", "", false},
	}
	for _, tc := range cases {
		got, err := IsRevoked(ctx, store, tc.tenant, tc.id)
		if err != nil || got != tc.want {
			t.Errorf("IsRevoked(%q,%q)=%v,%v want %v", tc.tenant, tc.id, got, err, tc.want)
		}
	}
	if _, err := IsRevoked(ctx, failingStore{store}, "tenant-a", "conn-1"); err == nil {
		t.Fatal("store error must propagate so callers fail closed")
	}
}

// --- cancel registry ---

func TestCancelRegistryCases(t *testing.T) {
	c := newCancelRegistry()
	c.cancel("unknown") // no-op, must not panic
	c.remove("unknown")

	calls := 0
	c.add("run-1", func() { calls++ })
	c.cancel("run-1")
	if calls != 1 {
		t.Fatalf("cancel called fn %d times", calls)
	}
	// Overwriting an id replaces the fn: the stale fn must not fire.
	stale, fresh := 0, 0
	c.add("run-2", func() { stale++ })
	c.add("run-2", func() { fresh++ })
	c.cancel("run-2")
	if stale != 0 || fresh != 1 {
		t.Fatalf("overwrite: stale=%d fresh=%d", stale, fresh)
	}
	// Remove prevents a later cancel; other ids are unaffected.
	other := 0
	c.add("run-3", func() { calls++ })
	c.add("run-4", func() { other++ })
	c.remove("run-3")
	c.cancel("run-3")
	c.cancel("run-4")
	if calls != 1 || other != 1 {
		t.Fatalf("remove isolation: calls=%d other=%d", calls, other)
	}
}

// --- registry ambiguity / trimming / stale unregister ---

func TestAgentRegistryAmbiguityCases(t *testing.T) {
	r := newAgentRegistry()
	if ids := r.ambiguousAgentIDs("tenant-a"); ids != nil {
		t.Fatalf("empty registry ambiguous ids %v", ids)
	}
	r.register(&agentSession{tenantID: "tenant-a", agentID: "conn-2"})
	if ids := r.ambiguousAgentIDs("tenant-a"); ids != nil {
		t.Fatalf("sole session is not ambiguous: %v", ids)
	}
	r.register(&agentSession{tenantID: "tenant-a", agentID: "conn-1"})
	r.register(&agentSession{tenantID: "tenant-b", agentID: "conn-9"})
	ids := r.ambiguousAgentIDs("tenant-a")
	if len(ids) != 2 || ids[0] != "conn-1" || ids[1] != "conn-2" {
		t.Fatalf("ambiguous ids must be tenant-scoped and sorted, got %v", ids)
	}
	if ids := r.ambiguousAgentIDs("tenant-b"); ids != nil {
		t.Fatalf("tenant-b sole session reported ambiguous: %v", ids)
	}
	// Whitespace around tenant/agent claims is trimmed before exact lookup.
	if r.get(" tenant-b ", " conn-9 ") == nil {
		t.Fatal("trimmed exact lookup failed")
	}
	// Case is significant: a differently-cased id is a different agent.
	if r.get("tenant-b", "CONN-9") != nil || r.get("TENANT-B", "conn-9") != nil {
		t.Fatal("registry lookup must be case-sensitive")
	}
	// Stale unregister does not evict the replacement session.
	old := &agentSession{tenantID: "tenant-c", agentID: "conn-1"}
	repl := &agentSession{tenantID: "tenant-c", agentID: "conn-1"}
	r.register(old)
	r.register(repl)
	r.unregister(old)
	if r.get("tenant-c", "conn-1") != repl {
		t.Fatal("stale unregister evicted replacement")
	}
}

// --- session event routing drops ---

func TestAgentSessionRoutingDropsUnknownAndFull(t *testing.T) {
	s := &agentSession{
		tenantID: "tenant-a", agentID: "conn-1",
		runs:     map[string]chan *agentv1.AgentEvent{},
		metadata: map[string]chan *dispatchv1.MetadataDiscoveryResponse{},
	}
	// Unknown run/metadata ids drop silently (late events after close).
	s.routeEvent("nope", &agentv1.AgentEvent{})
	s.routeMetadata(&dispatchv1.MetadataDiscoveryResponse{RequestId: "nope"})

	ch := s.openRun("run-1")
	s.routeEvent("run-1", &agentv1.AgentEvent{})
	select {
	case <-ch:
	default:
		t.Fatal("routed event not delivered")
	}
	// A full channel drops instead of blocking the Connect loop.
	for i := 0; i < cap(ch); i++ {
		ch <- &agentv1.AgentEvent{}
	}
	done := make(chan struct{})
	go func() { s.routeEvent("run-1", &agentv1.AgentEvent{}); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("routeEvent blocked on full channel")
	}
	s.closeRun("run-1")
	s.routeEvent("run-1", &agentv1.AgentEvent{}) // dropped after close

	mch := s.openMetadata("req-1")
	s.routeMetadata(&dispatchv1.MetadataDiscoveryResponse{RequestId: "req-1"})
	select {
	case <-mch:
	default:
		t.Fatal("metadata response not delivered")
	}
	s.closeMetadata("req-1")
	s.routeMetadata(&dispatchv1.MetadataDiscoveryResponse{RequestId: "req-1"})
}

func TestQuerySessionCoversAndCapacity(t *testing.T) {
	open := &querySession{tenantID: "tenant-a", agentID: "agent-1",
		sessions: map[string]chan *queryv1.ExecuteEvent{}}
	if !open.covers("postgres", "123", "db") {
		t.Fatal("no declared targets must cover anything for its tenant")
	}
	if !open.hasCapacity() {
		t.Fatal("maxSessions<=0 must be unlimited")
	}
	bound := &querySession{tenantID: "tenant-a", agentID: "agent-1", maxSessions: 1,
		targets:  []targetBinding{{DBType: "postgres", AWSAccountID: "123", DatabaseName: "db"}},
		sessions: map[string]chan *queryv1.ExecuteEvent{}}
	if !bound.covers("postgres", "123", "db") {
		t.Fatal("exact binding must cover")
	}
	for _, tc := range [][3]string{
		{"mysql", "123", "db"},
		{"postgres", "999", "db"},
		{"postgres", "123", "other"},
		{"", "", ""},
	} {
		if bound.covers(tc[0], tc[1], tc[2]) {
			t.Errorf("binding must not cover %v", tc)
		}
	}
	// Empty fields in a binding are wildcards for that dimension only.
	partial := &querySession{targets: []targetBinding{{DBType: "postgres"}},
		sessions: map[string]chan *queryv1.ExecuteEvent{}}
	if !partial.covers("postgres", "any-account", "any-db") || partial.covers("mysql", "a", "d") {
		t.Fatal("partial binding wildcard semantics broken")
	}
	// Capacity binds at maxSessions active sessions.
	if !bound.hasCapacity() {
		t.Fatal("empty session must have capacity")
	}
	bound.openSession("sess-1")
	if bound.hasCapacity() || bound.activeSessions() != 1 {
		t.Fatal("capacity must bind at maxSessions")
	}
	bound.closeSession("sess-1")
	if !bound.hasCapacity() || bound.activeSessions() != 0 {
		t.Fatal("closing a session must free capacity")
	}
	// Routing to unknown/full sessions drops instead of blocking.
	bound.routeEvent("nope", &queryv1.ExecuteEvent{})
	ch := bound.openSession("sess-2")
	for i := 0; i < cap(ch); i++ {
		ch <- &queryv1.ExecuteEvent{}
	}
	done := make(chan struct{})
	go func() { bound.routeEvent("sess-2", &queryv1.ExecuteEvent{}); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("query routeEvent blocked on full channel")
	}
}

// --- SNI mux route cases ---

func TestSNIMuxRouteCases(t *testing.T) {
	m := NewSNIMux(map[string]string{
		"enroll": "127.0.0.1:1", "gateway": "127.0.0.1:2", "native": "127.0.0.1:3",
		"enroll.example.com": "127.0.0.1:4", // exact override
		"dead.example.com":   "  ",          // empty backend dropped
	}, nil, 0)
	if m.maxConns != 1024 {
		t.Fatalf("maxConns<=0 must default, got %d", m.maxConns)
	}
	cases := []struct {
		host string
		alpn []string
		want string
		ok   bool
	}{
		{"enroll.curlix.io", nil, "127.0.0.1:1", true},
		{"enroll.curlix.io", []string{"h2"}, "127.0.0.1:1", true},
		{"enroll.curlix.io", []string{"h2", NativeTunnelALPN}, "127.0.0.1:3", true},
		{"ENROLL.CURLIX.IO.", nil, "127.0.0.1:1", true},
		{"enroll.example.com", []string{NativeTunnelALPN}, "127.0.0.1:4", true}, // exact beats ALPN label rule
		{"gateway.curlix.io", nil, "127.0.0.1:2", true},
		{"org-1.gateway.curlix.io", nil, "", false}, // per-org native never reaches mux
		{"query.curlix.io", nil, "", false},
		{"org-1.query.curlix.io", nil, "", false},
		{"dead.example.com", nil, "", false},
		{"", nil, "", false},
		{"   ", nil, "", false},
		{"unknown.example.com", nil, "", false},
	}
	for _, tc := range cases {
		got, ok := m.Route(tc.host, tc.alpn...)
		if got != tc.want || ok != tc.ok {
			t.Errorf("Route(%q,%v) = (%q,%v), want (%q,%v)", tc.host, tc.alpn, got, ok, tc.want, tc.ok)
		}
	}
	// Native ALPN with no native backend configured fails closed rather
	// than falling back to agent dispatch.
	noNative := NewSNIMux(map[string]string{"enroll": "127.0.0.1:1"}, nil, 1)
	if addr, ok := noNative.Route("enroll.curlix.io", NativeTunnelALPN); ok || addr != "" {
		t.Fatalf("native ALPN without backend must fail closed, got (%q,%v)", addr, ok)
	}
	if m.Healthy() {
		t.Fatal("mux that never served must not report healthy")
	}
	if m.Addr() != nil {
		t.Fatal("Addr before Serve must be nil")
	}
}

// --- SPIFFE parse denial cases ---

func TestParseSPIFFEDenialCases(t *testing.T) {
	for _, uri := range []string{
		"",
		"curlix.agent/tenant/tenant-a/agent/conn-1",
		"spiffe://curlix.agent/tenant//agent/conn-1",
		"spiffe://curlix.agent/tenant/tenant-a/agent/",
		"spiffe://curlix.agent/org/tenant-a/agent/conn-1",
		"spiffe://curlix.agent/tenant/tenant-a/worker/conn-1",
		"spiffe://curlix.query-agent/tenant/tenant-a/worker/agent-1",
		"spiffe://evil.example/tenant/tenant-a/agent/conn-1",
		"spiffe://CURLIX.AGENT/tenant/tenant-a/agent/conn-1",
		"spiffe://curlix.agent/tenant/tenant-a",
	} {
		if id, err := ParseSPIFFE(uri); err == nil {
			t.Errorf("ParseSPIFFE(%q) = %+v, want error", uri, id)
		}
	}
	// Agent shape resolves agent_id to agent_id.
	id, err := ParseSPIFFE("spiffe://curlix.agent/tenant/tenant-a/agent/conn-1")
	if err != nil || id.TenantID != "tenant-a" || id.AgentID != "conn-1" || id.Query {
		t.Fatalf("agent spiffe: %+v err=%v", id, err)
	}
	id, err = ParseSPIFFE("spiffe://curlix.query-agent/tenant/tenant-a/agent/agent-1")
	if err != nil || id.TenantID != "tenant-a" || id.AgentID != "agent-1" || !id.Query {
		t.Fatalf("query spiffe: %+v err=%v", id, err)
	}
}

// --- enrollment seed / redeem store-error cases ---

type caseStore struct {
	Store
	getErr   error
	setNXErr error
}

func (s caseStore) Get(ctx context.Context, key string) (string, bool, error) {
	if s.getErr != nil {
		return "", false, s.getErr
	}
	return s.Store.Get(ctx, key)
}
func (s caseStore) SetNX(ctx context.Context, key, value string, ttl int64) (bool, error) {
	if s.setNXErr != nil {
		return false, s.setNXErr
	}
	return s.Store.SetNX(ctx, key, value, ttl)
}

func TestRedeemEnrollTokenStoreErrorCases(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryStore()
	seedEnroll(store, false, "tok-1", EnrollRecord{
		TokenHash: tokenHash("tok-1"), TenantID: "tenant-a", AgentID: "conn-1",
		NotAfterUnix: time.Now().Add(time.Hour).Unix(),
	})
	// Record read failure: denied as unknown token, token not consumed.
	svc := testService(caseStore{Store: store, getErr: errors.New("redis down")})
	if _, err := svc.redeemEnrollToken(ctx, false, "tok-1", "tenant-a", "conn-1", ""); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("get error code=%v err=%v", status.Code(err), err)
	}
	// Single-use claim failure: Unavailable (retryable), and a later retry
	// with a healthy store still redeems exactly once.
	svc = testService(caseStore{Store: store, setNXErr: errors.New("redis down")})
	if _, err := svc.redeemEnrollToken(ctx, false, "tok-1", "tenant-a", "conn-1", ""); status.Code(err) != codes.Unavailable {
		t.Fatalf("setnx error code=%v err=%v", status.Code(err), err)
	}
	svc = testService(store)
	if _, err := svc.redeemEnrollToken(ctx, false, "tok-1", "tenant-a", "conn-1", ""); err != nil {
		t.Fatalf("retry after store recovery must succeed: %v", err)
	}
	if _, err := svc.redeemEnrollToken(ctx, false, "tok-1", "tenant-a", "conn-1", ""); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("second redeem code=%v", status.Code(err))
	}
	// Nil store: Unavailable, never a mint.
	svc = testService(nil)
	if _, err := svc.redeemEnrollToken(ctx, false, "tok-1", "tenant-a", "conn-1", ""); status.Code(err) != codes.Unavailable {
		t.Fatalf("nil store code=%v err=%v", status.Code(err), err)
	}
}

func TestRedeemEnrollTokenPinCases(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryStore()
	svc := testService(store)
	exp := time.Now().Add(time.Hour).Unix()
	// Agent pin carried only in agent_id still pins the agent.
	seedEnroll(store, false, "tok-agentpin", EnrollRecord{
		TokenHash: tokenHash("tok-agentpin"), TenantID: "tenant-a", AgentID: "conn-1", NotAfterUnix: exp})
	if _, err := svc.redeemEnrollToken(ctx, false, "tok-agentpin", "tenant-a", "conn-2", ""); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("agent_id pin mismatch code=%v", status.Code(err))
	}
	if _, err := svc.redeemEnrollToken(ctx, false, " tok-agentpin ", " tenant-a ", " conn-1 ", ""); err != nil {
		t.Fatalf("trimmed claim matching pin must redeem: %v", err)
	}
	// Both pins present: claimed agent, when supplied, must match its pin;
	// omitting it is allowed (agent pin is the identity).
	seedEnroll(store, false, "tok-both", EnrollRecord{
		TokenHash: tokenHash("tok-both"), TenantID: "tenant-a", AgentID: "conn-1", NotAfterUnix: exp})
	if _, err := svc.redeemEnrollToken(ctx, false, "tok-both", "tenant-a", "conn-1", "agent-2"); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("claimed agent mismatch code=%v", status.Code(err))
	}
	if _, err := svc.redeemEnrollToken(ctx, false, "tok-both", "tenant-a", "conn-1", ""); err != nil {
		t.Fatalf("omitted claimed agent must redeem: %v", err)
	}
	// Malformed and pre-used records deny without consuming anything new.
	store.Set(agentEnrollRecordKey(tokenHash("tok-malformed")), "{bad")
	if _, err := svc.redeemEnrollToken(ctx, false, "tok-malformed", "tenant-a", "conn-1", ""); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("malformed record code=%v", status.Code(err))
	}
	seedEnroll(store, false, "tok-used", EnrollRecord{
		TokenHash: tokenHash("tok-used"), TenantID: "tenant-a", AgentID: "conn-1", Used: true, NotAfterUnix: exp})
	if _, err := svc.redeemEnrollToken(ctx, false, "tok-used", "tenant-a", "conn-1", ""); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("used record code=%v", status.Code(err))
	}
	// A query token is unknown in the agent namespace and vice versa.
	seedEnroll(store, true, "tok-query", EnrollRecord{
		TokenHash: tokenHash("tok-query"), TenantID: "tenant-a", AgentID: "agent-1", NotAfterUnix: exp})
	if _, err := svc.redeemEnrollToken(ctx, false, "tok-query", "tenant-a", "agent-1", ""); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("cross-fleet enroll token code=%v", status.Code(err))
	}
}

func TestSeedEnrollmentTokensCases(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryStore()
	svc := testService(store)
	if n := svc.seedEnrollmentTokens(ctx, false, ""); n != 0 {
		t.Fatalf("empty seed seeded %d", n)
	}
	if n := svc.seedEnrollmentTokens(ctx, false, "{not json"); n != 0 {
		t.Fatalf("invalid JSON seeded %d", n)
	}
	hash := tokenHash("seeded-tok")
	raw := `[
		{"token_sha256":"` + hash + `","tenant_id":"tenant-a","agent_id":"conn-1"},
		{"token_sha256":"","tenant_id":"tenant-a","agent_id":"conn-2"},
		{"token_sha256":"` + tokenHash("x") + `","tenant_id":"","agent_id":"conn-3"},
		{"token_sha256":"` + tokenHash("expired") + `","tenant_id":"tenant-a","agent_id":"conn-4","not_after_unix":1}
	]`
	if n := svc.seedEnrollmentTokens(ctx, false, raw); n != 1 {
		t.Fatalf("seeded %d, want exactly the one valid entry", n)
	}
	// Re-seeding (restart) must not resurrect/overwrite the existing record.
	if n := svc.seedEnrollmentTokens(ctx, false, raw); n != 0 {
		t.Fatalf("re-seed overwrote %d records", n)
	}
	if _, err := svc.redeemEnrollToken(ctx, false, "seeded-tok", "tenant-a", "conn-1", ""); err != nil {
		t.Fatalf("seeded token must redeem: %v", err)
	}
	if n := svc.seedEnrollmentTokens(ctx, false, raw); n != 0 {
		t.Fatalf("seed after redeem resurrected %d records", n)
	}
	if _, err := svc.redeemEnrollToken(ctx, false, "seeded-tok", "tenant-a", "conn-1", ""); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("redeemed seeded token must stay single-use, code=%v", status.Code(err))
	}
	// Query seeds drop any agent_id: the agent pin is the identity.
	queryRaw := `[{"token_sha256":"` + tokenHash("query-seed") + `","tenant_id":"tenant-a","agent_id":"conn-x","agent_id":"agent-1"}]`
	if n := svc.seedEnrollmentTokens(ctx, true, queryRaw); n != 1 {
		t.Fatalf("query seeded %d", n)
	}
	rec, err := svc.redeemEnrollToken(ctx, true, "query-seed", "tenant-a", "agent-1", "")
	if err != nil || rec.AgentID != "agent-1" {
		t.Fatalf("query seed record %+v err=%v", rec, err)
	}
}

// --- MemoryStore cases ---

func TestMemoryStoreExpiryAndPubSubCases(t *testing.T) {
	ctx := context.Background()
	m := NewMemoryStore()
	// Already-expired SetEx value is invisible and reclaimable by SetNX.
	_ = m.SetEx(ctx, "k", "old", time.Now().Unix()-1)
	if _, ok, _ := m.Get(ctx, "k"); ok {
		t.Fatal("expired value visible")
	}
	won, err := m.SetNX(ctx, "k", "new", 60)
	if err != nil || !won {
		t.Fatalf("SetNX over expired key won=%v err=%v", won, err)
	}
	if won, _ := m.SetNX(ctx, "k", "other", 60); won {
		t.Fatal("SetNX over live key must lose")
	}
	// Hash ops on missing keys are harmless.
	if _, ok, _ := m.HGet(ctx, "missing", "f"); ok {
		t.Fatal("missing hash field reported present")
	}
	_ = m.HDel(ctx, "missing", "f")
	_ = m.HSet(ctx, "h", "f", "v")
	_ = m.HDel(ctx, "h", "f")
	if _, ok, _ := m.HGet(ctx, "h", "f"); ok {
		t.Fatal("deleted hash field still present")
	}
	// Publish to a full subscriber drops instead of blocking; other
	// subscribers still receive.
	subCtx, cancel := context.WithCancel(ctx)
	ch, err := m.Subscribe(subCtx, "chan")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < cap(ch); i++ {
		_ = m.Publish(ctx, "chan", "fill")
	}
	done := make(chan struct{})
	go func() { _ = m.Publish(ctx, "chan", "overflow"); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Publish blocked on full subscriber")
	}
	cancel()
	// Publishing after unsubscribe must not panic or block.
	time.Sleep(50 * time.Millisecond)
	_ = m.Publish(ctx, "chan", "after-cancel")
}

// --- preConnect / user helpers ---

func TestPreConnectModeCases(t *testing.T) {
	ctx := context.Background()
	svc := testService(NewMemoryStore())
	// mTLS mode without a peer cert denies even with a valid bearer token:
	// the listener mode decides the credential, not what the caller offers.
	ok, _, _, err := svc.preConnectMode(ctxToken("flat-conn"), false, true, "tenant-a", "conn-1")
	if ok || status.Code(err) != codes.Unauthenticated {
		t.Fatalf("mtls without cert ok=%v code=%v err=%v", ok, status.Code(err), err)
	}
	// Draining answers before auth: even an unauthenticated caller gets the
	// retryable draining response, not an auth error.
	svc.SetDraining()
	ok, retry, reason, err := svc.preConnect(ctx, false, "tenant-a", "conn-1")
	if ok || err != nil || retry != 10 || reason != "gateway draining" {
		t.Fatalf("draining preConnect ok=%v retry=%d reason=%q err=%v", ok, retry, reason, err)
	}
}

func TestUserTenantAndStringPrecedence(t *testing.T) {
	if got := userTenant(map[string]any{
		"curlix_organization_id": " org-1 ", "organization_id": "org-2",
	}); got != "org-1" {
		t.Fatalf("curlix_organization_id must win and trim, got %q", got)
	}
	if got := userTenant(map[string]any{
		"curlix_organization_id": "  ", "organization_id": "org-2",
	}); got != "org-2" {
		t.Fatalf("blank primary must fall through, got %q", got)
	}
	if got := userTenant(map[string]any{"organization_id": 42}); got != "" {
		t.Fatalf("non-string tenant must not coerce, got %q", got)
	}
	if got := userString(map[string]any{"a": "", "b": "bee"}, "a", "b"); got != "bee" {
		t.Fatalf("userString fallthrough got %q", got)
	}
	if got := userString(map[string]any{"a": 1}, "a", "missing"); got != "" {
		t.Fatalf("userString non-string got %q", got)
	}
}
