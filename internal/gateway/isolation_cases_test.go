package gateway

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// --- revocation checker cases ---

func TestCheckRevokedNilCheckerAllows(t *testing.T) {
	g := New(nil)
	if err := g.checkRevoked(context.Background(), "org-1", "agent-1"); err != nil {
		t.Fatalf("nil checker must not block registration: %v", err)
	}
}

func TestCheckRevokedPassesExactIdentityAndDeniesRevoked(t *testing.T) {
	g := New(nil)
	var gotOrg, gotAgent string
	g.SetRevocationChecker(RevocationCheckerFunc(func(_ context.Context, org, agent string) (bool, error) {
		gotOrg, gotAgent = org, agent
		return org == "org-1" && agent == "agent-1", nil
	}))
	if err := g.checkRevoked(context.Background(), "org-1", "agent-1"); !errors.Is(err, ErrAgentRevoked) {
		t.Fatalf("revoked identity: got %v, want ErrAgentRevoked", err)
	}
	if gotOrg != "org-1" || gotAgent != "agent-1" {
		t.Fatalf("checker saw (%q,%q), want exact (org-1,agent-1)", gotOrg, gotAgent)
	}
	// Same agent id under a different org is a different identity.
	if err := g.checkRevoked(context.Background(), "org-2", "agent-1"); err != nil {
		t.Fatalf("other org must not inherit revocation: %v", err)
	}
	if err := g.checkRevoked(context.Background(), "org-1", "agent-2"); err != nil {
		t.Fatalf("other agent must not inherit revocation: %v", err)
	}
}

func TestCheckRevokedCheckerErrorFailsClosedAndWraps(t *testing.T) {
	g := New(nil)
	boom := errors.New("store unavailable")
	g.SetRevocationChecker(RevocationCheckerFunc(func(context.Context, string, string) (bool, error) {
		return false, boom
	}))
	err := g.checkRevoked(context.Background(), "org-1", "agent-1")
	if err == nil || !errors.Is(err, boom) {
		t.Fatalf("checker error must fail closed wrapping cause, got %v", err)
	}
	if errors.Is(err, ErrAgentRevoked) {
		t.Fatal("checker error must not be reported as a revocation")
	}
}

func TestSetRevocationCheckerNilRestoresNoCheck(t *testing.T) {
	g := New(nil)
	g.SetRevocationChecker(RevocationCheckerFunc(func(context.Context, string, string) (bool, error) {
		return true, nil
	}))
	g.SetRevocationChecker(nil)
	if err := g.checkRevoked(context.Background(), "org-1", "agent-1"); err != nil {
		t.Fatalf("cleared checker must not block: %v", err)
	}
}

func TestWatchRevocationDisabledReturnsImmediately(t *testing.T) {
	g := New(nil)
	// No checker installed: must return, not block on a nil session.
	g.watchRevocation(&agentConn{id: "a", orgID: "o"})
	g.SetRevocationChecker(RevocationCheckerFunc(func(context.Context, string, string) (bool, error) {
		return true, nil
	}))
	g.SetRevocationCheckInterval(0)
	done := make(chan struct{})
	go func() { g.watchRevocation(&agentConn{id: "a", orgID: "o"}); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("watchRevocation with interval<=0 must return immediately")
	}
}

// --- duplicate registration cases ---

func TestRegisterEmptyOrgAgentConflictsWithOrgRegistration(t *testing.T) {
	g := New(nil)
	if _, err := g.register(&agentConn{id: "agent-1"}); err != nil {
		t.Fatal(err)
	}
	// Same agent id now claiming an org is a different identity binding:
	// rejected, and the original (org-less) registration is kept.
	if _, err := g.register(&agentConn{id: "agent-1", orgID: "org-1"}); !errors.Is(err, ErrAgentAlreadyRegistered) {
		t.Fatalf("got %v, want ErrAgentAlreadyRegistered", err)
	}
	if got := g.RegisteredOrgs(); len(got) != 0 {
		t.Fatalf("rejected registration leaked into org index: %v", got)
	}
}

func TestRegisterOrgAgentConflictsWithEmptyOrgReregistration(t *testing.T) {
	g := New(nil)
	if _, err := g.register(&agentConn{id: "agent-1", orgID: "org-1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := g.register(&agentConn{id: "agent-1"}); !errors.Is(err, ErrAgentAlreadyRegistered) {
		t.Fatalf("got %v, want ErrAgentAlreadyRegistered", err)
	}
	if got := g.RegisteredOrgs(); len(got) != 1 || got[0] != "org-1" {
		t.Fatalf("original org registration must survive, got %v", got)
	}
}

func TestDeregisterReplacedAgentDoesNotEvictReplacement(t *testing.T) {
	g := New(nil)
	old := &agentConn{id: "agent-1", orgID: "org-1"}
	if _, err := g.register(old); err != nil {
		t.Fatal(err)
	}
	repl := &agentConn{id: "agent-1", orgID: "org-1"}
	replaced, err := g.register(repl)
	if err != nil || replaced != old {
		t.Fatalf("reconnect: replaced=%v err=%v", replaced, err)
	}
	// The drained old connection deregistering late must not evict its
	// replacement from either index.
	g.deregister(old)
	if got := g.RegisteredOrgs(); len(got) != 1 || got[0] != "org-1" {
		t.Fatalf("replacement evicted by stale deregister: %v", got)
	}
	g.mu.RLock()
	current := g.agents["agent-1"]
	g.mu.RUnlock()
	if current != repl {
		t.Fatal("agent index does not point at replacement")
	}
	g.deregister(repl)
	if got := g.RegisteredOrgs(); len(got) != 0 {
		t.Fatalf("deregistering current agent must clear org index: %v", got)
	}
}

func TestRegisterDuplicateRejectionPreservesOtherOrgs(t *testing.T) {
	g := New(nil)
	if _, err := g.register(&agentConn{id: "agent-1", orgID: "org-1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := g.register(&agentConn{id: "agent-2", orgID: "org-2"}); err != nil {
		t.Fatal(err)
	}
	if _, err := g.register(&agentConn{id: "agent-3", orgID: "org-1"}); !errors.Is(err, ErrAgentAlreadyRegistered) {
		t.Fatalf("second distinct agent for org-1: got %v", err)
	}
	// Cross-org id reuse is likewise rejected without disturbing either org.
	if _, err := g.register(&agentConn{id: "agent-2", orgID: "org-1"}); !errors.Is(err, ErrAgentAlreadyRegistered) {
		t.Fatalf("agent-2 claiming org-1: got %v", err)
	}
	orgs := g.RegisteredOrgs()
	if len(orgs) != 2 {
		t.Fatalf("both orgs must remain registered, got %v", orgs)
	}
}

// --- SNI org resolution cases ---

// captureHelloCases returns the raw ClientHello bytes a real tls.Client
// writes for serverName.
func captureHelloCases(t *testing.T, serverName string) []byte {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	helloCh := make(chan []byte, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			helloCh <- nil
			return
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, 8192)
		n, _ := conn.Read(buf)
		helloCh <- append([]byte(nil), buf[:n]...)
	}()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	client := tls.Client(conn, &tls.Config{ServerName: serverName, InsecureSkipVerify: true}) //nolint:gosec // test capture only
	_ = client.Handshake()                                                                    // server side never answers; hello is already on the wire
	select {
	case hello := <-helloCh:
		if len(hello) == 0 {
			t.Fatal("captured empty ClientHello")
		}
		return hello
	case <-time.After(5 * time.Second):
		t.Fatal("timed out capturing ClientHello")
		return nil
	}
}

func resolveSNICases(t *testing.T, g *Gateway, serverName string) (string, bool) {
	t.Helper()
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	hello := captureHelloCases(t, serverName)
	go func() { _, _ = client.Write(hello) }()
	g.sniPeekTimeout = 5 * time.Second
	org, peeked, ok := g.resolveOrgFromSNI(server, "postgres")
	if peeked == nil {
		t.Fatal("resolveOrgFromSNI must always return a replay conn")
	}
	return org, ok
}

func TestResolveOrgFromSNICustomSuffixAndNormalization(t *testing.T) {
	g := New(nil)
	g.SetSNIOrgSuffix(" .Gateway.Example.COM. ")
	if org, ok := resolveSNICases(t, g, "Org-9.gateway.example.com"); !ok || org != "org-9" {
		t.Fatalf("custom suffix: got (%q,%v), want (org-9,true)", org, ok)
	}
	// The canonical suffix does not resolve once a custom suffix is set.
	if org, ok := resolveSNICases(t, g, "org-9.gateway.curlix.io"); ok || org != "" {
		t.Fatalf("foreign suffix must fail closed, got (%q,%v)", org, ok)
	}
}

func TestResolveOrgFromSNIDefaultSuffixCases(t *testing.T) {
	g := New(nil)
	cases := []struct {
		sni string
		org string
		ok  bool
	}{
		{"org-1.gateway.curlix.io", "org-1", true},
		{"ORG-1.GATEWAY.CURLIX.IO", "org-1", true},
		{"org-1.gateway.curlix.io.", "org-1", true},
		{"gateway.curlix.io", "", false},     // suffix alone: no org label
		{"a.b.gateway.curlix.io", "", false}, // nested label is not an org
		{"org-1.query.curlix.io", "", false}, // query host
		{"org-1.gateway.curlix.io.evil.example", "", false},
		{"org-1gateway.curlix.io", "", false}, // missing label boundary
		{"enroll.curlix.io", "", false},
	}
	for _, tc := range cases {
		org, ok := resolveSNICases(t, g, tc.sni)
		if org != tc.org || ok != tc.ok {
			t.Errorf("SNI %q: got (%q,%v), want (%q,%v)", tc.sni, org, ok, tc.org, tc.ok)
		}
	}
}

func TestSetSNIOrgSuffixEmptyRestoresDefault(t *testing.T) {
	g := New(nil)
	g.SetSNIOrgSuffix("gateway.example.com")
	g.SetSNIOrgSuffix("  ")
	if org, ok := resolveSNICases(t, g, "org-7.gateway.curlix.io"); !ok || org != "org-7" {
		t.Fatalf("empty suffix must restore default, got (%q,%v)", org, ok)
	}
}

// --- parseClientHelloSNI malformed inputs ---

// buildHelloCases hand-builds a minimal ClientHello handshake message
// (post record header) carrying one server_name entry.
func buildHelloCases(name string, nameType byte) []byte {
	entry := []byte{nameType, byte(len(name) >> 8), byte(len(name))}
	entry = append(entry, name...)
	list := []byte{byte(len(entry) >> 8), byte(len(entry))}
	list = append(list, entry...)
	ext := []byte{0x00, 0x00, byte(len(list) >> 8), byte(len(list))}
	ext = append(ext, list...)
	body := []byte{0x03, 0x03}
	body = append(body, make([]byte, 32)...) // random
	body = append(body, 0x00)                // session id len
	body = append(body, 0x00, 0x02, 0x13, 0x01)
	body = append(body, 0x01, 0x00)
	body = append(body, byte(len(ext)>>8), byte(len(ext)))
	body = append(body, ext...)
	msg := []byte{0x01, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	return append(msg, body...)
}

func TestParseClientHelloSNIMalformed(t *testing.T) {
	valid := buildHelloCases("org-1.gateway.curlix.io", 0x00)
	if sni, ok := parseClientHelloSNI(valid); !ok || sni != "org-1.gateway.curlix.io" {
		t.Fatalf("valid hello: got (%q,%v)", sni, ok)
	}
	// A non-hostname server_name entry is not an SNI host.
	if sni, ok := parseClientHelloSNI(buildHelloCases("org-1.gateway.curlix.io", 0x01)); ok || sni != "" {
		t.Fatalf("non-host name_type: got (%q,%v), want no SNI", sni, ok)
	}
	mutations := map[string]func([]byte) []byte{
		"empty":            func(b []byte) []byte { return nil },
		"wrong msg type":   func(b []byte) []byte { b[0] = 0x02; return b },
		"hs len too large": func(b []byte) []byte { b[3] = 0xff; return b },
		"truncated body":   func(b []byte) []byte { return b[:20] },
		"session id overrun": func(b []byte) []byte {
			b[4+34] = 0xff
			return b
		},
		"cipher len overrun": func(b []byte) []byte {
			b[4+34+1] = 0xff
			b[4+34+2] = 0xff
			return b
		},
		"extension len overrun": func(b []byte) []byte {
			// extensions_len sits after version+random+sid+cipher+compression.
			pos := 4 + 34 + 1 + 4 + 2
			b[pos], b[pos+1] = 0xff, 0xff
			return b
		},
		"name len overrun": func(b []byte) []byte {
			b[len(b)-1] = 'x'
			// Inflate the entry name length (3 bytes before the name).
			nameStart := len(b) - len("org-1.gateway.curlix.io")
			b[nameStart-2], b[nameStart-1] = 0xff, 0xff
			return b
		},
	}
	for name, mutate := range mutations {
		b := mutate(append([]byte(nil), valid...))
		if sni, ok := parseClientHelloSNI(b); ok || sni != "" {
			t.Errorf("%s: got (%q,%v), want no SNI", name, sni, ok)
		}
	}
}

// --- HTTP agent-auth verifier denial cases ---

func TestHTTPAgentAuthVerifierDenialCases(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
	}{
		{"ok false with org", 200, `{"ok":false,"organization_id":"org-1","agent_id":"agent-1"}`},
		{"ok true empty org", 200, `{"ok":true,"organization_id":"","agent_id":"agent-1"}`},
		{"ok true blank org", 200, `{"ok":true,"organization_id":"  ","agent_id":"agent-1"}`},
		{"malformed json", 200, `{"ok":true,`},
		{"empty body", 200, ``},
		{"redirect not followed to success", 302, `{"ok":true,"organization_id":"org-1","agent_id":"agent-1"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			}))
			defer srv.Close()
			v := NewHTTPAgentAuthVerifier(srv.URL, "", "svc-token")
			tenant, agent, ok := v.Verify(context.Background(), "agent-token")
			if ok || tenant != "" || agent != "" {
				t.Fatalf("must fail closed, got (%q,%q,%v)", tenant, agent, ok)
			}
		})
	}
}

func TestHTTPAgentAuthVerifierWhitespaceTokenNeverCalls(t *testing.T) {
	called := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		_, _ = io.WriteString(w, `{"ok":true,"organization_id":"org-1","agent_id":"agent-1"}`)
	}))
	defer srv.Close()
	v := NewHTTPAgentAuthVerifier(srv.URL, "", "")
	if _, _, ok := v.Verify(context.Background(), "  \t "); ok {
		t.Fatal("whitespace-only token must not verify")
	}
	if called {
		t.Fatal("whitespace-only token must not reach the control plane")
	}
}

func TestHTTPAgentAuthVerifierPathAndServiceToken(t *testing.T) {
	var gotPath, gotAuth, gotBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotAuth = r.URL.Path, r.Header.Get("Authorization")
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		_, _ = io.WriteString(w, `{"ok":true,"organization_id":"org-1","agent_id":"agent-1"}`)
	}))
	defer srv.Close()
	// Trailing slash on a custom path is normalized, not doubled.
	v := NewHTTPAgentAuthVerifier(srv.URL+"/", "/custom/verify/", "svc-token")
	tenant, agent, ok := v.Verify(context.Background(), " agent-token ")
	if !ok || tenant != "org-1" || agent != "agent-1" {
		t.Fatalf("got (%q,%q,%v)", tenant, agent, ok)
	}
	if gotPath != "/custom/verify" {
		t.Fatalf("path %q, want /custom/verify", gotPath)
	}
	if gotAuth != "Bearer svc-token" {
		t.Fatalf("service token header %q", gotAuth)
	}
	if !strings.Contains(gotBody, `"agent-token"`) || strings.Contains(gotBody, " agent-token ") {
		t.Fatalf("presented token must be trimmed before sending, body %s", gotBody)
	}
	// No service token configured: no Authorization header at all.
	gotAuth = "unset"
	v2 := NewHTTPAgentAuthVerifier(srv.URL, "", "")
	if _, _, ok := v2.Verify(context.Background(), "agent-token"); !ok {
		t.Fatal("verify without service token should still succeed on ok response")
	}
	if gotAuth != "" {
		t.Fatalf("Authorization must be absent without service token, got %q", gotAuth)
	}
	if gotPath != DefaultAgentAuthVerifyPath {
		t.Fatalf("default path %q, want %q", gotPath, DefaultAgentAuthVerifyPath)
	}
}

// --- limiter cases ---

func TestOrgConnLimiterPerOrgIndependenceAndDoubleRelease(t *testing.T) {
	l := NewOrgConnLimiter(1)
	if !l.Acquire("org-1") || l.Acquire("org-1") {
		t.Fatal("org-1 limit of 1 not enforced")
	}
	if !l.Acquire("org-2") {
		t.Fatal("org-2 must not be blocked by org-1 saturation")
	}
	l.Release("org-1")
	l.Release("org-1") // double release must not create headroom
	if !l.Acquire("org-1") || l.Acquire("org-1") {
		t.Fatal("double release created extra capacity")
	}
	l.Release("org-never-seen")
	if !l.Acquire("org-3") {
		t.Fatal("release of unknown org disturbed limiter")
	}
}

func TestConnRateLimiterWindowResetAndKeyIsolation(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	l := &connRateLimiter{
		perIPLimit: 2, perOrgLimit: 1, window: time.Minute,
		now:        func() time.Time { return now },
		ipWindows:  map[string]*rateWindow{},
		orgWindows: map[string]*rateWindow{},
	}
	if err := l.Allow("10.0.0.1:1234", "org-1"); err != nil {
		t.Fatal(err)
	}
	// Org limit (1) binds even from a fresh IP.
	if err := l.Allow("10.0.0.2:1234", "org-1"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("org limit: got %v", err)
	}
	// A different org from the first IP is fine until the IP limit binds.
	if err := l.Allow("10.0.0.1:9999", "org-2"); err != nil {
		t.Fatal(err)
	}
	if err := l.Allow("10.0.0.1:9999", "org-3"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("ip limit: got %v", err)
	}
	// Window expiry resets both dimensions.
	now = now.Add(time.Minute)
	if err := l.Allow("10.0.0.1:1234", "org-1"); err != nil {
		t.Fatalf("after window reset: %v", err)
	}
}

func TestConnRateLimiterEmptyKeysUnlimited(t *testing.T) {
	l := NewConnRateLimiter(1, 1)
	for i := 0; i < 5; i++ {
		if err := l.Allow("", ""); err != nil {
			t.Fatalf("empty ip/org must not be rate limited: %v", err)
		}
	}
	// IP-only limiting still applies when org is empty (agent registration).
	if err := l.Allow("10.0.0.9:1", ""); err != nil {
		t.Fatal(err)
	}
	if err := l.Allow("10.0.0.9:2", ""); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("same IP different port must share the IP window, got %v", err)
	}
}

func TestNilSetterLimitersAndVerifierStayFailClosedOrNoop(t *testing.T) {
	g := New(nil)
	g.SetAgentAuthVerifier(nil)
	if _, _, ok := g.agentAuthVerifier.Verify(context.Background(), "any-token"); ok {
		t.Fatal("nil verifier must restore fail-closed Noop")
	}
	g.SetOrgConnLimiter(nil)
	if !g.orgConnLimiter.Acquire("org-1") {
		t.Fatal("nil org limiter must restore unlimited Noop")
	}
	g.orgConnLimiter.Release("org-1")
	g.SetAgentConnLimiter(nil)
	if err := g.agentConnLimiter.Allow("10.0.0.1", ""); err != nil {
		t.Fatalf("nil agent limiter must restore unlimited Noop: %v", err)
	}
}
