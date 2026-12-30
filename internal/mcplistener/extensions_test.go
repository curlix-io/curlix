package mcplistener

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/curlix-io/curlix/internal/identity"
	"github.com/curlix-io/curlix/internal/listeneropts"
	"github.com/curlix-io/curlix/internal/safetyrules"
)

type fakeGoogle struct{}

func (fakeGoogle) Verify(_ context.Context, token string) (identity.Identity, error) {
	if token != "google-id-token" {
		return identity.Identity{}, errors.New("bad")
	}
	return identity.Identity{Subject: "g1", Email: "ada@example.com", EmailVerified: true}, nil
}

func TestMCPToolRuleDenyHoldObserve(t *testing.T) {
	// Deny via global mcp_tool rule beats tool allow policy.
	ts := newTestServer(t, func(cfg *Config) {
		cfg.Labels = map[string]string{"env": "prod"}
		cfg.RulePolicy = safetyrules.Policy{Rules: []safetyrules.Rule{
			{Name: "no-read-prod", Type: safetyrules.TypeMetadata, Key: "env", Value: "prod"},
		}}
	})
	rec := ts.do(http.MethodPost, "/mcp", callerToken, toolCall("read_customer", `{"id":1}`))
	got := structured(t, rec)
	if got["safety_rule"] != "no-read-prod" || ts.upstream.count() != 0 {
		t.Fatalf("metadata deny = %v upstream %d", got, ts.upstream.count())
	}
	if !strings.Contains(ts.audit.String(), `"env":"prod"`) {
		t.Fatalf("audit labels: %s", ts.audit.String())
	}
	// Hold via per-listener override.
	ts = newTestServer(t, func(cfg *Config) {
		cfg.PolicyOverride = &safetyrules.Policy{Rules: []safetyrules.Rule{
			{Name: "hold-read", Type: safetyrules.TypeMCPTool, Tool: "read_*", Action: safetyrules.ActionHold},
		}}
	})
	rec = ts.do(http.MethodPost, "/mcp", callerToken, toolCall("read_customer", `{"id":1}`))
	got = structured(t, rec)
	if got["status"] != "pending_approval" {
		t.Fatalf("tool hold = %v", got)
	}
	// Observe forwards and audits would_deny.
	ts = newTestServer(t, func(cfg *Config) {
		cfg.RulePolicy = safetyrules.Policy{Mode: safetyrules.ModeObserve, Rules: []safetyrules.Rule{
			{Name: "watch-read", Type: safetyrules.TypeMCPTool, Tool: "read_*"},
		}}
	})
	rec = ts.do(http.MethodPost, "/mcp", callerToken, toolCall("read_customer", `{"id":1}`))
	if rec.Code != http.StatusOK || ts.upstream.count() != 1 {
		t.Fatalf("observe forward = %d upstream %d", rec.Code, ts.upstream.count())
	}
	if !strings.Contains(ts.audit.String(), `"decision":"would_deny"`) {
		t.Fatalf("observe audit: %s", ts.audit.String())
	}
}

func TestMCPGoogleAndPool(t *testing.T) {
	cfg := baseConfig("http://upstream.invalid/mcp")
	cfg.UpstreamToken = ""
	cfg.Callers = []Caller{{Name: "google"}}
	cfg.GoogleIdentity = &identity.GoogleConfig{Audience: "client-1", AllowedDomains: []string{"example.com"}}
	cfg.CredentialPool = &listeneropts.PoolConfig{Strategy: listeneropts.PoolLeastUsed, Credentials: []listeneropts.PoolCredential{
		{Name: "a", Token: "pool-a"}, {Name: "b", Token: "pool-b"},
	}}
	ts := newTestServer(t, func(c *Config) {
		upstream := c.Upstream
		*c = cfg
		c.Upstream = upstream
	})
	ts.srv.google = fakeGoogle{}
	rec := ts.do(http.MethodPost, "/mcp", "google-id-token", toolCall("read_customer", `{"id":1}`))
	if rec.Code != http.StatusOK {
		t.Fatalf("google mcp = %d %s", rec.Code, rec.Body.String())
	}
	if ts.upstream.auth != "Bearer pool-a" || ts.upstream.identity != "ada@example.com" {
		t.Fatalf("pool/identity = %q %q", ts.upstream.auth, ts.upstream.identity)
	}
	rec = ts.do(http.MethodPost, "/mcp", "google-id-token", toolCall("read_customer", `{"id":2}`))
	if ts.upstream.auth != "Bearer pool-b" {
		t.Fatalf("least-used rotation = %q", ts.upstream.auth)
	}
	rec = ts.do(http.MethodPost, "/mcp", "wrong", toolCall("read_customer", `{"id":3}`))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("bad google = %d", rec.Code)
	}
}

// A google caller may omit its token, but a short non-empty one is
// still rejected (it would otherwise be a weak static credential).
func TestMCPGoogleCallerShortTokenRejected(t *testing.T) {
	cfg := baseConfig("https://tools.internal/mcp")
	cfg.Callers = []Caller{{Name: "google", Token: "short"}}
	cfg.GoogleIdentity = &identity.GoogleConfig{Audience: "client-1", AllowedDomains: []string{"example.com"}}
	if err := cfg.Validate(); err == nil {
		t.Fatal("short google caller token accepted")
	}
}

func TestMCPExtensionValidation(t *testing.T) {
	cfg := baseConfig("https://tools.internal/mcp")
	cfg.GoogleIdentity = &identity.GoogleConfig{Audience: "x"}
	if err := cfg.Validate(); err == nil {
		t.Fatal("google caller missing")
	}
	cfg = baseConfig("https://tools.internal/mcp")
	cfg.CredentialPool = &listeneropts.PoolConfig{Credentials: []listeneropts.PoolCredential{
		{Name: "a", Token: "x"}, {Name: "b", Token: "y"}}}
	if err := cfg.Validate(); err == nil {
		t.Fatal("pool + upstreamToken")
	}
	cfg = baseConfig("https://tools.internal/mcp")
	cfg.UpstreamToken = ""
	cfg.ApproverToken = ""
	cfg.PolicyOverride = &safetyrules.Policy{Rules: []safetyrules.Rule{
		{Name: "h", Type: safetyrules.TypeMCPTool, Tool: "read_*", Action: safetyrules.ActionHold}}}
	if err := cfg.Validate(); err == nil {
		t.Fatal("hold without approver")
	}
	cfg = baseConfig("https://tools.internal/mcp")
	cfg.MaskOverride = &listeneropts.MaskOverride{Entities: []string{"DNA"}}
	if err := cfg.Validate(); err == nil {
		t.Fatal("mask override entity")
	}
}

type fakeGoogleNoEmail struct{}

func (fakeGoogleNoEmail) Verify(_ context.Context, token string) (identity.Identity, error) {
	if token != "google-id-token" {
		return identity.Identity{}, errors.New("bad")
	}
	return identity.Identity{Subject: "g1", EmailVerified: true}, nil
}

func TestMCPObserveHoldAndRuleErrorAndLoosening(t *testing.T) {
	ts := newTestServer(t, func(cfg *Config) {
		cfg.RulePolicy = safetyrules.Policy{Mode: safetyrules.ModeObserve, Rules: []safetyrules.Rule{
			{Name: "watch-hold", Type: safetyrules.TypeMCPTool, Tool: "read_*", Action: safetyrules.ActionHold},
		}}
	})
	rec := ts.do(http.MethodPost, "/mcp", callerToken, toolCall("read_customer", `{"id":1}`))
	if rec.Code != http.StatusOK || !strings.Contains(ts.audit.String(), `"decision":"would_hold"`) {
		t.Fatalf("observe hold = %d audit %s", rec.Code, ts.audit.String())
	}
	// Invalid effective policy injected post-construction fails closed.
	ts.srv.policy = safetyrules.Policy{Rules: []safetyrules.Rule{{Name: "x", Type: "nope"}}}
	rec = ts.do(http.MethodPost, "/mcp", callerToken, toolCall("read_customer", `{"id":2}`))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("rule error = %d %s", rec.Code, rec.Body.String())
	}
	// Loosening override rejected at validation.
	cfg := baseConfig("https://tools.internal/mcp")
	cfg.RulePolicy = safetyrules.Policy{Rules: []safetyrules.Rule{
		{Name: "g", Type: safetyrules.TypeMCPTool, Tool: "delete_*"}}}
	cfg.PolicyOverride = &safetyrules.Policy{Mode: safetyrules.ModeObserve, Rules: []safetyrules.Rule{
		{Name: "o", Type: safetyrules.TypeMCPTool, Tool: "read_*"}}}
	if err := cfg.Validate(); err == nil {
		t.Fatal("loosening override")
	}
}

func TestMCPCredentialPoolExhaustionTransportAndGoogleSubject(t *testing.T) {
	ts := newTestServer(t, func(cfg *Config) {
		cfg.UpstreamToken = ""
		cfg.CredentialPool = &listeneropts.PoolConfig{Credentials: []listeneropts.PoolCredential{
			{Name: "a", Token: "pool-a"}, {Name: "b", Token: "pool-b"}}}
	})
	ts.upstream.handler = func(w http.ResponseWriter, r *http.Request, body []byte) {
		w.WriteHeader(http.StatusInternalServerError)
	}
	for i, want := range []int{500, 500, 503} {
		rec := ts.do(http.MethodPost, "/mcp", callerToken, toolCall("read_customer", `{"id":1}`))
		if rec.Code != want {
			t.Fatalf("pool request %d = %d want %d", i, rec.Code, want)
		}
	}
	// Transport failure marks the credential.
	ts2 := newTestServer(t, func(cfg *Config) {
		cfg.Upstream = "http://127.0.0.1:1/mcp"
		cfg.UpstreamToken = ""
		cfg.CredentialPool = &listeneropts.PoolConfig{Credentials: []listeneropts.PoolCredential{
			{Name: "a", Token: "pool-a"}, {Name: "b", Token: "pool-b"}}}
	})
	rec := ts2.do(http.MethodPost, "/mcp", callerToken, toolCall("read_customer", `{"id":1}`))
	if rec.Code != http.StatusBadGateway || ts2.srv.pool.Stats()["a"][1] != 1 {
		t.Fatalf("transport = %d stats %v", rec.Code, ts2.srv.pool.Stats())
	}
	// Google subject fallback when no email claim.
	ts3 := newTestServer(t, func(cfg *Config) {
		cfg.Callers = []Caller{{Name: "google"}}
		cfg.GoogleIdentity = &identity.GoogleConfig{Audience: "client-1"}
	})
	ts3.srv.google = fakeGoogleNoEmail{}
	rec = ts3.do(http.MethodPost, "/mcp", "google-id-token", toolCall("read_customer", `{"id":1}`))
	if rec.Code != http.StatusOK || ts3.upstream.identity != "g1" {
		t.Fatalf("google subject = %d identity %q", rec.Code, ts3.upstream.identity)
	}
}

func TestMCPGoogleVerifierConstructed(t *testing.T) {
	cfg := baseConfig("https://tools.internal/mcp")
	cfg.Callers = []Caller{{Name: "google"}}
	cfg.GoogleIdentity = &identity.GoogleConfig{Audience: "client-1", AllowedDomains: []string{"example.com"}}
	srv, err := New(cfg, Options{})
	if err != nil || srv.google == nil {
		t.Fatalf("google verifier construction: %v", err)
	}
	srv, err = New(cfg, Options{GoogleVerifier: fakeGoogle{}})
	if err != nil || srv.google == nil {
		t.Fatalf("google verifier injection: %v", err)
	}
}

// Invalid pool/google configs fail Validate (not just New).
func TestMCPPoolGoogleValidateErrors(t *testing.T) {
	cfg := baseConfig("https://tools.internal/mcp")
	cfg.Callers = []Caller{{Name: "google"}}
	cfg.GoogleIdentity = &identity.GoogleConfig{} // no audience
	if err := cfg.Validate(); err == nil {
		t.Fatal("google without audience accepted")
	}
	cfg = baseConfig("https://tools.internal/mcp")
	cfg.UpstreamToken = ""
	cfg.CredentialPool = &listeneropts.PoolConfig{Credentials: []listeneropts.PoolCredential{
		{Name: "a", Token: "x"}}} // pool needs two
	if err := cfg.Validate(); err == nil {
		t.Fatal("single-credential pool accepted")
	}
}
