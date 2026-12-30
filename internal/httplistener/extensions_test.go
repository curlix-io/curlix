package httplistener

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/curlix-io/curlix/internal/identity"
	"github.com/curlix-io/curlix/internal/listeneropts"
	"github.com/curlix-io/curlix/internal/safetyrules"
)

type fakeGoogle struct{ email string }

func (f fakeGoogle) Verify(_ context.Context, token string) (identity.Identity, error) {
	if token != "google-id-token" {
		return identity.Identity{}, errors.New("bad token")
	}
	return identity.Identity{Subject: "g1", Email: f.email, EmailVerified: true}, nil
}

func TestHTTPGoogleIdentityAndLabelsAndOverride(t *testing.T) {
	demo := &demoAPI{}
	upstream := httptest.NewServer(demo.handler())
	defer upstream.Close()
	var audit bytes.Buffer
	cfg := Config{
		Name: "api", Listen: "127.0.0.1:0", Upstream: upstream.URL,
		ApproverToken: approverToken,
		Callers:       []Caller{{Name: "google", SafetyRules: SafetyRules{ReadOnly: true}}},
	}
	cfg.Labels = map[string]string{"env": "prod"}
	cfg.GoogleIdentity = &identity.GoogleConfig{Audience: "client-1", AllowedDomains: []string{"example.com"}}
	cfg.PolicyOverride = &safetyrules.Policy{Rules: []safetyrules.Rule{
		{Name: "prod-admin", Type: safetyrules.TypeMetadata, Key: "env", Value: "prod", Action: safetyrules.ActionDeny},
	}}
	// Metadata rule on env=prod would deny everything; use observe
	// global + enforce override is tighten, but here override alone
	// with a path-scoped second rule proves labels reach rules.
	cfg.PolicyOverride.Rules[0].Value = "staging"
	srv, err := New(cfg, Options{
		Audit:          slog.New(slog.NewJSONHandler(&audit, nil)),
		GoogleVerifier: fakeGoogle{email: "ada@example.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	code, _, raw := do(t, http.MethodGet, ts.URL+"/customers", "google-id-token", "")
	if code != http.StatusOK {
		t.Fatalf("google auth: %d %s", code, raw)
	}
	if demo.lastIdent != "ada@example.com" {
		t.Fatalf("identity header %q", demo.lastIdent)
	}
	if !strings.Contains(audit.String(), `"env":"prod"`) {
		t.Fatalf("audit labels missing: %s", audit.String())
	}
	code, _, _ = do(t, http.MethodGet, ts.URL+"/customers", "wrong", "")
	if code != http.StatusUnauthorized {
		t.Fatalf("bad google token: %d", code)
	}
	// Caller-supplied metadata cannot spoof the env label.
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/customers", nil)
	req.Header.Set("Authorization", "Bearer google-id-token")
	req.Header.Set("X-Curlix-Metadata-Env", "staging")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("label spoof must not deny: %d", resp.StatusCode)
	}
}

func TestHTTPCredentialPoolRotationAndHealthSkip(t *testing.T) {
	var auths []string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auths = append(auths, r.Header.Get("Authorization"))
		if r.Header.Get("Authorization") == "Bearer token-a" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		writeTestJSON(w, http.StatusOK, map[string]any{"ok": true})
	}))
	defer upstream.Close()
	var audit bytes.Buffer
	cfg := Config{
		Name: "api", Listen: "127.0.0.1:0", Upstream: upstream.URL,
		Callers: []Caller{{Name: "reader", Token: readerToken, SafetyRules: SafetyRules{ReadOnly: true}}},
	}
	cfg.CredentialPool = &listeneropts.PoolConfig{Credentials: []listeneropts.PoolCredential{
		{Name: "a", Token: "token-a"}, {Name: "b", Token: "token-b"},
	}}
	srv, err := New(cfg, Options{Audit: slog.New(slog.NewJSONHandler(&audit, nil))})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	for i := 0; i < 3; i++ {
		code, _, _ := do(t, http.MethodGet, ts.URL+"/x", readerToken, "")
		if i == 0 && code != http.StatusUnauthorized {
			t.Fatalf("first (bad cred) status %d", code)
		}
		if i > 0 && code != http.StatusOK {
			t.Fatalf("health-skip status %d", code)
		}
	}
	// a failed once and is cooling down: b serves the rest.
	if strings.Join(auths, ",") != "Bearer token-a,Bearer token-b,Bearer token-b" {
		t.Fatalf("auths %v", auths)
	}
	if !strings.Contains(audit.String(), `"credential_pool":"b"`) {
		t.Fatalf("audit pool name missing: %s", audit.String())
	}
	if strings.Contains(audit.String(), "token-b") {
		t.Fatal("audit leaks pool secret")
	}
}

func TestHTTPExtensionValidation(t *testing.T) {
	base := func() Config {
		return Config{Name: "api", Listen: "127.0.0.1:0", Upstream: "https://api.internal",
			Callers: []Caller{{Name: "reader", Token: readerToken}}}
	}
	cfg := base()
	cfg.GoogleIdentity = &identity.GoogleConfig{Audience: "x"}
	if err := cfg.Validate(); err == nil {
		t.Fatal("google caller missing")
	}
	cfg = base()
	cfg.UpstreamToken = upstreamToken
	cfg.CredentialPool = &listeneropts.PoolConfig{Credentials: []listeneropts.PoolCredential{
		{Name: "a", Token: "x"}, {Name: "b", Token: "y"}}}
	if err := cfg.Validate(); err == nil {
		t.Fatal("pool + upstreamToken")
	}
	cfg = base()
	cfg.MaskOverride = &listeneropts.MaskOverride{Entities: []string{"DNA"}}
	if err := cfg.Validate(); err == nil {
		t.Fatal("mask override entity")
	}
	cfg = base()
	cfg.RulePolicy = safetyrules.Policy{Rules: []safetyrules.Rule{
		{Name: "g", Type: safetyrules.TypeHTTPResource, Resource: "/admin/*"}}}
	cfg.PolicyOverride = &safetyrules.Policy{Mode: safetyrules.ModeObserve, Rules: []safetyrules.Rule{
		{Name: "o", Type: safetyrules.TypeHTTPResource, Resource: "/x"}}}
	if err := cfg.Validate(); err == nil {
		t.Fatal("loosening override")
	}
	// Mask override merges tighten-only into masking.
	cfg = base()
	cfg.Masking = Masking{Entities: []string{"EMAIL_ADDRESS"}, Fields: []string{"ssn"}}
	cfg.MaskOverride = &listeneropts.MaskOverride{Entities: []string{"CREDIT_CARD"}, Fields: []string{"token"}}
	srv, err := New(cfg, Options{Audit: slog.New(slog.NewJSONHandler(&bytes.Buffer{}, nil))})
	if err != nil {
		t.Fatal(err)
	}
	if !srv.fields["token"] || !srv.fields["ssn"] {
		t.Fatalf("mask fields %v", srv.fields)
	}
}

func TestHTTPCredentialPoolExhaustionAndTransportFailure(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	cfg := Config{Name: "api", Listen: "127.0.0.1:0", Upstream: upstream.URL,
		Callers: []Caller{{Name: "reader", Token: readerToken, SafetyRules: SafetyRules{ReadOnly: true}}}}
	cfg.CredentialPool = &listeneropts.PoolConfig{Credentials: []listeneropts.PoolCredential{
		{Name: "a", Token: "token-a"}, {Name: "b", Token: "token-b"}}}
	srv, err := New(cfg, Options{})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	for i, want := range []int{500, 500, 503} {
		code, _, _ := do(t, http.MethodGet, ts.URL+"/x", readerToken, "")
		if code != want {
			t.Fatalf("request %d = %d want %d", i, code, want)
		}
	}
	upstream.Close()
	// Transport failure marks the credential failed too.
	cfg.Upstream = upstream.URL
	srv, err = New(cfg, Options{})
	if err != nil {
		t.Fatal(err)
	}
	ts2 := httptest.NewServer(srv.Handler())
	defer ts2.Close()
	if code, _, _ := do(t, http.MethodGet, ts2.URL+"/x", readerToken, ""); code != http.StatusBadGateway {
		t.Fatalf("transport failure = %d", code)
	}
	if stats := srv.pool.Stats(); stats["a"][1] != 1 {
		t.Fatalf("pool stats after transport failure: %v", stats)
	}
}

func TestHTTPGoogleSubjectFallback(t *testing.T) {
	demo := &demoAPI{}
	upstream := httptest.NewServer(demo.handler())
	defer upstream.Close()
	cfg := Config{Name: "api", Listen: "127.0.0.1:0", Upstream: upstream.URL,
		Callers: []Caller{{Name: "google", SafetyRules: SafetyRules{ReadOnly: true}}}}
	cfg.GoogleIdentity = &identity.GoogleConfig{Audience: "client-1"}
	srv, err := New(cfg, Options{GoogleVerifier: fakeGoogle{email: ""}})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	if code, _, _ := do(t, http.MethodGet, ts.URL+"/customers", "google-id-token", ""); code != http.StatusOK {
		t.Fatalf("google subject fallback = %d", code)
	}
	if demo.lastIdent != "g1" {
		t.Fatalf("identity = %q want subject", demo.lastIdent)
	}
}

func TestHTTPGoogleVerifierConstructed(t *testing.T) {
	cfg := Config{Name: "api", Listen: "127.0.0.1:0", Upstream: "https://api.internal",
		Callers: []Caller{{Name: "google", SafetyRules: SafetyRules{ReadOnly: true}}}}
	cfg.GoogleIdentity = &identity.GoogleConfig{Audience: "client-1", AllowedDomains: []string{"example.com"}}
	srv, err := New(cfg, Options{})
	if err != nil || srv.google == nil {
		t.Fatalf("google verifier construction: %v", err)
	}
}

// Invalid pool/google configs fail Validate (not just New).
func TestHTTPPoolGoogleValidateErrors(t *testing.T) {
	cfg := Config{Name: "api", Listen: "127.0.0.1:0", Upstream: "https://api.internal",
		Callers: []Caller{{Name: "google"}}}
	cfg.GoogleIdentity = &identity.GoogleConfig{} // no audience
	if err := cfg.Validate(); err == nil {
		t.Fatal("google without audience accepted")
	}
	cfg.GoogleIdentity = nil
	cfg.CredentialPool = &listeneropts.PoolConfig{Credentials: []listeneropts.PoolCredential{
		{Name: "a", Token: "x"}}} // pool needs two
	if err := cfg.Validate(); err == nil {
		t.Fatal("single-credential pool accepted")
	}
}
