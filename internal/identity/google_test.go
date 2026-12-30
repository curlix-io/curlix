package identity

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func googleClaims(iss string) map[string]any {
	return map[string]any{
		"iss": iss, "aud": "client-123", "sub": "g-1",
		"email": "ada@example.com", "email_verified": true, "hd": "example.com",
		"exp": time.Now().Add(time.Hour).Unix(),
	}
}

func TestGoogleVerifierLocalJWKS(t *testing.T) {
	idp := newTestIdP(t)
	cfg := GoogleConfig{Audience: "client-123", AllowedDomains: []string{"Example.COM"}}
	v, err := newGoogleVerifier(cfg, nil, nil, idp.srv.URL, idp.srv.URL+"/jwks", false)
	if err != nil {
		t.Fatal(err)
	}
	id, err := v.Verify(context.Background(), idp.token(t, "RS256", googleClaims(idp.srv.URL)))
	if err != nil {
		t.Fatal(err)
	}
	if id.Email != "ada@example.com" || id.HostedDomain != "example.com" || !id.EmailVerified {
		t.Fatalf("identity = %+v", id)
	}
	bad := []map[string]any{}
	mut := func(f func(map[string]any)) map[string]any {
		c := googleClaims(idp.srv.URL)
		f(c)
		return c
	}
	bad = append(bad,
		mut(func(c map[string]any) { c["aud"] = "other" }),
		mut(func(c map[string]any) { c["email"] = "ada@evil.com"; c["hd"] = "evil.com" }),
		mut(func(c map[string]any) { c["hd"] = "evil.com" }),
		mut(func(c map[string]any) { c["email_verified"] = false }),
		mut(func(c map[string]any) { delete(c, "email") }),
		mut(func(c map[string]any) { c["exp"] = time.Now().Add(-time.Hour).Unix() }),
		mut(func(c map[string]any) { c["iss"] = "https://evil.example" }),
	)
	for i, claims := range bad {
		if _, err := v.Verify(context.Background(), idp.token(t, "RS256", claims)); err == nil {
			t.Errorf("bad %d: want error", i)
		}
	}
	// No allowed domains: any verified Google account passes domain check.
	open, err := newGoogleVerifier(GoogleConfig{Audience: "client-123"}, nil, nil, idp.srv.URL, idp.srv.URL+"/jwks", false)
	if err != nil {
		t.Fatal(err)
	}
	c := googleClaims(idp.srv.URL)
	c["email"], c["hd"], c["email_verified"] = "x@gmail.com", "", "true"
	if _, err := open.Verify(context.Background(), idp.token(t, "RS256", c)); err != nil {
		t.Fatal(err)
	}
	if cfg.CallerName() != "google" || (GoogleConfig{Caller: " team "}).CallerName() != "team" {
		t.Fatal("CallerName")
	}
}

func TestGoogleConfigValidationAndAllowlist(t *testing.T) {
	for i, cfg := range []GoogleConfig{
		{},
		{Audience: "a", AllowedDomains: []string{"not a domain"}},
		{Audience: "a", AllowedDomains: []string{"example.com", "EXAMPLE.com"}},
		{Audience: "a", AllowedDomains: []string{"-bad.com"}},
		{Audience: "a", AllowedDomains: []string{"bad-.com"}},
		{Audience: "a", AllowedDomains: []string{"nodot"}},
		{Audience: "a", JWKSURL: "https://evil.example/jwks"},
		{Audience: "a", JWKSURL: "http://www.googleapis.com/oauth2/v3/certs"},
		{Audience: "a", JWKSURL: "https://user@www.googleapis.com/certs"},
	} {
		if err := cfg.Validate(); err == nil {
			t.Errorf("bad %d: want error", i)
		}
		if _, err := NewGoogleVerifier(cfg, nil, nil); err == nil {
			t.Errorf("bad %d: verifier must fail", i)
		}
	}
	// Allowlisted override + default both construct (no fetch at build).
	for _, cfg := range []GoogleConfig{
		{Audience: "a"},
		{Audience: "a", JWKSURL: "https://accounts.google.com/certs"},
	} {
		v, err := NewGoogleVerifier(cfg, &http.Client{}, nil)
		if err != nil || v == nil {
			t.Fatalf("construct %+v: %v", cfg, err)
		}
		// Redirect guard: off-allowlist and too many hops refused.
		redir := v.verifier.client.CheckRedirect
		req := httptest.NewRequest(http.MethodGet, "https://evil.example/jwks", nil)
		if err := redir(req, nil); err == nil {
			t.Fatal("redirect off allowlist must fail")
		}
		req = httptest.NewRequest(http.MethodGet, "https://www.googleapis.com/certs", nil)
		if err := redir(req, []*http.Request{{}, {}, {}}); err == nil {
			t.Fatal("too many redirects must fail")
		}
		if err := redir(req, nil); err != nil {
			t.Fatal(err)
		}
	}
}

func TestGoogleConfigBadDomainCharsAndVerifierError(t *testing.T) {
	if err := (GoogleConfig{Audience: "x", AllowedDomains: []string{"bad_domain.example"}}).Validate(); err == nil {
		t.Fatal("underscore domain must fail")
	}
	if _, err := NewGoogleVerifier(GoogleConfig{}, nil, nil); err == nil {
		t.Fatal("missing audience must fail verifier construction")
	}
}
