package identity

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

type testIdP struct {
	srv    *httptest.Server
	rsaKey *rsa.PrivateKey
	ecKey  *ecdsa.PrivateKey
}

func newTestIdP(t *testing.T) *testIdP {
	t.Helper()
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	idp := &testIdP{rsaKey: rsaKey, ecKey: ecKey}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"issuer":%q,"jwks_uri":%q}`, idp.srv.URL, idp.srv.URL+"/jwks")
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		keys := []map[string]any{
			{"kty": "RSA", "kid": "rsa1", "n": b64(rsaKey.PublicKey.N.Bytes()), "e": b64(big.NewInt(int64(rsaKey.PublicKey.E)).Bytes())},
			{"kty": "EC", "kid": "ec1", "crv": "P-256", "x": b64(ecKey.PublicKey.X.Bytes()), "y": b64(ecKey.PublicKey.Y.Bytes())},
			{"kty": "oct", "kid": "bad"},
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": keys})
	})
	idp.srv = httptest.NewServer(mux)
	t.Cleanup(idp.srv.Close)
	return idp
}

func (idp *testIdP) token(t *testing.T, alg string, claims map[string]any) string {
	t.Helper()
	kid := "rsa1"
	if alg == "ES256" {
		kid = "ec1"
	}
	header, _ := json.Marshal(map[string]any{"alg": alg, "kid": kid, "typ": "JWT"})
	body, _ := json.Marshal(claims)
	input := b64(header) + "." + b64(body)
	sum := sha256.Sum256([]byte(input))
	var sig []byte
	var err error
	if alg == "ES256" {
		r, s, serr := ecdsa.Sign(rand.Reader, idp.ecKey, sum[:])
		if serr != nil {
			t.Fatal(serr)
		}
		sig = append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	} else {
		sig, err = rsa.SignPKCS1v15(rand.Reader, idp.rsaKey, crypto.SHA256, sum[:])
		if err != nil {
			t.Fatal(err)
		}
	}
	return input + "." + b64(sig)
}

func (idp *testIdP) claims() map[string]any {
	return map[string]any{
		"iss": idp.srv.URL, "sub": "user-1", "aud": "curlix-agent",
		"exp":   float64(time.Now().Add(time.Hour).Unix()),
		"email": "a@example.com", "groups": []any{"platform", "readonly"},
	}
}

func TestVerifyRSAndESWithGroups(t *testing.T) {
	idp := newTestIdP(t)
	for _, alg := range []string{"RS256", "ES256"} {
		v, err := NewVerifier(Config{Issuer: idp.srv.URL, Audience: "curlix-agent", Groups: []string{"platform"}, AllowInsecureHTTP: true}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		id, err := v.Verify(context.Background(), idp.token(t, alg, idp.claims()))
		if err != nil {
			t.Fatalf("%s: %v", alg, err)
		}
		if id.Subject != "user-1" || id.Email != "a@example.com" || !id.HasAnyGroup([]string{"readonly"}) || id.HasAnyGroup([]string{"admins"}) {
			t.Fatalf("%s: bad identity %+v", alg, id)
		}
	}
}

func TestVerifyRejects(t *testing.T) {
	idp := newTestIdP(t)
	v, err := NewVerifier(Config{Issuer: idp.srv.URL, Audience: "curlix-agent", Groups: []string{"platform"}, AllowInsecureHTTP: true}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(map[string]any){
		"expired":    func(c map[string]any) { c["exp"] = float64(time.Now().Add(-time.Hour).Unix()) },
		"wrong iss":  func(c map[string]any) { c["iss"] = "https://evil.example.com" },
		"wrong aud":  func(c map[string]any) { c["aud"] = "other" },
		"no group":   func(c map[string]any) { c["groups"] = []any{"sales"} },
		"no sub":     func(c map[string]any) { delete(c, "sub") },
		"future nbf": func(c map[string]any) { c["nbf"] = float64(time.Now().Add(time.Hour).Unix()) },
	}
	for name, mutate := range cases {
		c := idp.claims()
		mutate(c)
		if _, err := v.Verify(context.Background(), idp.token(t, "RS256", c)); err == nil {
			t.Errorf("%s: expected rejection", name)
		}
	}
	good := idp.token(t, "RS256", idp.claims())
	tampered := good[:len(good)-4] + "AAAA"
	if _, err := v.Verify(context.Background(), tampered); err == nil {
		t.Error("tampered signature must fail")
	}
	if _, err := v.Verify(context.Background(), "not-a-jwt"); err == nil {
		t.Error("malformed token must fail")
	}
	if _, err := NewVerifier(Config{Issuer: "http://idp.example.com"}, nil, nil); err == nil {
		t.Error("http issuer without opt-in must fail")
	}
	if !strings.Contains(fmt.Sprint(v.cfg.Issuer), "127.0.0.1") {
		t.Error("issuer sanity")
	}
}
