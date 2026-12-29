package identity

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// --- helpers ---------------------------------------------------------------

type signFunc func(input string) []byte

func rsaSigner(t *testing.T, key *rsa.PrivateKey, alg string) signFunc {
	t.Helper()
	return func(input string) []byte {
		var hash crypto.Hash
		var sum []byte
		switch alg {
		case "RS384":
			s := sha512.Sum384([]byte(input))
			hash, sum = crypto.SHA384, s[:]
		case "RS512":
			s := sha512.Sum512([]byte(input))
			hash, sum = crypto.SHA512, s[:]
		default:
			s := sha256.Sum256([]byte(input))
			hash, sum = crypto.SHA256, s[:]
		}
		sig, err := rsa.SignPKCS1v15(rand.Reader, key, hash, sum)
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}
}

func ecSigner(t *testing.T, key *ecdsa.PrivateKey, alg string) signFunc {
	t.Helper()
	size := 32
	if alg == "ES384" {
		size = 48
	}
	return func(input string) []byte {
		var sum []byte
		if alg == "ES384" {
			s := sha512.Sum384([]byte(input))
			sum = s[:]
		} else {
			s := sha256.Sum256([]byte(input))
			sum = s[:]
		}
		r, s, err := ecdsa.Sign(rand.Reader, key, sum)
		if err != nil {
			t.Fatal(err)
		}
		return append(r.FillBytes(make([]byte, size)), s.FillBytes(make([]byte, size))...)
	}
}

// signedToken builds a JWT with an explicit alg/kid (kid may be "").
func signedToken(t *testing.T, alg, kid string, claims map[string]any, sign signFunc) string {
	t.Helper()
	header, _ := json.Marshal(map[string]any{"alg": alg, "kid": kid, "typ": "JWT"})
	body, _ := json.Marshal(claims)
	input := b64(header) + "." + b64(body)
	return input + "." + b64(sign(input))
}

func rsaJWK(kid string, key *rsa.PrivateKey) map[string]any {
	return map[string]any{
		"kty": "RSA", "kid": kid,
		"n": b64(key.PublicKey.N.Bytes()),
		"e": b64(big.NewInt(int64(key.PublicKey.E)).Bytes()),
	}
}

func ecJWK(kid, crv string, key *ecdsa.PrivateKey) map[string]any {
	return map[string]any{
		"kty": "EC", "kid": kid, "crv": crv,
		"x": b64(key.PublicKey.X.Bytes()),
		"y": b64(key.PublicKey.Y.Bytes()),
	}
}

func jwksBody(t *testing.T, keys ...map[string]any) []byte {
	t.Helper()
	body, err := json.Marshal(map[string]any{"keys": keys})
	if err != nil {
		t.Fatal(err)
	}
	return body
}

// startIdP serves discovery/jwks handlers; either may be nil (404).
// Handlers receive the server URL so discovery docs can reference it.
func startIdP(t *testing.T, discovery, jwks func(srvURL string, w http.ResponseWriter, r *http.Request)) *httptest.Server {
	t.Helper()
	var srv *httptest.Server
	mux := http.NewServeMux()
	if discovery != nil {
		mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
			discovery(srv.URL, w, r)
		})
	}
	if jwks != nil {
		mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
			jwks(srv.URL, w, r)
		})
	}
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// discoveryOK returns a handler serving a valid discovery doc for srvURL,
// optionally with a different issuer value ("" means omit the field).
func discoveryOK(issuerOverride *string) func(string, http.ResponseWriter, *http.Request) {
	return func(srvURL string, w http.ResponseWriter, r *http.Request) {
		issuer := srvURL
		if issuerOverride != nil {
			issuer = *issuerOverride
		}
		if issuer == "" {
			fmt.Fprintf(w, `{"jwks_uri":%q}`, srvURL+"/jwks")
			return
		}
		fmt.Fprintf(w, `{"issuer":%q,"jwks_uri":%q}`, issuer, srvURL+"/jwks")
	}
}

func staticJWKS(body []byte) func(string, http.ResponseWriter, *http.Request) {
	return func(_ string, w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}
}

func mustVerifier(t *testing.T, cfg Config, client *http.Client, now func() time.Time) *Verifier {
	t.Helper()
	v, err := NewVerifier(cfg, client, now)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func baseClaims(issuer string) map[string]any {
	return map[string]any{
		"iss": issuer, "sub": "user-9", "aud": "curlix-agent",
		"exp":    float64(time.Now().Add(2 * time.Hour).Unix()),
		"email":  "b@example.com",
		"groups": []any{"platform"},
	}
}

func expectVerifyErr(t *testing.T, v *Verifier, token, want string) {
	t.Helper()
	_, err := v.Verify(context.Background(), token)
	if err == nil {
		t.Fatalf("expected error containing %q, got success", want)
	}
	if want != "" && !strings.Contains(err.Error(), want) {
		t.Fatalf("error %q does not contain %q", err, want)
	}
}

func newRSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// --- config validation -----------------------------------------------------

func TestValidateJWKSURL(t *testing.T) {
	cases := []struct {
		name string
		cfg  Config
		ok   bool
	}{
		{"https jwks", Config{Issuer: "https://idp.example.com", JWKSURL: "https://idp.example.com/jwks"}, true},
		{"http jwks insecure allowed", Config{Issuer: "http://127.0.0.1:8080", JWKSURL: "http://127.0.0.1:8080/jwks", AllowInsecureHTTP: true}, true},
		{"http jwks without opt-in", Config{Issuer: "https://idp.example.com", JWKSURL: "http://idp.example.com/jwks"}, false},
		{"jwks no host", Config{Issuer: "https://idp.example.com", JWKSURL: "https:///jwks"}, false},
		{"jwks unparseable", Config{Issuer: "https://idp.example.com", JWKSURL: "://bad"}, false},
		{"jwks wrong scheme", Config{Issuer: "https://idp.example.com", JWKSURL: "ftp://idp.example.com/jwks", AllowInsecureHTTP: true}, false},
		{"issuer unparseable", Config{Issuer: "://bad"}, false},
		{"issuer blank", Config{Issuer: "  "}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.cfg.Validate()
			if tc.ok && err != nil {
				t.Fatalf("expected valid, got %v", err)
			}
			if !tc.ok && err == nil {
				t.Fatal("expected validation error")
			}
			if _, err := NewVerifier(tc.cfg, nil, nil); tc.ok != (err == nil) {
				t.Fatalf("NewVerifier err=%v, want ok=%v", err, tc.ok)
			}
		})
	}
}

func TestHasAnyGroupEmptyRequirement(t *testing.T) {
	if !(Identity{Subject: "u"}).HasAnyGroup(nil) {
		t.Fatal("nil requirement must be satisfied by any verified identity")
	}
	if !(Identity{Groups: []string{"a"}}).HasAnyGroup([]string{}) {
		t.Fatal("empty requirement must be satisfied")
	}
}

func TestStringListShapes(t *testing.T) {
	cases := []struct {
		in   any
		want []string
	}{
		{"platform", []string{"platform"}},
		{"", nil},
		{[]any{"a", "", "b", 42, nil}, []string{"a", "b"}},
		{[]any{}, nil},
		{float64(3), nil},
		{nil, nil},
		{true, nil},
	}
	for _, tc := range cases {
		got := stringList(tc.in)
		if fmt.Sprint(got) != fmt.Sprint(tc.want) {
			t.Errorf("stringList(%#v) = %v, want %v", tc.in, got, tc.want)
		}
	}
	if !audienceMatches([]any{"x", "curlix-agent"}, "curlix-agent") {
		t.Error("audience array should match")
	}
	if audienceMatches(nil, "curlix-agent") || audienceMatches("", "curlix-agent") {
		t.Error("empty audience must not match")
	}
}

// --- malformed tokens ------------------------------------------------------

func TestVerifyMalformedSegments(t *testing.T) {
	idp := newTestIdP(t)
	v := mustVerifier(t, Config{Issuer: idp.srv.URL, AllowInsecureHTTP: true}, nil, nil)
	good := idp.token(t, "RS256", idp.claims())
	parts := strings.Split(good, ".")

	cases := map[string]string{
		"header bad base64":  "!!!." + parts[1] + "." + parts[2],
		"header not json":    b64([]byte("nope")) + "." + parts[1] + "." + parts[2],
		"claims bad base64":  parts[0] + ".!!!." + parts[2],
		"claims not json":    parts[0] + "." + b64([]byte("[1,2]")) + "." + parts[2],
		"sig bad base64":     parts[0] + "." + parts[1] + ".!!!",
		"four segments":      good + ".extra",
		"empty token":        "",
		"unknown kid":        signedToken(t, "RS256", "no-such-kid", idp.claims(), rsaSigner(t, idp.rsaKey, "RS256")),
		"empty kid multiKey": signedToken(t, "RS256", "", idp.claims(), rsaSigner(t, idp.rsaKey, "RS256")),
	}
	wants := map[string]string{
		"header bad base64":  "bad JWT header",
		"header not json":    "bad JWT header",
		"claims bad base64":  "bad JWT claims",
		"claims not json":    "bad JWT claims",
		"sig bad base64":     "bad JWT signature encoding",
		"four segments":      "malformed JWT",
		"empty token":        "malformed JWT",
		"unknown kid":        "unknown signing key",
		"empty kid multiKey": "unknown signing key",
	}
	for name, token := range cases {
		t.Run(name, func(t *testing.T) { expectVerifyErr(t, v, token, wants[name]) })
	}
}

// --- signature algorithms --------------------------------------------------

func TestVerifyRS384RS512ES384(t *testing.T) {
	rsaKey := newRSAKey(t)
	ec384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srv := startIdP(t, discoveryOK(nil), staticJWKS(jwksBody(t,
		rsaJWK("rsa1", rsaKey),
		ecJWK("ec384", "P-384", ec384),
	)))
	v := mustVerifier(t, Config{Issuer: srv.URL, Audience: "curlix-agent", AllowInsecureHTTP: true}, nil, nil)

	for _, alg := range []string{"RS384", "RS512"} {
		id, err := v.Verify(context.Background(), signedToken(t, alg, "rsa1", baseClaims(srv.URL), rsaSigner(t, rsaKey, alg)))
		if err != nil {
			t.Fatalf("%s: %v", alg, err)
		}
		if id.Subject != "user-9" {
			t.Fatalf("%s: bad identity %+v", alg, id)
		}
	}
	id, err := v.Verify(context.Background(), signedToken(t, "ES384", "ec384", baseClaims(srv.URL), ecSigner(t, ec384, "ES384")))
	if err != nil {
		t.Fatalf("ES384: %v", err)
	}
	if id.Subject != "user-9" || len(id.Groups) != 1 {
		t.Fatalf("ES384: bad identity %+v", id)
	}
	// ES384 with a corrupted (even-length) signature must fail verification.
	bad := signedToken(t, "ES384", "ec384", baseClaims(srv.URL), func(string) []byte {
		return make([]byte, 96)
	})
	expectVerifyErr(t, v, bad, "signature verification failed")
}

func TestVerifySignatureAlgAndKeyMismatch(t *testing.T) {
	idp := newTestIdP(t)
	v := mustVerifier(t, Config{Issuer: idp.srv.URL, AllowInsecureHTTP: true}, nil, nil)
	claims := idp.claims()

	// RS alg presented with the EC key, and vice versa.
	expectVerifyErr(t, v,
		signedToken(t, "RS256", "ec1", claims, rsaSigner(t, idp.rsaKey, "RS256")),
		"key type does not match RS alg")
	expectVerifyErr(t, v,
		signedToken(t, "ES256", "rsa1", claims, ecSigner(t, idp.ecKey, "ES256")),
		"key type does not match ES alg")
	// Unsupported alg (incl. symmetric) fails closed even with a known kid.
	for _, alg := range []string{"HS256", "none", "EdDSA", ""} {
		expectVerifyErr(t, v,
			signedToken(t, alg, "rsa1", claims, rsaSigner(t, idp.rsaKey, "RS256")),
			"unsupported alg")
	}
	// Odd-length ECDSA signature.
	odd := signedToken(t, "ES256", "ec1", claims, func(input string) []byte {
		return append(ecSigner(t, idp.ecKey, "ES256")(input), 0x01)
	})
	expectVerifyErr(t, v, odd, "bad ECDSA signature length")
	// Even-length but wrong ECDSA signature.
	zero := signedToken(t, "ES256", "ec1", claims, func(string) []byte { return make([]byte, 64) })
	expectVerifyErr(t, v, zero, "signature verification failed")
	// Direct checks of the same branches with the wrong key types.
	if err := verifySignature("RS512", &idp.ecKey.PublicKey, []byte("x"), nil); err == nil {
		t.Fatal("RS512 with EC key must fail")
	}
	if err := verifySignature("ES384", &idp.rsaKey.PublicKey, []byte("x"), nil); err == nil {
		t.Fatal("ES384 with RSA key must fail")
	}
}

// --- claim shapes through Verify -------------------------------------------

func TestVerifyClaimShapes(t *testing.T) {
	idp := newTestIdP(t)

	// No group requirement configured: any verified subject passes,
	// groups as a bare string, audience as an array.
	v := mustVerifier(t, Config{Issuer: idp.srv.URL, Audience: "curlix-agent", AllowInsecureHTTP: true}, nil, nil)
	c := idp.claims()
	c["groups"] = "platform"
	c["aud"] = []any{"other", "curlix-agent"}
	id, err := v.Verify(context.Background(), idp.token(t, "RS256", c))
	if err != nil {
		t.Fatal(err)
	}
	if len(id.Groups) != 1 || id.Groups[0] != "platform" {
		t.Fatalf("string group claim not parsed: %+v", id)
	}

	// Empty-string group claim and non-string entries yield no groups,
	// which still passes when no group is required.
	c = idp.claims()
	c["groups"] = ""
	if id, err = v.Verify(context.Background(), idp.token(t, "RS256", c)); err != nil || len(id.Groups) != 0 {
		t.Fatalf("empty group claim: id=%+v err=%v", id, err)
	}
	c = idp.claims()
	c["groups"] = []any{"", 7, nil}
	if id, err = v.Verify(context.Background(), idp.token(t, "RS256", c)); err != nil || len(id.Groups) != 0 {
		t.Fatalf("junk group entries: id=%+v err=%v", id, err)
	}
	// Non-string/non-array group claim (number) yields no groups.
	c = idp.claims()
	c["groups"] = float64(5)
	if id, err = v.Verify(context.Background(), idp.token(t, "RS256", c)); err != nil || len(id.Groups) != 0 {
		t.Fatalf("numeric group claim: id=%+v err=%v", id, err)
	}

	// Custom group claim name.
	vc := mustVerifier(t, Config{Issuer: idp.srv.URL, Groups: []string{"admins"}, GroupClaim: "roles", AllowInsecureHTTP: true}, nil, nil)
	c = idp.claims()
	c["roles"] = []any{"admins"}
	if _, err := vc.Verify(context.Background(), idp.token(t, "RS256", c)); err != nil {
		t.Fatalf("custom group claim: %v", err)
	}
	c = idp.claims() // roles absent; default groups claim must be ignored
	expectVerifyErr(t, vc, idp.token(t, "RS256", c), "not in a required group")

	// Trailing-slash issuer in token vs config, and past nbf, are accepted.
	c = idp.claims()
	c["iss"] = idp.srv.URL + "/"
	c["nbf"] = float64(time.Now().Add(-time.Hour).Unix())
	if _, err := v.Verify(context.Background(), idp.token(t, "RS256", c)); err != nil {
		t.Fatalf("trailing slash iss / past nbf: %v", err)
	}
	// Missing exp and non-numeric exp are rejected.
	c = idp.claims()
	delete(c, "exp")
	expectVerifyErr(t, v, idp.token(t, "RS256", c), "expired or missing exp")
	c = idp.claims()
	c["exp"] = "tomorrow"
	expectVerifyErr(t, v, idp.token(t, "RS256", c), "expired or missing exp")
	// Whitespace-only sub is rejected.
	c = idp.claims()
	c["sub"] = "   "
	expectVerifyErr(t, v, idp.token(t, "RS256", c), "missing sub")
}

// --- JWKS cache, rotation, single-key, override ----------------------------

func TestJWKSURLoverrideSkipsDiscovery(t *testing.T) {
	rsaKey := newRSAKey(t)
	var discoveryHits atomic.Int32
	srv := startIdP(t,
		func(_ string, w http.ResponseWriter, r *http.Request) {
			discoveryHits.Add(1)
			http.Error(w, "must not be called", http.StatusInternalServerError)
		},
		staticJWKS(jwksBody(t, rsaJWK("rsa1", rsaKey))),
	)
	v := mustVerifier(t, Config{
		Issuer: srv.URL, JWKSURL: srv.URL + "/jwks", AllowInsecureHTTP: true,
	}, nil, nil)
	if _, err := v.Verify(context.Background(),
		signedToken(t, "RS256", "rsa1", baseClaims(srv.URL), rsaSigner(t, rsaKey, "RS256"))); err != nil {
		t.Fatal(err)
	}
	if discoveryHits.Load() != 0 {
		t.Fatal("discovery must be skipped when jwksUrl is configured")
	}
}

func TestSingleKeyJWKSNoKid(t *testing.T) {
	rsaKey := newRSAKey(t)
	srv := startIdP(t, discoveryOK(nil), staticJWKS(jwksBody(t, rsaJWK("only", rsaKey))))
	v := mustVerifier(t, Config{Issuer: srv.URL, AllowInsecureHTTP: true}, nil, nil)
	id, err := v.Verify(context.Background(),
		signedToken(t, "RS256", "", baseClaims(srv.URL), rsaSigner(t, rsaKey, "RS256")))
	if err != nil {
		t.Fatalf("single-key JWKS with no kid: %v", err)
	}
	if id.Subject != "user-9" {
		t.Fatalf("bad identity %+v", id)
	}
}

func TestJWKSCacheTTLAndRotation(t *testing.T) {
	rsaKey := newRSAKey(t)
	var discoveryHits, jwksHits atomic.Int32
	srv := startIdP(t,
		func(srvURL string, w http.ResponseWriter, r *http.Request) {
			discoveryHits.Add(1)
			discoveryOK(nil)(srvURL, w, r)
		},
		func(_ string, w http.ResponseWriter, r *http.Request) {
			jwksHits.Add(1)
			_, _ = w.Write(jwksBody(t, rsaJWK("rsa1", rsaKey)))
		},
	)
	now := time.Now()
	v := mustVerifier(t, Config{Issuer: srv.URL, AllowInsecureHTTP: true}, nil,
		func() time.Time { return now })
	token := signedToken(t, "RS256", "rsa1", baseClaims(srv.URL), rsaSigner(t, rsaKey, "RS256"))

	for i := 0; i < 3; i++ {
		if _, err := v.Verify(context.Background(), token); err != nil {
			t.Fatal(err)
		}
	}
	if discoveryHits.Load() != 1 || jwksHits.Load() != 1 {
		t.Fatalf("cache not reused: discovery=%d jwks=%d", discoveryHits.Load(), jwksHits.Load())
	}

	// Past the TTL the JWKS is refetched, but the discovered JWKS URL is
	// reused so discovery is not repeated.
	now = now.Add(jwksCacheTTL + time.Minute)
	if _, err := v.Verify(context.Background(), token); err != nil {
		t.Fatal(err)
	}
	if discoveryHits.Load() != 1 || jwksHits.Load() != 2 {
		t.Fatalf("stale cache refresh: discovery=%d jwks=%d", discoveryHits.Load(), jwksHits.Load())
	}

	// An unknown kid (key rotation) forces a refresh even within the TTL.
	unknown := signedToken(t, "RS256", "rotated", baseClaims(srv.URL), rsaSigner(t, rsaKey, "RS256"))
	expectVerifyErr(t, v, unknown, "unknown signing key")
	if jwksHits.Load() != 3 {
		t.Fatalf("unknown kid must refresh JWKS, hits=%d", jwksHits.Load())
	}
}

// --- discovery / JWKS failure modes ----------------------------------------

func TestDiscoveryAndJWKSFailures(t *testing.T) {
	rsaKey := newRSAKey(t)
	goodJWKS := jwksBody(t, rsaJWK("rsa1", rsaKey))

	emptyIssuer := ""
	otherIssuer := "https://other.example.com"
	cases := []struct {
		name      string
		discovery func(string, http.ResponseWriter, *http.Request)
		jwks      func(string, http.ResponseWriter, *http.Request)
		want      string
	}{
		{
			name: "discovery 500",
			discovery: func(_ string, w http.ResponseWriter, r *http.Request) {
				http.Error(w, "boom", http.StatusInternalServerError)
			},
			jwks: staticJWKS(goodJWKS), want: "OIDC discovery",
		},
		{
			name: "discovery invalid json",
			discovery: func(_ string, w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte("{not json"))
			},
			jwks: staticJWKS(goodJWKS), want: "OIDC discovery",
		},
		{
			name: "discovery no jwks_uri",
			discovery: func(srvURL string, w http.ResponseWriter, r *http.Request) {
				fmt.Fprintf(w, `{"issuer":%q}`, srvURL)
			},
			jwks: staticJWKS(goodJWKS), want: "no jwks_uri",
		},
		{
			name:      "discovery issuer mismatch",
			discovery: discoveryOK(&otherIssuer),
			jwks:      staticJWKS(goodJWKS), want: "discovery issuer mismatch",
		},
		{
			name:      "jwks 404",
			discovery: discoveryOK(nil),
			jwks: func(_ string, w http.ResponseWriter, r *http.Request) {
				http.NotFound(w, r)
			},
			want: "JWKS fetch",
		},
		{
			name:      "jwks invalid json",
			discovery: discoveryOK(nil),
			jwks:      staticJWKS([]byte("[broken")),
			want:      "JWKS fetch",
		},
		{
			name:      "jwks no keys",
			discovery: discoveryOK(nil),
			jwks:      staticJWKS([]byte(`{"keys":[]}`)),
			want:      "no usable keys",
		},
		{
			name:      "jwks only unusable keys",
			discovery: discoveryOK(nil),
			jwks:      staticJWKS(jwksBody(t, map[string]any{"kty": "oct", "kid": "x"})),
			want:      "no usable keys",
		},
		{
			name: "discovery jwks_uri unparseable",
			discovery: func(srvURL string, w http.ResponseWriter, r *http.Request) {
				fmt.Fprintf(w, `{"issuer":%q,"jwks_uri":"://bad url"}`, srvURL)
			},
			jwks: staticJWKS(goodJWKS), want: "JWKS fetch",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := startIdP(t, tc.discovery, tc.jwks)
			v := mustVerifier(t, Config{Issuer: srv.URL, AllowInsecureHTTP: true}, nil, nil)
			token := signedToken(t, "RS256", "rsa1", baseClaims(srv.URL), rsaSigner(t, rsaKey, "RS256"))
			expectVerifyErr(t, v, token, tc.want)
		})
	}

	// A discovery document without an issuer field is accepted.
	srv := startIdP(t, discoveryOK(&emptyIssuer), staticJWKS(goodJWKS))
	v := mustVerifier(t, Config{Issuer: srv.URL, AllowInsecureHTTP: true}, nil, nil)
	if _, err := v.Verify(context.Background(),
		signedToken(t, "RS256", "rsa1", baseClaims(srv.URL), rsaSigner(t, rsaKey, "RS256"))); err != nil {
		t.Fatalf("discovery without issuer: %v", err)
	}
}

// Unusable keys in a JWKS are skipped; the usable key still verifies.
// This exercises every parseJWK rejection through the real fetch path.
func TestJWKSSkipsUnusableKeys(t *testing.T) {
	rsaKey := newRSAKey(t)
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hugeExp := b64([]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	keys := []map[string]any{
		{"kty": "RSA", "kid": "bad-n", "n": "!!!", "e": b64([]byte{1, 0, 1})},
		{"kty": "RSA", "kid": "bad-e-b64", "n": b64(rsaKey.PublicKey.N.Bytes()), "e": "!!!"},
		{"kty": "RSA", "kid": "small-e", "n": b64(rsaKey.PublicKey.N.Bytes()), "e": b64([]byte{2})},
		{"kty": "RSA", "kid": "huge-e", "n": b64(rsaKey.PublicKey.N.Bytes()), "e": hugeExp},
		{"kty": "EC", "kid": "bad-curve", "crv": "P-521", "x": b64(ecKey.PublicKey.X.Bytes()), "y": b64(ecKey.PublicKey.Y.Bytes())},
		{"kty": "EC", "kid": "bad-x", "crv": "P-256", "x": "!!!", "y": b64(ecKey.PublicKey.Y.Bytes())},
		{"kty": "EC", "kid": "bad-y", "crv": "P-256", "x": b64(ecKey.PublicKey.X.Bytes()), "y": "!!!"},
		{"kty": "EC", "kid": "off-curve", "crv": "P-256", "x": b64([]byte{1}), "y": b64([]byte{1})},
		{"kty": "EC", "kid": "off-curve-384", "crv": "P-384", "x": b64([]byte{1}), "y": b64([]byte{1})},
		{"kty": "OKP", "kid": "unsupported"},
		rsaJWK("rsa1", rsaKey),
	}
	srv := startIdP(t, discoveryOK(nil), staticJWKS(jwksBody(t, keys...)))
	v := mustVerifier(t, Config{Issuer: srv.URL, AllowInsecureHTTP: true}, nil, nil)
	if _, err := v.Verify(context.Background(),
		signedToken(t, "RS256", "rsa1", baseClaims(srv.URL), rsaSigner(t, rsaKey, "RS256"))); err != nil {
		t.Fatalf("usable key alongside unusable keys: %v", err)
	}
	// A token naming a skipped key fails closed.
	expectVerifyErr(t, v,
		signedToken(t, "RS256", "bad-n", baseClaims(srv.URL), rsaSigner(t, rsaKey, "RS256")),
		"unknown signing key")
}

func TestParseJWKDirect(t *testing.T) {
	rsaKey := newRSAKey(t)
	ec384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	n := b64(rsaKey.PublicKey.N.Bytes())
	e := b64(big.NewInt(int64(rsaKey.PublicKey.E)).Bytes())
	x := b64(ec384.PublicKey.X.Bytes())
	y := b64(ec384.PublicKey.Y.Bytes())

	if pub, err := parseJWK("RSA", n, e, "", "", ""); err != nil || pub == nil {
		t.Fatalf("valid RSA JWK: pub=%v err=%v", pub, err)
	}
	if pub, err := parseJWK("EC", "", "", "P-384", x, y); err != nil || pub == nil {
		t.Fatalf("valid P-384 JWK: pub=%v err=%v", pub, err)
	}
	bad := []struct {
		name                 string
		kty, n, e, crv, x, y string
		want                 string
	}{
		{"rsa bad n", "RSA", "!!!", e, "", "", "", ""},
		{"rsa bad e encoding", "RSA", n, "!!!", "", "", "", "bad RSA exponent"},
		{"rsa exponent too small", "RSA", n, b64([]byte{1}), "", "", "", "bad RSA exponent"},
		{"ec unsupported curve", "EC", "", "", "secp256k1", x, y, "unsupported EC curve"},
		{"ec bad x", "EC", "", "", "P-384", "!!!", y, ""},
		{"ec bad y", "EC", "", "", "P-384", x, "!!!", ""},
		{"ec off curve", "EC", "", "", "P-256", b64([]byte{2}), b64([]byte{2}), "not on curve"},
		{"unsupported kty", "oct", "", "", "", "", "", "unsupported kty"},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			pub, err := parseJWK(tc.kty, tc.n, tc.e, tc.crv, tc.x, tc.y)
			if err == nil || pub != nil {
				t.Fatalf("expected failure, got pub=%v err=%v", pub, err)
			}
			if tc.want != "" && !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not contain %q", err, tc.want)
			}
		})
	}
}

// --- transport-level getJSON failures --------------------------------------

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type errBody struct{}

func (errBody) Read([]byte) (int, error) { return 0, errors.New("read boom") }
func (errBody) Close() error             { return nil }

func TestGetJSONTransportFailures(t *testing.T) {
	rsaKey := newRSAKey(t)
	tokenFor := func(issuer string) string {
		return signedToken(t, "RS256", "rsa1", baseClaims(issuer), rsaSigner(t, rsaKey, "RS256"))
	}

	// Client.Do error (connection refused / transport failure) on discovery.
	refused := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("connection refused")
	})}
	v := mustVerifier(t, Config{Issuer: "https://idp.example.com"}, refused, nil)
	expectVerifyErr(t, v, tokenFor("https://idp.example.com"), "OIDC discovery")

	// Body read error on the JWKS fetch (discovery served by the transport).
	readErr := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if strings.HasSuffix(r.URL.Path, "/.well-known/openid-configuration") {
			body := `{"issuer":"https://idp.example.com","jwks_uri":"https://idp.example.com/jwks"}`
			return &http.Response{
				StatusCode: http.StatusOK, Header: make(http.Header),
				Body: io.NopCloser(strings.NewReader(body)), Request: r,
			}, nil
		}
		return &http.Response{
			StatusCode: http.StatusOK, Header: make(http.Header),
			Body: errBody{}, Request: r,
		}, nil
	})}
	v = mustVerifier(t, Config{Issuer: "https://idp.example.com"}, readErr, nil)
	expectVerifyErr(t, v, tokenFor("https://idp.example.com"), "JWKS fetch")

	// Direct getJSON: unparseable URL fails at request construction,
	// and a non-200 status is reported with the status code.
	var out map[string]any
	if err := v.getJSON(context.Background(), "://bad url", &out); err == nil {
		t.Fatal("getJSON with unparseable URL must fail")
	}
	srv := startIdP(t, nil, func(_ string, w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope", http.StatusTeapot)
	})
	v2 := mustVerifier(t, Config{Issuer: srv.URL, AllowInsecureHTTP: true}, nil, nil)
	err := v2.getJSON(context.Background(), srv.URL+"/jwks", &out)
	if err == nil || !strings.Contains(err.Error(), "status 418") {
		t.Fatalf("getJSON non-200: %v", err)
	}
	// Cancelled context surfaces as a transport error, not a panic.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := v2.getJSON(ctx, srv.URL+"/jwks", &out); err == nil {
		t.Fatal("getJSON with cancelled context must fail")
	}
}
