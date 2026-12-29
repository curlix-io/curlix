package httplistener

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/curlix-io/curlix/internal/identity"
)

// TestOIDCCallerAndApprover: a JWT subject in the required group maps
// to the caller's safety rules (write held), a subject outside the
// group is refused, and an OIDC approver in the approver group can
// release the held write.
func TestOIDCCallerAndApprover(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var idp *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"issuer":%q,"jwks_uri":%q}`, idp.URL, idp.URL+"/jwks")
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		b64 := func(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]any{
			{"kty": "RSA", "kid": "k1", "n": b64(key.PublicKey.N.Bytes()), "e": b64(big.NewInt(int64(key.PublicKey.E)).Bytes())},
		}})
	})
	idp = httptest.NewServer(mux)
	defer idp.Close()
	token := func(sub string, groups []string) string {
		b64 := func(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
		header, _ := json.Marshal(map[string]any{"alg": "RS256", "kid": "k1"})
		body, _ := json.Marshal(map[string]any{
			"iss": idp.URL, "sub": sub, "aud": "curlix-agent",
			"exp": time.Now().Add(time.Hour).Unix(), "groups": groups,
		})
		input := b64(header) + "." + b64(body)
		sum := sha256.Sum256([]byte(input))
		sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
		if err != nil {
			t.Fatal(err)
		}
		return input + "." + b64(sig)
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer upstream.Close()
	oidc := func(groups ...string) *identity.Config {
		return &identity.Config{Issuer: idp.URL, Audience: "curlix-agent", Groups: groups, AllowInsecureHTTP: true}
	}
	srv, err := New(Config{
		Name: "api", Listen: "127.0.0.1:0", Upstream: upstream.URL,
		Callers:      []Caller{{Name: "platform-agents", OIDC: oidc("platform"), SafetyRules: SafetyRules{WriteAction: WriteHold}}},
		ApproverOIDC: oidc("approvers"),
	}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	do := func(method, path, bearer string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(`{}`))
		req.Header.Set("Authorization", "Bearer "+bearer)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}
	if rec := do(http.MethodGet, "/items", token("mallory", []string{"sales"})); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong group = %d %s", rec.Code, rec.Body.String())
	}
	rec := do(http.MethodPost, "/items", token("alice", []string{"platform"}))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("held write = %d %s", rec.Code, rec.Body.String())
	}
	var held struct {
		ApprovalID string `json:"approval_id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &held); err != nil || held.ApprovalID == "" {
		t.Fatalf("held body: %v %s", err, rec.Body.String())
	}
	if rec := do(http.MethodPost, "/_curlix/approvals/"+held.ApprovalID+"/approve", token("alice", []string{"platform"})); rec.Code != http.StatusUnauthorized {
		t.Fatalf("non-approver approve = %d", rec.Code)
	}
	if rec := do(http.MethodPost, "/_curlix/approvals/"+held.ApprovalID+"/approve", token("boss", []string{"approvers"})); rec.Code != http.StatusOK {
		t.Fatalf("approver approve = %d %s", rec.Code, rec.Body.String())
	}
	// Caller validation: token+oidc together, and neither, both fail.
	bad := Config{Name: "x", Listen: "127.0.0.1:0", Upstream: upstream.URL,
		Callers: []Caller{{Name: "c", Token: "token-token-token-1", OIDC: oidc("platform")}}}
	if err := bad.Validate(); err == nil {
		t.Fatal("token+oidc must fail validation")
	}
	bad.Callers[0].Token = ""
	bad.Callers[0].OIDC = nil
	if err := bad.Validate(); err == nil {
		t.Fatal("neither token nor oidc must fail validation")
	}
}
