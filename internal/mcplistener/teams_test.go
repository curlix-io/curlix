package mcplistener

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/curlix-io/curlix/internal/identity"
)

const (
	teamsAppID       = "teams-app-id"
	teamsAppPassword = "teams-app-password-0123456789" //nolint:gosec // test fixture
	teamsApprover    = "29:approver"
)

type fakeTeams struct {
	mu        sync.Mutex
	posts     []map[string]any
	postPaths []string
	auth      string
	tokenHits int
	expiresIn int64
	handler   func(w http.ResponseWriter, r *http.Request)
	key       *rsa.PrivateKey
}

func (f *fakeTeams) serveHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	handler := f.handler
	f.mu.Unlock()
	if handler != nil {
		handler(w, r)
		return
	}
	switch {
	case r.URL.Path == "/token":
		f.mu.Lock()
		f.tokenHits++
		exp := f.expiresIn
		f.mu.Unlock()
		if exp == 0 {
			exp = 3600
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "teams-access-token", "expires_in": exp,
		})
	case r.URL.Path == "/keys":
		n := base64.RawURLEncoding.EncodeToString(f.key.PublicKey.N.Bytes())
		e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(f.key.PublicKey.E)).Bytes())
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{
			map[string]any{"kty": "RSA", "kid": "teams-key-1", "n": n, "e": e},
		}})
	default:
		var payload map[string]any
		_ = json.Unmarshal(body, &payload)
		f.mu.Lock()
		f.posts = append(f.posts, payload)
		f.postPaths = append(f.postPaths, r.URL.Path)
		f.auth = r.Header.Get("Authorization")
		f.mu.Unlock()
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"id":"activity-1"}`))
	}
}

func (f *fakeTeams) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.posts)
}

func teamsConfig(base string) *Teams {
	return &Teams{
		AppID: teamsAppID, AppPassword: teamsAppPassword,
		ServiceURL: base, ConversationID: "conv-1",
		ApproverIDs: []string{teamsApprover},
		TokenURL:    base + "/token", Issuer: base, JWKSURL: base + "/keys",
	}
}

func newTeamsServer(t *testing.T) (*testServer, *fakeTeams, string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	teams := &fakeTeams{key: key}
	teamsSrv := httptest.NewServer(http.HandlerFunc(teams.serveHTTP))
	t.Cleanup(teamsSrv.Close)
	ts := newTestServer(t, func(c *Config) { c.Teams = teamsConfig(teamsSrv.URL) })
	return ts, teams, teamsSrv.URL
}

// teamsJWT signs a Bot Framework-style callback token for this bot.
func (f *fakeTeams) jwt(t *testing.T, issuer string, exp time.Time) string {
	t.Helper()
	enc := func(v any) string {
		b, _ := json.Marshal(v)
		return base64.RawURLEncoding.EncodeToString(b)
	}
	input := enc(map[string]any{"alg": "RS256", "kid": "teams-key-1", "typ": "JWT"}) + "." +
		enc(map[string]any{
			"iss": issuer, "aud": teamsAppID, "sub": "bot",
			"exp": exp.Unix(),
		})
	sum := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, f.key, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func (ts *testServer) teamsCallback(token, action, approvalID, userID string) *httptest.ResponseRecorder {
	body, _ := json.Marshal(map[string]any{
		"type": "message", "channelId": "msteams",
		"from":  map[string]any{"id": userID},
		"value": map[string]any{"curlix_action": action, "approval_id": approvalID},
	})
	return ts.teamsCallbackRaw(token, string(body))
}

func (ts *testServer) teamsCallbackRaw(token, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/_curlix/teams/callback", strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	ts.srv.Handler().ServeHTTP(rec, req)
	return rec
}

func TestTeamsApprovalFlow(t *testing.T) {
	ts, teams, base := newTeamsServer(t)
	rec := ts.do(http.MethodPost, "/mcp", callerToken,
		toolCall("export_customer", `{"id":42,"note":"secret-note-value"}`))
	held := structured(t, rec)
	id := held["approval_id"].(string)
	if teams.count() != 1 || ts.upstream.count() != 0 {
		t.Fatalf("teams posts=%d upstream=%d", teams.count(), ts.upstream.count())
	}
	if teams.postPaths[0] != "/v3/conversations/conv-1/activities" ||
		teams.auth != "Bearer teams-access-token" {
		t.Fatalf("post path=%q auth=%q", teams.postPaths[0], teams.auth)
	}
	card, _ := json.Marshal(teams.posts[0])
	for _, want := range []string{"Approve exact call", "Reject", id, "export_customer"} {
		if !strings.Contains(string(card), want) {
			t.Fatalf("card missing %q: %s", want, card)
		}
	}
	if strings.Contains(string(card), "secret-note-value") {
		t.Fatalf("card leaked tool arguments: %s", card)
	}
	token := teams.jwt(t, base, ts.now.Add(time.Hour))
	// Non-allowlisted approver refused; approval still pending.
	if rec := ts.teamsCallback(token, "approve", id, "29:stranger"); rec.Code != http.StatusForbidden {
		t.Fatalf("stranger callback: %d %s", rec.Code, rec.Body.String())
	}
	// Allowlisted approval arms one retry without executing.
	if rec := ts.teamsCallback(token, "approve", id, teamsApprover); rec.Code != http.StatusOK {
		t.Fatalf("approve callback: %d %s", rec.Code, rec.Body.String())
	}
	if ts.upstream.count() != 0 {
		t.Fatal("approval executed the call")
	}
	// Second click conflicts.
	if rec := ts.teamsCallback(token, "approve", id, teamsApprover); rec.Code != http.StatusConflict {
		t.Fatalf("second click: %d %s", rec.Code, rec.Body.String())
	}
	// Identical retry runs exactly once, masked.
	rec = ts.do(http.MethodPost, "/mcp", callerToken,
		toolCall("export_customer", `{"id":42,"note":"secret-note-value"}`))
	if ts.upstream.count() != 1 || strings.Contains(rec.Body.String(), "jane@example.com") {
		t.Fatalf("retry: upstream=%d body=%s", ts.upstream.count(), rec.Body.String())
	}
	if !strings.Contains(ts.audit.String(), `"channel":"teams"`) {
		t.Fatalf("audit missing teams channel: %s", ts.audit.String())
	}
}

func TestTeamsRejectAndCallbackVerification(t *testing.T) {
	ts, teams, base := newTeamsServer(t)
	token := teams.jwt(t, base, ts.now.Add(time.Hour))
	expired := teams.jwt(t, base, ts.now.Add(-time.Hour))
	// No token, garbage token, and expired token are refused.
	for _, tok := range []string{"", "not-a-jwt", expired} {
		if rec := ts.teamsCallback(tok, "approve", "appr_x", teamsApprover); rec.Code != http.StatusUnauthorized {
			t.Fatalf("token %q: %d %s", tok, rec.Code, rec.Body.String())
		}
	}
	// Wrong issuer/audience tokens are refused (signed by same key).
	wrongIss := teams.jwt(t, "https://evil.example", ts.now.Add(time.Hour))
	if rec := ts.teamsCallback(wrongIss, "approve", "appr_x", teamsApprover); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong issuer: %d", rec.Code)
	}
	// Malformed activity, wrong channel, unknown action, unknown id.
	for _, body := range []string{
		`{nope`,
		`{"type":"typing","channelId":"msteams","from":{"id":"` + teamsApprover + `"},"value":{"curlix_action":"approve","approval_id":"x"}}`,
		`{"type":"message","channelId":"slack","from":{"id":"` + teamsApprover + `"},"value":{"curlix_action":"approve","approval_id":"x"}}`,
	} {
		if rec := ts.teamsCallbackRaw(token, body); rec.Code != http.StatusBadRequest {
			t.Fatalf("body %s: %d", body, rec.Code)
		}
	}
	if rec := ts.teamsCallback(token, "explode", "appr_x", teamsApprover); rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown action: %d", rec.Code)
	}
	if rec := ts.teamsCallback(token, "approve", "appr_missing", teamsApprover); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown approval: %d", rec.Code)
	}
	// Oversized body and wrong method.
	if rec := ts.teamsCallbackRaw(token, strings.Repeat("x", maxTeamsCallbackBody+1)); rec.Code != http.StatusBadRequest {
		t.Fatalf("oversized: %d", rec.Code)
	}
	req := httptest.NewRequest(http.MethodGet, "/_curlix/teams/callback", nil)
	rec := httptest.NewRecorder()
	ts.srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET callback: %d", rec.Code)
	}
	// Reject flow: rejected retry never reaches upstream.
	rec = ts.do(http.MethodPost, "/mcp", callerToken, toolCall("export_customer", `{}`))
	id := structured(t, rec)["approval_id"].(string)
	if rec := ts.teamsCallback(token, "approve", id, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("empty approver id: %d", rec.Code)
	}
	if rec := ts.teamsCallback(token, "reject", id, teamsApprover); rec.Code != http.StatusOK {
		t.Fatalf("reject: %d %s", rec.Code, rec.Body.String())
	}
	rec = ts.do(http.MethodPost, "/mcp", callerToken, toolCall("export_customer", `{}`))
	if structured(t, rec)["status"] != "rejected_by_approver" || ts.upstream.count() != 0 {
		t.Fatalf("rejected retry: %s upstream=%d", rec.Body.String(), ts.upstream.count())
	}
	// Callback on a listener without Teams is a 404.
	plain := newTestServer(t, nil)
	req = httptest.NewRequest(http.MethodPost, "/_curlix/teams/callback", strings.NewReader(`{}`))
	rec = httptest.NewRecorder()
	plain.srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("teams callback without config: %d", rec.Code)
	}
}

func TestTeamsPostFailureFailsHoldClosed(t *testing.T) {
	// Connector refuses the activity post.
	ts, teams, _ := newTeamsServer(t)
	teams.handler = func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			_, _ = w.Write([]byte(`{"access_token":"tok","expires_in":3600}`))
			return
		}
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"tenant detail"}`))
	}
	rec := ts.do(http.MethodPost, "/mcp", callerToken, toolCall("export_customer", `{}`))
	if rec.Code != http.StatusServiceUnavailable || ts.upstream.count() != 0 {
		t.Fatalf("connector refusal: %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "tenant detail") {
		t.Fatalf("connector error echoed: %s", rec.Body.String())
	}
	// Token endpoint refuses / returns garbage / no token.
	for _, body := range []string{`{"error":"bad"}`, `nope`, `{"expires_in":3600}`} {
		ts2, teams2, _ := newTeamsServer(t)
		teams2.handler = func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(body))
		}
		rec := ts2.do(http.MethodPost, "/mcp", callerToken, toolCall("export_customer", `{}`))
		if rec.Code != http.StatusServiceUnavailable || ts2.upstream.count() != 0 {
			t.Fatalf("token body %q: %d %s", body, rec.Code, rec.Body.String())
		}
	}
	// Transport failures, unreadable token body, marshal failure, and
	// request-build failures inside the post path.
	ts3, _, _ := newTeamsServer(t)
	p := &pending{id: "appr_x", caller: "agent-1", tool: "export_customer",
		fingerprint: "abc", expiresAt: ts3.now}
	ts3.srv.teamsDo = func(*http.Request) (*http.Response, error) {
		return nil, errors.New("dial boom")
	}
	if err := ts3.srv.postTeamsApproval(context.Background(), p); err == nil {
		t.Fatal("token transport failure accepted")
	}
	ts3.srv.teamsToken, ts3.srv.teamsTokenExp = "cached", ts3.now.Add(time.Hour)
	if err := ts3.srv.postTeamsApproval(context.Background(), p); err == nil {
		t.Fatal("post transport failure accepted")
	}
	ts3.srv.teamsToken = ""
	ts3.srv.teamsDo = func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{},
			Body: io.NopCloser(errReader{}), Request: r}, nil
	}
	if err := ts3.srv.postTeamsApproval(context.Background(), p); err == nil {
		t.Fatal("unreadable token response accepted")
	}
	ts3.srv.teamsToken, ts3.srv.teamsTokenExp = "cached", ts3.now.Add(time.Hour)
	origMarshal := marshalJSON
	marshalJSON = func(any) ([]byte, error) { return nil, errors.New("marshal boom") }
	if err := ts3.srv.postTeamsApproval(context.Background(), p); err == nil {
		t.Fatal("marshal failure accepted")
	}
	marshalJSON = origMarshal
	ts3.srv.cfg.Teams.ServiceURL = "http://exa mple.invalid"
	if err := ts3.srv.postTeamsApproval(context.Background(), p); err == nil {
		t.Fatal("bad service url accepted")
	}
	ts3.srv.teamsToken = ""
	ts3.srv.cfg.Teams.TokenURL = "http://exa mple.invalid/token"
	if _, err := ts3.srv.teamsAccessToken(context.Background()); err == nil {
		t.Fatal("bad token url accepted")
	}
}

func TestTeamsTokenCacheAndRefresh(t *testing.T) {
	ts, teams, _ := newTeamsServer(t)
	teams.expiresIn = 3600
	for i := 0; i < 2; i++ {
		rec := ts.do(http.MethodPost, "/mcp", callerToken,
			toolCall("export_customer", `{"id":`+string(rune('1'+i))+`}`))
		if structured(t, rec)["status"] != "pending_approval" {
			t.Fatalf("hold %d: %s", i, rec.Body.String())
		}
	}
	if teams.tokenHits != 1 {
		t.Fatalf("token hits=%d, want cached 1", teams.tokenHits)
	}
	// Short-lived token is not cached past its expiry.
	ts2, teams2, _ := newTeamsServer(t)
	teams2.expiresIn = 30
	_ = ts2.do(http.MethodPost, "/mcp", callerToken, toolCall("export_customer", `{"id":1}`))
	ts2.now = ts2.now.Add(time.Minute)
	_ = ts2.do(http.MethodPost, "/mcp", callerToken, toolCall("export_customer", `{"id":2}`))
	if teams2.tokenHits != 2 {
		t.Fatalf("token hits=%d, want refresh 2", teams2.tokenHits)
	}
}

func TestTeamsConfigValidation(t *testing.T) {
	valid := teamsConfig("https://smba.trafficmanager.net/teams")
	valid.TokenURL, valid.Issuer, valid.JWKSURL = "", "", ""
	if err := valid.validate(); err != nil {
		t.Fatal(err)
	}
	if valid.tokenURL() != teamsDefaultTokenURL || valid.issuer() != teamsDefaultIssuer ||
		valid.jwksURL() != teamsDefaultJWKSURL {
		t.Fatal("teams defaults wrong")
	}
	if vc := valid.verifierConfig(); vc.AllowInsecureHTTP || vc.Audience != teamsAppID ||
		vc.Issuer != teamsDefaultIssuer || vc.JWKSURL != teamsDefaultJWKSURL {
		t.Fatalf("verifier config: %+v", vc)
	}
	loop := teamsConfig("http://127.0.0.1:9999")
	if err := loop.validate(); err != nil {
		t.Fatal(err)
	}
	if vc := loop.verifierConfig(); !vc.AllowInsecureHTTP {
		t.Fatal("loopback issuer must allow http JWKS in tests")
	}
	mutate := func(fn func(*Teams)) *Teams {
		c := teamsConfig("https://smba.trafficmanager.net/teams")
		fn(c)
		return c
	}
	bad := []*Teams{
		mutate(func(c *Teams) { c.AppID = " " }),
		mutate(func(c *Teams) { c.AppPassword = "short" }),
		mutate(func(c *Teams) { c.ServiceURL = "http://teams.example" }),
		mutate(func(c *Teams) { c.ServiceURL = "https://user:pass@teams.example" }),
		mutate(func(c *Teams) { c.ServiceURL = "://nope" }),
		mutate(func(c *Teams) { c.ConversationID = " " }),
		mutate(func(c *Teams) { c.ApproverIDs = nil }),
		mutate(func(c *Teams) { c.ApproverIDs = []string{" "} }),
		mutate(func(c *Teams) { c.TokenURL = "http://teams.example/token" }),
		mutate(func(c *Teams) { c.Issuer = "https://user:pass@teams.example" }),
		mutate(func(c *Teams) { c.JWKSURL = "://nope" }),
	}
	for i, c := range bad {
		if err := c.validate(); err == nil {
			t.Errorf("bad teams[%d] validated", i)
		}
	}
	// Config-level validation surfaces the teams error.
	cfg := baseConfig("https://tools.internal/mcp")
	cfg.Teams = mutate(func(c *Teams) { c.AppID = "" })
	if err := cfg.Validate(); err == nil {
		t.Fatal("config with bad teams validated")
	}
	// New fails closed when the verifier config is unusable.
	cfg.Teams = teamsConfig("https://smba.trafficmanager.net/teams")
	cfg.Teams.Issuer = "http://teams.example"
	if _, err := New(cfg, Options{}); err == nil {
		t.Fatal("New with http issuer accepted")
	}
	cfg.Teams = teamsConfig("https://smba.trafficmanager.net/teams")
	origVerifier := newTeamsVerifier
	newTeamsVerifier = func(identity.Config, *http.Client, func() time.Time) (*identity.Verifier, error) {
		return nil, errors.New("verifier boom")
	}
	defer func() { newTeamsVerifier = origVerifier }()
	if _, err := New(cfg, Options{}); err == nil {
		t.Fatal("New with verifier failure accepted")
	}
}
