package identity

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func authFixture(t *testing.T) (*samlFixture, AuthConfig) {
	t.Helper()
	f := newSAMLFixture(t)
	return f, AuthConfig{
		Listen: "127.0.0.1:0",
		SAML:   &f.cfg,
		SCIM:   &SCIMConfig{Token: scimToken},
	}
}

func TestAuthConfigValidateAndParse(t *testing.T) {
	_, cfg := authFixture(t)
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []AuthConfig{
		{Listen: "nope", SCIM: cfg.SCIM},
		{Listen: "127.0.0.1:0"},
		{Listen: "127.0.0.1:0", SAML: &SAMLConfig{}},
		{Listen: "127.0.0.1:0", SCIM: &SCIMConfig{Token: "short"}},
	} {
		if err := bad.Validate(); err == nil {
			t.Fatalf("expected error for %+v", bad)
		}
		if _, err := NewAuthServer(bad, nil, nil); err == nil {
			t.Fatalf("expected server error for %+v", bad)
		}
	}
	if parsed, err := ParseAuthConfig("  "); parsed != nil || err != nil {
		t.Fatalf("empty parse = %v %v", parsed, err)
	}
	raw, _ := json.Marshal(cfg)
	parsed, err := ParseAuthConfig(string(raw))
	if err != nil || parsed.Listen != cfg.Listen || parsed.SAML.EntityID != cfg.SAML.EntityID {
		t.Fatalf("parse = %+v %v", parsed, err)
	}
	if _, err := ParseAuthConfig(`{bad`); err == nil {
		t.Fatal("expected JSON error")
	}
	if _, err := ParseAuthConfig(`{"listen":"127.0.0.1:0","bogus":1}`); err == nil {
		t.Fatal("expected unknown-field error")
	}
	if _, err := ParseAuthConfig(`{"listen":"127.0.0.1:0"}`); err == nil {
		t.Fatal("expected validation error")
	}
}

func TestAuthServerSAMLAndSCIMFlow(t *testing.T) {
	f, cfg := authFixture(t)
	var events []AuditEvent
	server, err := NewAuthServer(cfg, func(e AuditEvent) { events = append(events, e) }, func() time.Time { return samlNow })
	if err != nil {
		t.Fatal(err)
	}
	h := server.Handler()

	// Health, metadata, login redirect.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != 200 {
		t.Fatalf("healthz %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/saml/metadata", nil))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "EntityDescriptor") {
		t.Fatalf("metadata %d %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/saml/metadata", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("metadata method %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/saml/login?RelayState=home", nil))
	if rec.Code != http.StatusFound || !strings.Contains(rec.Header().Get("Location"), "idp.example.com/sso") {
		t.Fatalf("login %d %s", rec.Code, rec.Header().Get("Location"))
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/saml/login", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("login method %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/saml/acs", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("acs method %d", rec.Code)
	}

	acs := func(encoded string) (int, map[string]any) {
		form := url.Values{"SAMLResponse": {encoded}}
		req := httptest.NewRequest(http.MethodPost, "/saml/acs?requestId=_req1", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		out := map[string]any{}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	// Provision the user into a SCIM group; assertion group is viewers,
	// SCIM group admins satisfies the required-group RBAC via union.
	_, user := scimReq(t, h, http.MethodPost, "/scim/v2/Users", `{"userName":"user-123","active":true}`)
	uid := user["id"].(string)
	scimReq(t, h, http.MethodPost, "/scim/v2/Groups", `{"displayName":"admins","members":[{"value":"`+uid+`"}]}`)
	code, body := acs(f.response(func(v map[string]string) { v["group"] = "viewers" }))
	if code != 200 || body["subject"] != "user-123" {
		t.Fatalf("acs union = %d %+v", code, body)
	}
	groups := body["groups"].([]any)
	if len(groups) != 2 {
		t.Fatalf("merged groups = %v", groups)
	}
	// Deactivate via SCIM: valid assertion now denied.
	scimReq(t, h, http.MethodPatch, "/scim/v2/Users/"+uid,
		`{"Operations":[{"op":"replace","path":"active","value":false}]}`)
	code, _ = acs(f.response(func(v map[string]string) { v["assertionID"] = "_a2" }))
	if code != http.StatusUnauthorized {
		t.Fatalf("deactivated acs code = %d", code)
	}
	// Reactivate but drop group membership: RBAC denies.
	scimReq(t, h, http.MethodPatch, "/scim/v2/Users/"+uid,
		`{"Operations":[{"op":"replace","path":"active","value":true}]}`)
	_, groupList := scimReq(t, h, http.MethodGet, "/scim/v2/Groups", "")
	gid := groupList["Resources"].([]any)[0].(map[string]any)["id"].(string)
	scimReq(t, h, http.MethodDelete, "/scim/v2/Groups/"+gid, "")
	code, _ = acs(f.response(func(v map[string]string) {
		v["assertionID"] = "_a3"
		v["group"] = "viewers"
	}))
	if code != http.StatusUnauthorized {
		t.Fatalf("rbac acs code = %d", code)
	}
	// Garbage response denied; malformed form denied.
	if code, _ := acs("garbage"); code != http.StatusUnauthorized {
		t.Fatalf("garbage acs code = %d", code)
	}
	req := httptest.NewRequest(http.MethodPost, "/saml/acs", strings.NewReader("%zz"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("malformed form code = %d", rec.Code)
	}
	// Audit: login ok + denied present, no email/name leakage.
	var sawOK, sawDenied bool
	for _, e := range events {
		if e.Kind == "saml.login" && e.Result == "ok" {
			sawOK = true
		}
		if e.Kind == "saml.login" && e.Result == "denied" {
			sawDenied = true
		}
		if strings.Contains(e.SubjectID, "@") {
			t.Fatalf("audit leak %+v", e)
		}
	}
	if !sawOK || !sawDenied {
		t.Fatalf("audit events = %+v", events)
	}
	if server.Store() == nil {
		t.Fatal("store nil")
	}
}

func TestAuthServerSCIMOnlyAndSAMLOnly(t *testing.T) {
	f, cfg := authFixture(t)
	scimOnly := AuthConfig{Listen: cfg.Listen, SCIM: cfg.SCIM}
	server, err := NewAuthServer(scimOnly, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/saml/metadata", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("scim-only metadata code = %d", rec.Code)
	}
	samlOnly := AuthConfig{Listen: cfg.Listen, SAML: &f.cfg}
	server, err = NewAuthServer(samlOnly, nil, func() time.Time { return samlNow })
	if err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/scim/v2/Users", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("saml-only scim code = %d", rec.Code)
	}
	// Login entropy failure surfaces as 500, not a redirect.
	old := randRead
	randRead = func([]byte) (int, error) { return 0, errors.New("no entropy") }
	defer func() { randRead = old }()
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/saml/login", nil))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("login entropy code = %d", rec.Code)
	}
}

func TestRunAuthServer(t *testing.T) {
	_, cfg := authFixture(t)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	// Invalid config fails before listening.
	if err := RunAuthServer(context.Background(), AuthConfig{Listen: "bad"}, logger); err == nil {
		t.Fatal("expected config error")
	}
	// Listen failure (address in use).
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	cfg.Listen = ln.Addr().String()
	if err := RunAuthServer(context.Background(), cfg, logger); err == nil {
		t.Fatal("expected listen error")
	}
	// Serve until cancelled.
	cfg.Listen = "127.0.0.1:0"
	// Grab a free port, release it, then serve on it.
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Listen = probe.Addr().String()
	probe.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- RunAuthServer(ctx, cfg, logger) }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		resp, err := http.Get("http://" + cfg.Listen + "/healthz")
		if err == nil && resp.StatusCode == 200 {
			resp.Body.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("auth server did not come up")
		}
		time.Sleep(10 * time.Millisecond)
	}
	// Fire an audit event through the running server (SCIM create).
	req, _ := http.NewRequest(http.MethodPost, "http://"+cfg.Listen+"/scim/v2/Users", strings.NewReader(`{"userName":"audit-user"}`))
	req.Header.Set("Authorization", "Bearer "+scimToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusCreated {
		t.Fatalf("scim create via run server: %v %v", resp, err)
	}
	resp.Body.Close()
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("serve err = %v", err)
	}
	// Serve error path via a listener that fails on Accept.
	oldListen := netListen
	netListen = func(string, string) (net.Listener, error) { return &failListener{}, nil }
	defer func() { netListen = oldListen }()
	if err := serveAuth(context.Background(), "127.0.0.1:0", http.NewServeMux(), logger); err == nil {
		t.Fatal("expected serve error")
	}
}

type failListener struct{}

func (f *failListener) Accept() (net.Conn, error) { return nil, errors.New("accept failed") }
func (f *failListener) Close() error              { return nil }
func (f *failListener) Addr() net.Addr            { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }
