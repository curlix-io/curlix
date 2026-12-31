package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// cloudTestServer is a fake cloud API recording requests.
type cloudTestServer struct {
	*httptest.Server
	requests []string
	bodies   map[string]map[string]any
	roles    []map[string]any
	jitPolls int
}

func newCloudTestServer(t *testing.T) *cloudTestServer {
	t.Helper()
	s := &cloudTestServer{bodies: map[string]map[string]any{}}
	s.roles = []map[string]any{
		{"id": "11111111-1111-4111-8111-111111111111", "name": "my-postgres", "decision": "allow",
			"credential_mode": "session_user",
			"connection_ref":  map[string]any{"driver": "postgres", "database_name": "app"}},
		{"id": "22222222-2222-4222-8222-222222222222", "name": "prod-mysql", "decision": "deny",
			"gate": "jit_access", "credential_mode": "static",
			"connection_ref": map[string]any{"driver": "mysql", "database_name": "orders"}},
	}
	mux := http.NewServeMux()
	handle := func(pattern string, fn func(w http.ResponseWriter, r *http.Request, body map[string]any)) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			s.requests = append(s.requests, r.Method+" "+r.URL.Path)
			body := map[string]any{}
			if r.Body != nil {
				data, _ := io.ReadAll(r.Body)
				_ = json.Unmarshal(data, &body)
			}
			s.bodies[r.Method+" "+r.URL.Path] = body
			w.Header().Set("Content-Type", "application/json")
			fn(w, r, body)
		})
	}
	handle("POST /api/v1/auth/cli/exchange", func(w http.ResponseWriter, r *http.Request, body map[string]any) {
		if body["code"] != "test-code" {
			w.WriteHeader(401)
			fmt.Fprint(w, `{"detail":"bad code"}`)
			return
		}
		fmt.Fprint(w, `{"access_token":"tok-123","expires_at":"2030-01-01T00:00:00Z"}`)
	})
	handle("GET /api/v1/auth/check", func(w http.ResponseWriter, r *http.Request, body map[string]any) {
		if r.Header.Get("Authorization") != "Bearer tok-123" {
			w.WriteHeader(401)
			fmt.Fprint(w, `{"detail":"not authenticated"}`)
			return
		}
		fmt.Fprint(w, `{"email":"dev@example.com","organization_id":"org-1"}`)
	})
	handle("GET /api/v1/data/access/resource-roles", func(w http.ResponseWriter, r *http.Request, body map[string]any) {
		_ = json.NewEncoder(w).Encode(map[string]any{"resource_roles": s.roles})
	})
	handle("POST /api/v1/data/access/requests", func(w http.ResponseWriter, r *http.Request, body map[string]any) {
		fmt.Fprint(w, `{"id":"req-1","status":"pending"}`)
	})
	handle("GET /api/v1/data/access/requests/req-1", func(w http.ResponseWriter, r *http.Request, body map[string]any) {
		s.jitPolls++
		if s.jitPolls < 2 {
			fmt.Fprint(w, `{"id":"req-1","status":"pending"}`)
			return
		}
		fmt.Fprint(w, `{"id":"req-1","status":"approved"}`)
	})
	handle("POST /api/v1/data/studio/connections/11111111-1111-4111-8111-111111111111/credentials",
		func(w http.ResponseWriter, r *http.Request, body map[string]any) {
			fmt.Fprint(w, `{"driver":"postgres","username":"u1","host":"db.example.com","port":5432,`+
				`"database":"app","password":"pw-1","resource_role_name":"my-postgres",`+
				`"connection_strings":{"uri":"postgresql://u1:pw-1@db.example.com:5432/app"}}`)
		})
	handle("POST /api/v1/data/studio/connections/22222222-2222-4222-8222-222222222222/proxy-session",
		func(w http.ResponseWriter, r *http.Request, body map[string]any) {
			fmt.Fprint(w, `{"session_token":"sess-1","username_hint":"curlix","driver":"mysql",`+
				`"listener_host":"gw.example.com","listener_port":13306,"resource_role_name":"prod-mysql"}`)
		})
	s.Server = httptest.NewServer(mux)
	t.Cleanup(s.Close)
	return s
}

func cloudTestEnv(t *testing.T, apiURL string) (*bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("CURLIX_CONFIG_DIR", dir)
	t.Setenv("CURLIX_API_URL", apiURL)
	t.Setenv("CURLIX_TOKEN", "")
	t.Setenv("CURLIX_ORGANIZATION_ID", "")
	out, errBuf := &bytes.Buffer{}, &bytes.Buffer{}
	oldOut, oldErr := stdout, stderr
	stdout, stderr = out, errBuf
	t.Cleanup(func() { stdout, stderr = oldOut, oldErr })
	return out, errBuf
}

func saveTestSession(t *testing.T, apiURL string) {
	t.Helper()
	if err := saveCloudSession(cloudSession{APIURL: apiURL, Token: "tok-123", OrganizationID: "org-1", LocalDev: true}); err != nil {
		t.Fatal(err)
	}
}

func TestCloudLoginConnectByName(t *testing.T) {
	server := newCloudTestServer(t)
	out, _ := cloudTestEnv(t, server.URL)

	// Simulate the browser: hit the loopback callback from the authorize URL.
	oldOpen := cloudOpenBrowser
	cloudOpenBrowser = func(authorizeURL string) error {
		u, err := url.Parse(authorizeURL)
		if err != nil {
			return err
		}
		redirect := u.Query().Get("redirect_uri")
		state := u.Query().Get("state")
		go func() {
			resp, err := http.Get(redirect + "?code=test-code&state=" + url.QueryEscape(state))
			if err == nil {
				resp.Body.Close()
			}
		}()
		return nil
	}
	t.Cleanup(func() { cloudOpenBrowser = oldOpen })

	if code := runCloudLogin([]string{"--web"}); code != 0 {
		t.Fatalf("login exit %d, out=%s", code, out.String())
	}
	if !strings.Contains(out.String(), "signed in as dev@example.com") {
		t.Fatalf("login output: %s", out.String())
	}
	info, err := os.Stat(cloudConfigPath())
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("config perms %v, want 0600", info.Mode().Perm())
	}
	saved := loadCloudSession()
	if saved.Token != "tok-123" || saved.OrganizationID != "org-1" {
		t.Fatalf("saved session %+v", saved)
	}

	out.Reset()
	if code := runCloudConnect([]string{"my-postgres", "--open"}); code != 0 {
		t.Fatalf("connect exit %d, out=%s", code, out.String())
	}
	if !strings.Contains(out.String(), "credentials for my-postgres") ||
		!strings.Contains(out.String(), "PGPASSWORD='pw-1' psql") {
		t.Fatalf("connect output: %s", out.String())
	}
}

func TestCloudConnectJITByNameWaitsForApproval(t *testing.T) {
	server := newCloudTestServer(t)
	out, _ := cloudTestEnv(t, server.URL)
	saveTestSession(t, server.URL)
	oldSleep := cloudSleep
	cloudSleep = func(time.Duration) {}
	t.Cleanup(func() { cloudSleep = oldSleep })

	if code := runCloudConnect([]string{"PROD-MYSQL", "--duration", "2h", "--open"}); code != 0 {
		t.Fatalf("connect exit %d, out=%s", code, out.String())
	}
	body := server.bodies["POST /api/v1/data/access/requests"]
	if body["resource_role_id"] != "22222222-2222-4222-8222-222222222222" ||
		body["requested_ttl_seconds"] != float64(7200) {
		t.Fatalf("jit request body %+v", body)
	}
	if !strings.Contains(out.String(), "access approved") ||
		!strings.Contains(out.String(), "proxy session for prod-mysql") ||
		!strings.Contains(out.String(), "MYSQL_PWD='sess-1'") {
		t.Fatalf("connect output: %s", out.String())
	}
}

func TestCloudConnectUnknownAndAmbiguousFailClosed(t *testing.T) {
	server := newCloudTestServer(t)
	_, errBuf := cloudTestEnv(t, server.URL)
	saveTestSession(t, server.URL)

	if code := runCloudConnect([]string{"nope"}); code == 0 {
		t.Fatal("unknown name must fail")
	}
	if !strings.Contains(errBuf.String(), "my-postgres") {
		t.Fatalf("error should list resources: %s", errBuf.String())
	}

	server.roles = append(server.roles, map[string]any{
		"id": "33333333-3333-4333-8333-333333333333", "name": "my-postgres",
		"connection_ref": map[string]any{"driver": "postgres"},
	})
	errBuf.Reset()
	if code := runCloudConnect([]string{"my-postgres"}); code == 0 {
		t.Fatal("ambiguous name must fail")
	}
	if !strings.Contains(errBuf.String(), "more than one") {
		t.Fatalf("ambiguous error: %s", errBuf.String())
	}
	// By id still works.
	if code := runCloudConnect([]string{"11111111-1111-4111-8111-111111111111"}); code != 0 {
		t.Fatalf("connect by id exit %d", code)
	}
}

func TestCloudAccessListWhoamiLogout(t *testing.T) {
	server := newCloudTestServer(t)
	out, _ := cloudTestEnv(t, server.URL)
	saveTestSession(t, server.URL)

	if code := runCloudAccess([]string{"list"}); code != 0 {
		t.Fatalf("list exit %d", code)
	}
	if !strings.Contains(out.String(), "my-postgres") || !strings.Contains(out.String(), "curlix connect <name>") {
		t.Fatalf("list output: %s", out.String())
	}
	out.Reset()
	if code := runCloudWhoami(nil); code != 0 || !strings.Contains(out.String(), "dev@example.com") {
		t.Fatalf("whoami exit %d out=%s", code, out.String())
	}
	if code := runCloudLogout(nil); code != 0 {
		t.Fatalf("logout exit %d", code)
	}
	if _, err := os.Stat(filepath.Join(os.Getenv("CURLIX_CONFIG_DIR"), "config.json")); !os.IsNotExist(err) {
		t.Fatalf("config should be removed, err=%v", err)
	}
	if code := runCloudConnect([]string{"my-postgres"}); code == 0 {
		t.Fatal("connect after logout must fail")
	}
}

func TestNormalizeCloudAPIURL(t *testing.T) {
	cases := map[string]string{
		"api.curlix.io":                 "https://api.curlix.io",
		"https://api.curlix.io/api/v1/": "https://api.curlix.io",
		"localhost:8000":                "http://localhost:8000",
		"http://127.0.0.1:3000":         "http://127.0.0.1:3000",
	}
	for raw, want := range cases {
		got, err := normalizeCloudAPIURL(raw)
		if err != nil || got != want {
			t.Errorf("normalize %q = %q, %v; want %q", raw, got, err, want)
		}
	}
	for _, raw := range []string{"http://api.curlix.io", "ftp://x", "https://user:pass@api.curlix.io", ""} {
		if _, err := normalizeCloudAPIURL(raw); err == nil {
			t.Errorf("normalize %q must fail", raw)
		}
	}
	if got := cloudBrowserBase(cloudDefaultAPIURL); got != cloudDefaultBrowserURL {
		t.Errorf("browser base %q", got)
	}
}

func TestParseCloudDurationAndFlags(t *testing.T) {
	for raw, want := range map[string]int{"": 0, "90": 90, "30m": 1800, "2h": 7200, "1d": 86400} {
		got, err := parseCloudDuration(raw)
		if err != nil || got != want {
			t.Errorf("duration %q = %d, %v; want %d", raw, got, err, want)
		}
	}
	if _, err := parseCloudDuration("soon"); err == nil {
		t.Error("invalid duration must fail")
	}
	flags, err := parseCloudFlags([]string{"my-postgres", "--duration", "2h", "--open"},
		[]string{"duration"}, []string{"open"})
	if err != nil || flags.Positional[0] != "my-postgres" || flags.Values["duration"] != "2h" || !flags.Bools["open"] {
		t.Errorf("flags %+v err=%v", flags, err)
	}
	if _, err := parseCloudFlags([]string{"--bogus"}, nil, nil); err == nil {
		t.Error("unknown flag must fail")
	}
}
