package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// --- helpers ---

type covResp struct {
	status int
	body   string
}

// covAPIServer serves /data/access/resource-roles from rolesJSON and any
// other path from endpoints (keyed by path); records "METHOD path".
func covAPIServer(t *testing.T, rolesJSON string, endpoints map[string]covResp) (string, *[]string, *map[string]map[string]any) {
	t.Helper()
	var requests []string
	bodies := map[string]map[string]any{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests = append(requests, r.Method+" "+r.URL.Path)
		data, _ := io.ReadAll(r.Body)
		body := map[string]any{}
		_ = json.Unmarshal(data, &body)
		bodies[r.Method+" "+r.URL.Path] = body
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/api/v1/data/access/resource-roles" {
			fmt.Fprint(w, rolesJSON)
			return
		}
		if resp, ok := endpoints[r.URL.Path]; ok {
			if resp.status != 0 {
				w.WriteHeader(resp.status)
			}
			fmt.Fprint(w, resp.body)
			return
		}
		w.WriteHeader(404)
		fmt.Fprint(w, `{"detail":"no such endpoint"}`)
	}))
	t.Cleanup(srv.Close)
	return srv.URL, &requests, &bodies
}

// covConnectEnv wires a fake API + saved session and captures output.
func covConnectEnv(t *testing.T, rolesJSON string, endpoints map[string]covResp) (*bytes.Buffer, *bytes.Buffer, *[]string, *map[string]map[string]any) {
	t.Helper()
	apiURL, requests, bodies := covAPIServer(t, rolesJSON, endpoints)
	out, errBuf := cloudTestEnv(t, apiURL)
	saveTestSession(t, apiURL)
	return out, errBuf, requests, bodies
}

func covRolesJSON(roles ...string) string {
	return `{"resource_roles":[` + strings.Join(roles, ",") + `]}`
}

// covBrowser installs a fake browser that GETs the loopback callback with
// the query built from the state value.
func covBrowser(t *testing.T, query func(state string) string) {
	t.Helper()
	old := cloudOpenBrowser
	cloudOpenBrowser = func(authorizeURL string) error {
		u, err := url.Parse(authorizeURL)
		if err != nil {
			return err
		}
		redirect, state := u.Query().Get("redirect_uri"), u.Query().Get("state")
		go func() {
			resp, err := http.Get(redirect + "?" + query(state))
			if err == nil {
				resp.Body.Close()
			}
		}()
		return nil
	}
	t.Cleanup(func() { cloudOpenBrowser = old })
}

func covLoginServer(t *testing.T, exchange, check covResp) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		resp := check
		if strings.HasSuffix(r.URL.Path, "/auth/cli/exchange") {
			resp = exchange
		}
		if resp.status != 0 {
			w.WriteHeader(resp.status)
		}
		fmt.Fprint(w, resp.body)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// covSwap replaces *ptr until test cleanup; the returned func restores
// it early (needed when a later sub-case saves a session or logs in).
func covSwap[T any](t *testing.T, ptr *T, value T) func() {
	t.Helper()
	old := *ptr
	*ptr = value
	restore := func() { *ptr = old }
	t.Cleanup(restore)
	return restore
}

// --- openBrowserURL / config dir / session file ---

func TestCovOpenBrowserURLPerOS(t *testing.T) {
	var got []string
	covSwap(t, &cloudExecCommand, func(name string, args ...string) *exec.Cmd {
		got = append([]string{name}, args...)
		return exec.Command("true")
	})
	for goos, want := range map[string]string{
		"darwin": "open", "windows": "rundll32", "linux": "xdg-open", "freebsd": "xdg-open",
	} {
		covSwap(t, &cloudGOOS, goos)
		if err := openBrowserURL("https://example.com"); err != nil {
			t.Fatalf("%s: %v", goos, err)
		}
		if len(got) == 0 || got[0] != want || got[len(got)-1] != "https://example.com" {
			t.Fatalf("%s: command %v, want %s ... url", goos, got, want)
		}
	}
	// Start error propagates.
	covSwap(t, &cloudExecCommand, func(name string, args ...string) *exec.Cmd {
		return exec.Command("curlix-no-such-binary-xyz")
	})
	if err := openBrowserURL("https://example.com"); err == nil {
		t.Fatal("missing opener must error")
	}
}

func TestCovCloudConfigDir(t *testing.T) {
	t.Setenv("CURLIX_CONFIG_DIR", "  /tmp/custom-curlix  ")
	if got := cloudConfigDir(); got != "/tmp/custom-curlix" {
		t.Fatalf("env dir %q", got)
	}
	t.Setenv("CURLIX_CONFIG_DIR", "")
	home := t.TempDir()
	t.Setenv("HOME", home)
	if got, want := cloudConfigDir(), filepath.Join(home, ".curlix"); got != want {
		t.Fatalf("home dir %q want %q", got, want)
	}
	t.Setenv("HOME", "")
	if got := cloudConfigDir(); got != ".curlix" {
		t.Fatalf("no-home dir %q want .curlix", got)
	}
}

func TestCovLoadSaveCloudSession(t *testing.T) {
	cloudTestEnv(t, "")
	// Corrupt file -> empty session.
	if err := os.WriteFile(cloudConfigPath(), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if s := loadCloudSession(); s != (cloudSession{}) {
		t.Fatalf("corrupt session %+v", s)
	}
	// Merge preserves foreign keys; empty fields delete keys; local_dev off deletes.
	if err := os.WriteFile(cloudConfigPath(),
		[]byte(`{"ca_bundle":"/etc/ca.pem","token":"old","local_dev":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := saveCloudSession(cloudSession{APIURL: "https://api.example.com"}); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(cloudConfigPath())
	for _, want := range []string{`"ca_bundle": "/etc/ca.pem"`, `"api_url": "https://api.example.com"`} {
		if !strings.Contains(string(data), want) {
			t.Fatalf("merged file missing %s:\n%s", want, data)
		}
	}
	for _, gone := range []string{`"token"`, `"local_dev"`} {
		if strings.Contains(string(data), gone) {
			t.Fatalf("merged file should drop %s:\n%s", gone, data)
		}
	}
	// Second save over an existing valid file (read+unmarshal path).
	if err := saveCloudSession(cloudSession{Token: "tok-123", LocalDev: true}); err != nil {
		t.Fatal(err)
	}
	if s := loadCloudSession(); s.Token != "tok-123" || !s.LocalDev {
		t.Fatalf("round trip %+v", s)
	}
}

func TestCovSaveCloudSessionErrors(t *testing.T) {
	// MkdirAll fails: config dir under a regular file.
	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CURLIX_CONFIG_DIR", filepath.Join(file, "sub"))
	if err := saveCloudSession(cloudSession{Token: "t"}); err == nil {
		t.Fatal("mkdir under file must fail")
	}
	// Marshal fails (injected).
	cloudTestEnv(t, "")
	covSwap(t, &cloudJSONMarshalIndent, func(v any, prefix, indent string) ([]byte, error) {
		return nil, errors.New("marshal boom")
	})
	if err := saveCloudSession(cloudSession{Token: "t"}); err == nil ||
		!strings.Contains(err.Error(), "marshal boom") {
		t.Fatalf("marshal err %v", err)
	}
}

func TestCovSaveCloudSessionWriteChmodRenameErrors(t *testing.T) {
	// WriteFile fails: tmp path is a directory.
	cloudTestEnv(t, "")
	if err := os.MkdirAll(cloudConfigPath()+".tmp", 0o700); err != nil {
		t.Fatal(err)
	}
	if err := saveCloudSession(cloudSession{Token: "t"}); err == nil {
		t.Fatal("write onto directory must fail")
	}
	// Chmod fails (injected).
	cloudTestEnv(t, "")
	covSwap(t, &cloudChmod, func(string, os.FileMode) error { return errors.New("chmod boom") })
	if err := saveCloudSession(cloudSession{Token: "t"}); err == nil ||
		!strings.Contains(err.Error(), "chmod boom") {
		t.Fatalf("chmod err %v", err)
	}
	// Rename fails: config path is a directory.
	cloudTestEnv(t, "")
	if err := os.MkdirAll(cloudConfigPath(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := saveCloudSession(cloudSession{Token: "t"}); err == nil {
		t.Fatal("rename onto directory must fail")
	}
}

// --- URL resolution ---

func TestCovNormalizeAndResolveURLs(t *testing.T) {
	for _, raw := range []string{"https://%zz", "https:///path", "://missing-scheme"} {
		if _, err := normalizeCloudAPIURL(raw); err == nil {
			t.Errorf("normalize %q must fail", raw)
		}
	}
	if got := cloudBrowserBase("https://api.example.com"); got != "https://api.example.com" {
		t.Errorf("browser base passthrough %q", got)
	}
	if got := mustHostname("https://%zz"); got != "" {
		t.Errorf("mustHostname invalid %q", got)
	}
	if got := mustHostname("https://api.example.com:8443/x"); got != "api.example.com" {
		t.Errorf("mustHostname %q", got)
	}

	cloudTestEnv(t, "")
	// Flag wins (both resolvers).
	if got, err := resolveCloudAPIURL("api.example.com"); err != nil || got != "https://api.example.com" {
		t.Errorf("resolve flag %q %v", got, err)
	}
	if got, err := resolveLoginAPIURL("localhost:9000"); err != nil || got != "http://localhost:9000" {
		t.Errorf("login flag %q %v", got, err)
	}
	if _, err := resolveCloudAPIURL("http://api.example.com"); err == nil {
		t.Error("resolve bad flag must fail")
	}
	// No flag/env/saved -> production default (both resolvers).
	if got, _ := resolveCloudAPIURL(""); got != cloudDefaultAPIURL {
		t.Errorf("resolve default %q", got)
	}
	if got, _ := resolveLoginAPIURL(""); got != cloudDefaultAPIURL {
		t.Errorf("login default %q", got)
	}
	// Saved non-loopback is used.
	if err := saveCloudSession(cloudSession{APIURL: "https://api.example.com", Token: "t"}); err != nil {
		t.Fatal(err)
	}
	if got, _ := resolveCloudAPIURL(""); got != "https://api.example.com" {
		t.Errorf("resolve saved %q", got)
	}
	// Saved loopback without local_dev is ignored; with local_dev it is used.
	if err := saveCloudSession(cloudSession{APIURL: "http://localhost:8000", Token: "t"}); err != nil {
		t.Fatal(err)
	}
	if got, _ := resolveCloudAPIURL(""); got != cloudDefaultAPIURL {
		t.Errorf("resolve stale loopback %q want default", got)
	}
	if err := saveCloudSession(cloudSession{APIURL: "http://localhost:8000", Token: "t", LocalDev: true}); err != nil {
		t.Fatal(err)
	}
	if got, _ := resolveCloudAPIURL(""); got != "http://localhost:8000" {
		t.Errorf("resolve local-dev loopback %q", got)
	}
	// Saved invalid URL falls back to default.
	if err := saveCloudSession(cloudSession{APIURL: "http://api.example.com", Token: "t"}); err != nil {
		t.Fatal(err)
	}
	if got, _ := resolveCloudAPIURL(""); got != cloudDefaultAPIURL {
		t.Errorf("resolve invalid saved %q want default", got)
	}
	// Env wins over saved (both resolvers).
	t.Setenv("CURLIX_API_URL", "https://env.example.com")
	if got, _ := resolveCloudAPIURL(""); got != "https://env.example.com" {
		t.Errorf("resolve env %q", got)
	}
	if got, _ := resolveLoginAPIURL(""); got != "https://env.example.com" {
		t.Errorf("login env %q", got)
	}
}

func TestCovResolveTokenOrg(t *testing.T) {
	cloudTestEnv(t, "")
	if err := saveCloudSession(cloudSession{Token: " saved-tok ", OrganizationID: " saved-org "}); err != nil {
		t.Fatal(err)
	}
	if got := resolveCloudToken(); got != "saved-tok" {
		t.Errorf("saved token %q", got)
	}
	if got := resolveCloudOrg(); got != "saved-org" {
		t.Errorf("saved org %q", got)
	}
	t.Setenv("CURLIX_TOKEN", " env-tok ")
	t.Setenv("CURLIX_ORGANIZATION_ID", " env-org ")
	if got := resolveCloudToken(); got != "env-tok" {
		t.Errorf("env token %q", got)
	}
	if got := resolveCloudOrg(); got != "env-org" {
		t.Errorf("env org %q", got)
	}
}

// --- API client ---

type covRoundTripper func(*http.Request) (*http.Response, error)

func (f covRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type covErrReader struct{}

func (covErrReader) Read([]byte) (int, error) { return 0, errors.New("read boom") }
func (covErrReader) Close() error             { return nil }

func TestCovCloudClientDoErrors(t *testing.T) {
	client := &cloudClient{baseURL: "https://api.example.com", token: "tok", orgID: "org-9"}
	// Marshal error: unmarshalable payload.
	if _, err := client.do(http.MethodPost, "/x", map[string]any{"ch": make(chan int)}, true); err == nil {
		t.Fatal("marshal payload must fail")
	}
	// NewRequest error: invalid method.
	if _, err := client.do("BAD METHOD", "/x", nil, true); err == nil {
		t.Fatal("invalid method must fail")
	}
	// Transport error -> cannot reach.
	covSwap(t, &cloudHTTPClient, &http.Client{Transport: covRoundTripper(
		func(r *http.Request) (*http.Response, error) {
			if r.Header.Get("Authorization") != "Bearer tok" ||
				r.Header.Get("X-Curlix-Organization-Id") != "org-9" ||
				r.Header.Get("Accept") != "application/json" {
				t.Errorf("headers %v", r.Header)
			}
			return nil, errors.New("dial boom")
		})})
	if _, err := client.do(http.MethodGet, "/x", nil, true); err == nil ||
		!strings.Contains(err.Error(), "cannot reach https://api.example.com") {
		t.Fatalf("transport err %v", err)
	}
	// Body read error.
	covSwap(t, &cloudHTTPClient, &http.Client{Transport: covRoundTripper(
		func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Body: covErrReader{},
				Header: make(http.Header)}, nil
		})})
	if _, err := client.do(http.MethodGet, "/x", nil, false); err == nil ||
		!strings.Contains(err.Error(), "read boom") {
		t.Fatalf("read err %v", err)
	}
	// Non-2xx with structured detail; auth=false sends no Authorization.
	covSwap(t, &cloudHTTPClient, &http.Client{Transport: covRoundTripper(
		func(r *http.Request) (*http.Response, error) {
			if r.Header.Get("Authorization") != "" {
				t.Errorf("auth=false must not send token")
			}
			if r.Header.Get("Content-Type") != "application/json" {
				t.Errorf("content type %q", r.Header.Get("Content-Type"))
			}
			return &http.Response{StatusCode: 403, Header: make(http.Header),
				Body: io.NopCloser(strings.NewReader(`{"detail":"forbidden here"}`))}, nil
		})})
	_, err := client.do(http.MethodPost, "/x", map[string]any{"a": 1}, false)
	var apiErr *cloudAPIError
	if !errors.As(err, &apiErr) || apiErr.Status != 403 || apiErr.Error() != "forbidden here" {
		t.Fatalf("api err %v", err)
	}
}

func TestCovCloudErrorDetailShapes(t *testing.T) {
	cases := []struct {
		body map[string]any
		want string
	}{
		{map[string]any{"detail": map[string]any{"detail": "nested"}}, "nested"},
		{map[string]any{"detail": map[string]any{"message": "", "detail": "fallback"}}, "fallback"},
		{map[string]any{"detail": map[string]any{"other": 1}}, ""},
		{map[string]any{"detail": []any{}}, ""},
		{map[string]any{"detail": []any{"plain"}}, ""},
		{map[string]any{"detail": []any{map[string]any{"type": "x"}}}, ""},
		{map[string]any{"detail": float64(42)}, ""},
		{map[string]any{}, ""},
		{nil, ""},
	}
	for _, tc := range cases {
		if got := cloudErrorDetail(tc.body); got != tc.want {
			t.Errorf("detail %v = %q want %q", tc.body, got, tc.want)
		}
	}
	if got := (&cloudAPIError{Status: 401, Detail: "sign in"}).Error(); got != "sign in" {
		t.Errorf("detail error %q", got)
	}
}

func TestCovNewCloudClientAndFail(t *testing.T) {
	_, errBuf := cloudTestEnv(t, "")
	if _, err := newCloudClient("http://api.example.com"); err == nil {
		t.Fatal("bad api flag must fail")
	}
	if _, err := newCloudClient(""); err == nil ||
		!strings.Contains(err.Error(), "not signed in") {
		t.Fatalf("no token err %v", err)
	}
	t.Setenv("CURLIX_TOKEN", "tok")
	t.Setenv("CURLIX_ORGANIZATION_ID", "org-1")
	client, err := newCloudClient("api.example.com")
	if err != nil || client.baseURL != "https://api.example.com" ||
		client.token != "tok" || client.orgID != "org-1" {
		t.Fatalf("client %+v err %v", client, err)
	}
	// cloudFail: 401/403 add the re-login hint, others do not.
	for _, status := range []int{401, 403} {
		errBuf.Reset()
		if code := cloudFail(&cloudAPIError{Status: status, Detail: "nope"}); code != 1 {
			t.Fatalf("cloudFail code %d", code)
		}
		if !strings.Contains(errBuf.String(), "curlix: nope") ||
			!strings.Contains(errBuf.String(), "run `curlix login`") {
			t.Fatalf("cloudFail %d output %q", status, errBuf.String())
		}
	}
	errBuf.Reset()
	cloudFail(errors.New("plain"))
	if strings.Contains(errBuf.String(), "login") {
		t.Fatalf("plain error must not hint login: %q", errBuf.String())
	}
}

// --- flags / duration / small helpers ---

func TestCovParseCloudFlags(t *testing.T) {
	flags, err := parseCloudFlags(
		[]string{"--duration=2h", "-", "name", "--", "--open", "rest"},
		[]string{"duration"}, []string{"open"})
	if err != nil {
		t.Fatal(err)
	}
	if flags.Values["duration"] != "2h" || flags.Bools["open"] {
		t.Fatalf("flags %+v", flags)
	}
	if strings.Join(flags.Positional, ",") != "-,name,--open,rest" {
		t.Fatalf("positional %v", flags.Positional)
	}
	flags, err = parseCloudFlags([]string{"-open", "--reason=hi there"},
		[]string{"reason"}, []string{"open"})
	if err != nil || !flags.Bools["open"] || flags.Values["reason"] != "hi there" {
		t.Fatalf("single-dash flags %+v err %v", flags, err)
	}
	if _, err := parseCloudFlags([]string{"--duration"}, []string{"duration"}, nil); err == nil ||
		!strings.Contains(err.Error(), "needs a value") {
		t.Fatalf("missing value err %v", err)
	}
	if _, err := parseCloudFlags([]string{"--bogus=1"}, nil, nil); err == nil {
		t.Fatal("unknown flag with value must fail")
	}
}

func TestCovParseCloudDuration(t *testing.T) {
	for raw, want := range map[string]int{"45s": 45, " 3M ": 180, "2H": 7200, "1D": 86400} {
		got, err := parseCloudDuration(raw)
		if err != nil || got != want {
			t.Errorf("duration %q = %d %v want %d", raw, got, err, want)
		}
	}
	for _, raw := range []string{"0", "0m", "-5m", "1.5h", "h", "10x"} {
		if _, err := parseCloudDuration(raw); err == nil {
			t.Errorf("duration %q must fail", raw)
		}
	}
}

func TestCovCloudStringAndMap(t *testing.T) {
	m := map[string]any{
		"s": "v", "int": float64(5432), "frac": 1.5, "bool": true,
		"list": []any{1}, "nested": map[string]any{"a": "b"}, "nil": nil,
	}
	for key, want := range map[string]string{
		"s": "v", "int": "5432", "frac": "1.5", "bool": "true",
		"list": "", "nested": "", "nil": "", "missing": "",
	} {
		if got := cloudString(m, key); got != want {
			t.Errorf("cloudString %q = %q want %q", key, got, want)
		}
	}
	if got := cloudString(nil, "s"); got != "" {
		t.Errorf("cloudString nil %q", got)
	}
	if got := cloudMap(m, "nested"); got["a"] != "b" {
		t.Errorf("cloudMap nested %v", got)
	}
	if got := cloudMap(m, "s"); got != nil {
		t.Errorf("cloudMap non-map %v", got)
	}
	if got := cloudMap(nil, "nested"); got != nil {
		t.Errorf("cloudMap nil %v", got)
	}
	if got := shellQuote("a'b"); got != `'a'\''b'` {
		t.Errorf("shellQuote %q", got)
	}
}

// --- login / logout / whoami ---

func TestCovRunCloudLoginArgErrors(t *testing.T) {
	_, errBuf := cloudTestEnv(t, "")
	if code := runCloudLogin([]string{"extra"}); code != 2 ||
		!strings.Contains(errBuf.String(), "unexpected argument") {
		t.Fatalf("positional code %d err %q", code, errBuf.String())
	}
	errBuf.Reset()
	if code := runCloudLogin([]string{"--api-url", "http://api.example.com"}); code != 1 {
		t.Fatalf("bad api-url code %d err %q", code, errBuf.String())
	}
	for _, timeout := range []string{"soon", "0", "-3"} {
		errBuf.Reset()
		if code := runCloudLogin([]string{"--timeout", timeout}); code != 2 ||
			!strings.Contains(errBuf.String(), "invalid --timeout") {
			t.Fatalf("timeout %q code %d err %q", timeout, code, errBuf.String())
		}
	}
	out, _ := cloudTestEnv(t, "")
	if code := runCloudLogin([]string{"-h"}); code != 0 ||
		!strings.Contains(out.String(), "curlix login") {
		t.Fatalf("-h code %d out %q", code, out.String())
	}
}

func TestCovRunCloudLoginCallbackErrors(t *testing.T) {
	// error= in callback.
	apiURL := covLoginServer(t, covResp{body: `{}`}, covResp{body: `{}`})
	_, errBuf := cloudTestEnv(t, apiURL)
	covBrowser(t, func(state string) string { return "error=access_denied&state=" + state })
	if code := runCloudLogin(nil); code != 1 ||
		!strings.Contains(errBuf.String(), "login failed: access_denied") {
		t.Fatalf("error callback code %d err %q", code, errBuf.String())
	}
	// No code in callback.
	_, errBuf = cloudTestEnv(t, apiURL)
	covBrowser(t, func(state string) string { return "state=" + state })
	if code := runCloudLogin(nil); code != 1 ||
		!strings.Contains(errBuf.String(), "no authorization code") {
		t.Fatalf("no-code code %d err %q", code, errBuf.String())
	}
	// Exchange rejects the code.
	badExchange := covLoginServer(t,
		covResp{status: 401, body: `{"detail":"bad code"}`}, covResp{body: `{}`})
	_, errBuf = cloudTestEnv(t, badExchange)
	covBrowser(t, func(state string) string { return "code=wrong&state=" + state })
	if code := runCloudLogin(nil); code != 1 ||
		!strings.Contains(errBuf.String(), "bad code") ||
		!strings.Contains(errBuf.String(), "run `curlix login`") {
		t.Fatalf("exchange code %d err %q", code, errBuf.String())
	}
}

func TestCovRunCloudLoginTokenAndIdentityShapes(t *testing.T) {
	good := func(state string) string { return "code=test-code&state=" + state }
	// Exchange returns no token.
	apiURL := covLoginServer(t, covResp{body: `{"expires_at":"2030-01-01T00:00:00Z"}`},
		covResp{body: `{}`})
	_, errBuf := cloudTestEnv(t, apiURL)
	covBrowser(t, good)
	if code := runCloudLogin(nil); code != 1 ||
		!strings.Contains(errBuf.String(), "no token was returned") {
		t.Fatalf("no-token code %d err %q", code, errBuf.String())
	}
	// Identity check fails after exchange.
	apiURL = covLoginServer(t, covResp{body: `{"access_token":"tok-123"}`},
		covResp{status: 500, body: `{"detail":"check exploded"}`})
	_, errBuf = cloudTestEnv(t, apiURL)
	covBrowser(t, good)
	if code := runCloudLogin(nil); code != 1 ||
		!strings.Contains(errBuf.String(), "check exploded") {
		t.Fatalf("check-fail code %d err %q", code, errBuf.String())
	}
	// Nested user identity.
	apiURL = covLoginServer(t, covResp{body: `{"access_token":"tok-123","expires_at":"2030-01-01T00:00:00Z"}`},
		covResp{body: `{"user":{"email":"nested@example.com","organization_id":"org-nested"}}`})
	out, _ := cloudTestEnv(t, apiURL)
	covBrowser(t, good)
	if code := runCloudLogin(nil); code != 0 ||
		!strings.Contains(out.String(), "signed in as nested@example.com") {
		t.Fatalf("nested code %d out %q", code, out.String())
	}
	if s := loadCloudSession(); s.OrganizationID != "org-nested" || !s.LocalDev {
		t.Fatalf("nested session %+v", s)
	}
	// No email/org anywhere: still signed in, bare message.
	apiURL = covLoginServer(t, covResp{body: `{"access_token":"tok-123"}`}, covResp{body: `{}`})
	out, _ = cloudTestEnv(t, apiURL)
	covBrowser(t, good)
	if code := runCloudLogin(nil); code != 0 ||
		!strings.Contains(out.String(), "✓ signed in (http") ||
		strings.Contains(out.String(), "signed in as") {
		t.Fatalf("bare code %d out %q", code, out.String())
	}
	// Save failure: config dir under a regular file.
	apiURL = covLoginServer(t, covResp{body: `{"access_token":"tok-123"}`},
		covResp{body: `{"email":"dev@example.com"}`})
	cloudTestEnv(t, apiURL)
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CURLIX_CONFIG_DIR", filepath.Join(file, "sub"))
	covBrowser(t, good)
	if code := runCloudLogin(nil); code != 1 {
		t.Fatalf("save-fail code %d", code)
	}
}

func TestCovBrowserLoginCodeSeamErrors(t *testing.T) {
	cloudTestEnv(t, "")
	restoreRand := covSwap(t, &cloudRandRead, func([]byte) (int, error) { return 0, errors.New("rand boom") })
	if _, _, err := browserLoginCode("https://api.example.com", false, time.Second); err == nil ||
		!strings.Contains(err.Error(), "rand boom") {
		t.Fatalf("rand err %v", err)
	}
	restoreRand()
	restoreListen := covSwap(t, &cloudNetListen, func(string, string) (net.Listener, error) {
		return nil, errors.New("listen boom")
	})
	if _, _, err := browserLoginCode("https://api.example.com", false, time.Second); err == nil ||
		!strings.Contains(err.Error(), "listen boom") {
		t.Fatalf("listen err %v", err)
	}
	restoreListen()
	// Browser-open error is ignored; callback still completes the flow.
	covBrowser(t, func(state string) string { return "code=abc&state=" + state })
	old := cloudOpenBrowser
	cloudOpenBrowser = func(u string) error {
		_ = old(u)
		return errors.New("no browser")
	}
	code, redirect, err := browserLoginCode("https://api.example.com", true, 5*time.Second)
	if err != nil || code != "abc" || !strings.HasPrefix(redirect, "http://127.0.0.1:") {
		t.Fatalf("code %q redirect %q err %v", code, redirect, err)
	}
}

func TestCovRunCloudLogout(t *testing.T) {
	out, errBuf := cloudTestEnv(t, "")
	saveTestSession(t, "https://api.example.com")
	if code := runCloudLogout([]string{"extra"}); code != 2 ||
		!strings.Contains(errBuf.String(), "unexpected argument") {
		t.Fatalf("extra code %d err %q", code, errBuf.String())
	}
	if _, err := os.Stat(cloudConfigPath()); err != nil {
		t.Fatalf("session must survive bad logout: %v", err)
	}
	// --help / -h still sign out (existing behavior).
	if code := runCloudLogout([]string{"--help"}); code != 0 ||
		!strings.Contains(out.String(), "signed out") {
		t.Fatalf("help code %d out %q", code, out.String())
	}
	// Missing file is fine.
	if code := runCloudLogout(nil); code != 0 {
		t.Fatalf("missing-file code %d", code)
	}
	// Remove error: config path is a non-empty directory.
	if err := os.MkdirAll(filepath.Join(cloudConfigPath(), "child"), 0o700); err != nil {
		t.Fatal(err)
	}
	if code := runCloudLogout(nil); code != 1 {
		t.Fatalf("remove-error code %d", code)
	}
}

func TestCovRunCloudWhoami(t *testing.T) {
	_, errBuf := cloudTestEnv(t, "")
	if code := runCloudWhoami([]string{"--bogus"}); code != 2 ||
		!strings.Contains(errBuf.String(), "curlix whoami") {
		t.Fatalf("bogus code %d err %q", code, errBuf.String())
	}
	errBuf.Reset()
	if code := runCloudWhoami(nil); code != 1 ||
		!strings.Contains(errBuf.String(), "not signed in") {
		t.Fatalf("signed-out code %d err %q", code, errBuf.String())
	}
	// API error.
	out, errBuf, _, _ := covConnectEnv(t, covRolesJSON(), map[string]covResp{
		"/api/v1/auth/check": {status: 401, body: `{"detail":"expired"}`},
	})
	if code := runCloudWhoami(nil); code != 1 ||
		!strings.Contains(errBuf.String(), "expired") {
		t.Fatalf("api-error code %d err %q", code, errBuf.String())
	}
	// Nested user identity.
	out, _, _, _ = covConnectEnv(t, covRolesJSON(), map[string]covResp{
		"/api/v1/auth/check": {body: `{"user":{"email":"nested@example.com","organization_id":"org-n"}}`},
	})
	if code := runCloudWhoami(nil); code != 0 ||
		!strings.Contains(out.String(), "nested@example.com") ||
		!strings.Contains(out.String(), "organization: org-n") {
		t.Fatalf("nested code %d out %q", code, out.String())
	}
}

// --- roles / access list ---

func TestCovFetchCloudRolesShapes(t *testing.T) {
	role := `{"id":"r1","name":"zeta","driver":"Postgres","gate":"JIT_ACCESS",` +
		`"credential_mode":"Static","decision":{"decision":"ALLOW"}}`
	other := `{"id":"r2","name":"alpha","connection_ref":{"driver":"mysql"}}`
	for _, key := range []string{"resource_roles", "roles", "data", "items"} {
		apiURL, _, _ := covAPIServer(t,
			fmt.Sprintf(`{%q:[%s,"junk",42,%s]}`, key, role, other), nil)
		cloudTestEnv(t, apiURL)
		saveTestSession(t, apiURL)
		client, err := newCloudClient("")
		if err != nil {
			t.Fatal(err)
		}
		roles, err := fetchCloudRoles(client)
		if err != nil || len(roles) != 2 {
			t.Fatalf("key %s roles %+v err %v", key, roles, err)
		}
		// Sorted by name; nested decision + top-level driver fallbacks folded.
		if roles[0].Name != "alpha" || roles[0].Driver != "mysql" {
			t.Fatalf("key %s first %+v", key, roles[0])
		}
		if roles[1].Name != "zeta" || roles[1].Driver != "Postgres" ||
			roles[1].Decision != "allow" || roles[1].Gate != "jit_access" ||
			roles[1].CredentialMode != "static" {
			t.Fatalf("key %s second %+v", key, roles[1])
		}
	}
	// No recognized list key -> empty, no error.
	apiURL, _, _ := covAPIServer(t, `{"unexpected":[]}`, nil)
	cloudTestEnv(t, apiURL)
	saveTestSession(t, apiURL)
	client, _ := newCloudClient("")
	if roles, err := fetchCloudRoles(client); err != nil || len(roles) != 0 {
		t.Fatalf("empty roles %+v err %v", roles, err)
	}
	// API error propagates.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(500)
		fmt.Fprint(w, `{"detail":"roles exploded"}`)
	}))
	t.Cleanup(srv.Close)
	cloudTestEnv(t, srv.URL)
	saveTestSession(t, srv.URL)
	client, _ = newCloudClient("")
	if _, err := fetchCloudRoles(client); err == nil ||
		!strings.Contains(err.Error(), "roles exploded") {
		t.Fatalf("fetch err %v", err)
	}
}

func TestCovResolveCloudRole(t *testing.T) {
	if _, err := resolveCloudRole(nil, "x"); err == nil ||
		!strings.Contains(err.Error(), "no resources available") {
		t.Fatalf("empty err %v", err)
	}
	roles := []cloudRole{{ID: "1", Name: "Db"}, {ID: "2", Name: "db"}}
	// Exact name beats folded duplicates.
	if role, err := resolveCloudRole(roles, " Db "); err != nil || role.ID != "1" {
		t.Fatalf("exact %+v err %v", role, err)
	}
	// Folded ambiguity fails closed.
	if _, err := resolveCloudRole(roles, "DB"); err == nil ||
		!strings.Contains(err.Error(), "more than one") {
		t.Fatalf("folded ambiguity err %v", err)
	}
}

func TestCovRunCloudAccessList(t *testing.T) {
	_, errBuf := cloudTestEnv(t, "")
	if code := runCloudAccessList([]string{"--bogus"}); code != 2 ||
		!strings.Contains(errBuf.String(), "curlix access list") {
		t.Fatalf("bogus code %d err %q", code, errBuf.String())
	}
	errBuf.Reset()
	if code := runCloudAccessList(nil); code != 1 ||
		!strings.Contains(errBuf.String(), "not signed in") {
		t.Fatalf("signed-out code %d err %q", code, errBuf.String())
	}
	// Fetch error.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(403)
		fmt.Fprint(w, `{"detail":"no access"}`)
	}))
	t.Cleanup(srv.Close)
	_, errBuf = cloudTestEnv(t, srv.URL)
	saveTestSession(t, srv.URL)
	if code := runCloudAccessList(nil); code != 1 ||
		!strings.Contains(errBuf.String(), "no access") {
		t.Fatalf("fetch code %d err %q", code, errBuf.String())
	}
	// Empty list.
	out, _, _, _ := covConnectEnv(t, covRolesJSON(), nil)
	if code := runCloudAccessList(nil); code != 0 ||
		!strings.Contains(out.String(), "No resources available.") {
		t.Fatalf("empty code %d out %q", code, out.String())
	}
	// Rows: missing decision renders "-", widths follow longest name/driver.
	out, _, _, _ = covConnectEnv(t, covRolesJSON(
		`{"id":"1","name":"a-very-long-resource-name","connection_ref":{"driver":"kubernetes"}}`,
		`{"id":"2","name":"db","decision":"allow","connection_ref":{"driver":"postgres"}}`,
	), nil)
	if code := runCloudAccess([]string{"list"}); code != 0 {
		t.Fatalf("list code %d out %q", code, out.String())
	}
	for _, want := range []string{"NAME", "DRIVER", "ACCESS", "a-very-long-resource-name", "kubernetes", " -", "allow"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("list missing %q:\n%s", want, out.String())
		}
	}
	// access help variants + request alias dispatch.
	for _, args := range [][]string{{"--help"}, {"-h"}, {"help"}} {
		out.Reset()
		if code := runCloudAccess(args); code != 0 ||
			!strings.Contains(out.String(), "curlix connect") {
			t.Fatalf("access %v code %d", args, code)
		}
	}
}

// --- connect argument handling ---

func TestCovRunCloudConnectArgErrors(t *testing.T) {
	_, errBuf := cloudTestEnv(t, "")
	cases := []struct {
		args []string
		want string
	}{
		{[]string{"--bogus"}, "unknown flag"},
		{nil, "give one resource name"},
		{[]string{"a", "b"}, "give one resource name"},
		{[]string{"db", "--duration", "soon"}, "invalid --duration"},
		{[]string{"db", "--ttl", "soon"}, "invalid --ttl"},
		{[]string{"db", "--ttl", "-1"}, "invalid --ttl"},
		{[]string{"db", "--wait-timeout", "soon"}, "invalid --wait-timeout"},
		{[]string{"db", "--wait-timeout", "0"}, "invalid --wait-timeout"},
		{[]string{"db", "--poll-interval", "soon"}, "invalid --poll-interval"},
		{[]string{"db", "--poll-interval", "-2"}, "invalid --poll-interval"},
	}
	for _, tc := range cases {
		errBuf.Reset()
		if code := runCloudConnect(tc.args); code != 2 ||
			!strings.Contains(errBuf.String(), tc.want) {
			t.Errorf("connect %v code %d err %q want %q", tc.args, code, errBuf.String(), tc.want)
		}
	}
	// Signed out.
	errBuf.Reset()
	if code := runCloudConnect([]string{"db"}); code != 1 ||
		!strings.Contains(errBuf.String(), "not signed in") {
		t.Fatalf("signed-out code %d err %q", code, errBuf.String())
	}
	// Roles fetch fails.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(500)
		fmt.Fprint(w, `{"detail":"roles down"}`)
	}))
	t.Cleanup(srv.Close)
	_, errBuf = cloudTestEnv(t, srv.URL)
	saveTestSession(t, srv.URL)
	if code := runCloudConnect([]string{"db"}); code != 1 ||
		!strings.Contains(errBuf.String(), "roles down") {
		t.Fatalf("fetch code %d err %q", code, errBuf.String())
	}
	// access request alias reaches connect (unknown name here).
	_, errBuf, _, _ = covConnectEnv(t, covRolesJSON(), nil)
	if code := runCloudAccess([]string{"request", "db"}); code != 1 ||
		!strings.Contains(errBuf.String(), "no resources available") {
		t.Fatalf("request alias code %d err %q", code, errBuf.String())
	}
}

// --- JIT access ---

func covJITRole() string {
	return `{"id":"jit1","name":"gated-db","decision":"deny","gate":"jit_access",` +
		`"credential_mode":"session_user","connection_ref":{"driver":"postgres","database_name":"app"}}`
}

const covCredPath = "/api/v1/data/studio/connections/jit1/credentials"
const covCredBody = `{"driver":"postgres","username":"u1","host":"db.example.com","port":5432,` +
	`"database":"app","password":"pw-1","resource_role_name":"gated-db"}`

func TestCovJITApprovedImmediatelyAndRequestError(t *testing.T) {
	out, _, _, bodies := covConnectEnv(t, covRolesJSON(covJITRole()), map[string]covResp{
		"/api/v1/data/access/requests": {body: `{"id":"req-9","status":"approved"}`},
		covCredPath:                    {body: covCredBody},
	})
	if code := runCloudConnect([]string{"gated-db", "--ttl", "600"}); code != 0 ||
		!strings.Contains(out.String(), "credentials for gated-db") {
		t.Fatalf("approved code %d out %q", code, out.String())
	}
	if got := (*bodies)["POST "+covCredPath]["ttl_seconds"]; got != float64(600) {
		t.Fatalf("ttl in credentials payload %v", got)
	}
	// Request creation fails.
	_, errBuf, _, _ := covConnectEnv(t, covRolesJSON(covJITRole()), map[string]covResp{
		"/api/v1/data/access/requests": {status: 422, body: `{"detail":"justification required"}`},
	})
	if code := runCloudConnect([]string{"gated-db"}); code != 1 ||
		!strings.Contains(errBuf.String(), "justification required") {
		t.Fatalf("request-error code %d err %q", code, errBuf.String())
	}
	// JIT gate but decision allow: no request opened.
	allowed := strings.Replace(covJITRole(), `"decision":"deny"`, `"decision":"allow"`, 1)
	out, _, requests, _ := covConnectEnv(t, covRolesJSON(allowed), map[string]covResp{
		covCredPath: {body: covCredBody},
	})
	if code := runCloudConnect([]string{"gated-db"}); code != 0 {
		t.Fatalf("allowed code %d out %q", code, out.String())
	}
	for _, req := range *requests {
		if strings.Contains(req, "access/requests") {
			t.Fatalf("allow decision must not open JIT request: %v", *requests)
		}
	}
}

func TestCovJITPollOutcomes(t *testing.T) {
	covSwap(t, &cloudSleep, func(time.Duration) {})
	for _, status := range []string{"denied", "expired", "cancelled"} {
		_, errBuf, _, _ := covConnectEnv(t, covRolesJSON(covJITRole()), map[string]covResp{
			"/api/v1/data/access/requests":       {body: `{"id":"req-1","status":"pending"}`},
			"/api/v1/data/access/requests/req-1": {body: fmt.Sprintf(`{"id":"req-1","status":%q}`, status)},
		})
		if code := runCloudConnect([]string{"gated-db", "--poll-interval", "1", "--wait-timeout", "60"}); code != 1 ||
			!strings.Contains(errBuf.String(), "access request "+status) {
			t.Fatalf("%s code %d err %q", status, code, errBuf.String())
		}
	}
	// Transient poll error, then pending, then approved.
	polls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/data/access/resource-roles":
			fmt.Fprint(w, covRolesJSON(covJITRole()))
		case "/api/v1/data/access/requests":
			fmt.Fprint(w, `{"id":"req-1","status":"pending"}`)
		case "/api/v1/data/access/requests/req-1":
			polls++
			switch polls {
			case 1:
				w.WriteHeader(502)
				fmt.Fprint(w, `{"detail":"gateway hiccup"}`)
			case 2:
				fmt.Fprint(w, `{"id":"req-1","status":"pending"}`)
			default:
				fmt.Fprint(w, `{"id":"req-1","status":"approved"}`)
			}
		case covCredPath:
			fmt.Fprint(w, covCredBody)
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(srv.Close)
	out, _ := cloudTestEnv(t, srv.URL)
	saveTestSession(t, srv.URL)
	if code := runCloudConnect([]string{"gated-db", "--duration", "1h"}); code != 0 ||
		!strings.Contains(out.String(), "requested window: 3600s") ||
		!strings.Contains(out.String(), "access approved") {
		t.Fatalf("transient code %d out %q polls %d", code, out.String(), polls)
	}
}

func TestCovJITWaitTimeout(t *testing.T) {
	now := time.Unix(1700000000, 0)
	covSwap(t, &cloudNow, func() time.Time { return now })
	covSwap(t, &cloudSleep, func(d time.Duration) { now = now.Add(d) })
	_, errBuf, _, _ := covConnectEnv(t, covRolesJSON(covJITRole()), map[string]covResp{
		"/api/v1/data/access/requests":       {body: `{"id":"req-1","status":"pending"}`},
		"/api/v1/data/access/requests/req-1": {body: `{"id":"req-1","status":"pending"}`},
	})
	code := runCloudConnect([]string{"gated-db", "--wait-timeout", "10", "--poll-interval", "6"})
	if code != 1 || !strings.Contains(errBuf.String(), "timed out after 10s") {
		t.Fatalf("timeout code %d err %q", code, errBuf.String())
	}
}

// --- credentials dispatch ---

func covCredRole(id, name, driver, mode string) string {
	return fmt.Sprintf(`{"id":%q,"name":%q,"decision":"allow","credential_mode":%q,`+
		`"connection_ref":{"driver":%q,"database_name":"app"}}`, id, name, mode, driver)
}

func TestCovConnectViaCredentialsOpenVariants(t *testing.T) {
	cases := []struct {
		driver, credDriver, want string
	}{
		{"postgres", "postgresql", "PGPASSWORD='pw-1' psql 'host=db.example.com port=5432 dbname=app user=u1 sslmode=require'"},
		{"mysql", "mariadb", "MYSQL_PWD='pw-1' mysql --host='db.example.com' --port='3306' --user='u1' --database='app'"},
		{"mongo", "mongodb", "mongosh 'mongodb://u1:pw-1@db.example.com:27017/app'"},
		{"sqlserver", "mssql", "SQLCMDPASSWORD='pw-1' sqlcmd -S 'db.example.com','1433' -U 'u1' -d 'app' -C"},
	}
	ports := map[string]int{"postgres": 5432, "mysql": 3306, "mongo": 27017, "sqlserver": 1433}
	for _, tc := range cases {
		// sqlserver normally routes to Sidecar-only; call the credentials
		// path directly for its --open rendering, via connect for the rest.
		body := fmt.Sprintf(`{"driver":%q,"username":"u1","host":"db.example.com","port":%d,`+
			`"database":"app","password":"pw-1","ssl_mode":"require","expires_at":"2030-01-01T00:00:00Z",`+
			`"connection_strings":{"uri":"uri-here","psql":"psql-here","mysql":"mysql-here","jdbc":"jdbc-here"}}`,
			tc.credDriver, ports[tc.driver])
		out, errBuf, _, _ := covConnectEnv(t,
			covRolesJSON(covCredRole("c1", "db-"+tc.driver, tc.driver, "rds_iam")),
			map[string]covResp{"/api/v1/data/studio/connections/c1/credentials": {body: body}})
		var code int
		if tc.driver == "sqlserver" {
			client, err := newCloudClient("")
			if err != nil {
				t.Fatal(err)
			}
			code = connectViaCredentials(client,
				cloudRole{ID: "c1", Name: "db-sqlserver", Driver: "sqlserver"}, 0, true)
		} else {
			code = runCloudConnect([]string{"db-" + tc.driver, "--open"})
		}
		if code != 0 || !strings.Contains(out.String(), tc.want) {
			t.Errorf("%s code %d out %q err %q want %q", tc.driver, code, out.String(), errBuf.String(), tc.want)
		}
		// Name falls back to the role name; expires + all string labels print.
		for _, want := range []string{"credentials for db-" + tc.driver, "expires_at=2030",
			"uri: uri-here", "psql: psql-here", "mysql: mysql-here", "jdbc: jdbc-here",
			"password: pw-1"} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("%s output missing %q:\n%s", tc.driver, want, out.String())
			}
		}
	}
}

func TestCovConnectViaCredentialsErrorsAndModes(t *testing.T) {
	// Mint error.
	_, errBuf, _, _ := covConnectEnv(t,
		covRolesJSON(covCredRole("c1", "db", "postgres", "vault_dynamic")),
		map[string]covResp{"/api/v1/data/studio/connections/c1/credentials": {
			status: 503, body: `{"detail":"vault sealed"}`}})
	if code := runCloudConnect([]string{"db"}); code != 1 ||
		!strings.Contains(errBuf.String(), "vault sealed") {
		t.Fatalf("mint code %d err %q", code, errBuf.String())
	}
	// Empty credential_mode also takes the credentials path; no password,
	// no connection strings, no --open.
	out, _, _, _ := covConnectEnv(t,
		covRolesJSON(covCredRole("c1", "db", "postgres", "")),
		map[string]covResp{"/api/v1/data/studio/connections/c1/credentials": {
			body: `{"driver":"postgres","username":"u1","host":"h","port":5432,"database":"app"}`}})
	if code := runCloudConnect([]string{"db"}); code != 0 ||
		strings.Contains(out.String(), "password:") ||
		strings.Contains(out.String(), "Run this") {
		t.Fatalf("bare code %d out %q", code, out.String())
	}
	// --open with an unknown driver fails after printing credentials.
	out, errBuf, _, _ = covConnectEnv(t,
		covRolesJSON(covCredRole("c1", "db", "postgres", "session_user")),
		map[string]covResp{"/api/v1/data/studio/connections/c1/credentials": {
			body: `{"driver":"cassandra","username":"u1","host":"h","port":9042,"database":"app","password":"pw"}`}})
	if code := runCloudConnect([]string{"db", "--open"}); code != 1 ||
		!strings.Contains(errBuf.String(), `cannot auto-open driver "cassandra"`) {
		t.Fatalf("unknown-driver code %d out %q err %q", code, out.String(), errBuf.String())
	}
	// Postgres --open without ssl_mode omits it from the DSN.
	out, _, _, _ = covConnectEnv(t,
		covRolesJSON(covCredRole("c1", "db", "postgres", "session_user")),
		map[string]covResp{"/api/v1/data/studio/connections/c1/credentials": {
			body: `{"driver":"postgres","username":"u1","host":"h","port":5432,"database":"app","password":"pw"}`}})
	if code := runCloudConnect([]string{"db", "--open"}); code != 0 ||
		!strings.Contains(out.String(), "dbname=app user=u1'") ||
		strings.Contains(out.String(), "sslmode") {
		t.Fatalf("no-ssl code %d out %q", code, out.String())
	}
}

// --- proxy-session dispatch ---

func covProxyRole(id, name, driver, connExtra string) string {
	return fmt.Sprintf(`{"id":%q,"name":%q,"decision":"allow","credential_mode":"static",`+
		`"connection_ref":{"driver":%q%s}}`, id, name, driver, connExtra)
}

const covProxyPath = "/api/v1/data/studio/connections/p1/proxy-session"

func TestCovConnectViaProxyOpenVariants(t *testing.T) {
	cases := []struct {
		driver, want string
	}{
		{"postgres", "PGPASSWORD='sess-1' psql 'host=gw.example.com port=15433 dbname=app user=curlix sslmode=require'"},
		{"mysql", "MYSQL_PWD='sess-1' mysql --host='gw.example.com' --port=13306 --user='curlix' --database='app'"},
		{"mongo", "mongosh 'mongodb://curlix:sess-1@gw.example.com:27019/app'"},
		{"sqlserver", "SQLCMDPASSWORD='sess-1' sqlcmd -S 'gw.example.com',11433 -U 'curlix' -d 'app' -C"},
	}
	for _, tc := range cases {
		body := fmt.Sprintf(`{"session_token":"sess-1","driver":%q,`+
			`"tunnel_hostname":"gw.example.com","expires_at":"2030-01-01T00:00:00Z"}`, tc.driver)
		out, errBuf, _, bodies := covConnectEnv(t,
			covRolesJSON(covProxyRole("p1", "db-"+tc.driver, tc.driver, `,"database_name":"app"`)),
			map[string]covResp{covProxyPath: {body: body}})
		var code int
		if tc.driver == "sqlserver" {
			// Cloud connect routes sqlserver to Sidecar-only; exercise the
			// proxy renderer directly.
			client, err := newCloudClient("")
			if err != nil {
				t.Fatal(err)
			}
			role := cloudRole{ID: "p1", Name: "db-sqlserver", Driver: "sqlserver",
				ConnectionRef: map[string]any{"database_name": "app"}}
			code = connectViaProxySession(client, role, 0,
				&cloudFlags{Values: map[string]string{}, Bools: map[string]bool{"open": true}})
		} else {
			code = runCloudConnect([]string{"db-" + tc.driver, "--open", "--ttl", "300"})
			if got := (*bodies)["POST "+covProxyPath]["ttl_seconds"]; got != float64(300) {
				t.Errorf("%s ttl payload %v", tc.driver, got)
			}
			if got := (*bodies)["POST "+covProxyPath]["requested_database"]; got != "app" {
				t.Errorf("%s requested_database %v", tc.driver, got)
			}
		}
		if code != 0 || !strings.Contains(out.String(), tc.want) {
			t.Errorf("%s code %d out %q err %q want %q", tc.driver, code, out.String(), errBuf.String(), tc.want)
		}
		// Default listener port per driver, user/name fallbacks, expiry, URI.
		for _, want := range []string{"proxy session for db-" + tc.driver,
			"listener=gw.example.com:", "expires_at=2030", "user: curlix",
			"password (session token): sess-1"} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("%s output missing %q:\n%s", tc.driver, want, out.String())
			}
		}
	}
}

func TestCovConnectViaProxyFallbacks(t *testing.T) {
	// Database from connection_ref.database; host from listener_host;
	// port from listener_port; driver/user/name from the session.
	out, _, _, bodies := covConnectEnv(t,
		covRolesJSON(covProxyRole("p1", "db", "postgres", `,"database":"legacy-db"`)),
		map[string]covResp{covProxyPath: {body: `{"session_token":"sess-1","username_hint":"alice",` +
			`"driver":"postgresql","listener_host":"agent.example.com","listener_port":16000,` +
			`"resource_role_name":"renamed-db"}`}})
	if code := runCloudConnect([]string{"db"}); code != 0 ||
		!strings.Contains(out.String(), "proxy session for renamed-db") ||
		!strings.Contains(out.String(), "listener=agent.example.com:16000 driver=postgres db=legacy-db") ||
		!strings.Contains(out.String(), "postgresql://alice:sess-1@agent.example.com:16000/legacy-db?sslmode=require") {
		t.Fatalf("fallbacks code %d out %q", code, out.String())
	}
	if got := (*bodies)["POST "+covProxyPath]["requested_database"]; got != "legacy-db" {
		t.Fatalf("requested_database %v", got)
	}
	// --database/--host/--port flags win over everything.
	out, _, _, bodies = covConnectEnv(t,
		covRolesJSON(covProxyRole("p1", "db", "mysql", `,"database_name":"app"`)),
		map[string]covResp{covProxyPath: {body: `{"session_token":"sess-1","driver":"mysql",` +
			`"tunnel_hostname":"gw.example.com","listener_port":13306}`}})
	if code := runCloudConnect([]string{"db", "--database", "flag-db",
		"--host", "flag.example.com", "--port", "13307"}); code != 0 ||
		!strings.Contains(out.String(), "listener=flag.example.com:13307 driver=mysql db=flag-db") ||
		!strings.Contains(out.String(), "mysql://curlix:sess-1@flag.example.com:13307/flag-db") {
		t.Fatalf("flags code %d out %q", code, out.String())
	}
	if got := (*bodies)["POST "+covProxyPath]["requested_database"]; got != "flag-db" {
		t.Fatalf("flag requested_database %v", got)
	}
	// Host from CURLIX_AGENT_HOST; driver falls back to the role driver.
	out, _, _, _ = covConnectEnv(t,
		covRolesJSON(covProxyRole("p1", "db", "mongo", "")),
		map[string]covResp{covProxyPath: {body: `{"session_token":"sess-1"}`}})
	t.Setenv("CURLIX_AGENT_HOST", "env-agent.example.com")
	if code := runCloudConnect([]string{"db"}); code != 0 ||
		!strings.Contains(out.String(), "listener=env-agent.example.com:27019 driver=mongo") {
		t.Fatalf("env-host code %d out %q", code, out.String())
	}
	// Host defaults to localhost; unknown driver -> port 15432, no URI,
	// --open fails.
	out, errBuf, _, _ := covConnectEnv(t,
		covRolesJSON(covProxyRole("p1", "db", "cassandra", "")),
		map[string]covResp{covProxyPath: {body: `{"session_token":"sess-1","driver":"cassandra"}`}})
	t.Setenv("CURLIX_AGENT_HOST", "")
	if code := runCloudConnect([]string{"db", "--open"}); code != 1 ||
		!strings.Contains(out.String(), "listener=localhost:15432 driver=cassandra") ||
		!strings.Contains(errBuf.String(), `cannot auto-open driver "cassandra"`) {
		t.Fatalf("unknown code %d out %q err %q", code, out.String(), errBuf.String())
	}
	// Mint error.
	_, errBuf, _, _ = covConnectEnv(t,
		covRolesJSON(covProxyRole("p1", "db", "postgres", "")),
		map[string]covResp{covProxyPath: {status: 409, body: `{"detail":"no agent serving"}`}})
	if code := runCloudConnect([]string{"db"}); code != 1 ||
		!strings.Contains(errBuf.String(), "no agent serving") {
		t.Fatalf("mint code %d err %q", code, errBuf.String())
	}
	// Invalid --port value falls through to the session/default port.
	out, _, _, _ = covConnectEnv(t,
		covRolesJSON(covProxyRole("p1", "db", "postgres", "")),
		map[string]covResp{covProxyPath: {body: `{"session_token":"sess-1","driver":"postgres"}`}})
	if code := runCloudConnect([]string{"db", "--port", "soon"}); code != 0 ||
		!strings.Contains(out.String(), "listener=localhost:15433") {
		t.Fatalf("bad-port code %d out %q", code, out.String())
	}
}

func TestCovProxyConnectionString(t *testing.T) {
	for driver, want := range map[string]string{
		"postgres":  "postgresql://u%40x:t+k@h:1/db?sslmode=require",
		"mysql":     "mysql://u%40x:t+k@h:1/db",
		"mongo":     "mongodb://u%40x:t+k@h:1/db",
		"sqlserver": "sqlserver://u%40x:t+k@h:1/db",
		"cassandra": "",
		"":          "",
	} {
		if got := proxyConnectionString(driver, "h", 1, "db", "u@x", "t k"); got != want {
			t.Errorf("proxyConnectionString %q = %q want %q", driver, got, want)
		}
	}
}

// --- Kubernetes / AWS / slug ---

func TestCovKubeconfigSlug(t *testing.T) {
	for raw, want := range map[string]string{
		"": "cluster", "   ": "cluster", "a_b.c-d9": "a_b.c-d9",
		"prod cluster/1": "prod_cluster_1", "café": "caf_",
	} {
		if got := kubeconfigSlug(raw); got != want {
			t.Errorf("slug %q = %q want %q", raw, got, want)
		}
	}
}

const covK8sPath = "/api/v1/data/studio/connections/k1/k8s-proxy-session"

func covK8sRole(connExtra string) string {
	return fmt.Sprintf(`{"id":"k1","name":"prod-cluster","decision":"allow",`+
		`"credential_mode":"static","connection_ref":{"driver":"k8s"%s}}`, connExtra)
}

func TestCovConnectKubernetesFallbacks(t *testing.T) {
	// No cluster_ref anywhere but the role name; no CA; host/port defaults.
	out, _, _, bodies := covConnectEnv(t, covRolesJSON(covK8sRole("")),
		map[string]covResp{covK8sPath: {body: `{"session_token":"k8s-tok"}`}})
	if code := runCloudConnect([]string{"prod-cluster", "--ttl", "900"}); code != 0 {
		t.Fatalf("k8s code %d out %q", code, out.String())
	}
	if got := (*bodies)["POST "+covK8sPath]["ttl_seconds"]; got != float64(900) {
		t.Fatalf("k8s ttl payload %v", got)
	}
	for _, want := range []string{"kubeconfig for prod-cluster",
		"server = https://localhost:16443", "TLS: verification disabled",
		"kubectl --kubeconfig"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("k8s output missing %q:\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), "expires_at") {
		t.Fatalf("no expiry expected:\n%s", out.String())
	}
	body, err := os.ReadFile(filepath.Join(cloudConfigDir(), "kubeconfigs", "prod-cluster.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), "insecure-skip-tls-verify: true") ||
		!strings.Contains(string(body), "server: https://localhost:16443") {
		t.Fatalf("kubeconfig:\n%s", body)
	}
	// cluster_ref from connection_ref; --host/--port/--output flags win.
	out, _, _, _ = covConnectEnv(t, covRolesJSON(covK8sRole(`,"cluster_ref":"conn-cluster"`)),
		map[string]covResp{covK8sPath: {body: `{"session_token":"k8s-tok",` +
			`"listener_host":"gw.example.com","listener_port":16443}`}})
	custom := filepath.Join(t.TempDir(), "nested", "kc.yaml")
	if code := runCloudConnect([]string{"prod-cluster", "--host", "flag.example.com",
		"--port", "16444", "--output", custom}); code != 0 ||
		!strings.Contains(out.String(), "kubeconfig for conn-cluster") ||
		!strings.Contains(out.String(), "server = https://flag.example.com:16444") ||
		!strings.Contains(out.String(), "wrote "+custom) {
		t.Fatalf("k8s flags code %d out %q", code, out.String())
	}
	if info, err := os.Stat(custom); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("custom kubeconfig %v %v", info, err)
	}
	// Invalid --port falls through to listener_port.
	out, _, _, _ = covConnectEnv(t, covRolesJSON(covK8sRole("")),
		map[string]covResp{covK8sPath: {body: `{"session_token":"k8s-tok","listener_port":16445}`}})
	if code := runCloudConnect([]string{"prod-cluster", "--port", "soon"}); code != 0 ||
		!strings.Contains(out.String(), "https://localhost:16445") {
		t.Fatalf("k8s bad-port code %d out %q", code, out.String())
	}
}

func TestCovConnectKubernetesErrors(t *testing.T) {
	// Mint error.
	_, errBuf, _, _ := covConnectEnv(t, covRolesJSON(covK8sRole("")),
		map[string]covResp{covK8sPath: {status: 503, body: `{"detail":"no agent"}`}})
	if code := runCloudConnect([]string{"prod-cluster"}); code != 1 ||
		!strings.Contains(errBuf.String(), "no agent") {
		t.Fatalf("mint code %d err %q", code, errBuf.String())
	}
	// No token in mint response.
	_, errBuf, _, _ = covConnectEnv(t, covRolesJSON(covK8sRole("")),
		map[string]covResp{covK8sPath: {body: `{"cluster_ref":"prod-cluster"}`}})
	if code := runCloudConnect([]string{"prod-cluster"}); code != 1 ||
		!strings.Contains(errBuf.String(), "returned no token") {
		t.Fatalf("no-token code %d err %q", code, errBuf.String())
	}
	okBody := covResp{body: `{"session_token":"k8s-tok"}`}
	// MkdirAll fails: output under a regular file.
	_, _, _, _ = covConnectEnv(t, covRolesJSON(covK8sRole("")),
		map[string]covResp{covK8sPath: okBody})
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := runCloudConnect([]string{"prod-cluster",
		"--output", filepath.Join(file, "kc.yaml")}); code != 1 {
		t.Fatalf("mkdir code %d", code)
	}
	// WriteFile fails: tmp path is a directory.
	_, _, _, _ = covConnectEnv(t, covRolesJSON(covK8sRole("")),
		map[string]covResp{covK8sPath: okBody})
	outPath := filepath.Join(t.TempDir(), "kc.yaml")
	if err := os.MkdirAll(outPath+".tmp", 0o700); err != nil {
		t.Fatal(err)
	}
	if code := runCloudConnect([]string{"prod-cluster", "--output", outPath}); code != 1 {
		t.Fatalf("write code %d", code)
	}
	// Chmod fails (injected).
	_, errBuf, _, _ = covConnectEnv(t, covRolesJSON(covK8sRole("")),
		map[string]covResp{covK8sPath: okBody})
	restoreChmod := covSwap(t, &cloudChmod, func(string, os.FileMode) error { return errors.New("chmod boom") })
	if code := runCloudConnect([]string{"prod-cluster"}); code != 1 ||
		!strings.Contains(errBuf.String(), "chmod boom") {
		t.Fatalf("chmod code %d err %q", code, errBuf.String())
	}
	restoreChmod()
	// Rename fails: output path is a directory.
	_, _, _, _ = covConnectEnv(t, covRolesJSON(covK8sRole("")),
		map[string]covResp{covK8sPath: okBody})
	dirPath := filepath.Join(t.TempDir(), "kc.yaml")
	if err := os.MkdirAll(dirPath, 0o700); err != nil {
		t.Fatal(err)
	}
	if code := runCloudConnect([]string{"prod-cluster", "--output", dirPath}); code != 1 {
		t.Fatalf("rename code %d", code)
	}
}

func TestCovConnectAWSVariants(t *testing.T) {
	// account fallback key, region only, and neither.
	for _, tc := range []struct{ conn, want string }{
		{`,"account":"999988887777","region":"eu-west-1"`, "account=999988887777 region=eu-west-1"},
		{`,"region":"eu-west-1"`, "account= region=eu-west-1"},
		{``, ""},
	} {
		role := fmt.Sprintf(`{"id":"a1","name":"my-aws","decision":"allow",`+
			`"connection_ref":{"driver":"aws-cli"%s}}`, tc.conn)
		_, errBuf, _, _ := covConnectEnv(t, covRolesJSON(role), nil)
		if code := runCloudConnect([]string{"my-aws"}); code != 1 ||
			!strings.Contains(errBuf.String(), "Setup needed") ||
			!strings.Contains(errBuf.String(), "aws sso login") {
			t.Fatalf("aws %s code %d err %q", tc.conn, code, errBuf.String())
		}
		if tc.want == "" && strings.Contains(errBuf.String(), "account=") {
			t.Fatalf("aws no-account line expected:\n%s", errBuf.String())
		}
		if tc.want != "" && !strings.Contains(errBuf.String(), tc.want) {
			t.Fatalf("aws missing %q:\n%s", tc.want, errBuf.String())
		}
	}
}

func TestCloudDispatchViaRun(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	cases := []struct {
		args []string
		want int
	}{
		{[]string{"login", "--help"}, 0},
		{[]string{"logout", "--help"}, 0},
		{[]string{"whoami", "--bogus"}, 2},
		{[]string{"connect", "--help"}, 0},
		{[]string{"access", "--help"}, 0},
	}
	for _, tc := range cases {
		if got := run(tc.args); got != tc.want {
			t.Errorf("run(%v) = %d, want %d", tc.args, got, tc.want)
		}
	}
}
