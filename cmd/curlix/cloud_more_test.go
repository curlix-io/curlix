package main

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestCloudLoginStateMismatchFailsClosed(t *testing.T) {
	server := newCloudTestServer(t)
	_, errBuf := cloudTestEnv(t, server.URL)
	oldOpen := cloudOpenBrowser
	cloudOpenBrowser = func(authorizeURL string) error {
		u, _ := url.Parse(authorizeURL)
		redirect := u.Query().Get("redirect_uri")
		go func() {
			resp, err := http.Get(redirect + "?code=test-code&state=wrong")
			if err == nil {
				resp.Body.Close()
			}
		}()
		return nil
	}
	t.Cleanup(func() { cloudOpenBrowser = oldOpen })
	if code := runCloudLogin(nil); code == 0 {
		t.Fatal("state mismatch must fail")
	}
	if !strings.Contains(errBuf.String(), "state mismatch") {
		t.Fatalf("err: %s", errBuf.String())
	}
	if loadCloudSession().Token != "" {
		t.Fatal("no session may be saved on failed login")
	}
}

func TestCloudLoginTimeoutAndHelp(t *testing.T) {
	server := newCloudTestServer(t)
	out, _ := cloudTestEnv(t, server.URL)
	if code := runCloudLogin([]string{"--help"}); code != 0 || !strings.Contains(out.String(), "curlix login") {
		t.Fatalf("help exit %d out=%s", code, out.String())
	}
	if code := runCloudLogin([]string{"--no-browser", "--timeout", "1"}); code == 0 {
		t.Fatal("timeout must fail")
	}
	if code := runCloudLogin([]string{"--bogus"}); code != 2 {
		t.Fatalf("bad flag exit %d", code)
	}
	if code := runCloudConnect([]string{"--help"}); code != 0 {
		t.Fatalf("connect help exit %d", code)
	}
	if code := runCloudAccess(nil); code != 0 {
		t.Fatalf("access help exit %d", code)
	}
	if code := runCloudAccess([]string{"bogus"}); code != 2 {
		t.Fatalf("access bogus exit %d", code)
	}
}

func TestCloudAccessMintAliasAndNoWait(t *testing.T) {
	server := newCloudTestServer(t)
	out, _ := cloudTestEnv(t, server.URL)
	saveTestSession(t, server.URL)
	if code := runCloudAccess([]string{"mint", "my-postgres"}); code != 0 {
		t.Fatalf("access mint exit %d out=%s", code, out.String())
	}
	out.Reset()
	if code := runCloudConnect([]string{"prod-mysql", "--no-wait", "--duration", "30m", "--reason", "incident"}); code != 0 {
		t.Fatalf("no-wait exit %d out=%s", code, out.String())
	}
	if !strings.Contains(out.String(), "re-run `curlix connect 'prod-mysql'`") {
		t.Fatalf("no-wait output: %s", out.String())
	}
	body := server.bodies["POST /api/v1/data/access/requests"]
	if body["justification"] != "incident" || body["requested_ttl_seconds"] != float64(1800) {
		t.Fatalf("jit body %+v", body)
	}
}

func TestCloudAPIErrorDetailShapes(t *testing.T) {
	if got := cloudErrorDetail(map[string]any{"detail": "nope"}); got != "nope" {
		t.Errorf("string detail %q", got)
	}
	if got := cloudErrorDetail(map[string]any{"detail": map[string]any{"message": "structured"}}); got != "structured" {
		t.Errorf("map detail %q", got)
	}
	if got := cloudErrorDetail(map[string]any{"detail": []any{map[string]any{"msg": "field bad"}}}); got != "field bad" {
		t.Errorf("list detail %q", got)
	}
	if got := (&cloudAPIError{Status: 500}).Error(); got != "HTTP 500" {
		t.Errorf("fallback %q", got)
	}
	_ = time.Second
}
