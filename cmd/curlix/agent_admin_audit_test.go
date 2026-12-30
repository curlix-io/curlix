package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/curlix-io/curlix/internal/httplistener"
)

func adminFreeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

func TestRunAgentAdminAuditConfigErrors(t *testing.T) {
	env := setupCmdTest(t)
	installNotify(t)

	// Malformed admin/audit config: startup error, exit 2.
	t.Setenv("CURLIX_AGENT_ADMIN_AUDIT", "{not json")
	requireCode(t, runAgent(nil), 2, env)
	requireContains(t, env.err.String(), "admin/audit config", "parse error")

	// Non-loopback admin without token: fail closed at startup.
	t.Setenv("CURLIX_AGENT_ADMIN_AUDIT", `{"adminListen":"0.0.0.0:18092"}`)
	env.err.Reset()
	requireCode(t, runAgent(nil), 2, env)
	requireContains(t, env.err.String(), "not loopback", "non-loopback error")

	// Audit file in a missing directory: sink open fails, exit 2.
	t.Setenv("CURLIX_AGENT_ADMIN_AUDIT",
		`{"auditFile":"`+filepath.Join(t.TempDir(), "nope", "audit.log")+`"}`)
	env.err.Reset()
	requireCode(t, runAgent(nil), 2, env)
	requireContains(t, env.err.String(), "audit.file", "sink open error")
}

func TestRunAgentAdminAuditValidateDoesNotOpenSink(t *testing.T) {
	env := setupCmdTest(t)
	installNotify(t)
	// Same unopenable audit file, but --validate must not open the
	// sink (or bind the admin surface): it only reports the config.
	t.Setenv("CURLIX_AGENT_ADMIN_AUDIT",
		`{"adminEnabled":true,"auditFile":"`+filepath.Join(t.TempDir(), "nope", "audit.log")+`"}`)
	requireCode(t, runAgent([]string{"--validate"}), 0, env)
	requireContains(t, env.out.String(), "admin_audit=true", "validate output")
}

func TestRunAgentAuditFailOpenWarnsAndSinkLogger(t *testing.T) {
	env := setupCmdTest(t)
	installNotify(t)
	// Audit-only, fail_open explicit: startup warns loudly, then the
	// no-gateway/no-subsystem path exits 1 as before.
	t.Setenv("CURLIX_AGENT_ADMIN_AUDIT", `{"auditEnabled":true,"failOpen":true}`)
	requireCode(t, runAgent(nil), 1, env)
	requireContains(t, env.err.String(), "audit.fail_open is true", "fail_open warning")
}

// runAgentAsync runs runAgent in a goroutine so tests can talk to the
// admin surface while it serves; the returned func waits with a
// deadline (cancelling first so a failure cannot hang the suite).
func runAgentAsync(t *testing.T, cancel context.CancelFunc, args []string) func() int {
	t.Helper()
	done := make(chan int, 1)
	go func() { done <- runAgent(args) }()
	return func() int {
		t.Helper()
		select {
		case code := <-done:
			return code
		case <-time.After(10 * time.Second):
			cancel()
			t.Fatalf("runAgent did not exit within 10s; code after cancel = %d", <-done)
			return -1
		}
	}
}

func adminHTTPGet(t *testing.T, url, token string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

func waitAdminUp(t *testing.T, addr string, env *cmdEnv) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := http.Get("http://" + addr + "/healthz") //nolint:bodyclose // closed below
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("admin surface %s never came up\nstdout:\n%s\nstderr:\n%s", addr, env.out, env.err)
}

func TestRunSidecarAdminSurfaceEndToEnd(t *testing.T) {
	env := setupCmdTest(t)
	cancel := installNotify(t)
	addr := adminFreeAddr(t)
	const token = "0123456789abcdef"
	t.Setenv("ADMIN_TOKEN_FOR_TEST", token)
	cfgPath := writeConfigFile(t, fmt.Sprintf(`
admin:
  listen: %s
  token: {env: ADMIN_TOKEN_FOR_TEST}
audit:
  file: %s
listeners:
  - name: localdb
    protocol: postgres
    listen: %s
    upstream: db.internal:5432
`, addr, filepath.Join(t.TempDir(), "audit.log"), adminFreeAddr(t)))

	done := make(chan int, 1)
	go func() { done <- runSidecar([]string{"--config", cfgPath}) }()
	waitAdminUp(t, addr, env)

	// Unauthenticated: everything but healthz is 401.
	if code, _ := adminHTTPGet(t, "http://"+addr+"/config", ""); code != http.StatusUnauthorized {
		t.Errorf("/config without token = %d, want 401", code)
	}
	// Authenticated config is redacted: the admin token (carried in
	// the secret admin/audit env value) never appears.
	code, body := adminHTTPGet(t, "http://"+addr+"/config", token)
	if code != 200 {
		t.Fatalf("/config = %d %s", code, body)
	}
	if strings.Contains(body, token) {
		t.Errorf("/config leaked the admin token: %s", body)
	}
	requireContains(t, body, "CURLIX_AGENT_ADMIN_AUDIT", "/config rows")
	requireContains(t, body, `\u003credacted\u003e`, "/config redaction")
	for _, path := range []string{"/stats", "/events", "/metrics"} {
		if code, body := adminHTTPGet(t, "http://"+addr+path, token); code != 200 {
			t.Errorf("%s = %d %s", path, code, body)
		}
	}
	if code, body := adminHTTPGet(t, "http://"+addr+"/metrics", token); code != 200 ||
		!strings.Contains(body, "curlix_admin_requests_total") {
		t.Errorf("/metrics = %d %s", code, body)
	}

	cancel()
	select {
	case code := <-done:
		if code != 0 {
			t.Errorf("sidecar exit = %d, want 0\nstderr:\n%s", code, env.err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("sidecar did not exit after cancel")
	}
}

func TestRunAgentAdminBindFailureStopsAgent(t *testing.T) {
	env := setupCmdTest(t)
	cancel := installNotify(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	// Admin listen already taken: Serve fails, the agent stops
	// (fail closed) instead of running without the configured
	// surface, and exits 0 via the cancelled context.
	t.Setenv("CURLIX_AGENT_ADMIN_AUDIT",
		`{"adminListen":"`+ln.Addr().String()+`","auditEnabled":true}`)
	wait := runAgentAsync(t, cancel, nil)
	if code := wait(); code != 0 {
		t.Errorf("exit = %d, want 0\nstderr:\n%s", code, env.err)
	}
	requireContains(t, env.err.String(), "admin surface ended", "bind failure log")
}

type failStdout struct{ attempts int }

func (w *failStdout) Write([]byte) (int, error) {
	w.attempts++
	return 0, errors.New("stdout disk full")
}

func TestRunAgentAuditFailureStopsServingFailClosed(t *testing.T) {
	env := setupCmdTest(t)
	cancel := installNotify(t)
	// Audit records go to stdout (no audit.file); make stdout fail.
	// An HTTP-listener audit record then fails to write, and with
	// fail_open=false (default) the agent must stop serving on its
	// own — no cancel needed.
	stdout = &failStdout{}
	t.Setenv("CURLIX_AGENT_ADMIN_AUDIT", `{"auditEnabled":true}`)
	t.Setenv("CURLIX_AGENT_HTTP_LISTENERS", validHTTPListeners)
	httpListenersRun = func(_ context.Context, _ []httplistener.Config, opts httplistener.Options) error {
		opts.Audit.Info("decision", "statement", "SELECT secret_literal")
		return nil
	}
	wait := runAgentAsync(t, cancel, nil)
	if code := wait(); code != 0 {
		t.Errorf("exit = %d, want 0 (stopped via audit failure)\nstderr:\n%s", code, env.err)
	}
	requireContains(t, env.err.String(),
		"audit write failed; stopping (audit.fail_open is false)", "fail-closed stop log")
	requireNotContains(t, env.err.String(), "secret_literal", "statement must stay redacted")
}

func TestRunAgentAuditFailOpenDropsAndKeepsServing(t *testing.T) {
	env := setupCmdTest(t)
	cancel := installNotify(t)
	addr := adminFreeAddr(t)
	stdout = &failStdout{}
	// fail_open=true: the failed audit record is dropped and counted
	// (visible on /stats), health stays ok, and the agent keeps
	// serving until cancelled.
	t.Setenv("CURLIX_AGENT_ADMIN_AUDIT",
		`{"adminListen":"`+addr+`","auditEnabled":true,"failOpen":true}`)
	t.Setenv("CURLIX_AGENT_HTTP_LISTENERS", validHTTPListeners)
	httpListenersRun = func(_ context.Context, _ []httplistener.Config, opts httplistener.Options) error {
		opts.Audit.Info("decision", "statement", "SELECT secret_literal")
		return nil
	}
	wait := runAgentAsync(t, cancel, nil)
	waitAdminUp(t, addr, env)
	deadline := time.Now().Add(10 * time.Second)
	for {
		code, body := adminHTTPGet(t, "http://"+addr+"/stats", "")
		if code == 200 && strings.Contains(body, `"dropped":1`) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("/stats never showed dropped=1: %d %s\nstderr:\n%s", code, body, env.err)
		}
		time.Sleep(5 * time.Millisecond)
	}
	requireNotContains(t, env.err.String(), "audit write failed; stopping", "fail_open must not stop")
	cancel()
	if code := wait(); code != 0 {
		t.Errorf("exit = %d, want 0\nstderr:\n%s", code, env.err)
	}
}
