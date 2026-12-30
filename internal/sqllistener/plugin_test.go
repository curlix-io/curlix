package sqllistener

import (
	"bytes"
	"context"
	"log/slog"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/curlix-io/curlix/internal/wasmplugin"
)

func pluginSet(t *testing.T, enforced bool) *wasmplugin.Set {
	t.Helper()
	out := filepath.Join(t.TempDir(), "fixture.wasm")
	cmd := exec.Command("go", "build", "-o", out, "../wasmplugin/testdata/fixture.go")
	cmd.Env = append(os.Environ(), "GOOS=wasip1", "GOARCH=wasm", "CGO_ENABLED=0")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build fixture: %v\n%s", err, b)
	}
	sum, err := wasmplugin.ModuleFileDigest(out)
	if err != nil {
		t.Fatal(err)
	}
	set, err := wasmplugin.LoadSet(context.Background(), []wasmplugin.Config{{
		Name: "fixture", Path: out, SHA256: sum, Hooks: []string{"safety-rule", "mask"},
		Enforced: &enforced, Timeout: "5s",
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { set.Close(context.Background()) })
	return set
}

func newPluginServer(t *testing.T, cfg Config, upstreamBody string, enforced bool) (*Server, *recorded) {
	t.Helper()
	up := &recorded{handler: respond(200, "application/json", upstreamBody)}
	srv := httptest.NewServer(up)
	t.Cleanup(srv.Close)
	cfg.Upstream = srv.URL
	s, err := New(cfg, Options{
		Audit:   slog.New(slog.NewJSONHandler(&bytes.Buffer{}, nil)),
		Plugins: pluginSet(t, enforced),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return s, up
}

func TestPluginSafetyRuleAndMaskOnSQLListener(t *testing.T) {
	body := `{"meta":[{"name":"ssn","type":"String"}],"data":[{"ssn":"123-45-6789"}],"rows":1}`
	// No statementGate config: the safety rule plugin still gates.
	// Mask plugins do not run on this listener (no per-cell column
	// context in JSON masking), so metadata and the redaction
	// token are byte-identical to the no-plugin path.
	s, up := newPluginServer(t, chConfig(), body, true)
	rec := do(t, s, chReq("POST", "/", "SELECT ssn FROM users WHERE id = 1 FORMAT JSON"))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "[REDACTED:ssn]") ||
		!strings.Contains(rec.Body.String(), `"name":"ssn"`) {
		t.Fatalf("plugin mask must not run here: %d %s", rec.Code, rec.Body)
	}
	if strings.Contains(rec.Body.String(), "123-45-6789") {
		t.Fatalf("unmasked result: %s", rec.Body)
	}
	// Plugin block: refused before upstream.
	before := up.count()
	rec = do(t, s, chReq("POST", "/", "SELECT 'BLOCKME' FORMAT JSON"))
	if rec.Code != 403 || up.count() != before {
		t.Fatalf("plugin block: %d upstream=%d", rec.Code, up.count())
	}
	// Plugin hold without an approver fails closed.
	rec = do(t, s, chReq("POST", "/", "SELECT 'HOLDME' FORMAT JSON"))
	if rec.Code != 403 || up.count() != before {
		t.Fatalf("plugin hold no approver: %d upstream=%d", rec.Code, up.count())
	}
	// Enforced plugin failure blocks the statement.
	rec = do(t, s, chReq("POST", "/", "SELECT 'EXIT3' FORMAT JSON"))
	if rec.Code != 403 || up.count() != before {
		t.Fatalf("enforced plugin failure: %d upstream=%d", rec.Code, up.count())
	}
}

func TestPluginAdvisoryFailureOnSQLListener(t *testing.T) {
	body := `{"meta":[{"name":"ssn","type":"String"}],"data":[{"ssn":"EXIT3"}],"rows":1}`
	s, _ := newPluginServer(t, chConfig(), body, false)
	// Advisory safety rule failure does not block.
	rec := do(t, s, chReq("POST", "/", "SELECT 'EXIT3' FORMAT JSON"))
	if rec.Code != 200 {
		t.Fatalf("advisory failure: %d %s", rec.Code, rec.Body)
	}
	if strings.Contains(rec.Body.String(), `"ssn":"EXIT3"`) {
		t.Fatalf("named column not masked: %s", rec.Body)
	}
}
