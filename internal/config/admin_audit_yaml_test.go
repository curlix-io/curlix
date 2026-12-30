package config

import (
	"strings"
	"testing"

	"github.com/curlix-io/curlix/internal/adminaudit"
)

func TestAdminAuditYAMLDefaults(t *testing.T) {
	t.Setenv("CURLIX_ADMIN_TOKEN_FOR_TEST", "0123456789abcdef")
	values, role, warnings, err := ParseConfigYAML([]byte(`
admin:
  token: {env: CURLIX_ADMIN_TOKEN_FOR_TEST}
audit:
  file: /var/log/curlix/audit.log
listeners:
  - {name: localdb, protocol: postgres, listen: 127.0.0.1:15432, upstream: db.internal:5432}
`))
	if err != nil {
		t.Fatal(err)
	}
	if role != RoleSidecar {
		t.Errorf("role = %q, want sidecar", role)
	}
	if len(warnings) != 0 {
		t.Errorf("warnings = %v, want none", warnings)
	}
	cfg, err := adminaudit.ParseConfig(values[AdminAuditEnvKey].value)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AdminListen != adminaudit.DefaultAdminListen {
		t.Errorf("admin.listen = %q, want loopback default", cfg.AdminListen)
	}
	if !cfg.Redact() || cfg.FailOpen {
		t.Errorf("redact=%v failOpen=%v, want true/false", cfg.Redact(), cfg.FailOpen)
	}
	if cfg.AuditFile != "/var/log/curlix/audit.log" {
		t.Errorf("audit.file = %q", cfg.AuditFile)
	}
}

func TestAdminAuditYAMLErrorsAndWarnings(t *testing.T) {
	for name, raw := range map[string]string{
		"non-loopback no token": "admin:\n  listen: 0.0.0.0:18092\n",
		"inline token":          "admin:\n  token: raw-secret-value-here\n",
		"unknown admin field":   "admin:\n  bogus: true\n",
		"unknown audit field":   "audit:\n  bogus: true\n",
		"max too small":         "audit:\n  max_statement_bytes: 10\n",
		"queue negative":        "audit:\n  async_queue_size: -1\n",
	} {
		if _, _, _, err := ParseConfigYAML([]byte(raw)); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
	_, _, warnings, err := ParseConfigYAML([]byte(`
audit:
  fail_open: true
  redact_statements: false
  max_statement_bytes: 4096
  async_queue_size: 128
  memory_buffer: 512
`))
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(warnings, "\n")
	if !strings.Contains(joined, "fail_open") || !strings.Contains(joined, "redact_statements") {
		t.Errorf("explicit unsafe knobs must warn, got %q", joined)
	}
}

func TestAdminAuditYAMLTokenResolveError(t *testing.T) {
	// Unresolvable admin.token reference is a load error naming the
	// field, never a silent empty token (which would either fail
	// later or, worse, serve unauthenticated).
	t.Setenv("CURLIX_ADMIN_TOKEN_MISSING_FOR_TEST", "")
	if _, _, _, err := ParseConfigYAML([]byte(
		"admin:\n  token: {env: CURLIX_ADMIN_TOKEN_MISSING_FOR_TEST}\n")); err == nil ||
		!strings.Contains(err.Error(), "admin.token") {
		t.Errorf("missing token env = %v, want admin.token error", err)
	}
	if _, _, _, err := ParseConfigYAML([]byte(
		"admin:\n  token: {file: /nonexistent/curlix-admin-token}\n")); err == nil ||
		!strings.Contains(err.Error(), "admin.token") {
		t.Errorf("missing token file = %v, want admin.token error", err)
	}
}
