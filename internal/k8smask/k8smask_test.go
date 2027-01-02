package k8smask

import (
	"encoding/json"
	"strings"
	"testing"
)

func mustMaskJSON(t *testing.T, raw, force string) string {
	t.Helper()
	out, err := MaskJSON([]byte(raw), force)
	if err != nil {
		t.Fatalf("MaskJSON(%s): %v", raw, err)
	}
	return string(out)
}

func TestSecretNestedAnywhereAndForcedKind(t *testing.T) {
	out := mustMaskJSON(t, `{"kind":"List","items":[{"kind":"Pod","spec":{"x":{"kind":"Secret","data":{"p":"cGFzcw=="},"stringData":{"n":"hi"}}}}]}`, "")
	if strings.Contains(out, "cGFzcw==") || strings.Contains(out, `"hi"`) {
		t.Fatalf("nested secret leaked: %s", out)
	}
	// Body omits kind; request resource says secrets.
	out = mustMaskJSON(t, `{"data":{"p":"cGFzcw=="}}`, "Secret")
	if strings.Contains(out, "cGFzcw==") {
		t.Fatalf("forced-kind secret leaked: %s", out)
	}
	out = mustMaskJSON(t, `{"kind":"SecretList","items":[{"data":{"p":"cGFzcw=="}}]}`, "Secret")
	if strings.Contains(out, "cGFzcw==") {
		t.Fatalf("secret list leaked: %s", out)
	}
}

func TestConfigMapAndEnv(t *testing.T) {
	raw := `{"kind":"ConfigMap","data":{"app":"mode=prod","db_password":"hunter2","config.yaml":"host: db\npassword: hunter2\n"},"binaryData":{"key.pem":"abc"}}`
	out := mustMaskJSON(t, raw, "")
	for _, leak := range []string{"hunter2", `"abc"`} {
		if strings.Contains(out, leak) {
			t.Fatalf("configmap leaked %s: %s", leak, out)
		}
	}
	if !strings.Contains(out, "mode=prod") || !strings.Contains(out, "host: db") {
		t.Fatalf("non-sensitive config should survive: %s", out)
	}

	pod := `{"kind":"Pod","spec":{"containers":[{"env":[{"name":"DB_PASSWORD","value":"hunter2"},{"name":"MODE","value":"prod"},{"name":"FROM_SECRET","valueFrom":{"secretKeyRef":{"name":"s","key":"p"}}}],"args":["--token=abc123"]}]}}`
	out = mustMaskJSON(t, pod, "")
	if strings.Contains(out, "hunter2") || strings.Contains(out, "abc123") {
		t.Fatalf("env/args leaked: %s", out)
	}
	if !strings.Contains(out, `"prod"`) || !strings.Contains(out, `"secretKeyRef"`) {
		t.Fatalf("env references/plain values should survive: %s", out)
	}
}

func TestSensitiveKeysAndLastApplied(t *testing.T) {
	raw := `{"kind":"ServiceAccount","metadata":{"annotations":{"kubectl.kubernetes.io/last-applied-configuration":"{\"kind\":\"Secret\",\"data\":{\"p\":\"cGFzcw==\"}}"}},"secrets":[{"name":"sa-token"}],"imagePullSecrets":[{"name":"regcred"}]}`
	out := mustMaskJSON(t, raw, "")
	if strings.Contains(out, "cGFzcw==") {
		t.Fatalf("last-applied secret leaked: %s", out)
	}
	if !strings.Contains(out, "sa-token") || !strings.Contains(out, "regcred") {
		t.Fatalf("reference names should survive: %s", out)
	}
	var v map[string]any
	if err := json.Unmarshal([]byte(mustMaskJSON(t, `{"spec":{"token":"abc","api-key":"xyz","secretName":"keep"}}`, "")), &v); err != nil {
		t.Fatal(err)
	}
	spec := v["spec"].(map[string]any)
	if spec["token"] != Redacted || spec["api-key"] != Redacted || spec["secretName"] != "keep" {
		t.Fatalf("sensitive-key masking wrong: %v", spec)
	}
}

func TestWatchStreamAndFailClosed(t *testing.T) {
	stream := "{\"type\":\"ADDED\",\"object\":{\"kind\":\"Secret\",\"data\":{\"p\":\"cGFzcw==\"}}}\n{\"type\":\"MODIFIED\",\"object\":{\"kind\":\"Secret\",\"data\":{\"p\":\"cGFzcw==\"}}}\n"
	out := mustMaskJSON(t, stream, "")
	if strings.Contains(out, "cGFzcw==") || strings.Count(out, "\n") != 1 {
		t.Fatalf("watch stream not fully masked: %s", out)
	}
	for _, bad := range []string{"{not json", `{"kind":"Secret"} trailing`, "plain text"} {
		if _, err := MaskJSON([]byte(bad), ""); err == nil {
			t.Fatalf("MaskJSON(%q) should fail closed", bad)
		}
	}
}

func TestMaskTextLogs(t *testing.T) {
	log := strings.Join([]string{
		"starting mode=prod",
		"Authorization: Bearer abcdefghijklmnop",
		"DB_PASSWORD=hunter2 connected",
		"password: hunter2",
		"url postgres://user:hunter2@db:5432/app",
		"jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart",
		"aws AKIAIOSFODNN7EXAMPLE",
		"-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----",
		"secretName: keep-me",
	}, "\n")
	out := MaskText(log)
	for _, leak := range []string{"hunter2", "abcdefghijklmnop", "eyJhbGci", "AKIAIOSFODNN7EXAMPLE", "PRIVATE KEY"} {
		if strings.Contains(out, leak) {
			t.Fatalf("log leaked %s:\n%s", leak, out)
		}
	}
	if !strings.Contains(out, "mode=prod") || !strings.Contains(out, "keep-me") {
		t.Fatalf("ordinary log text should survive:\n%s", out)
	}
}

// Dummy-shaped credential forms from the seeded dummy-logger clusters:
// the exact log line, plus neighbouring forms MaskText must catch
// (prose/space-separated, names masked structurally but not in
// free text, bracketed env dumps, bare key/pass/auth, PII shapes).
func TestMaskTextDummyCredentialForms(t *testing.T) {
	const dummy = "dummy-sentinel-12345"
	lines := []string{
		"dummy-log user=dummy@example.com api_key=" + dummy + " password=" + dummy + " order=900001",
		`{"api_key":"` + dummy + `","password":"` + dummy + `"}`,
		"api_key: " + dummy,
		"Authorization: Basic " + dummy,
		"Authorization: Bearer " + dummy,
		"password is " + dummy,
		"api_key is " + dummy,
		"password " + dummy,
		"api-key " + dummy,
		"client_secret is " + dummy,
		"key=" + dummy,
		"pass=" + dummy,
		"auth=" + dummy,
		"session_key=" + dummy,
		"auth_key=" + dummy,
		"encryption_key=" + dummy,
		"signing_key=" + dummy,
		"signature=" + dummy,
		"cookie=" + dummy,
		"dsn=" + dummy,
		"database_url=postgres://user:" + dummy + "@db/app",
		"env[API_KEY]=" + dummy,
		"headers[Authorization]=" + dummy,
		"ssn 123-45-6789",
	}
	for _, line := range lines {
		out := MaskText(line)
		if strings.Contains(out, dummy) || strings.Contains(out, "dummy@example.com") ||
			strings.Contains(out, "123-45-6789") {
			t.Fatalf("MaskText leaked %q -> %q", line, out)
		}
	}
	for _, line := range []string{
		"password policy requires rotation",
		"secret name: dummy-secret",
		"secretName: keep-me",
		"mode=prod monkey=banana author=maintainer",
	} {
		if out := MaskText(line); out != line {
			t.Fatalf("MaskText mangled ordinary text %q -> %q", line, out)
		}
	}
	for _, line := range []string{"api_key=[redacted]", "api_key=<redacted>", "api_key=***redacted***", "api_key=[MASKED]", "api_key=[REDACTED:API_KEY]"} {
		if out := MaskText(line); out != "api_key="+Redacted {
			t.Fatalf("double masking left fragments %q -> %q", line, out)
		}
	}
}
