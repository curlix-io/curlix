package secretref

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestParseCentralRef(t *testing.T) {
	ok := map[string]string{
		"ssm:/curlix/prod/llm-key":                "ssm",
		"secrets-manager:curlix/prod/llm#api_key": "secretsManager",
		"vault:secret/data/curlix/llm#api_key":    "vault",
		"env:CURLIX_LLM_API_KEY":                  "env",
		"file:/run/secrets/llm-key":               "file",
	}
	for raw, want := range ok {
		kind, _, err := ParseCentralRef(raw)
		if err != nil || kind != want {
			t.Fatalf("ParseCentralRef(%q) = %q, %v", raw, kind, err)
		}
	}
	for _, raw := range []string{
		"hunter2", "https://example.com/key", "ssm:relative", "ssm:/a#key",
		"vault:https://vault.example/secret", "env:NAME=value", "file:relative/path",
		"password: hunter2", "",
	} {
		if _, _, err := ParseCentralRef(raw); err == nil {
			t.Fatalf("ParseCentralRef(%q) accepted, want reject", raw)
		}
	}
}

func TestResolveStoreRefsInjected(t *testing.T) {
	oldSSM, oldSM := resolveSSMRef, resolveSecretsManagerRef
	defer func() { resolveSSMRef, resolveSecretsManagerRef = oldSSM, oldSM }()
	resolveSSMRef = func(_ context.Context, ref string) (string, error) {
		if ref != "/curlix/prod/llm-key" {
			return "", fmt.Errorf("unexpected %s", ref)
		}
		return "ssm-value", nil
	}
	resolveSecretsManagerRef = func(_ context.Context, ref string) (string, error) {
		return extractSecretValue(`{"api_key":"sm-value"}`, "api_key", "test")
	}
	if v, err := Resolve(context.Background(), "ssm", "/curlix/prod/llm-key"); err != nil || v != "ssm-value" {
		t.Fatalf("ssm = %q %v", v, err)
	}
	if v, err := Resolve(context.Background(), "secretsManager", "curlix/prod/llm#api_key"); err != nil || v != "sm-value" {
		t.Fatalf("sm = %q %v", v, err)
	}
	if _, err := extractSecretValue(`{"other":"x"}`, "api_key", "test"); err == nil {
		t.Fatal("missing json key accepted")
	}
}

func TestResolveVaultKV2(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Vault-Token") != "test-token" || r.URL.Path != "/v1/secret/data/curlix/llm" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		fmt.Fprint(w, `{"data":{"data":{"api_key":"vault-value"},"metadata":{}}}`)
	}))
	defer srv.Close()
	t.Setenv("VAULT_ADDR", srv.URL)
	t.Setenv("VAULT_TOKEN", "test-token")
	v, err := Resolve(context.Background(), "vault", "secret/data/curlix/llm#api_key")
	if err != nil || v != "vault-value" {
		t.Fatalf("vault = %q %v", v, err)
	}
	t.Setenv("VAULT_TOKEN", "")
	t.Setenv("HOME", t.TempDir())
	if _, err := Resolve(context.Background(), "vault", "secret/data/curlix/llm#api_key"); err == nil || !strings.Contains(err.Error(), "VAULT_TOKEN") {
		t.Fatalf("missing token err = %v", err)
	}
}
