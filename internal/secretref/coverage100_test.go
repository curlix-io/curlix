package secretref

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
)

// Remaining branches: bad #key, default AWS client constructors,
// empty/non-JSON secret values, Vault token file, bad Vault address,
// request-build/transport/read failures, missing #key selection.
func TestSecretRefCoverage100Branches(t *testing.T) {
	if err := validateStoreRef("secretsManager", "name#bad key!"); err == nil {
		t.Fatal("bad #key accepted")
	}
	// Default constructors build real clients without network calls.
	if newSSMClient(aws.Config{}) == nil || newSMClient(aws.Config{}) == nil {
		t.Fatal("default AWS client constructors returned nil")
	}
	if _, err := extractSecretValue("  ", "", "test"); err == nil {
		t.Fatal("empty secret value accepted")
	}
	if _, err := extractSecretValue("not-json", "k", "test"); err == nil {
		t.Fatal("non-JSON secret with #key accepted")
	}

	// Vault token from ~/.vault-token when VAULT_TOKEN is unset.
	home := t.TempDir()
	if err := os.WriteFile(filepath.Join(home, ".vault-token"), []byte("file-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("VAULT_TOKEN", "")
	if tok, err := vaultToken(); err != nil || tok != "file-token" {
		t.Fatalf("vaultToken file = %q %v", tok, err)
	}

	// Bad VAULT_ADDR (credentials in URL).
	t.Setenv("VAULT_ADDR", "https://user:pass@vault.example.com")
	if _, err := resolveVaultSecret(context.Background(), "secret/x#k"); err == nil {
		t.Fatal("vault addr with credentials accepted")
	}
	// Request-build failure: control character in the ref path.
	t.Setenv("VAULT_ADDR", "https://vault.example.com")
	if _, err := resolveVaultSecret(context.Background(), "secret/\x7fx#k"); err == nil {
		t.Fatal("vault control-char path accepted")
	}
	// Transport failure: loopback http, nothing listening.
	t.Setenv("VAULT_ADDR", "http://127.0.0.1:1")
	if _, err := resolveVaultSecret(context.Background(), "secret/x#k"); err == nil {
		t.Fatal("vault unreachable accepted")
	}
	// Read failure: declared body longer than what the server sends.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hj, ok := w.(http.Hijacker)
		if !ok {
			return
		}
		conn, buf, err := hj.Hijack()
		if err != nil {
			return
		}
		fmt.Fprintf(buf, "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{}")
		buf.Flush()
		conn.Close()
	}))
	defer srv.Close()
	t.Setenv("VAULT_ADDR", srv.URL)
	if _, err := resolveVaultSecret(context.Background(), "secret/x#k"); err == nil {
		t.Fatal("vault truncated body accepted")
	}
	// No #key and no "value" field: selection is required.
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"data":{"other":"v"}}`)
	}))
	defer srv2.Close()
	t.Setenv("VAULT_ADDR", srv2.URL)
	if _, err := resolveVaultSecret(context.Background(), "secret/x"); err == nil {
		t.Fatal("vault missing value/#key accepted")
	}
}
