package wiremtls

import (
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

// pointIdentitySecretAtStubCoverage100 configures the ambient AWS settings so
// the identity store's Secrets Manager load reaches a local stub that denies
// the read — a load failure the disk store alone can never produce.
func pointIdentitySecretAtStubCoverage100(t *testing.T) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"__type":"AccessDeniedException","message":"denied"}`))
	}))
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	t.Setenv("AWS_ACCESS_KEY_ID", "test-access-key-id")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test-secret-access-key")
	t.Setenv("AWS_REGION", "us-west-2")
	t.Setenv("AWS_ENDPOINT_URL", srv.URL)
	t.Setenv("AWS_ENDPOINT_URL_SECRETS_MANAGER", srv.URL)
	t.Setenv("AWS_CONFIG_FILE", filepath.Join(dir, "config"))
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(dir, "credentials"))
}

func enrollConfigWithSecretCoverage100(t *testing.T) EnrollConfig {
	t.Helper()
	return EnrollConfig{
		TLSDir:            t.TempDir(),
		TenantID:          "org-1",
		AgentID:           "agent-a",
		IdentitySecretARN: "arn:aws:secretsmanager:us-west-2:123456789012:secret:identity",
	}
}

// A stored-identity load failure aborts EnsureMaterial instead of silently
// re-enrolling over an identity that may already exist.
func TestEnsureMaterialStoreLoadErrorCoverage100(t *testing.T) {
	pointIdentitySecretAtStubCoverage100(t)
	m, err := EnsureMaterial(context.Background(), enrollConfigWithSecretCoverage100(t))
	if err == nil || m != nil {
		t.Fatalf("EnsureMaterial = %v, %v, want nil and the load error", m, err)
	}
	if !strings.Contains(err.Error(), "AccessDeniedException") {
		t.Fatalf("error = %v, want the Secrets Manager denial", err)
	}
}

func TestEnsureMaterialViaIAMStoreLoadErrorCoverage100(t *testing.T) {
	pointIdentitySecretAtStubCoverage100(t)
	m, err := EnsureMaterialViaIAM(context.Background(),
		IamEnrollConfig{BaseURL: "https://control-plane.example", TenantID: "org-1", AgentID: "agent-a"},
		enrollConfigWithSecretCoverage100(t))
	if err == nil || m != nil {
		t.Fatalf("EnsureMaterialViaIAM = %v, %v, want nil and the load error", m, err)
	}
}

// An enroll-request encoding failure aborts before any HTTP call.
func TestEnrollEncodingErrorCoverage100(t *testing.T) {
	orig := marshalJSON
	marshalJSON = func(any) ([]byte, error) { return nil, errors.New("encode failed") }
	defer func() { marshalJSON = orig }()

	_, err := enroll(context.Background(), EnrollConfig{
		BaseURL: "https://control-plane.example", TenantID: "org-1", AgentID: "agent-a",
		EnrollToken: "one-time-token",
	})
	if err == nil || err.Error() != "encode failed" {
		t.Fatalf("enroll error = %v, want the encoding error", err)
	}
}

// Key-generation, key-marshaling, and CSR-creation failures are wrapped with
// the step that failed.
func TestGenerateKeyAndCSRErrorsCoverage100(t *testing.T) {
	boom := errors.New("boom")

	origGen := generateKey
	generateKey = func() (*ecdsa.PrivateKey, error) { return nil, boom }
	if _, _, err := GenerateKeyAndCSR("", "org-1", "agent-a"); err == nil ||
		!strings.Contains(err.Error(), "generate key") {
		t.Fatalf("GenerateKeyAndCSR error = %v, want a generate-key error", err)
	}
	generateKey = origGen

	origMarshal := marshalPKCS8
	marshalPKCS8 = func(any) ([]byte, error) { return nil, boom }
	if _, _, err := GenerateKeyAndCSR("", "org-1", "agent-a"); err == nil ||
		!strings.Contains(err.Error(), "marshal key") {
		t.Fatalf("GenerateKeyAndCSR error = %v, want a marshal-key error", err)
	}
	marshalPKCS8 = origMarshal

	origCSR := createCertificateRequest
	createCertificateRequest = func(io.Reader, *x509.CertificateRequest, any) ([]byte, error) {
		return nil, boom
	}
	defer func() { createCertificateRequest = origCSR }()
	if _, _, err := GenerateKeyAndCSR("", "org-1", "agent-a"); err == nil ||
		!strings.Contains(err.Error(), "create csr") {
		t.Fatalf("GenerateKeyAndCSR error = %v, want a create-csr error", err)
	}
}

// Each step of minting the self-signed server cert propagates its failure.
func TestGenerateSelfSignedServerCertErrorsCoverage100(t *testing.T) {
	boom := errors.New("boom")

	origGen := generateKey
	generateKey = func() (*ecdsa.PrivateKey, error) { return nil, boom }
	if _, _, err := GenerateSelfSignedServerCert(); !errors.Is(err, boom) {
		t.Fatalf("error = %v, want the key-generation error", err)
	}
	generateKey = origGen

	origRand := randReader
	randReader = errReaderCoverage100{err: boom}
	if _, _, err := GenerateSelfSignedServerCert(); !errors.Is(err, boom) {
		t.Fatalf("error = %v, want the serial-number randomness error", err)
	}
	randReader = origRand

	origCreate := createCertificate
	createCertificate = func(io.Reader, *x509.Certificate, *x509.Certificate, any, any) ([]byte, error) {
		return nil, boom
	}
	if _, _, err := GenerateSelfSignedServerCert(); !errors.Is(err, boom) {
		t.Fatalf("error = %v, want the certificate-creation error", err)
	}
	createCertificate = origCreate

	origMarshal := marshalPKCS8
	marshalPKCS8 = func(any) ([]byte, error) { return nil, boom }
	defer func() { marshalPKCS8 = origMarshal }()
	if _, _, err := GenerateSelfSignedServerCert(); !errors.Is(err, boom) {
		t.Fatalf("error = %v, want the key-marshaling error", err)
	}
}

type errReaderCoverage100 struct{ err error }

func (r errReaderCoverage100) Read([]byte) (int, error) { return 0, r.err }

// Server identity is required: no name or no/invalid server CA fails
// closed instead of disabling verification.
func TestClientTLSConfigRequiresServerIdentityCoverage100(t *testing.T) {
	certPEM, keyPEM, err := GenerateSelfSignedServerCert()
	if err != nil {
		t.Fatal(err)
	}
	base := Material{ClientCertPEM: certPEM, ClientKeyPEM: keyPEM}
	if _, err := base.ClientTLSConfig(); err == nil || !strings.Contains(err.Error(), "server name is required") {
		t.Fatalf("missing server name: %v", err)
	}
	named := base
	named.ServerName = "gateway.example"
	if _, err := named.ClientTLSConfig(); err == nil || !strings.Contains(err.Error(), "server CA bundle") {
		t.Fatalf("missing server CA: %v", err)
	}
	named.ServerCABundlePEM = []byte("not pem")
	if _, err := named.ClientTLSConfig(); err == nil || !strings.Contains(err.Error(), "server CA bundle") {
		t.Fatalf("invalid server CA: %v", err)
	}
	named.ServerCABundlePEM = certPEM
	cfg, err := named.ClientTLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ServerName != "gateway.example" || cfg.RootCAs == nil || cfg.InsecureSkipVerify {
		t.Fatalf("config = %+v", cfg)
	}
}
