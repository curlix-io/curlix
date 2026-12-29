// Package wiremtls implements mTLS identity for the Curlix Gateway wire gateway↔agent tunnel. Agent
// registration is normally authenticated by a per-agent client certificate carrying a SPIFFE
// URI SAN:
//
//	spiffe://curlix.wire-agent/tenant/<tenant_id>/agent/<agent_id>
//
// The cert is obtained via a one-time-token HTTP enroll bootstrap against the control plane (see
// EnrollHTTP), not gRPC — the wire tunnel is raw TCP with hand-rolled framing (internal/tunnel), so
// this package deliberately does not introduce gRPC into that path. Once enrolled, ListenAgents'
// net.Listener and RunTunnel's dialer are wrapped in tls.Config built from the enrolled material.
package wiremtls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// Seams so tests can exercise the key/CSR error paths, which the standard
// library calls cannot otherwise be made to fail for a fresh P-256 key.
var (
	generateKey = func() (*ecdsa.PrivateKey, error) {
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	marshalPKCS8             = x509.MarshalPKCS8PrivateKey
	createCertificateRequest = x509.CreateCertificateRequest
)

// DefaultTrustDomain is the SPIFFE trust domain placed in the CSR's URI SAN. The CSR SAN is only
// informational — the gateway's CA sets the authoritative identity SAN when it signs.
const DefaultTrustDomain = "curlix.wire-agent"

// SpiffeID builds spiffe://<trust-domain>/tenant/<tenant>/agent/<agent>.
func SpiffeID(trustDomain, tenant, agentID string) string {
	td := strings.TrimSpace(trustDomain)
	if td == "" {
		td = DefaultTrustDomain
	}
	a := strings.TrimSpace(agentID)
	if a == "" {
		a = "agent"
	}
	return fmt.Sprintf("spiffe://%s/tenant/%s/agent/%s", td, strings.TrimSpace(tenant), a)
}

// GenerateKeyAndCSR creates an EC P-256 key (PKCS#8 PEM) and a PKCS#10 CSR (PEM) carrying the SPIFFE
// URI SAN. The private key never leaves the agent.
func GenerateKeyAndCSR(trustDomain, tenant, agentID string) (keyPEM, csrPEM []byte, err error) {
	key, err := generateKey()
	if err != nil {
		return nil, nil, fmt.Errorf("generate key: %w", err)
	}
	der, err := marshalPKCS8(key)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal key: %w", err)
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})

	uri, err := url.Parse(SpiffeID(trustDomain, tenant, agentID))
	if err != nil {
		return nil, nil, fmt.Errorf("spiffe uri: %w", err)
	}
	cn := strings.TrimSpace(agentID)
	if cn == "" {
		cn = "curlix-wire"
	}
	tmpl := &x509.CertificateRequest{
		Subject:            pkix.Name{CommonName: cn},
		URIs:               []*url.URL{uri},
		SignatureAlgorithm: x509.ECDSAWithSHA256,
	}
	csrDER, err := createCertificateRequest(rand.Reader, tmpl, key)
	if err != nil {
		return nil, nil, fmt.Errorf("create csr: %w", err)
	}
	csrPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})
	return keyPEM, csrPEM, nil
}

// ServerTLSConfig trusts the CA bundle (or system roots when caPEM is empty), presenting no client
// cert. Used for the Enroll bootstrap call (plain HTTPS, no client cert required yet).
func ServerTLSConfig(caPEM []byte) (*tls.Config, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if len(caPEM) > 0 {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, errors.New("invalid CA bundle PEM")
		}
		cfg.RootCAs = pool
	}
	return cfg, nil
}

// Material is the wire agent's mTLS identity: its client cert/key plus the CA bundle it (and the
// gateway) trust. A nil *Material means "no mTLS configured" — RunTunnel refuses to dial in that
// case (see internal/agent/nativeproxy/agent.go) rather than falling back to any unauthenticated path.
type Material struct {
	CABundlePEM       []byte
	ServerCABundlePEM []byte
	ServerName        string
	ClientCertPEM     []byte
	ClientKeyPEM      []byte
}

// ClientTLSConfig presents the agent's client cert and trusts the CA bundle. Used by RunTunnel's
// dialer to mTLS-wrap the gateway connection.
//
// Server identity is deliberately separate from client identity. Every deployment must provide a
// dedicated server CA and hostname. Local development uses the same requirement with a dedicated
// development CA rather than silently disabling verification.
func (m *Material) ClientTLSConfig() (*tls.Config, error) {
	pair, err := tls.X509KeyPair(m.ClientCertPEM, m.ClientKeyPEM)
	if err != nil {
		return nil, fmt.Errorf("load client keypair: %w", err)
	}
	if strings.TrimSpace(m.ServerName) == "" {
		return nil, errors.New("wire mTLS server name is required")
	}
	pool := x509.NewCertPool()
	if len(m.ServerCABundlePEM) == 0 || !pool.AppendCertsFromPEM(m.ServerCABundlePEM) {
		return nil, errors.New("wire mTLS server CA bundle is required and must be valid PEM")
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{pair},
		RootCAs:      pool,
		ServerName:   strings.TrimSpace(m.ServerName),
	}, nil
}

// CertValid reports whether cert_pem is unexpired with at least `skew` of validity remaining.
func CertValid(certPEM []byte, skew time.Duration) bool {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return false
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return false
	}
	return time.Now().Add(skew).Before(cert.NotAfter)
}

// IdentityFromCert extracts (tenant_id, agent_id) from a verified peer certificate's SPIFFE URI SAN.
func IdentityFromCert(cert *x509.Certificate) (tenant, agentID string, ok bool) {
	for _, u := range cert.URIs {
		t, a, parsed := ParseSpiffeID(u.String())
		if parsed {
			return t, a, true
		}
	}
	return "", "", false
}

// ParseSpiffeID parses spiffe://<trust-domain>/tenant/<tenant>/agent/<agent>.
func ParseSpiffeID(uri string) (tenant, agentID string, ok bool) {
	u, err := url.Parse(uri)
	if err != nil || u.Scheme != "spiffe" {
		return "", "", false
	}
	segs := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(segs) != 4 || segs[0] != "tenant" || segs[2] != "agent" {
		return "", "", false
	}
	if segs[1] == "" || segs[3] == "" {
		return "", "", false
	}
	return segs[1], segs[3], true
}
