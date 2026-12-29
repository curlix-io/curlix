package dispatch

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/url"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

// certificateAuthority is the loaded dispatch CA (agent or query fleet):
// same issuer, same SPIFFE SAN shapes for every enrolled agent.
type certificateAuthority struct {
	cert    *x509.Certificate
	key     any // crypto.Signer (EC in practice; RSA/PKCS8 accepted)
	certPEM []byte
}

// loadCA parses CA cert+key PEM. Returns (nil, nil) when no material is
// configured at all (enroll then fails FAILED_PRECONDITION);
// partial or unparseable material is an error so Start can fail fast.
func loadCA(certPEM, keyPEM []byte) (*certificateAuthority, error) {
	if len(certPEM) == 0 && len(keyPEM) == 0 {
		return nil, nil
	}
	if len(certPEM) == 0 || len(keyPEM) == 0 {
		return nil, fmt.Errorf("dispatch CA: cert and key must both be configured")
	}
	cert, err := parseCertPEM(certPEM)
	if err != nil {
		return nil, fmt.Errorf("dispatch CA cert: %w", err)
	}
	key, err := parsePrivateKeyPEM(keyPEM)
	if err != nil {
		return nil, fmt.Errorf("dispatch CA key: %w", err)
	}
	// Normalize the bundle to the single CA cert (the first cert, returned
	// as its PEM bundle).
	normalized := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	return &certificateAuthority{cert: cert, key: key, certPEM: normalized}, nil
}

func parseCertPEM(pemBytes []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, fmt.Errorf("no PEM block")
	}
	return x509.ParseCertificate(block.Bytes)
}

func parsePrivateKeyPEM(pemBytes []byte) (any, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, fmt.Errorf("no PEM block")
	}
	if k, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	return nil, fmt.Errorf("unparseable private key")
}

// SPIFFE SAN shapes — exact, server-authoritative (never copied from the CSR):
//
//	agent: spiffe://curlix.agent/tenant/<t>/agent/<id>
//	query:    spiffe://curlix.query-agent/tenant/<t>/agent/<id>
//
// No trailing /agent/ segment on agent certs: agent_id == agent_id.
// ParseSPIFFE tolerates a trailing /agent/ segment on a cert and ignores it.
func agentSPIFFE(tenant, agentID string) string {
	if agentID == "" {
		agentID = "agent"
	}
	return "spiffe://curlix.agent/tenant/" + tenant + "/agent/" + agentID
}

func querySPIFFE(tenant, agentID string) string {
	if agentID == "" {
		agentID = "agent"
	}
	return "spiffe://curlix.query-agent/tenant/" + tenant + "/agent/" + agentID
}

// validIdentitySegment rejects values that would break or inject into the
// SPIFFE URI path.
func validIdentitySegment(s string) bool {
	return s != "" && !strings.ContainsAny(s, "/ \t\r\n\x00")
}

// parseCSR validates a PEM PKCS#10 CSR including its self-signature.
func parseCSR(csrPEM string) (*x509.CertificateRequest, error) {
	if strings.TrimSpace(csrPEM) == "" {
		return nil, status.Error(codes.InvalidArgument, "csr_pem is required")
	}
	block, _ := pem.Decode([]byte(csrPEM))
	if block == nil {
		return nil, status.Error(codes.InvalidArgument, "invalid CSR: no PEM block")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "invalid CSR: %v", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid CSR: CSR signature is invalid")
	}
	return csr, nil
}

// issueClientCert signs csr's public key into a client cert carrying spiffeURI
// as its only URI SAN, EKU clientAuth, TTL ttlDays (default 90), with
// not-before backdated 5m for clock skew.
func (ca *certificateAuthority) issueClientCert(csr *x509.CertificateRequest, spiffeURI, commonName string, ttlDays int) (certPEM []byte, notAfter time.Time, err error) {
	if ttlDays <= 0 {
		ttlDays = 90
	}
	uri, err := url.Parse(spiffeURI)
	if err != nil {
		return nil, time.Time{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return nil, time.Time{}, err
	}
	now := time.Now()
	notAfter = now.Add(time.Duration(ttlDays) * 24 * time.Hour)
	if len(commonName) > 64 {
		commonName = commonName[:64]
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              notAfter,
		URIs:                  []*url.URL{uri},
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, csr.PublicKey, ca.key)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("issue client cert: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), notAfter, nil
}

// certIdentityFromContext extracts the SPIFFE identity from the verified mTLS
// peer certificate, if the connection presented one. The TLS handshake (mTLS
// listener, RequireAndVerifyClientCert against the fleet CA) is what makes
// this authoritative; on a bearer listener there is no peer cert and this
// returns ok=false.
func certIdentityFromContext(ctx context.Context) (SPIFFEIdentity, bool) {
	p, ok := peer.FromContext(ctx)
	if !ok {
		return SPIFFEIdentity{}, false
	}
	tlsInfo, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok || len(tlsInfo.State.PeerCertificates) == 0 {
		return SPIFFEIdentity{}, false
	}
	for _, uri := range tlsInfo.State.PeerCertificates[0].URIs {
		if id, err := ParseSPIFFE(uri.String()); err == nil {
			return id, true
		}
	}
	return SPIFFEIdentity{}, false
}

// mtlsTLSConfig clones a server-TLS config into an mTLS one requiring a
// client cert chaining to the fleet CA.
func mtlsTLSConfig(server *tls.Config, caCertPEM []byte) (*tls.Config, error) {
	if server == nil {
		return nil, fmt.Errorf("mTLS listener requires server TLS material (CA or explicit server cert)")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caCertPEM) {
		return nil, fmt.Errorf("dispatch CA cert: cannot build client CA pool")
	}
	cfg := server.Clone()
	cfg.ClientAuth = tls.RequireAndVerifyClientCert
	cfg.ClientCAs = pool
	return cfg, nil
}
