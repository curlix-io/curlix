package wiremtls

import (
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"time"
)

// Seams so tests can exercise the serial/certificate error paths, which the
// standard library calls cannot otherwise be made to fail here.
var (
	randReader        io.Reader = rand.Reader
	createCertificate           = x509.CreateCertificate
)

// ServerConfig builds a tls.Config for the gateway's agent-listen socket: presents serverCertPEM/
// serverKeyPEM and, when a client presents a certificate, verifies it against caBundlePEM.
// ClientAuth is VerifyClientCertIfGiven, not RequireAndVerifyClientCert: gateway.ServeAgent
// supports two registration credentials — a verified mTLS client cert (SPIFFE SAN, see
// IdentityFromCert) or a bearer token (CURLIX_AGENT_KEY, verified via AgentAuthVerifier)
// when no cert is presented — so the TLS layer must let a certless connection complete the
// handshake and reach ServeAgent's application-level check, rather than rejecting it outright.
// VerifyClientCertIfGiven still automatically verifies any cert that IS presented against
// caBundlePEM, so cert-based agents get the exact same verification RequireAndVerifyClientCert
// gave them — nothing is weakened for that path.
func ServerConfig(serverCertPEM, serverKeyPEM, caBundlePEM []byte) (*tls.Config, error) {
	pair, err := tls.X509KeyPair(serverCertPEM, serverKeyPEM)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caBundlePEM) {
		return nil, errors.New("invalid CA bundle PEM")
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"curlix-native-tunnel"},
		Certificates: []tls.Certificate{pair},
		ClientCAs:    pool,
		ClientAuth:   tls.VerifyClientCertIfGiven,
	}, nil
}

// GenerateSelfSignedServerCert mints an ephemeral ECDSA P-256 self-signed cert for the gateway's
// agent-listen socket when no operator-provided server cert is configured (dev only). Client cert
// verification against the wire mTLS CA is what authenticates agents; a production deployment
// should still provide a real server cert (CURLIX_GATEWAY_MTLS_SERVER_CERT_PEM/_KEY_PEM) so the
// agent's TLS handshake actually authenticates the gateway too, not just the reverse.
func GenerateSelfSignedServerCert() (certPEM, keyPEM []byte, err error) {
	key, err := generateKey()
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(randReader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "curlix"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(825 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost", "curlix", "enroll.curlix.io", "gateway.curlix.io", "*.gateway.curlix.io"},
	}
	der, err := createCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := marshalPKCS8(key)
	if err != nil {
		return nil, nil, err
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM, nil
}
