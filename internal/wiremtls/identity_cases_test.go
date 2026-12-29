package wiremtls

import (
	"crypto/tls"
	"crypto/x509"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestParseSpiffeIDDenialCases(t *testing.T) {
	cases := []string{
		"",
		"not-a-uri",
		"https://curlix.wire-agent/tenant/org-1/agent/agent-1",
		"spiffe://curlix.wire-agent/tenant/org-1",
		"spiffe://curlix.wire-agent/tenant/org-1/agent",
		"spiffe://curlix.wire-agent/tenant/org-1/agent/agent-1/extra",
		"spiffe://curlix.wire-agent/org/org-1/agent/agent-1",
		"spiffe://curlix.wire-agent/tenant/org-1/worker/agent-1",
		"spiffe://curlix.wire-agent/tenant//agent/agent-1",
		"spiffe://curlix.wire-agent/tenant/org-1/agent/",
		"spiffe:///tenant/org-1/agent/agent-1/extra/segment",
	}
	for _, uri := range cases {
		if tenant, agent, ok := ParseSpiffeID(uri); ok || tenant != "" || agent != "" {
			t.Errorf("ParseSpiffeID(%q) = (%q,%q,%v), want denial", uri, tenant, agent, ok)
		}
	}
	// Exact shape parses, preserving ids verbatim (case-sensitive).
	tenant, agent, ok := ParseSpiffeID("spiffe://curlix.wire-agent/tenant/Org-1/agent/Agent-9")
	if !ok || tenant != "Org-1" || agent != "Agent-9" {
		t.Fatalf("valid id: got (%q,%q,%v)", tenant, agent, ok)
	}
}

func TestIdentityFromCertSkipsNonMatchingURISANs(t *testing.T) {
	mk := func(raw string) *url.URL {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	cert := &x509.Certificate{URIs: []*url.URL{
		mk("https://example.com/agent-1"),
		mk("spiffe://other/tenant/org-9/agent/agent-9/extra"),
		mk(SpiffeID("", "org-1", "agent-1")),
		mk(SpiffeID("", "org-2", "agent-2")),
	}}
	tenant, agent, ok := IdentityFromCert(cert)
	if !ok || tenant != "org-1" || agent != "agent-1" {
		t.Fatalf("first matching SAN must win, got (%q,%q,%v)", tenant, agent, ok)
	}
	// No URI SANs at all: no identity, never a default.
	if _, _, ok := IdentityFromCert(&x509.Certificate{}); ok {
		t.Fatal("cert without URI SAN must yield no identity")
	}
}

func TestSpiffeIDTrimsAndDefaults(t *testing.T) {
	if got := SpiffeID("  td.example ", " org-1 ", " agent-1 "); got != "spiffe://td.example/tenant/org-1/agent/agent-1" {
		t.Fatalf("trimming: got %q", got)
	}
	if got := SpiffeID("", "org-1", ""); !strings.HasPrefix(got, "spiffe://"+DefaultTrustDomain+"/tenant/org-1/agent/") {
		t.Fatalf("defaults: got %q", got)
	}
	// Round-trip through the parser keeps tenant/agent exact.
	tenant, agent, ok := ParseSpiffeID(SpiffeID("", "org-42", "agent-42"))
	if !ok || tenant != "org-42" || agent != "agent-42" {
		t.Fatalf("round trip: got (%q,%q,%v)", tenant, agent, ok)
	}
}

func TestCertValidDenialCases(t *testing.T) {
	if CertValid(nil, 0) || CertValid([]byte("not pem"), 0) {
		t.Fatal("unparseable cert material must not be valid")
	}
	certPEM, _, err := GenerateSelfSignedServerCert()
	if err != nil {
		t.Fatal(err)
	}
	if !CertValid(certPEM, 0) {
		t.Fatal("fresh self-signed cert must be valid with zero skew")
	}
	// Skew larger than remaining life forces renewal.
	if CertValid(certPEM, 100*365*24*time.Hour) {
		t.Fatal("skew beyond remaining life must report invalid")
	}
}

func TestServerConfigRequiresVerifiedCertIfGiven(t *testing.T) {
	certPEM, keyPEM, err := GenerateSelfSignedServerCert()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := ServerConfig(certPEM, keyPEM, certPEM)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ClientAuth != tls.VerifyClientCertIfGiven {
		t.Fatalf("ClientAuth = %v, want VerifyClientCertIfGiven (bearer fallback reaches ServeAgent)", cfg.ClientAuth)
	}
	if cfg.MinVersion != tls.VersionTLS12 {
		t.Fatalf("MinVersion = %x, want TLS1.2", cfg.MinVersion)
	}
	found := false
	for _, p := range cfg.NextProtos {
		if p == "curlix-native-tunnel" {
			found = true
		}
	}
	if !found {
		t.Fatalf("NextProtos %v must advertise curlix-native-tunnel for SNI/ALPN mux routing", cfg.NextProtos)
	}
	if cfg.ClientCAs == nil {
		t.Fatal("ClientCAs pool must be set so presented certs are verified")
	}
}

func TestGenerateSelfSignedServerCertIdentity(t *testing.T) {
	certPEM, keyPEM, err := GenerateSelfSignedServerCert()
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("generated pair must load: %v", err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"enroll.curlix.io", "gateway.curlix.io", "*.gateway.curlix.io"} {
		found := false
		for _, dns := range leaf.DNSNames {
			if dns == want {
				found = true
			}
		}
		if !found {
			t.Errorf("DNSNames %v missing %q", leaf.DNSNames, want)
		}
	}
	if leaf.NotAfter.Before(time.Now().Add(24 * time.Hour)) {
		t.Fatal("self-signed server cert expires too soon")
	}
	// Each call mints fresh material (ephemeral), not a shared key.
	_, keyPEM2, err := GenerateSelfSignedServerCert()
	if err != nil {
		t.Fatal(err)
	}
	if string(keyPEM) == string(keyPEM2) {
		t.Fatal("successive calls must not reuse the same private key")
	}
}
