package dispatch

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestEnvBoolForms(t *testing.T) {
	for raw, want := range map[string]bool{
		"1": true, "true": true, "TRUE": true, "yes": true, "on": true,
		"0": false, "false": false, "no": false, "off": false, "": false, "enabled": false,
	} {
		t.Setenv("CURLIX_TEST_BOOL", raw)
		if got := envBool("CURLIX_TEST_BOOL"); got != want {
			t.Errorf("envBool(%q)=%v want %v", raw, got, want)
		}
	}
}

func TestEnvSecondsAndDaysFallbacks(t *testing.T) {
	t.Setenv("CURLIX_TEST_SECS", "45")
	if envSeconds(30, "CURLIX_TEST_SECS") != 45*time.Second {
		t.Fatal("seconds")
	}
	for _, raw := range []string{"0", "-5", "abc", ""} {
		t.Setenv("CURLIX_TEST_SECS", raw)
		if envSeconds(30, "CURLIX_TEST_SECS") != 30*time.Second {
			t.Errorf("seconds fallback %q", raw)
		}
		if envDays(90, "CURLIX_TEST_SECS") != 90 {
			t.Errorf("days fallback %q", raw)
		}
	}
	t.Setenv("CURLIX_TEST_SECS", "7")
	if envDays(90, "CURLIX_TEST_SECS") != 7 {
		t.Fatal("days")
	}
}

func TestEnvPEMInlineFileAndMissing(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(p, []byte("FILE-PEM"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CURLIX_TEST_PEM", "INLINE-PEM")
	t.Setenv("CURLIX_TEST_PEM_FILE", p)
	if string(envPEM("CURLIX_TEST_PEM", "CURLIX_TEST_PEM_FILE")) != "INLINE-PEM" {
		t.Fatal("inline wins")
	}
	t.Setenv("CURLIX_TEST_PEM", "  ")
	if string(envPEM("CURLIX_TEST_PEM", "CURLIX_TEST_PEM_FILE")) != "FILE-PEM" {
		t.Fatal("file fallback")
	}
	t.Setenv("CURLIX_TEST_PEM_FILE", filepath.Join(dir, "absent.pem"))
	if envPEM("CURLIX_TEST_PEM", "CURLIX_TEST_PEM_FILE") != nil {
		t.Fatal("missing file should be nil")
	}
}

func TestEnvPortBounds(t *testing.T) {
	for raw, want := range map[string]int{"7100": 7100, "0": 0, "65535": 65535, "65536": 0, "-1": 0, "abc": 0, "": 0} {
		t.Setenv("CURLIX_TEST_PORT", raw)
		if got := envPort("CURLIX_TEST_PORT"); got != want {
			t.Errorf("envPort(%q)=%d want %d", raw, got, want)
		}
	}
}

func TestReplicaIDFromEnvTruncates(t *testing.T) {
	t.Setenv("CURLIX_GATEWAY_REPLICA_ID", strings.Repeat("x", 200))
	if got := replicaIDFromEnv(); len(got) != 128 {
		t.Fatalf("len=%d", len(got))
	}
	t.Setenv("CURLIX_GATEWAY_REPLICA_ID", "replica-a")
	if replicaIDFromEnv() != "replica-a" {
		t.Fatal("explicit id")
	}
}

func TestLoopbackAddrForms(t *testing.T) {
	for in, want := range map[string]string{
		":18010": "127.0.0.1:18010", "0.0.0.0:18010": "127.0.0.1:18010",
		"[::]:18010": "127.0.0.1:18010", "10.0.0.5:18010": "10.0.0.5:18010",
		"no-port": "no-port",
	} {
		if got := loopbackAddr(in); got != want {
			t.Errorf("loopbackAddr(%q)=%q want %q", in, got, want)
		}
	}
}

func TestDefaultMuxRoutesPrecedenceAndOverrides(t *testing.T) {
	c := Config{AgentEnrollPort: 7101, QueryPort: 7200, NativeAgentAddr: ":18010",
		MuxRoutes: map[string]string{"gateway": "10.0.0.9:7200", "extra": "10.0.0.9:1"}}
	r := c.defaultMuxRoutes()
	if r["enroll"] != "127.0.0.1:7101" {
		t.Fatalf("enroll %v", r)
	}
	if r["gateway"] != "10.0.0.9:7200" {
		t.Fatalf("override should win: %v", r)
	}
	if r["native"] != "127.0.0.1:18010" || r["extra"] != "10.0.0.9:1" {
		t.Fatalf("routes %v", r)
	}
	c2 := Config{AgentBearerPort: 7102, AgentEnrollPort: 7101, QueryBearerPort: 7202, QueryPort: 7200}
	r2 := c2.defaultMuxRoutes()
	if r2["enroll"] != "127.0.0.1:7102" || r2["gateway"] != "127.0.0.1:7202" {
		t.Fatalf("bearer-first %v", r2)
	}
	if len(Config{}.defaultMuxRoutes()) != 0 {
		t.Fatal("empty config routes")
	}
}

func TestSPIFFEBuildersDefaultIDs(t *testing.T) {
	if agentSPIFFE("org1", "") != "spiffe://curlix.agent/tenant/org1/agent/agent" {
		t.Fatal(agentSPIFFE("org1", ""))
	}
	if querySPIFFE("org1", "") != "spiffe://curlix.query-agent/tenant/org1/agent/agent" {
		t.Fatal(querySPIFFE("org1", ""))
	}
	if agentSPIFFE("org1", "c9") != "spiffe://curlix.agent/tenant/org1/agent/c9" {
		t.Fatal("agent id")
	}
}

func TestParsePrivateKeyPEMForms(t *testing.T) {
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecDER, _ := x509.MarshalECPrivateKey(ec)
	if _, err := parsePrivateKeyPEM(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: ecDER})); err != nil {
		t.Fatalf("ec: %v", err)
	}
	pkcs8, _ := x509.MarshalPKCS8PrivateKey(ec)
	if _, err := parsePrivateKeyPEM(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})); err != nil {
		t.Fatalf("pkcs8: %v", err)
	}
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	if _, err := parsePrivateKeyPEM(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsaKey)})); err != nil {
		t.Fatalf("rsa: %v", err)
	}
	for _, bad := range [][]byte{nil, []byte("not pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("junk")})} {
		if _, err := parsePrivateKeyPEM(bad); err == nil {
			t.Errorf("bad key %q should fail", bad)
		}
	}
}

func casesTestCA(t *testing.T) (certPEM, keyPEM []byte) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true,
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalECPrivateKey(key)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}

func TestServerTLSExplicitCertAndBadCert(t *testing.T) {
	caCert, caKey := casesTestCA(t)
	issued, err := issueServerCert(caCert, caKey, "gateway.example, enroll.example")
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(issued.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(leaf.DNSNames, ",")
	if !strings.Contains(joined, "localhost") || !strings.Contains(joined, "gateway.example") {
		t.Fatalf("SANs %v", leaf.DNSNames)
	}
	cfg, err := serverTLS(nil, nil, caCert, caKey, "gateway.example")
	if err != nil || cfg == nil || cfg.MinVersion != tls.VersionTLS12 {
		t.Fatalf("ca-issued cfg %v %v", cfg, err)
	}
	if _, err := serverTLS([]byte("junk"), []byte("junk"), nil, nil, ""); err == nil {
		t.Fatal("bad explicit cert")
	}
	cfg, err = serverTLS(nil, nil, nil, nil, "")
	if err != nil || cfg != nil {
		t.Fatalf("no material should be plaintext nil: %v %v", cfg, err)
	}
	// Partial explicit material falls through to CA issuance.
	cfg, err = serverTLS([]byte("junk"), nil, caCert, caKey, "")
	if err != nil || cfg == nil {
		t.Fatalf("partial explicit + CA: %v %v", cfg, err)
	}
}

func TestIssueServerCertBadMaterial(t *testing.T) {
	caCert, caKey := casesTestCA(t)
	if _, err := issueServerCert([]byte("junk"), caKey, ""); err == nil {
		t.Fatal("bad ca cert")
	}
	if _, err := issueServerCert(caCert, []byte("junk"), ""); err == nil {
		t.Fatal("bad ca key")
	}
	badDER := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("junk")})
	if _, err := issueServerCert(badDER, caKey, ""); err == nil {
		t.Fatal("bad ca der")
	}
	badKey := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: []byte("junk")})
	if _, err := issueServerCert(caCert, badKey, ""); err == nil {
		t.Fatal("bad key der")
	}
}

func TestNewStoreFromConfig(t *testing.T) {
	s, err := NewStoreFromConfig(Config{})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := s.(*MemoryStore); !ok {
		t.Fatalf("want memory store, got %T", s)
	}
	s, err = NewStoreFromConfig(Config{RedisURL: "redis://127.0.0.1:6379/0"})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := s.(*RedisStore); !ok {
		t.Fatalf("want redis store, got %T", s)
	}
	if _, err := NewStoreFromConfig(Config{RedisURL: "http://nope"}); err == nil {
		t.Fatal("bad redis url")
	}
}

func TestMuxHealthyAndAddrNilMux(t *testing.T) {
	if (&Servers{}).MuxHealthy() {
		t.Fatal("no mux should be unhealthy")
	}
	m := NewSNIMux(nil, nil, 0)
	if m.Healthy() {
		t.Fatal("not serving yet")
	}
	if m.Addr() != nil {
		t.Fatal("addr before serve")
	}
	if (&Servers{mux: m}).MuxHealthy() {
		t.Fatal("mux not serving")
	}
}

func TestConfigEnabledAndCAConfigured(t *testing.T) {
	if (Config{}).Enabled() {
		t.Fatal("empty config enabled")
	}
	if !(Config{MuxListen: ":8010"}).Enabled() {
		t.Fatal("mux-only enabled")
	}
	c := Config{AgentCACertPEM: []byte("c")}
	if c.AgentCAConfigured() {
		t.Fatal("cert without key")
	}
	c.AgentCAKeyPEM = []byte("k")
	if !c.AgentCAConfigured() || c.QueryCAConfigured() {
		t.Fatal("ca configured flags")
	}
}
