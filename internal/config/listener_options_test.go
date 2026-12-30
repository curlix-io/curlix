package config

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

// Per-listener knobs in the simple listeners: list translate onto the
// same resolved values the runtime validates: database/Kubernetes
// options keyed by listener name, HTTP/MCP/SSH options flattened into
// their listener JSON.
func TestSimpleListenerOptions(t *testing.T) {
	t.Setenv("CURLIX_TEST_CALLER_TOKEN", "caller-token-0123456789")
	values, _, _, err := ParseConfigYAML([]byte(`
listeners:
  - name: orders
    protocol: postgres
    listen: 127.0.0.1:15432
    upstream: db.internal:5432
    max_conns: 25
    idle_timeout: 5m
  - name: api
    protocol: http
    listen: /tmp/curlix-api.sock
    network: unix
    upstream: https://api.internal:8443/v1
    max_conns: -1
    idle_timeout: 30s
    identity_header: X-User
    passthrough_users: [alice, bob]
    caller_token: {header: X-Api-Key, env: CURLIX_TEST_CALLER_TOKEN}
  - name: tools
    protocol: mcp
    listen: 127.0.0.1:18090
    upstream: https://tools.internal/mcp
    caller_token: {header: X-Tools-Key, secret: {env: CURLIX_TEST_CALLER_TOKEN}}
`))
	if err != nil {
		t.Fatal(err)
	}
	opts := values[ListenerOptionsEnvKey].value
	for _, frag := range []string{`"orders"`, `"maxConns":25`, `"idleTimeout":"5m"`} {
		if !strings.Contains(opts, frag) {
			t.Errorf("listener options missing %s: %s", frag, opts)
		}
	}
	if strings.Contains(opts, "api") {
		t.Errorf("http listener leaked into name-keyed options: %s", opts)
	}
	httpJSON := values["CURLIX_AGENT_HTTP_LISTENERS"].value
	for _, frag := range []string{
		`"listen":"/tmp/curlix-api.sock"`, `"network":"unix"`, `"maxConns":-1`,
		`"idleTimeout":"30s"`, `"identityHeader":"X-User"`,
		`"passthroughUsers":["alice","bob"]`, `"callerTokenHeader":"X-Api-Key"`,
		`"token":"caller-token-0123456789"`,
	} {
		if !strings.Contains(httpJSON, frag) {
			t.Errorf("http listeners JSON missing %s: %s", frag, httpJSON)
		}
	}
	mcpJSON := values["CURLIX_AGENT_MCP_LISTENERS"].value
	if !strings.Contains(mcpJSON, `"callerTokenHeader":"X-Tools-Key"`) {
		t.Errorf("mcp listeners JSON missing callerTokenHeader: %s", mcpJSON)
	}
	if !isSecretKey(ListenerOptionsEnvKey) {
		t.Error("listener options env must be treated as secret (may carry TLS key PEM)")
	}
}

func TestSimpleListenerOptionsErrors(t *testing.T) {
	t.Setenv("CURLIX_TEST_CALLER_TOKEN", "caller-token-0123456789")
	cases := map[string]struct{ yaml, want string }{
		"max_conns zero": {`
listeners:
  - {name: db, protocol: postgres, listen: 127.0.0.1:15432, upstream: db.internal:5432, max_conns: 0}
`, "max_conns"},
		"bad idle": {`
listeners:
  - {name: db, protocol: postgres, listen: 127.0.0.1:15432, upstream: db.internal:5432, idle_timeout: soon}
`, "idle_timeout"},
		"bad network": {`
listeners:
  - {name: db, protocol: postgres, listen: 127.0.0.1:15432, upstream: db.internal:5432, network: udp}
`, "network"},
		"unix relative": {`
listeners:
  - {name: db, protocol: postgres, listen: db.sock, upstream: db.internal:5432, network: unix}
`, "absolute"},
		"identity on postgres": {`
listeners:
  - {name: db, protocol: postgres, listen: 127.0.0.1:15432, upstream: db.internal:5432, identity_header: X-User}
`, "identity_header does not apply"},
		"passthrough without identity": {`
listeners:
  - name: api
    protocol: http
    listen: 127.0.0.1:18080
    upstream: https://api.internal
    passthrough_users: [alice]
    caller_token: {env: CURLIX_TEST_CALLER_TOKEN}
`, "requires identity_header"},
		"downstream_tls ssh": {`
listeners:
  - name: bastion
    protocol: ssh
    listen: 127.0.0.1:12222
    upstream: host.internal:22
    upstream_user: svc
    upstream_password: {env: CURLIX_TEST_CALLER_TOKEN}
    upstream_host_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleHostKeyMaterial0123456789ab"
    caller_password: {env: CURLIX_TEST_CALLER_TOKEN}
    downstream_tls: {cert_file: /etc/curlix/cert.pem, key_file: /etc/curlix/key.pem}
`, "downstream_tls does not apply to protocol ssh"},
		"downstream_tls missing key": {`
listeners:
  - name: api
    protocol: http
    listen: 127.0.0.1:18080
    upstream: https://api.internal
    caller_token: {env: CURLIX_TEST_CALLER_TOKEN}
    downstream_tls: {cert_file: /etc/curlix/cert.pem}
`, "key is required"},
		"caller_token inline": {`
listeners:
  - name: api
    protocol: http
    listen: 127.0.0.1:18080
    upstream: https://api.internal
    caller_token: inline-secret-value
`, "caller_token must be a reference"},
		"caller_token both secret forms": {`
listeners:
  - name: api
    protocol: http
    listen: 127.0.0.1:18080
    upstream: https://api.internal
    caller_token: {header: X-Key, env: CURLIX_TEST_CALLER_TOKEN, secret: {env: CURLIX_TEST_CALLER_TOKEN}}
`, "not both"},
		"k8s both tls forms": {`
listeners:
  - name: cluster
    protocol: kubernetes
    listen: 127.0.0.1:18443
    upstream: kubernetes.default.svc:443
    credential_exchange_url: https://control.internal/k8s/exchange
    client_tls_self_signed: true
    downstream_tls: {cert_file: /etc/curlix/cert.pem, key_file: /etc/curlix/key.pem}
`, "only one of downstream_tls or client_tls_"},
	}
	for name, tc := range cases {
		if _, _, _, err := ParseConfigYAML([]byte(tc.yaml)); err == nil ||
			!strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want containing %q", name, err, tc.want)
		}
	}
}

// Advanced camelCase spelling on agent.httpListeners and targets.
func TestAdvancedListenerOptions(t *testing.T) {
	t.Setenv("CURLIX_TEST_CALLER_TOKEN", "caller-token-0123456789")
	values, _, _, err := ParseConfigYAML([]byte(`
agent:
  httpListeners:
    - name: api
      listen: 127.0.0.1:18080
      upstream: https://api.internal
      maxConns: 10
      idleTimeout: 1m
      identityHeader: X-User
      callerTokenHeader: X-Api-Key
      passthroughUsers: [alice]
      callers:
        - {name: agent, token: {env: CURLIX_TEST_CALLER_TOKEN}}
targets:
  - name: orders
    addr: db.internal:5432
    type: postgres
    listen: 127.0.0.1:15432
    maxConns: 5
    network: tcp
`))
	if err != nil {
		t.Fatal(err)
	}
	httpJSON := values["CURLIX_AGENT_HTTP_LISTENERS"].value
	for _, frag := range []string{`"maxConns":10`, `"identityHeader":"X-User"`, `"callerTokenHeader":"X-Api-Key"`} {
		if !strings.Contains(httpJSON, frag) {
			t.Errorf("advanced http JSON missing %s: %s", frag, httpJSON)
		}
	}
	opts := values[ListenerOptionsEnvKey].value
	if !strings.Contains(opts, `"orders"`) || !strings.Contains(opts, `"maxConns":5`) {
		t.Errorf("target options missing: %s", opts)
	}
	// Identity knobs on a database target fail closed.
	if _, _, _, err := ParseConfigYAML([]byte(`
targets:
  - {name: orders, addr: db.internal:5432, type: postgres, listen: 127.0.0.1:15432, identityHeader: X-User}
`)); err == nil || !strings.Contains(err.Error(), "http/mcp listeners only") {
		t.Errorf("target identityHeader: err = %v", err)
	}
}

func TestParseListenerOptionsEnv(t *testing.T) {
	if _, err := parseListenerOptions(`{"orders":{"maxConns":0}}`); err == nil {
		t.Error("maxConns 0 accepted from env JSON")
	}
	if _, err := parseListenerOptions(`{"orders":{"bogus":1}}`); err == nil {
		t.Error("unknown field accepted from env JSON")
	}
	got, err := parseListenerOptions(`{"orders":{"maxConns":-1,"network":"unix"}}`)
	if err != nil || got["orders"].EffectiveMaxConns() != 0 {
		t.Errorf("unlimited parse = %v, %v", got, err)
	}
}

// testDownstreamTLSFiles writes a self-signed cert/key pair and
// returns their paths.
func testDownstreamTLSFiles(t *testing.T) (certFile, keyFile string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certFile = filepath.Join(dir, "cert.pem")
	keyFile = filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile
}

// resolveDownstreamTLS: empty block, and cert/key secret-ref failures.
func TestResolveDownstreamTLSBranches(t *testing.T) {
	if tls, err := resolveDownstreamTLS(nil, nil, "", "", "src"); tls != nil || err != nil {
		t.Errorf("empty downstream_tls = %v, %v", tls, err)
	}
	missing := &secretRef{Env: "CURLIX_TEST_MISSING_TLS_REF_XYZ"}
	if _, err := resolveDownstreamTLS(missing, nil, "", "", "src"); err == nil ||
		!strings.Contains(err.Error(), "src.cert") {
		t.Errorf("cert ref failure: err = %v", err)
	}
	if _, err := resolveDownstreamTLS(nil, missing, "", "", "src"); err == nil ||
		!strings.Contains(err.Error(), "src.key") {
		t.Errorf("key ref failure: err = %v", err)
	}
}

// caller_token reference decoding: unknown field, no secret source,
// both env+file, and resolving an absent reference.
func TestCallerTokenRefBranches(t *testing.T) {
	for name, raw := range map[string]string{
		"unknown field": "{env: SOME_ENV, bogus: 1}",
		"header only":   "{header: X-Api-Key}",
		"env and file":  "{env: SOME_ENV, file: /tmp/token}",
		"empty":         "{}",
	} {
		var c callerTokenRef
		if err := yaml.Unmarshal([]byte(raw), &c); err == nil {
			t.Errorf("%s: caller_token accepted", name)
		}
	}
	var absent *callerTokenRef
	if v, err := absent.resolve("src"); v != "" || err != nil {
		t.Errorf("absent caller_token resolve = %q, %v", v, err)
	}
}

// Advanced downstreamTls resolution: file pair carried through, and a
// failing secret reference propagated by resolve and resolveAdvancedOpts.
func TestAdvancedDownstreamTLSResolve(t *testing.T) {
	certFile, keyFile := testDownstreamTLSFiles(t)
	adv := listenerOptsYAMLAdvanced{DownstreamTLS: &downstreamTLSYAMLAdvanced{CertFile: certFile, KeyFile: keyFile}}
	opts, err := adv.resolve("agent.httpListeners[0]")
	if err != nil || opts.DownstreamTLS == nil || opts.DownstreamTLS.CertFile != certFile {
		t.Errorf("advanced resolve = %+v, %v", opts.DownstreamTLS, err)
	}
	bad := listenerOptsYAMLAdvanced{DownstreamTLS: &downstreamTLSYAMLAdvanced{
		Cert: &secretRef{Env: "CURLIX_TEST_MISSING_TLS_REF_XYZ"},
	}}
	if _, err := bad.resolve("src"); err == nil {
		t.Error("advanced resolve accepted a missing cert secret")
	}
	if _, err := resolveAdvancedOpts(bad, "127.0.0.1:8080", "src", "http"); err == nil {
		t.Error("resolveAdvancedOpts accepted a missing cert secret")
	}
}

// parseListenerOptions: empty listener name and an invalid unix entry.
func TestParseListenerOptionsMoreErrors(t *testing.T) {
	if _, err := parseListenerOptions(`{"":{"maxConns":1}}`); err == nil ||
		!strings.Contains(err.Error(), "must not be empty") {
		t.Errorf("empty name: err = %v", err)
	}
	if _, err := parseListenerOptions(`{"api":{"network":"unix","maxConns":0}}`); err == nil ||
		!strings.Contains(err.Error(), "max_conns") {
		t.Errorf("invalid unix entry: err = %v", err)
	}
}

// Simple-schema downstream_tls secret failure, a Kubernetes listener
// carrying shared knobs, advanced SSH errors, an unnamed target keyed
// by type, and an advanced MCP option error.
func TestListenerOptionsYAMLMoreBranches(t *testing.T) {
	t.Setenv("CURLIX_TEST_CALLER_TOKEN", "caller-token-0123456789")

	// downstream_tls cert secret reference that cannot resolve.
	if _, _, _, err := ParseConfigYAML([]byte(`
listeners:
  - name: api
    protocol: http
    listen: 127.0.0.1:18080
    upstream: https://api.internal
    caller_token: {env: CURLIX_TEST_CALLER_TOKEN}
    downstream_tls: {cert: {env: CURLIX_TEST_MISSING_TLS_REF_XYZ}, key: {env: CURLIX_TEST_MISSING_TLS_REF_XYZ}}
`)); err == nil || !strings.Contains(err.Error(), "downstream_tls.cert") {
		t.Errorf("simple downstream_tls secret: err = %v", err)
	}

	// Kubernetes with max_conns: options keyed by listener name.
	values, _, _, err := ParseConfigYAML([]byte(`
listeners:
  - name: cluster
    protocol: kubernetes
    listen: 127.0.0.1:18443
    upstream: kubernetes.default.svc:443
    credential_exchange_url: https://control.internal/k8s/exchange
    client_tls_self_signed: true
    max_conns: 10
`))
	if err != nil {
		t.Fatal(err)
	}
	if opts := values[ListenerOptionsEnvKey].value; !strings.Contains(opts, `"cluster"`) ||
		!strings.Contains(opts, `"maxConns":10`) {
		t.Errorf("k8s listener options = %s", opts)
	}

	// Advanced SSH: invalid option value, then a valid downstreamTls
	// pair (rejected: SSH is already encrypted).
	if _, _, _, err := ParseConfigYAML([]byte(`
agent:
  sshListeners:
    - {name: bastion, listen: 127.0.0.1:12222, upstream: host.internal:22, maxConns: 0}
`)); err == nil || !strings.Contains(err.Error(), "max_conns") {
		t.Errorf("advanced ssh maxConns: err = %v", err)
	}
	certFile, keyFile := testDownstreamTLSFiles(t)
	sshTLS := `
agent:
  sshListeners:
    - name: bastion
      listen: 127.0.0.1:12222
      upstream: host.internal:22
      downstreamTls: {certFile: ` + certFile + `, keyFile: ` + keyFile + `}
`
	if _, _, _, err := ParseConfigYAML([]byte(sshTLS)); err == nil ||
		!strings.Contains(err.Error(), "downstreamTls does not apply to ssh") {
		t.Errorf("advanced ssh downstreamTls: err = %v", err)
	}

	// Unnamed target with knobs: options keyed by database type.
	values, _, _, err = ParseConfigYAML([]byte(`
targets:
  - {addr: db.internal:5432, type: postgres, listen: 127.0.0.1:15432, maxConns: 5}
`))
	if err != nil {
		t.Fatal(err)
	}
	if opts := values[ListenerOptionsEnvKey].value; !strings.Contains(opts, `"postgres"`) ||
		!strings.Contains(opts, `"maxConns":5`) {
		t.Errorf("unnamed target options = %s", opts)
	}

	// Advanced MCP: invalid option value fails closed.
	if _, _, _, err := ParseConfigYAML([]byte(`
agent:
  mcpListeners:
    - name: tools
      listen: 127.0.0.1:18090
      upstream: https://tools.internal/mcp
      maxConns: 0
      callers:
        - {name: agent, token: {env: CURLIX_TEST_CALLER_TOKEN}}
`)); err == nil || !strings.Contains(err.Error(), "max_conns") {
		t.Errorf("advanced mcp maxConns: err = %v", err)
	}
}

// Invalid listener options on agent.httpListeners fail at marshal time.
func TestAdvancedHTTPListenerOptionsInvalid(t *testing.T) {
	if _, _, _, err := ParseConfigYAML([]byte(`
agent:
  httpListeners:
    - name: api
      listen: 127.0.0.1:18080
      upstream: https://api.internal
      maxConns: 0
`)); err == nil || !strings.Contains(err.Error(), "max_conns") {
		t.Errorf("httpListeners maxConns 0: err = %v", err)
	}
}
