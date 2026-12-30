package config

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Strict decoding proof: unknown fields are rejected in the simple
// schema, the advanced schema, and listener entries alike.
func TestStrictDecodingUnknownFields(t *testing.T) {
	cases := map[string]string{
		"simple top":        "bogus: 1\n",
		"simple mask":       "mask:\n  bogus: 1\n",
		"simple policy":     "policy:\n  bogus: 1\n",
		"simple listener":   "listeners:\n  - {name: a, protocol: postgres, listen: 127.0.0.1:15432, upstream: db:5432, bogus: 1}\n",
		"advanced identity": "identity:\n  bogus: 1\n",
		"advanced agent":    "agent:\n  bogus: 1\n",
		"advanced http":     "agent:\n  httpListeners:\n    - {name: a, listen: 127.0.0.1:18080, upstream: https://api.internal, bogus: 1}\n",
		"advanced mcp":      "agent:\n  mcpListeners:\n    - {name: a, listen: 127.0.0.1:18081, upstream: https://mcp.internal, bogus: 1}\n",
		"advanced masking":  "masking:\n  bogus: 1\n",
		"trust":             "trust:\n  bogus: 1\n",
		"telemetry":         "telemetry:\n  endpoint: https://otel.internal:4318\n  bogus: 1\n",
		"reload":            "reload:\n  bogus: 1\n",
		"secret ref":        "policy:\n  approver_token: {env: X, bogus: 1}\n",
		"duplicate yaml":    "log_level: info\nlog_level: debug\n",
		"duplicate nested":  "mask:\n  mode: strict\n  mode: off\n",
	}
	for name, raw := range cases {
		if _, _, _, err := ParseConfigYAML([]byte(raw)); err == nil {
			t.Errorf("%s: unknown/duplicate field accepted: %q", name, raw)
		}
	}
}

// JSON config: same schema, x- extensions ignored, unknown and
// duplicate keys rejected.
func TestJSONConfigFile(t *testing.T) {
	raw := []byte(`{
		"x-team": "platform",
		"log_level": "debug",
		"mask": {"mode": "strict", "entities": ["EMAIL_ADDRESS"], "x-note": 1},
		"listeners": [{"name": "a", "protocol": "postgres",
			"listen": "127.0.0.1:15432", "upstream": "db:5432", "x-owner": "db"}]
	}`)
	values, role, _, err := ParseConfigFile(raw, "curlix.json")
	if err != nil {
		t.Fatalf("json config: %v", err)
	}
	if role != RoleSidecar || values["CURLIX_AGENT_LOG_LEVEL"].value != "debug" {
		t.Fatalf("role=%q log=%q", role, values["CURLIX_AGENT_LOG_LEVEL"].value)
	}
	// Sniffed as JSON even without the extension.
	if _, _, _, err := ParseConfigYAML(raw); err != nil {
		t.Fatalf("sniffed json: %v", err)
	}
	for name, bad := range map[string]string{
		"unknown":       `{"bogus": 1}`,
		"unknown nest":  `{"mask": {"bogus": 1}}`,
		"duplicate":     `{"log_level": "info", "log_level": "debug"}`,
		"trailing":      `{"log_level": "info"} {"x": 1}`,
		"not object":    `[1,2]`,
		"syntax":        `{"log_level": }`,
		"listener typo": `{"listeners": [{"name": "a", "protocol": "postgres", "listen": "127.0.0.1:1", "upstream": "db:5432", "bogus": 1}]}`,
	} {
		if _, _, _, err := ParseConfigFile([]byte(bad), "curlix.json"); err == nil {
			t.Errorf("%s: accepted %s", name, bad)
		}
	}
}

// x- extensions in YAML, including nested; x- header names are data.
func TestExtensionKeysIgnored(t *testing.T) {
	t.Setenv("OTEL_TOKEN_X", "secret-value-123")
	raw := []byte(`
x-meta: {owner: platform}
log_level: info
mask:
  x-comment: hi
  mode: strict
telemetry:
  endpoint: https://otel.internal:4318
  headers:
    x-custom-auth: {env: OTEL_TOKEN_X}
`)
	values, _, _, err := ParseConfigYAML(raw)
	if err != nil {
		t.Fatalf("x- config: %v", err)
	}
	if !strings.Contains(values["CURLIX_AGENT_TELEMETRY_OTLP_HEADERS"].value, "x-custom-auth") {
		t.Fatalf("x- header dropped: %s", values["CURLIX_AGENT_TELEMETRY_OTLP_HEADERS"].value)
	}
}

func testCAPEM(t *testing.T, cn string, isCA bool, notAfter time.Time) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     notAfter,
		IsCA:         isCA,
		KeyUsage:     x509.KeyUsageCertSign,
	}
	if isCA {
		tmpl.BasicConstraintsValid = true
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestTrustCAFileAndDir(t *testing.T) {
	dir := t.TempDir()
	ca1 := testCAPEM(t, "ca1", true, time.Now().Add(time.Hour))
	caFile := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caFile, []byte(ca1), 0o600); err != nil {
		t.Fatal(err)
	}
	caDir := filepath.Join(dir, "cas")
	if err := os.Mkdir(caDir, 0o755); err != nil {
		t.Fatal(err)
	}
	ca2 := testCAPEM(t, "ca2", true, time.Now().Add(time.Hour))
	if err := os.WriteFile(filepath.Join(caDir, "b.pem"), []byte(ca2), 0o644); err != nil {
		t.Fatal(err)
	}
	raw := "trust:\n  ca_file: " + caFile + "\n  ca_dir: " + caDir + "\n" +
		"listeners:\n  - {name: a, protocol: postgres, listen: 127.0.0.1:15432, upstream: db:5432}\n"
	values, _, _, err := ParseConfigYAML([]byte(raw))
	if err != nil {
		t.Fatalf("trust config: %v", err)
	}
	bundle := values["CURLIX_AGENT_TRUST_CA_PEM"].value
	if !strings.Contains(bundle, strings.TrimSpace(ca1)) || !strings.Contains(bundle, strings.TrimSpace(ca2)) {
		t.Fatalf("bundle missing a CA: %d bytes", len(bundle))
	}
	if values["CURLIX_AGENT_UPSTREAM_TLS_CA_PEM"].value != bundle {
		t.Fatal("native upstream CA not wired")
	}
}

func TestTrustFailsClosed(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	emptyDir := filepath.Join(dir, "empty")
	_ = os.Mkdir(emptyDir, 0o755)
	subDir := filepath.Join(dir, "withsub")
	_ = os.MkdirAll(filepath.Join(subDir, "nested"), 0o755)
	cases := map[string]string{
		"missing file": "trust:\n  ca_file: " + filepath.Join(dir, "nope.pem") + "\n",
		"empty block":  "trust: {}\n",
		"garbage":      "trust:\n  ca_file: " + write("g.pem", "not pem\n") + "\n",
		"private key": "trust:\n  ca_file: " + write("k.pem",
			string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("x")}))) + "\n",
		"non-ca":    "trust:\n  ca_file: " + write("leaf.pem", testCAPEM(t, "leaf", false, time.Now().Add(time.Hour))) + "\n",
		"expired":   "trust:\n  ca_file: " + write("exp.pem", testCAPEM(t, "old", true, time.Now().Add(-time.Hour))) + "\n",
		"empty dir": "trust:\n  ca_dir: " + emptyDir + "\n",
		"subdir":    "trust:\n  ca_dir: " + subDir + "\n",
		"trailing": "trust:\n  ca_file: " + write("t.pem",
			testCAPEM(t, "ca", true, time.Now().Add(time.Hour))+"junk\n") + "\n",
		"conflict tls": "trust:\n  ca_file: " + write("ok.pem", testCAPEM(t, "ca", true, time.Now().Add(time.Hour))) +
			"\ntls:\n  upstreamCaFile: /elsewhere.pem\n",
	}
	for name, raw := range cases {
		if _, _, _, err := ParseConfigYAML([]byte(raw)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestTelemetryConfig(t *testing.T) {
	t.Setenv("OTEL_AUTH", "Bearer secret-token-value")
	raw := []byte(`
telemetry:
  endpoint: https://otel.internal:4318
  service_name: curlix-sidecar
  sample_ratio: 0.25
  headers:
    Authorization: {env: OTEL_AUTH}
`)
	values, role, _, err := ParseConfigYAML(raw)
	if err != nil {
		t.Fatalf("telemetry config: %v", err)
	}
	if role != RoleSidecar {
		t.Fatalf("role=%q", role)
	}
	if values["CURLIX_AGENT_TELEMETRY_SAMPLE_RATIO"].value != "0.25" {
		t.Fatalf("ratio=%q", values["CURLIX_AGENT_TELEMETRY_SAMPLE_RATIO"].value)
	}
	if !isSecretKey("CURLIX_AGENT_TELEMETRY_OTLP_HEADERS") {
		t.Fatal("telemetry headers must be redacted as secret")
	}
	// Disabled: no endpoint required, secrets not resolved.
	if _, _, _, err := ParseConfigYAML([]byte("telemetry:\n  enabled: false\n  headers:\n    Authorization: {env: DEFINITELY_UNSET_XYZ}\n")); err != nil {
		t.Fatalf("disabled telemetry: %v", err)
	}
	cases := map[string]string{
		"no endpoint":   "telemetry:\n  sample_ratio: 0.5\n",
		"http remote":   "telemetry:\n  endpoint: http://otel.internal:4318\n",
		"credentials":   "telemetry:\n  endpoint: https://user:pass@otel.internal:4318\n",
		"query":         "telemetry:\n  endpoint: https://otel.internal:4318/?x=1\n",
		"metadata":      "telemetry:\n  endpoint: https://169.254.169.254:4318\n",
		"bad scheme":    "telemetry:\n  endpoint: ftp://otel.internal\n",
		"ratio high":    "telemetry:\n  endpoint: https://otel.internal:4318\n  sample_ratio: 1.5\n",
		"ratio low":     "telemetry:\n  endpoint: https://otel.internal:4318\n  sample_ratio: -0.1\n",
		"bad service":   "telemetry:\n  endpoint: https://otel.internal:4318\n  service_name: 'bad name!'\n",
		"inline header": "telemetry:\n  endpoint: https://otel.internal:4318\n  headers:\n    Authorization: Bearer inline\n",
		"bad header":    "telemetry:\n  endpoint: https://otel.internal:4318\n  headers:\n    'Bad Header': {env: OTEL_AUTH}\n",
		"missing env":   "telemetry:\n  endpoint: https://otel.internal:4318\n  headers:\n    Authorization: {env: DEFINITELY_UNSET_XYZ}\n",
	}
	for name, raw := range cases {
		if _, _, _, err := ParseConfigYAML([]byte(raw)); err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), "secret-token-value") {
			t.Errorf("%s: error leaked secret: %v", name, err)
		}
	}
	// Loopback http collector is allowed.
	if _, _, _, err := ParseConfigYAML([]byte("telemetry:\n  endpoint: http://127.0.0.1:4318\n")); err != nil {
		t.Fatalf("loopback http: %v", err)
	}
}

func TestReloadConfigValidation(t *testing.T) {
	values, _, _, err := ParseConfigYAML([]byte("reload:\n  enabled: false\n  poll_seconds: 5\n"))
	if err != nil {
		t.Fatal(err)
	}
	if values["CURLIX_AGENT_CONFIG_RELOAD_ENABLED"].value != "false" ||
		values["CURLIX_AGENT_CONFIG_RELOAD_POLL_SECONDS"].value != "5" {
		t.Fatalf("values=%v", values)
	}
	for _, raw := range []string{"reload:\n  poll_seconds: 0\n", "reload:\n  poll_seconds: 61\n"} {
		if _, _, _, err := ParseConfigYAML([]byte(raw)); err == nil {
			t.Errorf("accepted %q", raw)
		}
	}
}

func TestTrustInjectedIntoListeners(t *testing.T) {
	t.Setenv("CALLER_TOKEN_X", "caller-token-0123456789abcdef")
	dir := t.TempDir()
	caFile := filepath.Join(dir, "ca.pem")
	ca := testCAPEM(t, "ca", true, time.Now().Add(time.Hour))
	if err := os.WriteFile(caFile, []byte(ca), 0o600); err != nil {
		t.Fatal(err)
	}
	raw := "trust:\n  ca_file: " + caFile + "\n" +
		"listeners:\n  - {name: a, protocol: http, listen: 127.0.0.1:18080, upstream: https://api.internal, caller_token: {env: CALLER_TOKEN_X}}\n"
	values, _, _, err := ParseConfigYAML([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(values["CURLIX_AGENT_HTTP_LISTENERS"].value, "upstreamCaPem") {
		t.Fatalf("trust not injected: %s", values["CURLIX_AGENT_HTTP_LISTENERS"].value)
	}
	// Conflict with a per-listener CA file (advanced gRPC form).
	conflict := "trust:\n  ca_file: " + caFile + "\n" +
		"agent:\n  grpcListeners:\n    - {name: g, listen: 127.0.0.1:50052, upstream: svc:50051, upstreamCaFile: /other.pem, callers: [{name: r, token: {env: CALLER_TOKEN_X}}]}\n"
	if _, _, _, err := ParseConfigYAML([]byte(conflict)); err == nil {
		t.Fatal("trust + upstreamCaFile conflict accepted")
	}
}

func TestTrustCAPoolAndTelemetrySettings(t *testing.T) {
	ResetResolutionForTest()
	t.Cleanup(ResetResolutionForTest)
	if pool, err := TrustCAPool(); pool != nil || err != nil {
		t.Fatalf("unset trust: %v %v", pool, err)
	}
	if s, err := LoadTelemetrySettings(); s.Enabled || err != nil {
		t.Fatalf("unset telemetry: %+v %v", s, err)
	}
	ca := testCAPEM(t, "ca", true, time.Now().Add(time.Hour))
	t.Setenv("CURLIX_AGENT_TRUST_CA_PEM", ca)
	if pool, err := TrustCAPool(); pool == nil || err != nil {
		t.Fatalf("trust pool: %v %v", pool, err)
	}
	t.Setenv("CURLIX_AGENT_TRUST_CA_PEM", "garbage")
	if _, err := TrustCAPool(); err == nil {
		t.Fatal("garbage trust PEM accepted")
	}
	t.Setenv("CURLIX_AGENT_TELEMETRY_OTLP_ENDPOINT", "https://otel.internal:4318")
	t.Setenv("CURLIX_AGENT_TELEMETRY_SAMPLE_RATIO", "0.5")
	t.Setenv("CURLIX_AGENT_TELEMETRY_OTLP_HEADERS", `{"Authorization":"Bearer x"}`)
	s, err := LoadTelemetrySettings()
	if err != nil || !s.Enabled || s.SampleRatio != 0.5 || s.Headers["Authorization"] != "Bearer x" || s.ServiceName != "curlix" {
		t.Fatalf("settings=%+v err=%v", s, err)
	}
	t.Setenv("CURLIX_AGENT_TELEMETRY_SAMPLE_RATIO", "9")
	if _, err := LoadTelemetrySettings(); err == nil {
		t.Fatal("ratio 9 accepted")
	}
	t.Setenv("CURLIX_AGENT_TELEMETRY_SAMPLE_RATIO", "0.5")
	t.Setenv("CURLIX_AGENT_TELEMETRY_OTLP_HEADERS", "not json")
	if _, err := LoadTelemetrySettings(); err == nil {
		t.Fatal("bad headers JSON accepted")
	}
	t.Setenv("CURLIX_AGENT_TELEMETRY_OTLP_HEADERS", "")
	t.Setenv("CURLIX_AGENT_TELEMETRY_OTLP_ENDPOINT", "http://169.254.169.254/latest")
	if _, err := LoadTelemetrySettings(); err == nil {
		t.Fatal("metadata telemetry endpoint accepted")
	}
}

func TestNormalizeConfigEdges(t *testing.T) {
	for name, raw := range map[string]string{
		"empty": "", "null": "null\n", "comment": "# hi\n",
	} {
		values, _, _, err := ParseConfigYAML([]byte(raw))
		if err != nil || len(values) != 0 {
			t.Errorf("%s: values=%v err=%v", name, values, err)
		}
	}
	for name, raw := range map[string]string{
		"list top":   "- a\n- b\n",
		"scalar top": "hello\n",
		"oversize":   strings.Repeat("x", MaxConfigFileBytes+1),
		"deep json":  `{"x-a":` + strings.Repeat(`{"x-b":`, 80) + `1` + strings.Repeat(`}`, 80) + `}`,
	} {
		if _, _, _, err := ParseConfigYAML([]byte(raw)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// JSON scalar types round-trip: bool, float, null in extensions.
	if _, _, _, err := ParseConfigFile([]byte(
		`{"x-a": true, "x-b": 1.5, "x-c": null, "telemetry": {"endpoint": "https://otel.internal:4318", "sample_ratio": 0.5}}`),
		"curlix.json"); err != nil {
		t.Fatalf("json types: %v", err)
	}
	// YAML anchors still work.
	if _, _, _, err := ParseConfigYAML([]byte(
		"mask: &m\n  mode: strict\nx-copy: *m\n")); err != nil {
		t.Fatalf("yaml anchor: %v", err)
	}
}

func TestTelemetryHeaderCRLF(t *testing.T) {
	t.Setenv("OTEL_CRLF", "Bearer x\r\nInjected: y")
	raw := "telemetry:\n  endpoint: https://otel.internal:4318\n  headers:\n    Authorization: {env: OTEL_CRLF}\n"
	if _, _, _, err := ParseConfigYAML([]byte(raw)); err == nil {
		t.Fatal("CRLF header value accepted")
	}
}

func TestMoreConfigBranches(t *testing.T) {
	dir := t.TempDir()
	big := filepath.Join(dir, "big.pem")
	if err := os.WriteFile(big, []byte(strings.Repeat("x", maxCAFileBytes+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string]string{
		"ca oversize":    "trust:\n  ca_file: " + big + "\n",
		"ca_dir missing": "trust:\n  ca_dir: " + filepath.Join(dir, "nope") + "\n",
		"fragment":       "telemetry:\n  endpoint: https://otel.internal:4318/#x\n",
		"null header":    "telemetry:\n  endpoint: https://otel.internal:4318\n  headers:\n    Authorization:\n",
		"bad url":        "telemetry:\n  endpoint: 'https://otel internal:4318'\n",
	} {
		if _, _, _, err := ParseConfigYAML([]byte(raw)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// Inject: identical existing PEM is fine; malformed entry errors.
	ca := testCAPEM(t, "ca", true, time.Now().Add(time.Hour))
	values := map[string]sourcedValue{
		"CURLIX_AGENT_HTTP_LISTENERS": {value: `[{"name":"a","upstreamCaPem":` + strconvQuote(ca) + `}]`},
	}
	if err := injectTrustIntoListeners(values, ca); err != nil {
		t.Fatal(err)
	}
	values["CURLIX_AGENT_HTTP_LISTENERS"] = sourcedValue{value: `not json`}
	if err := injectTrustIntoListeners(values, ca); err == nil {
		t.Fatal("malformed listener JSON accepted")
	}
	if err := injectTrustIntoListeners(values, ""); err != nil {
		t.Fatal(err)
	}
}

func strconvQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}
