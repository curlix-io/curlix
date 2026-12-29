package config

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func writeTemp(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestNormalizeRole(t *testing.T) {
	cases := map[string]struct {
		canonical string
		ok        bool
	}{
		"agent":    {RoleAgent, true},
		"gateway":  {RoleGateway, true},
		"labeller": {"", false},
		"":         {"", false},
	}
	for in, want := range cases {
		got, ok := NormalizeRole(in)
		if got != want.canonical || ok != want.ok {
			t.Errorf("NormalizeRole(%q) = %q,%v want %q,%v", in, got, ok, want.canonical, want.ok)
		}
	}
}

func TestEnvNameMapping(t *testing.T) {
	for in, want := range map[string]string{
		"CURLIX_AGENT_KEY":          "CURLIX_AGENT_KEY",
		"CURLIX_GATEWAY_MUX_LISTEN": "CURLIX_GATEWAY_MUX_LISTEN",
		"CURLIX_GATEWAY_REDIS_URL":  "CURLIX_GATEWAY_REDIS_URL",
	} {
		got, ok := CanonicalEnvName(in)
		if !ok || got != want {
			t.Errorf("CanonicalEnvName(%q) = %q,%v want %q", in, got, ok, want)
		}
	}
	if _, ok := CanonicalEnvName("OTHER_KEY"); ok {
		t.Error("env name must be rejected")
	}
}

func TestPrecedenceCLIEnvYAML(t *testing.T) {
	ResetResolutionForTest()
	defer ResetResolutionForTest()
	path := writeTemp(t, "identity:\n  orgId: yaml-org\n")
	if err := LoadConfigFile(path); err != nil {
		t.Fatal(err)
	}
	if got := env("CURLIX_AGENT_ORG_ID", "def"); got != "yaml-org" {
		t.Fatalf("yaml only = %q", got)
	}
	t.Setenv("CURLIX_AGENT_ORG_ID", "env-org")
	if got := env("CURLIX_AGENT_ORG_ID", "def"); got != "env-org" {
		t.Fatalf("env over yaml = %q", got)
	}
	SetCLIOverrides(map[string]string{"CURLIX_AGENT_ORG_ID": "cli-org"},
		map[string]string{"CURLIX_AGENT_ORG_ID": "cli --org-id"})
	if got := env("CURLIX_AGENT_ORG_ID", "def"); got != "cli-org" {
		t.Fatalf("cli over env = %q", got)
	}
	for _, f := range ResolvedFields() {
		if f.Name == "CURLIX_AGENT_ORG_ID" && f.Source != "cli --org-id" {
			t.Fatalf("source = %q", f.Source)
		}
	}
}

func TestNestedYAMLStrictAndSecretRefs(t *testing.T) {
	ResetResolutionForTest()
	defer ResetResolutionForTest()
	t.Setenv("MY_AGENT_KEY", "curlix://org1:tok@enroll.curlix.io:8010?agent_id=a1")
	path := writeTemp(t, `
identity:
  orgId: org1
  agentId: a1
  key: {env: MY_AGENT_KEY}
gateway:
  addr: enroll.curlix.io:8010
targets:
  - name: main
    addr: db.internal:5432
    type: postgres
    listen: ":15432"
masking:
  mode: strict
  entities: [EMAIL_ADDRESS, US_SSN]
observability:
  logLevel: debug
`)
	if err := LoadConfigFile(path); err != nil {
		t.Fatal(err)
	}
	if YAMLRole() != RoleAgent {
		t.Fatalf("role = %q", YAMLRole())
	}
	cfg := LoadAgent()
	if cfg.TenantID != "org1" || cfg.AgentID != "a1" || cfg.GatewayAddr != "enroll.curlix.io:8010" {
		t.Fatalf("agent cfg = %+v", cfg)
	}
	if cfg.NativeProxy.UpstreamAddr != "db.internal:5432" || cfg.NativeProxy.ListenAddr != ":15432" {
		t.Fatalf("native proxy = %+v", cfg.NativeProxy)
	}
	if len(cfg.NativeProxy.MaskEntities) != 2 {
		t.Fatalf("entities = %v", cfg.NativeProxy.MaskEntities)
	}
	// Secret is redacted in print output.
	for _, f := range ResolvedFields() {
		if strings.Contains(f.Value, "tok@") {
			t.Fatalf("secret leaked in resolved fields: %+v", f)
		}
	}
	// Unknown field is strict.
	bad := writeTemp(t, "bogus: 1\n")
	if err := LoadConfigFile(bad); err == nil {
		t.Fatal("unknown top-level field must fail")
	}
	badNested := writeTemp(t, "identity:\n  bogus: 1\n")
	if err := LoadConfigFile(badNested); err == nil {
		t.Fatal("unknown nested field must fail")
	}
	// Inline secret is rejected in nested schema.
	inline := writeTemp(t, "identity:\n  key: curlix://org:tok@enroll.curlix.io:8010\n")
	if err := LoadConfigFile(inline); err == nil {
		t.Fatal("inline secret must fail")
	}
}

func TestFlatYAMLRejected(t *testing.T) {
	ResetResolutionForTest()
	defer ResetResolutionForTest()
	for _, raw := range []string{
		"CURLIX_AGENT_ORG_ID: flat-org\n",
		"CURLIX_AGENT_ORG_ID: x\n",
	} {
		path := writeTemp(t, raw)
		if err := LoadConfigFile(path); err == nil {
			t.Fatalf("flat YAML must fail: %q", raw)
		}
	}
}

func TestGatewayYAMLAndDoctor(t *testing.T) {
	ResetResolutionForTest()
	defer ResetResolutionForTest()
	t.Setenv("CP_TOKEN", "secret-token")
	path := writeTemp(t, `
controlPlane:
  url: https://api.curlix.io
  token: {env: CP_TOKEN}
gateway:
  agentListen: ":8010"
  clients:
    - {addr: ":15432", orgId: org1, target: postgres}
  rateLimits: {clientConnPerMin: 60}
tls:
  caBundleFile: /nonexistent/ca.pem
`)
	if err := LoadConfigFile(path); err != nil {
		t.Fatal(err)
	}
	gw := LoadGateway()
	if gw.ControlPlaneURL != "https://api.curlix.io" || gw.ControlPlaneToken != "secret-token" || len(gw.Clients) != 1 {
		t.Fatalf("gateway cfg = %+v", gw)
	}
	var sawCAError bool
	for _, c := range Doctor(RoleGateway) {
		if c.Status == "error" && strings.Contains(c.Name, "ca bundle") {
			sawCAError = true
		}
		if strings.Contains(c.Detail, "secret-token") {
			t.Fatalf("doctor leaked secret: %+v", c)
		}
	}
	if !sawCAError {
		t.Fatal("doctor must flag missing CA bundle file")
	}
}

func TestDSNCanonicalScheme(t *testing.T) {
	for _, raw := range []string{
		"curlix://org1:tok@enroll.curlix.io:8010?agent_id=a1",
		"curlix://org1:tok@enroll.curlix.io:8010?agent_id=a1",
		"curlix://org1:tok@enroll.curlix.io?agent_id=a1",
	} {
		dsn, err := parseAgentKey(raw)
		if err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
		if dsn.OrgID != "org1" || dsn.AgentID != "a1" || dsn.EnrollmentToken != "tok" {
			t.Fatalf("%s -> %+v", raw, dsn)
		}
		if got := bareBearerToken(raw); got != "tok" {
			t.Fatalf("bareBearerToken(%s) = %q", raw, got)
		}
	}
	if _, err := parseAgentKey("https://org1:tok@enroll.curlix.io"); err == nil {
		t.Fatal("wrong scheme must fail")
	}
}

// Every env("CURLIX_...") call site in this package must be registered, so
// env: validation and conflict detection cover it.
func TestKnownEnvKeysCoverCallSites(t *testing.T) {
	re := regexp.MustCompile(`"(CURLIX_[A-Z0-9_]+)"`)
	for _, file := range []string{"config.go", "dsn.go", "normalize.go", "recognizers.go"} {
		raw, err := os.ReadFile(file)
		if err != nil {
			continue
		}
		for _, m := range re.FindAllStringSubmatch(string(raw), -1) {
			if strings.HasSuffix(m[1], "_") {
				continue // prefix literal (e.g. LoadAgentConfigFile), not a key
			}
			if _, ok := knownEnvKeySet[m[1]]; !ok {
				t.Errorf("%s references unregistered env key %s (add to registry.go)", file, m[1])
			}
		}
	}
}

func TestHTTPListenersYAML(t *testing.T) {
	t.Setenv("DEMO_CALLER_TOKEN", "reader-token-0123456789abcdef")
	t.Setenv("DEMO_APPROVER_TOKEN", "approver-token-0123456789abcd")
	raw := []byte(`
agent:
  httpListeners:
    - name: demo-api
      listen: "127.0.0.1:18080"
      upstream: http://127.0.0.1:18081
      approverToken: {env: DEMO_APPROVER_TOKEN}
      callers:
        - name: reader-agent
          token: {env: DEMO_CALLER_TOKEN}
          safetyRules:
            readOnly: true
            blockedPaths: ["/admin/*"]
        - name: writer-agent
          token: {env: DEMO_CALLER_TOKEN}
          safetyRules:
            writeAction: hold
      analyzer:
        holdAt: 50
        blockAt: 80
      masking:
        entities: [EMAIL_ADDRESS, US_SSN]
        fields: [ssn]
`)
	values, role, _, err := ParseConfigYAML(raw)
	if err != nil {
		t.Fatalf("ParseConfigYAML: %v", err)
	}
	if role != RoleSidecar {
		t.Fatalf("role %q", role)
	}
	v, ok := values["CURLIX_AGENT_HTTP_LISTENERS"]
	if !ok {
		t.Fatal("http listeners not resolved to CURLIX_AGENT_HTTP_LISTENERS")
	}
	for _, want := range []string{`"name":"demo-api"`, `"writeAction":"hold"`, `"readOnly":true`,
		"reader-token-0123456789abcdef", `"entities":["EMAIL_ADDRESS","US_SSN"]`, `"analyzer":{"holdAt":50,"blockAt":80}`} {
		if !strings.Contains(v.value, want) {
			t.Errorf("listeners JSON missing %s: %s", want, v.value)
		}
	}
	if !isSecretKey("CURLIX_AGENT_HTTP_LISTENERS") {
		t.Error("http listeners value carries tokens and must be treated as secret")
	}
	// Unknown nested field still fails (KnownFields).
	if _, _, _, err := ParseConfigYAML([]byte("agent:\n  httpListeners:\n    - name: x\n      bogus: 1\n")); err == nil {
		t.Error("unknown httpListeners field must fail")
	}
}
