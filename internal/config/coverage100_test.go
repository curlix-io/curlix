package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// covCleanEnv removes every CURLIX_* variable and resolution state for the
// test, restoring both afterwards, so env-driven loaders see a known world.
func covCleanEnv(t *testing.T) {
	t.Helper()
	saved := map[string]string{}
	for _, kv := range os.Environ() {
		name, value, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(name, "CURLIX_") {
			saved[name] = value
			os.Unsetenv(name)
		}
	}
	ResetResolutionForTest()
	t.Cleanup(func() {
		for _, kv := range os.Environ() {
			name, _, _ := strings.Cut(kv, "=")
			if strings.HasPrefix(name, "CURLIX_") {
				os.Unsetenv(name)
			}
		}
		for name, value := range saved {
			os.Setenv(name, value)
		}
		ResetResolutionForTest()
	})
}

func TestCoverage100NativeProxyTunnelAndRecognizers(t *testing.T) {
	covCleanEnv(t)
	t.Setenv("CURLIX_AGENT_MODE", "tunnel")
	t.Setenv("CURLIX_AGENT_KEY", "curlix://org-1:tok@enroll.example.com:8010?agent_id=agent-1")
	a := LoadNativeProxy()
	if a.GatewayAddr == "" || !strings.Contains(a.GatewayAddr, "enroll.example.com") {
		t.Fatalf("tunnel gateway derived from key: %q", a.GatewayAddr)
	}
	// Broken recognizers YAML: logged and disabled, load still succeeds.
	t.Setenv("CURLIX_AGENT_MASK_RECOGNIZERS_YAML", "recognizers: [unclosed")
	a = LoadNativeProxy()
	if a.MaskAdHocRecognizers != nil {
		t.Fatalf("broken recognizers must disable: %v", a.MaskAdHocRecognizers)
	}
}

func TestCoverage100LoadLabeller(t *testing.T) {
	covCleanEnv(t)
	t.Setenv("CURLIX_AGENT_ORG_ID", "org-9")
	t.Setenv("CURLIX_AGENT_LABELLER_TABLES", " users , orders,, events ")
	t.Setenv("CURLIX_AGENT_LABELLER_LLM_CATEGORIES", "pii,secret")
	t.Setenv("CURLIX_AGENT_LABELLER_LLM_MIN_CONFIDENCE", "not-a-float")
	t.Setenv("CURLIX_AGENT_LABELLER_SCAN_INTERVAL_SECONDS", "10") // below floor
	l := LoadLabeller()
	if l.OrgID != "org-9" || len(l.Tables) != 3 || l.Tables[1] != "orders" {
		t.Fatalf("labeller: %+v", l)
	}
	if len(l.LLMCategories) != 2 || l.LLMMinConfidence != 0.5 {
		t.Fatalf("labeller llm: %+v", l)
	}
	if l.ScanIntervalSeconds != labellerMinScanIntervalSeconds {
		t.Fatalf("scan floor: %d", l.ScanIntervalSeconds)
	}
	t.Setenv("CURLIX_AGENT_LABELLER_LLM_MIN_CONFIDENCE", "0.75")
	if got := LoadLabeller().LLMMinConfidence; got != 0.75 {
		t.Fatalf("confidence: %v", got)
	}
	if splitCSV(" , ,") == nil || len(splitCSV(" , ,")) != 0 {
		t.Fatal("splitCSV blanks")
	}
	if atofDefault("", 1.5) != 1.5 || atofDefault("2.5", 1.5) != 2.5 {
		t.Fatal("atofDefault")
	}
}

func TestCoverage100OverlayRuleInvalidShapes(t *testing.T) {
	cases := map[string]any{
		"no partial_mask":   map[string]any{"token": "x"},
		"partial not map":   map[string]any{"partial_mask": "yes"},
		"mask_char long":    map[string]any{"partial_mask": map[string]any{"mask_char": "**"}},
		"mask_char space":   map[string]any{"partial_mask": map[string]any{"mask_char": " "}},
		"mask_char nonstr":  map[string]any{"partial_mask": map[string]any{"mask_char": 42}},
		"keep_from invalid": map[string]any{"partial_mask": map[string]any{"keep_from": "middle"}},
		"unknown param":     map[string]any{"partial_mask": map[string]any{"bogus": 1}},
		"not string or map": 42,
	}
	for name, v := range cases {
		if rule, ok := overlayRuleFromAny(v); ok {
			t.Errorf("%s: accepted %+v", name, rule)
		}
	}
}

func TestCoverage100CLIOverridesAndConfigFileEnv(t *testing.T) {
	covCleanEnv(t)
	SetCLIOverrides(
		map[string]string{"CURLIX_AGENT_ORG_ID": "cli-org", "CURLIX_AGENT_MODE": "  "},
		map[string]string{},
	)
	if got := LookupEnv("CURLIX_AGENT_ORG_ID"); got != "cli-org" {
		t.Fatalf("cli override: %q", got)
	}
	if got := LookupEnv("CURLIX_AGENT_MODE"); got != "" {
		t.Fatalf("blank cli override must be skipped: %q", got)
	}
	found := false
	for _, f := range ResolvedFields() {
		if f.Name == "CURLIX_AGENT_ORG_ID" {
			found = true
			if f.Source != "cli" || f.Value != "cli-org" {
				t.Fatalf("resolved cli field: %+v", f)
			}
		}
	}
	if !found {
		t.Fatal("org id missing from resolved fields")
	}

	if got := ConfigFileFromEnv(); got != "" {
		t.Fatalf("no config env: %q", got)
	}
	t.Setenv("CURLIX_GATEWAY_CONFIG", "/tmp/gateway.yaml")
	t.Setenv("CURLIX_AGENT_CONFIG", "/tmp/agent.yaml")
	if got := ConfigFileFromEnv(); got != "/tmp/agent.yaml" {
		t.Fatalf("precedence: %q", got)
	}
	t.Setenv("CURLIX_AGENT_CONFIG", " /tmp/curlix.yaml ")
	if got := ConfigFileFromEnv(); got != "/tmp/curlix.yaml" {
		t.Fatalf("agent config wins: %q", got)
	}
}

func TestCoverage100ConfigWarnings(t *testing.T) {
	covCleanEnv(t)
	if got := ConfigWarnings(); len(got) != 0 {
		t.Fatalf("no warnings expected: %v", got)
	}
	// Warnings come from the loaded YAML file (inline env: secret).
	path := writeTemp(t, "env:\n  CURLIX_AGENT_TOKEN: inline-secret\n")
	if err := LoadConfigFile(path); err != nil {
		t.Fatal(err)
	}
	warnings := ConfigWarnings()
	if len(warnings) == 0 || !strings.Contains(strings.Join(warnings, "\n"), "secret") {
		t.Fatalf("warnings: %v", warnings)
	}
}

func TestCoverage100SecretRef(t *testing.T) {
	covCleanEnv(t)
	var s secretRef
	// Unknown field inside the mapping fails strict decode.
	node := &yaml.Node{}
	if err := yaml.Unmarshal([]byte("env: FOO\nbogus: 1\n"), node); err != nil {
		t.Fatal(err)
	}
	if err := s.UnmarshalYAML(node.Content[0]); err == nil {
		t.Fatal("unknown secret field must error")
	}
	// Both env and file set.
	if err := yaml.Unmarshal([]byte("env: FOO\nfile: /tmp/x\n"), node); err != nil {
		t.Fatal(err)
	}
	if err := s.UnmarshalYAML(node.Content[0]); err == nil || !strings.Contains(err.Error(), "exactly one") {
		t.Fatalf("both set: %v", err)
	}
	// Neither set.
	if err := yaml.Unmarshal([]byte("{}\n"), node); err != nil {
		t.Fatal(err)
	}
	if err := s.UnmarshalYAML(node.Content[0]); err == nil {
		t.Fatal("neither set must error")
	}
	// Unmarshalable node yields nil bytes rather than a panic.
	if got := mustMarshalNode(&yaml.Node{Kind: yaml.Kind(99)}); got != nil {
		t.Fatalf("bad node: %q", got)
	}
	// resolve: nil, unset env, missing file, file contents.
	var nilRef *secretRef
	if v, err := nilRef.resolve(); v != "" || err != nil {
		t.Fatalf("nil ref: %q %v", v, err)
	}
	if _, err := (&secretRef{Env: "CURLIX_TEST_UNSET_SECRET_XYZ"}).resolve(); err == nil {
		t.Fatal("unset secret env must error")
	}
	if _, err := (&secretRef{File: filepath.Join(t.TempDir(), "missing")}).resolve(); err == nil {
		t.Fatal("missing secret file must error")
	}
	secretPath := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secretPath, []byte("  s3cret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if v, err := (&secretRef{File: secretPath}).resolve(); err != nil || v != "s3cret" {
		t.Fatalf("file secret: %q %v", v, err)
	}
}

func TestCoverage100LoadConfigFileWarnings(t *testing.T) {
	covCleanEnv(t)
	if err := LoadConfigFile(filepath.Join(t.TempDir(), "missing.yaml")); err == nil {
		t.Fatal("missing config must error")
	}
	// World-readable file holding an inline secret: chmod warning added.
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("env:\n  CURLIX_AGENT_TOKEN: inline-secret\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Explicit mode: WriteFile honors umask, and a 0600 result would
	// suppress the group/world-readable warning this test checks.
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := LoadConfigFile(path); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(ConfigWarnings(), "\n")
	if !strings.Contains(joined, "chmod 600") || !strings.Contains(joined, "secret") {
		t.Fatalf("warnings: %s", joined)
	}
}

func TestCoverage100ParseConfigYAMLErrors(t *testing.T) {
	covCleanEnv(t)
	if _, _, _, err := ParseConfigYAML([]byte(":\n\t- [")); err == nil {
		t.Fatal("invalid yaml must error")
	}
	values, role, warnings, err := ParseConfigYAML([]byte("# only a comment\n"))
	if err != nil || len(values) != 0 || role != "" || warnings != nil {
		t.Fatalf("empty yaml: %v %q %v %v", values, role, warnings, err)
	}
	cases := map[string]string{
		"flat top-level":       "CURLIX_AGENT_ORG_ID: one\n",
		"bad apiVersion":       "apiVersion: v2\n",
		"unknown role":         "role: wizard\n",
		"kind boilerplate":     "kind: Agent\n",
		"role boilerplate":     "role: gateway\n",
		"unknown kind":         "kind: Spaceship\n",
		"identity unknown":     "identity:\n  bogusField: b\n",
		"secret env unset":     "identity:\n  key: {env: CURLIX_TEST_UNSET_SECRET_XYZ}\n",
		"targets differ":       "targets:\n  - name: db\n    addr: db:5432\n    type: postgres\n    dbType: mysql\n",
		"env unknown name":     "env:\n  TOTALLY_UNKNOWN: x\n",
		"env unknown key":      "env:\n  CURLIX_AGENT_NOT_A_REAL_KEY_XYZ: x\n",
		"env conflict":         "identity:\n  orgId: one\nenv:\n  CURLIX_AGENT_ORG_ID: two\n",
		"targets conflict":     "agent:\n  upstream: a:1\ntargets:\n  - name: db\n    addr: b:2\n",
		"clients conflict env": "gateway:\n  clients:\n    - addr: ':1'\n      orgId: o\n      target: t\nenv:\n  CURLIX_GATEWAY_CLIENTS: '[]'\n",
	}
	for name, raw := range cases {
		if _, _, _, err := ParseConfigYAML([]byte(raw)); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
	// Inline env: secret warns; nested kind/identity/bool/env work.
	_, _, warnings, err = ParseConfigYAML([]byte("env:\n  CURLIX_AGENT_TOKEN: dummy\n"))
	if err != nil || len(warnings) != 1 || !strings.Contains(warnings[0], "secret") {
		t.Fatalf("env secret warning: %v %v", warnings, err)
	}
	values, role, warnings, err = ParseConfigYAML([]byte(`
identity:
  agentId: agent-x
gateway:
  insecure: true
env:
  CURLIX_AGENT_TOKEN: inline-env-secret
`))
	if err != nil {
		t.Fatal(err)
	}
	if role != RoleAgent || values["CURLIX_AGENT_ID"].value != "agent-x" ||
		values["CURLIX_AGENT_INSECURE"].value != "true" {
		t.Fatalf("nested: role %q values %v", role, values)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "env:") {
		t.Fatalf("env secret warning: %v", warnings)
	}
}

func TestCoverage100HTTPListenersYAML(t *testing.T) {
	covCleanEnv(t)
	t.Setenv("CALLER_TOKEN_XYZ", "caller-token-0123456789")
	values, _, _, err := ParseConfigYAML([]byte(`
agent:
  httpListeners:
    - name: api
      listen: 127.0.0.1:0
      upstream: https://api.internal
      maxPending: 3
      maxRequestBytes: 1024
      maxResponseBytes: 2048
      upstreamInsecureSkipVerify: true
      callers:
        - name: agent-1
          token: {env: CALLER_TOKEN_XYZ}
`))
	if err != nil {
		t.Fatal(err)
	}
	raw := values["CURLIX_AGENT_HTTP_LISTENERS"].value
	for _, want := range []string{`"maxPending":3`, `"maxRequestBytes":1024`, `"maxResponseBytes":2048`,
		`"upstreamInsecureSkipVerify":true`, "caller-token-0123456789"} {
		if !strings.Contains(raw, want) {
			t.Errorf("listeners JSON missing %s: %s", want, raw)
		}
	}
	// Each secret ref position surfaces its own resolution error.
	// Each listener is otherwise complete (listen + upstream) so
	// validation passes and the named secret ref is the failure.
	badRefs := map[string]struct{ raw, want string }{
		"upstream token": {"agent:\n  httpListeners:\n    - name: a\n      listen: 127.0.0.1:18080\n      upstream: https://api.internal\n      upstreamToken: {env: CURLIX_TEST_UNSET_XYZ}\n", "upstreamToken"},
		"approver token": {"agent:\n  httpListeners:\n    - name: a\n      listen: 127.0.0.1:18080\n      upstream: https://api.internal\n      approverToken: {env: CURLIX_TEST_UNSET_XYZ}\n", "approverToken"},
		"caller token":   {"agent:\n  httpListeners:\n    - name: a\n      listen: 127.0.0.1:18080\n      upstream: https://api.internal\n      callers:\n        - name: c\n          token: {env: CURLIX_TEST_UNSET_XYZ}\n", "callers[0].token"},
	}
	for name, tc := range badRefs {
		if _, _, _, err := ParseConfigYAML([]byte(tc.raw)); err == nil ||
			!strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: expected secret error naming %s, got %v", name, tc.want, err)
		}
	}
}

func covCheck(t *testing.T, checks []Check, name, status string) {
	t.Helper()
	for _, c := range checks {
		if c.Name == name && c.Status == status {
			return
		}
	}
	t.Errorf("missing check %s/%s in %+v", name, status, checks)
}

func TestCoverage100DoctorAgent(t *testing.T) {
	covCleanEnv(t)
	// Bare agent: no identity, listener without upstream.
	checks := Doctor(RoleAgent)
	covCheck(t, checks, "config file", "ok")
	covCheck(t, checks, "identity key", "warn")
	covCheck(t, checks, "agent mode", "ok")
	covCheck(t, checks, "upstream", "warn")

	// Token identity.
	t.Setenv("CURLIX_AGENT_TOKEN", "tok")
	t.Setenv("CURLIX_AGENT_UPSTREAM", "db.internal:5432")
	checks = Doctor(RoleAgent)
	covCheck(t, checks, "identity key", "ok")
}

func TestCoverage100DoctorAgentKeyAndProblems(t *testing.T) {
	covCleanEnv(t)
	// Valid key DSN derives org + gateway; assorted problem settings.
	t.Setenv("CURLIX_AGENT_KEY", "curlix://org-1:tok@enroll.example.com:8010")
	t.Setenv("CURLIX_AGENT_MODE", "tunnel")
	t.Setenv("CURLIX_AGENT_DB_TYPE", "oracle")
	t.Setenv("CURLIX_AGENT_MASK_MODE", "off")
	t.Setenv("CURLIX_AGENT_INSECURE", "1")
	t.Setenv("CURLIX_AGENT_LISTEN", "not a hostport")
	t.Setenv("CURLIX_AGENT_HTTP_LISTENERS", "not json")
	caPath := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caPath, []byte("pem"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CURLIX_AGENT_CA_BUNDLE_FILE", caPath)
	t.Setenv("CURLIX_AGENT_PII_OVERLAY_FILE", filepath.Join(t.TempDir(), "missing.yaml"))
	checks := Doctor(RoleAgent)
	covCheck(t, checks, "identity key", "ok")
	covCheck(t, checks, "gateway address", "ok")
	covCheck(t, checks, "db type", "error")
	covCheck(t, checks, "masking", "warn")
	covCheck(t, checks, "tls", "warn")
	covCheck(t, checks, "listen", "error")
	covCheck(t, checks, "http listeners", "error")
	covCheck(t, checks, "ca bundle file", "ok")
	covCheck(t, checks, "masking overlay file", "error")

	// Valid listeners JSON parses.
	t.Setenv("CURLIX_AGENT_HTTP_LISTENERS", `[{"name":"api","listen":"127.0.0.1:9000"}]`)
	covCheck(t, Doctor(RoleAgent), "http listeners", "ok")
	// Invalid mask mode.
	t.Setenv("CURLIX_AGENT_MASK_MODE", "sometimes")
	covCheck(t, Doctor(RoleAgent), "masking", "error")
}

func TestCoverage100DoctorAgentBrokenKey(t *testing.T) {
	covCleanEnv(t)
	t.Setenv("CURLIX_AGENT_KEY", "not-a-dsn")
	t.Setenv("CURLIX_AGENT_MODE", "sideways")
	checks := Doctor(RoleAgent)
	covCheck(t, checks, "identity key", "error")
	covCheck(t, checks, "agent mode", "error")
	covCheck(t, checks, "org id", "warn")

	// Tunnel with no gateway anywhere.
	t.Setenv("CURLIX_AGENT_KEY", "")
	os.Unsetenv("CURLIX_AGENT_KEY")
	t.Setenv("CURLIX_AGENT_MODE", "tunnel")
	t.Setenv("CURLIX_AGENT_TOKEN", "tok")
	covCheck(t, Doctor(RoleAgent), "gateway address", "error")
	// Explicit gateway address is checked and ok.
	t.Setenv("CURLIX_AGENT_GATEWAY", "enroll.example.com:8010")
	covCheck(t, Doctor(RoleAgent), "gateway address", "ok")
}

func TestCoverage100DoctorConflictsAndFile(t *testing.T) {
	covCleanEnv(t)
	// Loaded YAML with a warning.
	path := writeTemp(t, "env:\n  CURLIX_AGENT_TOKEN: inline-secret\n")
	if err := LoadConfigFile(path); err != nil {
		t.Fatal(err)
	}
	checks := Doctor(RoleAgent)
	covCheck(t, checks, "config file", "ok")
	covCheck(t, checks, "config warning", "warn")
	for _, c := range checks {
		if c.Name == "config file" && c.Detail != path {
			t.Fatalf("config file detail: %+v", c)
		}
	}
}

func TestCoverage100DoctorGatewayAndUnknown(t *testing.T) {
	covCleanEnv(t)
	checks := Doctor(RoleGateway)
	covCheck(t, checks, "agent listen", "ok")
	covCheck(t, checks, "control plane", "warn")
	covCheck(t, checks, "agent mTLS CA", "warn")

	t.Setenv("CURLIX_GATEWAY_AGENT_LISTEN", "nope")
	t.Setenv("CURLIX_GATEWAY_CONTROL_PLANE_URL", "https://cp.internal")
	checks = Doctor(RoleGateway)
	covCheck(t, checks, "agent listen", "error")
	covCheck(t, checks, "control plane", "error")

	t.Setenv("CURLIX_GATEWAY_CONTROL_PLANE_TOKEN", "tok")
	t.Setenv("CURLIX_GATEWAY_MTLS_CA_BUNDLE_FILE", filepath.Join(t.TempDir(), "missing.pem"))
	t.Setenv("CURLIX_GATEWAY_CLIENTS", "not json")
	t.Setenv("CURLIX_GATEWAY_MUX_LISTEN", "bad addr")
	checks = Doctor(RoleGateway)
	covCheck(t, checks, "control plane", "ok")
	covCheck(t, checks, "agent mTLS CA", "ok")
	covCheck(t, checks, "clients", "error")
	covCheck(t, checks, "mux listen", "error")
	covCheck(t, checks, "mtls ca bundle file", "error")

	t.Setenv("CURLIX_GATEWAY_CLIENTS", `[{"addr":":9000","org_id":"o","target":"t"}]`)
	covCheck(t, Doctor(RoleGateway), "clients", "ok")

	covCheck(t, Doctor("wizard"), "role", "error")
}

func TestCoverage100NormalizeAgentMux(t *testing.T) {
	covCleanEnv(t)
	e := &Agent{
		GatewayAddr:      "enroll.example.com:8010",
		QueryTargetsJSON: `[{"name":"db"}]`,
	}
	NormalizeAgent(e)
	if !strings.Contains(e.QueryGateway, "gateway") || e.QueryEnrollGateway != e.QueryGateway {
		t.Fatalf("mux normalize: %+v", e)
	}
}

// TestCoverage100StatementGateYAMLFullAndSecretError: every
// statementGate field round-trips to the JSON env form, and an
// unresolvable approver-token secret ref fails the whole parse
// (fail closed, no half-written gate config).
func TestCoverage100StatementGateYAMLFullAndSecretError(t *testing.T) {
	covCleanEnv(t)
	t.Setenv("CURLIX_TEST_GATE_APPROVER", "approver-token-123456")
	values, _, _, err := ParseConfigYAML([]byte(`
agent:
  dbType: postgres
  statementGate:
    holdAt: 25
    blockAt: 90
    approverToken: {env: CURLIX_TEST_GATE_APPROVER}
    approverListen: 127.0.0.1:18090
    approvalTtl: 5m
    maxPending: 7
    storeDir: /var/lib/curlix/approvals
`))
	if err != nil {
		t.Fatal(err)
	}
	gate := values["CURLIX_AGENT_STATEMENT_GATE"].value
	for _, want := range []string{`"holdAt":25`, `"blockAt":90`,
		`"approverToken":"approver-token-123456"`, `"approverListen":"127.0.0.1:18090"`,
		`"approvalTtl":"5m"`, `"maxPending":7`,
		`"storeDir":"/var/lib/curlix/approvals"`} {
		if !strings.Contains(gate, want) {
			t.Errorf("statement gate JSON missing %s: %s", want, gate)
		}
	}

	_, _, _, err = ParseConfigYAML([]byte(`
agent:
  dbType: postgres
  statementGate:
    holdAt: 25
    approverToken: {env: CURLIX_TEST_GATE_APPROVER_MISSING}
    approverListen: 127.0.0.1:18090
`))
	if err == nil || !strings.Contains(err.Error(), "agent.statementGate.approverToken") {
		t.Fatalf("missing approver secret must fail parse: %v", err)
	}
}

// TestCoverage100OverlayRuleKeepCharsBounds: keep_chars must be an
// int in 1..128; each invalid shape rejects only that rule. Single-key
// maps keep this deterministic (a multi-key invalid map rejects on
// whichever key map iteration visits first).
func TestCoverage100OverlayRuleKeepCharsBounds(t *testing.T) {
	for name, raw := range map[string]any{"zero": 0, "too large": 129, "not int": "six"} {
		v := map[string]any{"partial_mask": map[string]any{"keep_chars": raw}}
		if rule, ok := overlayRuleFromAny(v); ok {
			t.Errorf("keep_chars %s: accepted %+v", name, rule)
		}
	}
	rule, ok := overlayRuleFromAny(map[string]any{
		"partial_mask": map[string]any{"keep_chars": 4}})
	if !ok || !rule.Partial || rule.PartialKeepChars != 4 {
		t.Fatalf("valid keep_chars: %+v ok=%v", rule, ok)
	}
}
