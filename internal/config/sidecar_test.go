package config

import (
	"os"
	"strings"
	"testing"

	"github.com/curlix-io/curlix/internal/tunnel"
)

// clearCurlixEnv removes ambient CURLIX_* variables for one test.
func clearCurlixEnv(t *testing.T) {
	t.Helper()
	for _, kv := range os.Environ() {
		name, value, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(name, "CURLIX_") {
			os.Unsetenv(name)
			t.Cleanup(func() { os.Setenv(name, value) })
		}
	}
}

func doctorErrors(checks []Check) []string {
	var out []string
	for _, c := range checks {
		if c.Status == "error" {
			out = append(out, c.Name+": "+c.Detail)
		}
	}
	return out
}

const sidecarPostgresYAML = `
log_level: info
mask:
  mode: strict
  entities: [EMAIL_ADDRESS, US_SSN]
policy:
  hold_at: 50
  block_at: 90
listeners:
  - name: localdb
    protocol: postgres
    listen: 127.0.0.1:15432
    upstream: db.internal:5432
`

func TestSidecarRoleAndInference(t *testing.T) {
	if got, ok := NormalizeRole(" Sidecar "); !ok || got != RoleSidecar {
		t.Fatalf("NormalizeRole(sidecar) = %q,%v", got, ok)
	}
	clearCurlixEnv(t)
	for name, tc := range map[string]struct{ yaml, want string }{
		"listener only is sidecar":  {sidecarPostgresYAML, RoleSidecar},
		"http listener is sidecar":  {"agent:\n  httpListeners:\n    - name: api\n      listen: 127.0.0.1:18080\n      upstream: http://127.0.0.1:18081\n", RoleSidecar},
		"identity is agent":         {"identity:\n  orgId: org1\nlisteners:\n  - protocol: postgres\n    listen: 127.0.0.1:15432\n    upstream: db.internal:5432\n", RoleAgent},
		"gateway addr is agent":     {"gateway:\n  addr: enroll.example.com:8010\n", RoleAgent},
		"gateway listen is gateway": {"gateway:\n  agentListen: \":8010\"\n", RoleGateway},
		"control plane is gateway":  {"controlPlane:\n  url: https://cp.example.com\n", RoleGateway},
	} {
		ResetResolutionForTest()
		if err := LoadConfigFile(writeTemp(t, tc.yaml)); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := YAMLRole(); got != tc.want {
			t.Errorf("%s: YAMLRole = %q, want %q", name, got, tc.want)
		}
	}
	ResetResolutionForTest()
}

func TestSidecarDoctorValidWithoutGateway(t *testing.T) {
	clearCurlixEnv(t)
	ResetResolutionForTest()
	defer ResetResolutionForTest()
	if err := LoadConfigFile(writeTemp(t, sidecarPostgresYAML)); err != nil {
		t.Fatal(err)
	}
	if errs := doctorErrors(Doctor(RoleSidecar)); len(errs) != 0 {
		t.Fatalf("sidecar postgres config must validate with no gateway/key: %v", errs)
	}
	cfg := LoadAgent()
	if cfg.GatewayAddr != "" || cfg.QueryGateway != "" || !cfg.NativeProxyEnabled() {
		t.Fatalf("sidecar cfg gateway=%q query=%q native=%v", cfg.GatewayAddr, cfg.QueryGateway, cfg.NativeProxyEnabled())
	}
}

func TestSidecarDoctorFailsClosed(t *testing.T) {
	clearCurlixEnv(t)
	cases := map[string]struct{ env, value, want string }{
		"agent key":                 {"CURLIX_AGENT_KEY", "curlix://org1:tok@enroll.example.com:8010?agent_id=a1", "gateway identity"},
		"gateway addr":              {"CURLIX_AGENT_GATEWAY", "enroll.example.com:8010", "gateway address"},
		"dispatch addr":             {"CURLIX_AGENT_GATEWAY_ADDR", "gateway.example.com:8010", "gateway address"},
		"native gateway":            {"CURLIX_AGENT_NATIVE_GATEWAY", "gateway.example.com:8010", "gateway address"},
		"control plane":             {"CURLIX_GATEWAY_CONTROL_PLANE_URL", "https://cp.example.com", "control plane"},
		"tunnel mode":               {"CURLIX_AGENT_MODE", "tunnel", "tunnel mode needs curlix agent"},
		"rdp":                       {"CURLIX_AGENT_RDP_LISTENERS", `[{"name":"rdp","listen":"127.0.0.1:13389"}]`, "RDP needs curlix agent"},
		"grpc":                      {"CURLIX_AGENT_GRPC_LISTENERS", `[{"name":"g","listen":"127.0.0.1:19090"}]`, "gRPC listeners need curlix agent"},
		"sql":                       {"CURLIX_AGENT_SQL_LISTENERS", `[{"name":"s","listen":"127.0.0.1:19091"}]`, "SQL listeners need curlix agent"},
		"recording":                 {"CURLIX_AGENT_RECORDING", `{"enabled":true,"dir":"/tmp/rec"}`, "recording/replay needs curlix agent"},
		"access grants":             {"CURLIX_AGENT_ACCESS_GRANTS", `{"enabled":true,"dir":"/tmp/grants"}`, "access grants need curlix agent"},
		"identity auth":             {"CURLIX_AGENT_AUTH", `{"listen":"127.0.0.1:18090"}`, "SAML/SCIM identity needs curlix agent"},
		"multi db target no listen": {"CURLIX_AGENT_TARGETS", `[{"name":"a","addr":"db1:5432","db_type":"postgres"},{"name":"b","addr":"db2:5432","db_type":"postgres"}]`, "needs a listen address"},
	}
	for name, tc := range cases {
		ResetResolutionForTest()
		if err := LoadConfigFile(writeTemp(t, sidecarPostgresYAML)); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		t.Setenv(tc.env, tc.value)
		errs := strings.Join(doctorErrors(Doctor(RoleSidecar)), "\n")
		if !strings.Contains(errs, tc.want) {
			t.Errorf("%s: sidecar doctor errors %q, want containing %q", name, errs, tc.want)
		}
		if strings.Contains(errs, "tok@") {
			t.Errorf("%s: doctor leaked secret: %q", name, errs)
		}
		os.Unsetenv(tc.env)
	}
	// No listener at all is an error in sidecar, only a warning in agent.
	ResetResolutionForTest()
	defer ResetResolutionForTest()
	if errs := strings.Join(doctorErrors(Doctor(RoleSidecar)), "\n"); !strings.Contains(errs, "sidecar needs at least one listener") {
		t.Fatalf("empty sidecar must fail closed: %q", errs)
	}
	if errs := doctorErrors(Doctor(RoleAgent)); len(errs) != 0 {
		t.Fatalf("empty agent config stays warning-only: %v", errs)
	}
	// The same gateway config is valid for the agent fallback.
	t.Setenv("CURLIX_AGENT_GATEWAY", "enroll.example.com:8010")
	if errs := doctorErrors(Doctor(RoleAgent)); len(errs) != 0 {
		t.Fatalf("agent with gateway must validate: %v", errs)
	}
}

func TestSidecarMultiListenersValidate(t *testing.T) {
	clearCurlixEnv(t)
	ResetResolutionForTest()
	defer ResetResolutionForTest()
	yaml := "log_level: info\nmask:\n  mode: strict\npolicy:\n  hold_at: 50\n  block_at: 90\nlisteners:\n  - {name: orders, protocol: postgres, listen: 127.0.0.1:15432, upstream: db.internal:5432}\n  - {name: events, protocol: mongodb, listen: 127.0.0.1:27018, upstream: mongo.internal:27017}\n  - {name: billing, protocol: mysql, listen: 127.0.0.1:13306, upstream: mysql.internal:3306}\n"
	if err := LoadConfigFile(writeTemp(t, yaml)); err != nil {
		t.Fatal(err)
	}
	if errs := doctorErrors(Doctor(RoleSidecar)); len(errs) != 0 {
		t.Fatalf("multi-listener sidecar must validate: %v", errs)
	}
	cfg := LoadAgent()
	if !cfg.NativeProxyEnabled() {
		t.Fatal("multi-listener sidecar must enable the native proxy")
	}
	if len(cfg.NativeProxy.Targets) != 3 {
		t.Fatalf("targets = %d, want 3", len(cfg.NativeProxy.Targets))
	}
	wantListen := map[string]string{"orders": "127.0.0.1:15432", "events": "127.0.0.1:27018", "billing": "127.0.0.1:13306"}
	for _, target := range cfg.NativeProxy.Targets {
		if wantListen[target.Name] != target.Listen {
			t.Errorf("target %s listen = %q, want %q", target.Name, target.Listen, wantListen[target.Name])
		}
	}
	// Duplicate listen address is rejected at parse time, fail closed.
	ResetResolutionForTest()
	dup := "listeners:\n  - {name: a, protocol: postgres, listen: 127.0.0.1:15432, upstream: db1.internal:5432}\n  - {name: b, protocol: postgres, listen: 127.0.0.1:15432, upstream: db2.internal:5432}\n"
	if err := LoadConfigFile(writeTemp(t, dup)); err == nil || !strings.Contains(err.Error(), "already used") {
		t.Fatalf("duplicate listen must fail closed, got %v", err)
	}
	// Duplicate listener name is rejected too.
	ResetResolutionForTest()
	dupName := "listeners:\n  - {name: db, protocol: postgres, listen: 127.0.0.1:15432, upstream: db1.internal:5432}\n  - {name: db, protocol: mysql, listen: 127.0.0.1:13306, upstream: db2.internal:3306}\n"
	if err := LoadConfigFile(writeTemp(t, dupName)); err == nil || !strings.Contains(err.Error(), "unique name") {
		t.Fatalf("duplicate listener name must fail closed, got %v", err)
	}
}

// TestSidecarMultiListenerCoverageBranches covers the fail-closed
// Doctor branches and the multi-target NativeProxyEnabled path where
// no single upstream is seeded.
func TestSidecarMultiListenerCoverageBranches(t *testing.T) {
	multi := Agent{NativeProxy: NativeProxy{Targets: []tunnel.Target{
		{Name: "orders", Addr: "db.internal:5432", DBType: "postgres", Listen: "127.0.0.1:15432"},
		{Name: "events", Addr: "mongo.internal:27017", DBType: "mongodb", Listen: "127.0.0.1:27018"},
	}}}
	if !multi.NativeProxyEnabled() {
		t.Fatal("multi-target listener config must enable the native proxy without a seeded upstream")
	}
	noListen := Agent{NativeProxy: NativeProxy{Targets: []tunnel.Target{
		{Name: "orders", Addr: "db.internal:5432", DBType: "postgres"},
	}}}
	if noListen.NativeProxyEnabled() {
		t.Fatal("target without a listen address must not enable the native proxy")
	}
	clearCurlixEnv(t)
	for name, tc := range map[string]struct{ targets, want string }{
		"unparseable":      {`[{`, "do not parse"},
		"missing addr":     {`[{"name":"a","db_type":"postgres","listen":"127.0.0.1:15432"},{"name":"b","addr":"db2:5432","db_type":"postgres","listen":"127.0.0.1:15433"}]`, "needs addr and db_type"},
		"duplicate listen": {`[{"name":"a","addr":"db1:5432","db_type":"postgres","listen":"127.0.0.1:15432"},{"name":"b","addr":"db2:5432","db_type":"postgres","listen":"127.0.0.1:15432"}]`, "share listen address"},
	} {
		ResetResolutionForTest()
		if err := LoadConfigFile(writeTemp(t, sidecarPostgresYAML)); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		t.Setenv("CURLIX_AGENT_TARGETS", tc.targets)
		errs := strings.Join(doctorErrors(Doctor(RoleSidecar)), "\n")
		if !strings.Contains(errs, tc.want) {
			t.Errorf("%s: doctor errors %q, want containing %q", name, errs, tc.want)
		}
		os.Unsetenv("CURLIX_AGENT_TARGETS")
	}
	ResetResolutionForTest()
}
