package config

import (
	"os"
	"strings"
	"testing"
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
		"agent key":       {"CURLIX_AGENT_KEY", "curlix://org1:tok@enroll.example.com:8010?agent_id=a1", "gateway identity"},
		"gateway addr":    {"CURLIX_AGENT_GATEWAY", "enroll.example.com:8010", "gateway address"},
		"dispatch addr":   {"CURLIX_AGENT_GATEWAY_ADDR", "gateway.example.com:8010", "gateway address"},
		"native gateway":  {"CURLIX_AGENT_NATIVE_GATEWAY", "gateway.example.com:8010", "gateway address"},
		"control plane":   {"CURLIX_GATEWAY_CONTROL_PLANE_URL", "https://cp.example.com", "control plane"},
		"tunnel mode":     {"CURLIX_AGENT_MODE", "tunnel", "tunnel mode needs curlix agent"},
		"rdp":             {"CURLIX_AGENT_RDP_LISTENERS", `[{"name":"rdp","listen":"127.0.0.1:13389"}]`, "RDP needs curlix agent"},
		"grpc":            {"CURLIX_AGENT_GRPC_LISTENERS", `[{"name":"g","listen":"127.0.0.1:19090"}]`, "gRPC listeners need curlix agent"},
		"sql":             {"CURLIX_AGENT_SQL_LISTENERS", `[{"name":"s","listen":"127.0.0.1:19091"}]`, "SQL listeners need curlix agent"},
		"recording":       {"CURLIX_AGENT_RECORDING", `{"enabled":true,"dir":"/tmp/rec"}`, "recording/replay needs curlix agent"},
		"access grants":   {"CURLIX_AGENT_ACCESS_GRANTS", `{"enabled":true,"dir":"/tmp/grants"}`, "access grants need curlix agent"},
		"identity auth":   {"CURLIX_AGENT_AUTH", `{"listen":"127.0.0.1:18090"}`, "SAML/SCIM identity needs curlix agent"},
		"multi db target": {"CURLIX_AGENT_TARGETS", `[{"name":"a","addr":"db1:5432","db_type":"postgres"},{"name":"b","addr":"db2:5432","db_type":"postgres"}]`, "one native database listener per process"},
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
