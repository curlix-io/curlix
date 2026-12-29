package config

import (
	"os"
	"strings"
	"testing"
)

const fleetYAMLBlock = `
control_plane:
  url: https://control.example.com
  enrollment_token: {env: CURLIX_ENROLLMENT_TOKEN}
  name: orders-db
`

func TestFleetConfigValidAndAbsent(t *testing.T) {
	clearCurlixEnv(t)
	ResetResolutionForTest()
	defer ResetResolutionForTest()
	// Absent: fully standalone, no fleet settings, sidecar valid.
	if err := LoadConfigFile(writeTemp(t, sidecarPostgresYAML)); err != nil {
		t.Fatal(err)
	}
	if settings, err := FleetSettings(); err != nil || settings != nil {
		t.Fatalf("absent control_plane: settings=%+v err=%v", settings, err)
	}
	// Valid block with defaults (heartbeat 30, config_pull true).
	t.Setenv("CURLIX_ENROLLMENT_TOKEN", "enroll-secret")
	ResetResolutionForTest()
	if err := LoadConfigFile(writeTemp(t, sidecarPostgresYAML+fleetYAMLBlock)); err != nil {
		t.Fatal(err)
	}
	if YAMLRole() != RoleSidecar {
		t.Fatalf("role = %q, want sidecar", YAMLRole())
	}
	settings, err := FleetSettings()
	if err != nil || settings == nil {
		t.Fatalf("FleetSettings: %+v %v", settings, err)
	}
	if settings.URL != "https://control.example.com" || settings.EnrollmentToken != "enroll-secret" ||
		settings.Name != "orders-db" || settings.HeartbeatSeconds != 30 || !settings.ConfigPull {
		t.Fatalf("settings = %+v", settings)
	}
	if errs := doctorErrors(Doctor(RoleSidecar)); len(errs) != 0 {
		t.Fatalf("sidecar doctor with fleet: %v", errs)
	}
	// Fleet is Sidecar-only.
	if errs := doctorErrors(Doctor(RoleAgent)); len(errs) == 0 || !strings.Contains(strings.Join(errs, " "), "Sidecar-only") {
		t.Fatalf("agent doctor should reject fleet: %v", errs)
	}
	if errs := doctorErrors(Doctor(RoleGateway)); len(errs) == 0 || !strings.Contains(strings.Join(errs, " "), "Sidecar-only") {
		t.Fatalf("gateway doctor should reject fleet: %v", errs)
	}
	// Explicit heartbeat/config_pull and loopback http are accepted.
	ResetResolutionForTest()
	yaml := sidecarPostgresYAML + `
control_plane:
  url: http://127.0.0.1:18099
  enrollment_token: {env: CURLIX_ENROLLMENT_TOKEN}
  heartbeat_seconds: 5
  config_pull: false
`
	if err := LoadConfigFile(writeTemp(t, yaml)); err != nil {
		t.Fatal(err)
	}
	settings, err = FleetSettings()
	if err != nil || settings.HeartbeatSeconds != 5 || settings.ConfigPull {
		t.Fatalf("explicit settings = %+v %v", settings, err)
	}
	// localhost http and file token reference.
	tokenFile := writeTemp(t, "file-secret\n")
	ResetResolutionForTest()
	yaml = sidecarPostgresYAML + "\ncontrol_plane:\n  url: http://localhost:18099\n  enrollment_token: {file: " + tokenFile + "}\n"
	if err := LoadConfigFile(writeTemp(t, yaml)); err != nil {
		t.Fatal(err)
	}
	if settings, err = FleetSettings(); err != nil || settings.EnrollmentToken != "file-secret" {
		t.Fatalf("file token settings = %+v %v", settings, err)
	}
	// control_plane alone still infers sidecar.
	ResetResolutionForTest()
	if _, role, _, err := ParseConfigYAML([]byte(fleetYAMLBlock)); err != nil || role != RoleSidecar {
		t.Fatalf("fleet-only role = %q err=%v", role, err)
	}
}

func TestFleetConfigRejected(t *testing.T) {
	clearCurlixEnv(t)
	t.Setenv("CURLIX_ENROLLMENT_TOKEN", "enroll-secret")
	for name, block := range map[string]string{
		"inline token": `
control_plane:
  url: https://control.example.com
  enrollment_token: inline-secret-value
`,
		"missing token": `
control_plane:
  url: https://control.example.com
`,
		"missing url": `
control_plane:
  enrollment_token: {env: CURLIX_ENROLLMENT_TOKEN}
`,
		"http non-loopback": `
control_plane:
  url: http://control.example.com
  enrollment_token: {env: CURLIX_ENROLLMENT_TOKEN}
`,
		"bad scheme": `
control_plane:
  url: ftp://control.example.com
  enrollment_token: {env: CURLIX_ENROLLMENT_TOKEN}
`,
		"no host": `
control_plane:
  url: https:///path
  enrollment_token: {env: CURLIX_ENROLLMENT_TOKEN}
`,
		"credentials in url": `
control_plane:
  url: https://user:pass@control.example.com
  enrollment_token: {env: CURLIX_ENROLLMENT_TOKEN}
`,
		"fragment in url": `
control_plane:
  url: https://control.example.com/#frag
  enrollment_token: {env: CURLIX_ENROLLMENT_TOKEN}
`,
		"unparseable url": `
control_plane:
  url: "https://exa mple.com"
  enrollment_token: {env: CURLIX_ENROLLMENT_TOKEN}
`,
		"heartbeat too small": `
control_plane:
  url: https://control.example.com
  enrollment_token: {env: CURLIX_ENROLLMENT_TOKEN}
  heartbeat_seconds: 4
`,
		"heartbeat too large": `
control_plane:
  url: https://control.example.com
  enrollment_token: {env: CURLIX_ENROLLMENT_TOKEN}
  heartbeat_seconds: 3601
`,
		"unknown field": `
control_plane:
  url: https://control.example.com
  enrollment_token: {env: CURLIX_ENROLLMENT_TOKEN}
  bogus: 1
`,
		"unset token env": `
control_plane:
  url: https://control.example.com
  enrollment_token: {env: CURLIX_ENROLLMENT_TOKEN_UNSET_XYZ}
`,
	} {
		ResetResolutionForTest()
		if _, _, _, err := ParseConfigYAML([]byte(sidecarPostgresYAML + block)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	ResetResolutionForTest()
}

func TestFleetSettingsEnvRevalidation(t *testing.T) {
	clearCurlixEnv(t)
	ResetResolutionForTest()
	defer ResetResolutionForTest()
	for name, raw := range map[string]string{
		"bad json":      "{nope",
		"unknown field": `{"url":"https://control.example.com","enrollment_token":"x","heartbeat_seconds":30,"config_pull":true,"bogus":1}`,
		"http remote":   `{"url":"http://control.example.com","enrollment_token":"x","heartbeat_seconds":30,"config_pull":true}`,
		"missing token": `{"url":"https://control.example.com","heartbeat_seconds":30,"config_pull":true}`,
		"bad heartbeat": `{"url":"https://control.example.com","enrollment_token":"x","heartbeat_seconds":1,"config_pull":true}`,
	} {
		os.Setenv(FleetEnvKey, raw)
		if _, err := FleetSettings(); err == nil {
			t.Errorf("%s: accepted", name)
		}
		// Doctor surfaces it as a sidecar error too.
		if errs := doctorErrors(Doctor(RoleSidecar)); len(errs) == 0 {
			t.Errorf("%s: doctor silent", name)
		}
		os.Unsetenv(FleetEnvKey)
	}
	// Resolved fields redact the fleet value.
	t.Setenv("CURLIX_ENROLLMENT_TOKEN", "enroll-secret")
	if err := LoadConfigFile(writeTemp(t, sidecarPostgresYAML+fleetYAMLBlock)); err != nil {
		t.Fatal(err)
	}
	for _, f := range ResolvedFields() {
		if f.Name == FleetEnvKey && f.Value != "<redacted>" {
			t.Fatalf("fleet value not redacted: %+v", f)
		}
		if strings.Contains(f.Value, "enroll-secret") {
			t.Fatalf("secret in resolved fields: %+v", f)
		}
	}
}
