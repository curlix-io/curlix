package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Malformed JSON shapes, deep YAML nesting, sequence/alias handling,
// and the marshal seam: every normalize branch fails closed.
func TestNormalizeConfigMalformedShapes(t *testing.T) {
	for name, raw := range map[string]string{
		"json truncated key":   `{"a":1,`,
		"json truncated obj":   `{"a":1`,
		"json truncated arr":   `{"x-a":[1`,
		"json bad array value": `{"x-a":[1,}`,
		"json bad obj value":   `{"x-a":}`,
		"yaml deep nesting":    deepYAML(80),
		"yaml seq duplicate":   "listeners:\n  - {name: a, name: b}\n",
	} {
		if _, err := normalizeConfigRaw([]byte(raw), "curlix.json"); err == nil && !strings.HasPrefix(name, "yaml") {
			t.Errorf("%s accepted", name)
		}
		if _, err := normalizeConfigRaw([]byte(raw), "curlix.yaml"); err == nil {
			t.Errorf("%s accepted (yaml path)", name)
		}
	}
	// Alias nodes are visited (and their target stripped) even when
	// the alias sits under a schema key.
	out, err := normalizeConfigRaw([]byte(
		"mask: &m\n  mode: strict\n  x-note: hi\nobservability: *m\n"), "curlix.yaml")
	if err != nil {
		t.Fatalf("alias normalize: %v", err)
	}
	if strings.Contains(string(out), "x-note") {
		t.Fatalf("extension key inside anchored mapping kept: %s", out)
	}
	// Marshal failure is an error, never an empty config.
	old := yamlMarshal
	yamlMarshal = func(any) ([]byte, error) { return nil, errors.New("marshal boom") }
	defer func() { yamlMarshal = old }()
	if _, err := normalizeConfigRaw([]byte("log_level: info\n"), "curlix.yaml"); err == nil {
		t.Fatal("marshal failure accepted")
	}
}

func deepYAML(levels int) string {
	var b strings.Builder
	for i := 0; i < levels; i++ {
		b.WriteString(strings.Repeat("  ", i) + "a:\n")
	}
	b.WriteString(strings.Repeat("  ", levels) + "leaf: 1\n")
	return b.String()
}

// Trust file edge cases: unreadable entries, missing trailing
// newline, garbage DER, conflicting per-listener PEM, bad header
// names.
func TestTrustAndHeaderEdges(t *testing.T) {
	dir := t.TempDir()
	ca := testCAPEM(t, "ca", true, time.Now().Add(time.Hour))

	// CA file without trailing newline still loads (bundle is
	// newline-terminated for concatenation).
	noNL := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(noNL, []byte(strings.TrimRight(ca, "\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	pemText, err := readCAFilePEM(noNL, "trust.ca_file")
	if err != nil || !strings.HasSuffix(pemText, "\n") {
		t.Fatalf("no-newline CA: err=%v pem=%q", err, pemText)
	}

	// CA path that stats but cannot be read as a file (a
	// directory) fails closed.
	if _, err := readCAFilePEM(dir, "trust.ca_file"); err == nil {
		t.Fatal("directory as CA file accepted")
	}

	// Dangling symlink inside ca_dir fails closed.
	caDir := filepath.Join(dir, "cas")
	if err := os.Mkdir(caDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "gone.pem"), filepath.Join(caDir, "gone.pem")); err != nil {
		t.Fatal(err)
	}
	if _, err := loadTrustPEM(&trustYAML{CADir: caDir}); err == nil {
		t.Fatal("dangling ca_dir entry accepted")
	}

	// CERTIFICATE block with garbage DER is rejected.
	garbage := "-----BEGIN CERTIFICATE-----\nAAECAw==\n-----END CERTIFICATE-----\n"
	if err := validateCAPEM([]byte(garbage), "trust"); err == nil {
		t.Fatal("garbage DER certificate accepted")
	}

	// Per-listener upstreamCaPem that differs from trust conflicts.
	values := map[string]sourcedValue{
		"CURLIX_AGENT_HTTP_LISTENERS": {value: `[{"name":"a","upstreamCaPem":"other"}]`},
	}
	if err := injectTrustIntoListeners(values, ca); err == nil {
		t.Fatal("conflicting upstreamCaPem accepted")
	}

	// Header names: empty and over-long are invalid.
	if validHeaderName("") || validHeaderName(strings.Repeat("a", 129)) {
		t.Fatal("empty/over-long header name accepted")
	}
	raw := "telemetry:\n  endpoint: https://otel.internal:4318\n  headers:\n    " +
		strings.Repeat("a", 129) + ": {env: OTEL_X}\n"
	if _, _, _, err := ParseConfigYAML([]byte(raw)); err == nil {
		t.Fatal("over-long telemetry header name accepted in YAML")
	}
}

// Every set() conflict inside translateTrustTelemetryReload
// propagates: a conflicting earlier writer is a startup error,
// never a silent override.
func TestTranslateSetConflicts(t *testing.T) {
	dir := t.TempDir()
	caFile := filepath.Join(dir, "ca.pem")
	ca := testCAPEM(t, "ca", true, time.Now().Add(time.Hour))
	if err := os.WriteFile(caFile, []byte(ca), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OTEL_AUTH_COV", "Bearer <redacted>")
	enabled := true
	poll := 5
	ratio := 0.5
	full := nestedConfig{
		Trust:  &trustYAML{CAFile: caFile},
		Reload: &reloadYAML{Enabled: &enabled, PollSeconds: &poll},
		Telemetry: &telemetryYAML{
			Endpoint: "https://otel.internal:4318", ServiceName: "svc",
			SampleRatio: &ratio,
			Headers:     map[string]*secretRef{"Authorization": {Env: "OTEL_AUTH_COV"}},
		},
	}
	for _, failKey := range []string{
		"CURLIX_AGENT_TRUST_CA_PEM",
		"CURLIX_AGENT_UPSTREAM_TLS_CA_PEM",
		"CURLIX_AGENT_CONFIG_RELOAD_ENABLED",
		"CURLIX_AGENT_CONFIG_RELOAD_POLL_SECONDS",
		"CURLIX_AGENT_TELEMETRY_OTLP_ENDPOINT",
		"CURLIX_AGENT_TELEMETRY_SERVICE_NAME",
		"CURLIX_AGENT_TELEMETRY_SAMPLE_RATIO",
		"CURLIX_AGENT_TELEMETRY_OTLP_HEADERS",
	} {
		set := func(key, value, source string) error {
			if key == failKey {
				return errors.New("conflicting YAML values for " + key)
			}
			return nil
		}
		if err := translateTrustTelemetryReload(full, map[string]sourcedValue{}, set); err == nil {
			t.Errorf("set conflict on %s swallowed", failKey)
		}
	}
	// Sanity: the same config translates cleanly with a working set.
	set := func(key, value, source string) error { return nil }
	if err := translateTrustTelemetryReload(full, map[string]sourcedValue{}, set); err != nil {
		t.Fatalf("clean translate: %v", err)
	}
}

// Re-parsing normalized config failure is a startup error (seam:
// normalized bytes are machine-marshaled).
func TestParseConfigUnmarshalSeam(t *testing.T) {
	old := yamlUnmarshal
	yamlUnmarshal = func([]byte, any) error { return errors.New("unmarshal boom") }
	defer func() { yamlUnmarshal = old }()
	if _, _, _, err := ParseConfigYAML([]byte("log_level: info\n")); err == nil {
		t.Fatal("unmarshal failure accepted")
	}
}

// Doctor lists a plugin by module when it has no listen/path.
func TestDoctorPluginModuleName(t *testing.T) {
	ResetResolutionForTest()
	t.Cleanup(ResetResolutionForTest)
	t.Setenv("CURLIX_AGENT_PLUGINS", `[{"name":"guard","module":"guard.wasm"},{"name":"judge","url":"https://judge.internal"}]`)
	found := false
	for _, c := range Doctor(RoleAgent) {
		if c.Name == "plugins" && strings.Contains(c.Detail, "guard on guard.wasm") && strings.Contains(c.Detail, "judge on https://judge.internal") {
			found = true
		}
	}
	if !found {
		t.Fatalf("doctor checks: %+v", Doctor(RoleAgent))
	}
}

// A config of only extension keys parses to no values.
func TestParseConfigOnlyExtensions(t *testing.T) {
	values, _, _, err := ParseConfigYAML([]byte("x-note: hello\n"))
	if err != nil || len(values) != 0 {
		t.Fatalf("values=%v err=%v", values, err)
	}
}
