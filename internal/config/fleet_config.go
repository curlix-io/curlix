package config

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strings"

	"github.com/curlix-io/curlix/internal/fleet"
)

// fleetYAML is the optional control_plane block: outbound-only fleet
// enrollment/heartbeat/config pull for the Sidecar. Absent means
// fully standalone. It is distinct from the gateway role's
// controlPlane section (Curlix Cloud control plane for the Gateway).
type fleetYAML struct {
	URL              string     `yaml:"url"`
	EnrollmentToken  *secretRef `yaml:"enrollment_token"`
	Name             string     `yaml:"name"`
	HeartbeatSeconds *int       `yaml:"heartbeat_seconds"`
	ConfigPull       *bool      `yaml:"config_pull"`
}

// FleetEnvKey carries the resolved control_plane block as JSON
// (including the enrollment token) from YAML parsing to startup.
// It is treated as secret everywhere: redacted in config print and
// inline-secret warnings apply under env:.
const FleetEnvKey = "CURLIX_AGENT_FLEET"

// validateFleetURL requires https, except http to a loopback host
// for local development. Credentials and fragments in the URL are
// rejected: the enrollment token travels in the enroll body, the
// fleet token in the Authorization header.
func validateFleetURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("control_plane.url: %w", err)
	}
	if u.Host == "" {
		return fmt.Errorf("control_plane.url %q: host is required", raw)
	}
	if u.User != nil {
		return fmt.Errorf("control_plane.url: credentials in the URL are not allowed")
	}
	if u.Fragment != "" {
		return fmt.Errorf("control_plane.url: fragment is not allowed")
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		host := u.Hostname()
		if host == "localhost" {
			return nil
		}
		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
			return nil
		}
		return fmt.Errorf("control_plane.url %q: http is only allowed for loopback (127.0.0.1/localhost); use https", raw)
	default:
		return fmt.Errorf("control_plane.url %q: scheme must be https (http only for loopback)", raw)
	}
}

// resolveFleet validates the control_plane block offline (no
// network) and resolves the enrollment token reference.
func resolveFleet(block *fleetYAML) (*fleet.Settings, error) {
	if strings.TrimSpace(block.URL) == "" {
		return nil, fmt.Errorf("control_plane.url is required when control_plane is set")
	}
	if err := validateFleetURL(block.URL); err != nil {
		return nil, err
	}
	if block.EnrollmentToken == nil {
		return nil, fmt.Errorf("control_plane.enrollment_token is required (an {env: NAME} or {file: /path} reference)")
	}
	token, err := block.EnrollmentToken.resolve()
	if err != nil {
		return nil, fmt.Errorf("control_plane.enrollment_token: %w", err)
	}
	heartbeat := 30
	if block.HeartbeatSeconds != nil {
		heartbeat = *block.HeartbeatSeconds
		if heartbeat < 5 || heartbeat > 3600 {
			return nil, fmt.Errorf("control_plane.heartbeat_seconds %d out of range 5..3600", heartbeat)
		}
	}
	pull := true
	if block.ConfigPull != nil {
		pull = *block.ConfigPull
	}
	return &fleet.Settings{
		URL:              strings.TrimSpace(block.URL),
		EnrollmentToken:  token,
		Name:             strings.TrimSpace(block.Name),
		HeartbeatSeconds: heartbeat,
		ConfigPull:       pull,
	}, nil
}

// marshalFleet encodes resolved fleet settings for FleetEnvKey.
func marshalFleet(block *fleetYAML) (string, error) {
	settings, err := resolveFleet(block)
	if err != nil {
		return "", err
	}
	b, _ := json.Marshal(settings) // plain strings/numbers/bools: cannot fail
	return string(b), nil
}

// FleetSettings returns the configured control_plane settings, or
// nil when absent (fully standalone). The value is re-validated so
// a hand-set CURLIX_AGENT_FLEET cannot bypass the URL/token rules.
func FleetSettings() (*fleet.Settings, error) {
	raw := LookupEnv(FleetEnvKey)
	if raw == "" {
		return nil, nil
	}
	var settings fleet.Settings
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&settings); err != nil {
		return nil, fmt.Errorf("%s: %w", FleetEnvKey, err)
	}
	if err := validateFleetURL(settings.URL); err != nil {
		return nil, err
	}
	if strings.TrimSpace(settings.EnrollmentToken) == "" {
		return nil, fmt.Errorf("control_plane.enrollment_token is required")
	}
	if settings.HeartbeatSeconds < 5 || settings.HeartbeatSeconds > 3600 {
		return nil, fmt.Errorf("control_plane.heartbeat_seconds %d out of range 5..3600", settings.HeartbeatSeconds)
	}
	return &settings, nil
}
