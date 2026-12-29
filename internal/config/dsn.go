package config

import (
	"encoding/base64"
	"fmt"
	"net/url"
	"strings"
)

// AgentKeyDSN is the decoded form of a CURLIX_AGENT_KEY connection string — one copy-pasteable value
// instead of six separate CURLIX_AGENT_* env vars for the common case, a pattern other access proxies
// use for their own equivalent single-value connection strings.
//
// Format: curlix://<org_id>:<enrollment_token>@enroll.curlix.io:8010[?agent_id=<id>&ca=<base64-pem>]
// (curlix:// scheme, agent_id= parameter).
// The host:port is the public SNI mux endpoint (enroll.* :8010). Canonical
// hosts are enroll.curlix.io:8010 and gateway.curlix.io:8010 only: gateway
// derives by swapping the enroll.* label for gateway.* on the same port
// (see muxAddr), and the native-proxy tunnel dials the enroll host itself
// presenting ALPN curlix-native-tunnel. A DSN without a port defaults :8010. The CA bundle, when present, is the mTLS trust
// root PEM standard-base64-encoded (it contains newlines and `+`/`/` bytes that don't survive
// unescaped in a URL query value) — the encode side must apply the same convention.
type AgentKeyDSN struct {
	OrgID           string
	EnrollmentToken string
	GatewayHost     string
	AgentID         string
	CABundlePEM     []byte
}

// parseAgentKey decodes a CURLIX_AGENT_KEY value. An empty input returns the zero value and no error —
// callers treat that as "no key provided," not a parse failure, so discrete CURLIX_AGENT_* vars keep
// working unchanged when CURLIX_AGENT_KEY is unset.
func parseAgentKey(raw string) (AgentKeyDSN, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return AgentKeyDSN{}, nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return AgentKeyDSN{}, fmt.Errorf("invalid identity key: %w", err)
	}
	if u.Scheme != "curlix" {
		return AgentKeyDSN{}, fmt.Errorf("invalid identity key: expected curlix:// scheme, got %q", u.Scheme)
	}
	if u.Host == "" {
		return AgentKeyDSN{}, fmt.Errorf("invalid identity key: missing gateway host")
	}
	// A query.* host is not a valid DSN host (the DSN host is the enroll.*
	// endpoint; dispatch derives gateway.* from it).
	if label, _, _ := strings.Cut(strings.ToLower(u.Hostname()), "."); label == "query" {
		return AgentKeyDSN{}, fmt.Errorf("invalid CURLIX_AGENT_KEY: query host is not valid, use enroll.curlix.io:8010")
	}
	if u.User == nil || u.User.Username() == "" {
		return AgentKeyDSN{}, fmt.Errorf("invalid identity key: missing org id")
	}
	token, _ := u.User.Password()
	q := u.Query()
	agentID := q.Get("agent_id")
	var caBundle []byte
	if rawCA := q.Get("ca"); rawCA != "" {
		caBundle, err = base64.StdEncoding.DecodeString(rawCA)
		if err != nil {
			return AgentKeyDSN{}, fmt.Errorf("invalid identity key: malformed ca parameter: %w", err)
		}
	}
	return AgentKeyDSN{
		OrgID:           u.User.Username(),
		EnrollmentToken: token,
		GatewayHost:     u.Host,
		AgentID:         agentID,
		CABundlePEM:     caBundle,
	}, nil
}

// hostPort appends the fixed port to a bare gateway host, or returns "" when host is empty.
func hostPort(host, port string) string {
	host = strings.TrimSpace(host)
	if host == "" {
		return ""
	}
	if strings.Contains(host, ":") {
		return host
	}
	return host + ":" + port
}

// muxAddr derives the SNI-mux endpoint for label (enroll|gateway) from the DSN
// host[:port]: enroll.curlix.io:8010 -> gateway.curlix.io:8010.
// A bare domain (curlix.io) gains the label; a custom host keeps its name and only
// gains the :8010 port when missing, so self-hosted gateways keep working.
func muxAddr(host, label string) string {
	host = strings.TrimSpace(host)
	if host == "" {
		return ""
	}
	name, port := host, "8010"
	if i := strings.LastIndex(host, ":"); i > 0 {
		name, port = host[:i], host[i+1:]
	}
	parts := strings.Split(name, ".")
	switch parts[0] {
	case "enroll", "gateway":
		parts[0] = label
		name = strings.Join(parts, ".")
	default:
		if len(parts) == 2 {
			name = label + "." + name
		}
	}
	return name + ":" + port
}

// bareBearerToken extracts the plain bearer credential from raw, which may be either a bare
// opaque token (returned unchanged — the bare CURLIX_AGENT_KEY/CURLIX_AGENT_TOKEN
// shape) or a full curlix://org:token@host?... DSN (its embedded token/password is returned
// instead). Every consumer of AgentKey/Token treats the value as an opaque bearer string
// presented verbatim to a backend that hashes and compares it — see gateway.ServeAgent's
// AgentAuthVerifier and the pii-overlay/masking-metrics poll — so a caller that set
// CURLIX_AGENT_KEY to the same DSN documented for CURLIX_AGENT_KEY (as
// curlix_agents.py's _curlix_agent_key does, for org/agent-id/CA derivation convenience) would
// otherwise present the whole DSN string as the bearer, which can never match what the backend
// minted (just the token). Returns raw unchanged if it doesn't parse as a curlix:// DSN at
// all, so an actual bare-token deployment is unaffected.
func bareBearerToken(raw string) string {
	key, err := parseAgentKey(raw)
	if err != nil || key.EnrollmentToken == "" {
		return raw
	}
	return key.EnrollmentToken
}
