// Package dispatch implements the SaaS-side AgentGateway and QueryGateway
// gRPC servicers in Go: bearer paths,
// enroll/renew + mTLS listeners + SNI mux.
//
// The Redis coordination contract is byte-compatible with the Python backend
// (same keys, channels and JSON record shapes), so the backend mint/admin
// REST and dispatch clients work against it directly.
package dispatch

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/curlix-io/curlix/internal/config"
)

// Config is read through internal/config resolution: CURLIX_GATEWAY_*
// (and CURLIX_AGENT_* for agent-dispatch names) first
// CURLIX_GATEWAY_*/CURLIX_AGENT_* names as aliases, then YAML.
type Config struct {
	AgentBearerPort int // CURLIX_AGENT_GATEWAY_BEARER_PORT (7102)
	QueryBearerPort int // CURLIX_GATEWAY_DISPATCH_BEARER_PORT (7202)

	// Data + enroll listeners. Note the asymmetry:
	// agent mTLS data plane (7100) + enroll (7101) open only when
	// AgentMTLSEnabled; query data (7200) is mTLS whenever a CA is
	// configured, enroll (7201) server-TLS. With no CA, a configured data
	// port is the plaintext bearer shape (gateway TLS assumed).
	AgentPort        int  // CURLIX_AGENT_GATEWAY_PORT (7100)
	AgentEnrollPort  int  // CURLIX_AGENT_ENROLL_PORT (7101)
	AgentMTLSEnabled bool // CURLIX_AGENT_MTLS_DATA_PLANE_ENABLED
	QueryPort        int  // CURLIX_GATEWAY_DISPATCH_PORT (7200)
	QueryEnrollPort  int  // CURLIX_GATEWAY_DISPATCH_ENROLL_PORT (7201)

	AgentCertTTLDays int // CURLIX_AGENT_CLIENT_CERT_TTL_DAYS, default 90
	QueryCertTTLDays int // CURLIX_GATEWAY_AGENT_CERT_TTL_DAYS, default 90

	// Hashed one-time enrollment token seeds (JSON list, seed shape:
	// [{token_sha256,tenant_id,agent_id|agent_id,not_after_unix}]).
	AgentEnrollmentTokens string // CURLIX_AGENT_ENROLLMENT_TOKENS
	QueryEnrollmentTokens string // CURLIX_GATEWAY_AGENT_ENROLLMENT_TOKENS

	// SNI mux: one public listener (8010) routing by ClientHello SNI + ALPN
	// without TLS termination — enroll.* -> agent dispatch, enroll.* +
	// ALPN curlix-native-tunnel -> native tunnel agent (internal), gateway.*
	// -> gateway dispatch. Canonical hosts enroll/gateway.curlix.io:8010 only.
	// Empty MuxListen = mux off, native agent keeps its configured listen.
	MuxListen       string            // CURLIX_GATEWAY_MUX_LISTEN or CURLIX_AGENT_MUX_PORT
	MuxRoutes       map[string]string // CURLIX_GATEWAY_MUX_ROUTES overrides: host-or-label=addr,...
	NativeAgentAddr string            // native tunnel agent internal addr (cmd sets from CURLIX_GATEWAY_AGENT_LISTEN)
	MuxMaxConns     int               // concurrent mux connections, default 1024

	AgentToken string // flat shared secret, CURLIX_AGENT_GATEWAY_TOKEN
	QueryToken string // CURLIX_GATEWAY_DISPATCH_TOKEN

	// Server TLS material. Explicit server cert wins; otherwise a cert is
	// auto-issued from the CA for GatewayDNS SANs; with neither, the bearer listener is plaintext (gateway TLS assumed), matching
	// plaintext shape.
	AgentCACertPEM, AgentCAKeyPEM         []byte
	AgentServerCertPEM, AgentServerKeyPEM []byte
	AgentGatewayDNS                       string
	QueryCACertPEM, QueryCAKeyPEM         []byte
	QueryServerCertPEM, QueryServerKeyPEM []byte
	QueryGatewayDNS                       string

	RedisURL  string // CURLIX_GATEWAY_REDIS_URL; empty = in-memory (tests/single-process)
	JWTSecret string // JWT_SECRET; signs/verifies Redis work/events envelopes (backend contract)
	ReplicaID string // CURLIX_GATEWAY_REPLICA_ID or hostname:pid:rand8, truncated 128

	RunEventTimeout   time.Duration // per-event, default 120s
	QueryEventTimeout time.Duration // per-event, default 300s
	TouchInterval     time.Duration // directory touch + Ping, default 20s
	DescribeTimeout   time.Duration // DescribeDatabaseConnection roundtrip, default 30s
}

func (c Config) Enabled() bool {
	return c.AgentBearerPort > 0 || c.QueryBearerPort > 0 ||
		c.AgentPort > 0 || c.AgentEnrollPort > 0 ||
		c.QueryPort > 0 || c.QueryEnrollPort > 0 || c.MuxListen != ""
}

// AgentCAConfigured / QueryCAConfigured report whether enroll/renew and
// mTLS are possible for each fleet (CA cert+key present; validity is checked
// at Start).
func (c Config) AgentCAConfigured() bool {
	return len(c.AgentCACertPEM) > 0 && len(c.AgentCAKeyPEM) > 0
}
func (c Config) QueryCAConfigured() bool {
	return len(c.QueryCACertPEM) > 0 && len(c.QueryCAKeyPEM) > 0
}

// envFirst resolves each name through CLI > CURLIX_AGENT_* env >
// env > YAML (internal/config), in the order given.
func envFirst(names ...string) string {
	for _, n := range names {
		if v := config.LookupEnv(n); v != "" {
			return v
		}
	}
	return ""
}

func envPort(names ...string) int {
	v := envFirst(names...)
	if v == "" {
		return 0
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 || n > 65535 {
		return 0
	}
	return n
}

func envPEM(pemName, fileName string) []byte {
	if v := config.LookupEnv(pemName); v != "" {
		return []byte(v)
	}
	if f := envFirst(fileName); f != "" {
		if b, err := os.ReadFile(f); err == nil {
			return b
		}
	}
	return nil
}

func envBool(names ...string) bool {
	switch strings.ToLower(envFirst(names...)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

func envDays(def int, names ...string) int {
	if v := envFirst(names...); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return def
}

func envSeconds(def int, names ...string) time.Duration {
	if v := envFirst(names...); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return time.Duration(n) * time.Second
		}
	}
	return time.Duration(def) * time.Second
}

// LoadConfig reads the dispatch env names; each CURLIX_AGENT_GATEWAY_*
// name falls back to its CURLIX_GATEWAY_* alias where one is listed, and each
// name also accepts its CURLIX_AGENT_* form via internal/config.
func LoadConfig() Config {
	c := Config{
		AgentBearerPort: envPort("CURLIX_AGENT_GATEWAY_BEARER_PORT", "CURLIX_GATEWAY_BEARER_PORT"),
		QueryBearerPort: envPort("CURLIX_GATEWAY_DISPATCH_BEARER_PORT"),
		AgentPort:       envPort("CURLIX_AGENT_GATEWAY_PORT", "CURLIX_GATEWAY_PORT"),
		AgentEnrollPort: envPort("CURLIX_AGENT_ENROLL_PORT", "CURLIX_AGENT_ENROLL_PORT"),
		AgentMTLSEnabled: envBool("CURLIX_AGENT_MTLS_DATA_PLANE_ENABLED",
			"CURLIX_AGENT_MTLS_DATA_PLANE_ENABLED"),
		QueryPort:             envPort("CURLIX_GATEWAY_DISPATCH_PORT"),
		QueryEnrollPort:       envPort("CURLIX_GATEWAY_DISPATCH_ENROLL_PORT"),
		AgentCertTTLDays:      envDays(90, "CURLIX_AGENT_CLIENT_CERT_TTL_DAYS", "CURLIX_AGENT_CLIENT_CERT_TTL_DAYS"),
		QueryCertTTLDays:      envDays(90, "CURLIX_GATEWAY_AGENT_CERT_TTL_DAYS"),
		AgentEnrollmentTokens: envFirst("CURLIX_AGENT_ENROLLMENT_TOKENS", "CURLIX_AGENT_ENROLLMENT_TOKENS"),
		QueryEnrollmentTokens: envFirst("CURLIX_GATEWAY_AGENT_ENROLLMENT_TOKENS"),
		DescribeTimeout:       envSeconds(30, "CURLIX_AGENT_DESCRIBE_TIMEOUT_SECONDS"),
		MuxMaxConns:           1024,
		AgentToken:            envFirst("CURLIX_AGENT_GATEWAY_TOKEN", "CURLIX_GATEWAY_TOKEN"),
		QueryToken:            envFirst("CURLIX_GATEWAY_DISPATCH_TOKEN"),
		RedisURL:              envFirst("CURLIX_GATEWAY_REDIS_URL"),
		JWTSecret:             envFirst("JWT_SECRET"),
		ReplicaID:             replicaIDFromEnv(),
		RunEventTimeout:       envSeconds(120, "CURLIX_AGENT_RUN_EVENT_TIMEOUT", "CURLIX_AGENT_RUN_EVENT_TIMEOUT"),
		QueryEventTimeout:     envSeconds(300, "CURLIX_GATEWAY_DISPATCH_EVENT_TIMEOUT"),
		TouchInterval:         20 * time.Second,
	}
	c.AgentCACertPEM = envPEM("CURLIX_AGENT_CA_CERT_PEM", "CURLIX_AGENT_CA_CERT_FILE")
	if len(c.AgentCACertPEM) == 0 {
		c.AgentCACertPEM = envPEM("CURLIX_AGENT_CA_CERT_PEM", "CURLIX_AGENT_CA_CERT_FILE")
	}
	c.AgentCAKeyPEM = envPEM("CURLIX_AGENT_CA_KEY_PEM", "CURLIX_AGENT_CA_KEY_FILE")
	if len(c.AgentCAKeyPEM) == 0 {
		c.AgentCAKeyPEM = envPEM("CURLIX_AGENT_CA_KEY_PEM", "CURLIX_AGENT_CA_KEY_FILE")
	}
	c.AgentServerCertPEM = envPEM("CURLIX_AGENT_SERVER_CERT_PEM", "CURLIX_AGENT_SERVER_CERT_FILE")
	if len(c.AgentServerCertPEM) == 0 {
		c.AgentServerCertPEM = envPEM("CURLIX_AGENT_SERVER_CERT_PEM", "CURLIX_AGENT_SERVER_CERT_FILE")
	}
	c.AgentServerKeyPEM = envPEM("CURLIX_AGENT_SERVER_KEY_PEM", "CURLIX_AGENT_SERVER_KEY_FILE")
	if len(c.AgentServerKeyPEM) == 0 {
		c.AgentServerKeyPEM = envPEM("CURLIX_AGENT_SERVER_KEY_PEM", "CURLIX_AGENT_SERVER_KEY_FILE")
	}
	c.AgentGatewayDNS = envFirst("CURLIX_AGENT_GATEWAY_DNS", "CURLIX_GATEWAY_DNS")
	// Query CA falls back to the agent/curlix CA.
	c.QueryCACertPEM = envPEM("CURLIX_GATEWAY_DISPATCH_CA_CERT_PEM", "CURLIX_GATEWAY_DISPATCH_CA_CERT_FILE")
	if len(c.QueryCACertPEM) == 0 {
		c.QueryCACertPEM = c.AgentCACertPEM
	}
	c.QueryCAKeyPEM = envPEM("CURLIX_GATEWAY_DISPATCH_CA_KEY_PEM", "CURLIX_GATEWAY_DISPATCH_CA_KEY_FILE")
	if len(c.QueryCAKeyPEM) == 0 {
		c.QueryCAKeyPEM = c.AgentCAKeyPEM
	}
	c.QueryServerCertPEM = envPEM("CURLIX_GATEWAY_DISPATCH_SERVER_CERT_PEM", "CURLIX_GATEWAY_DISPATCH_SERVER_CERT_FILE")
	c.QueryServerKeyPEM = envPEM("CURLIX_GATEWAY_DISPATCH_SERVER_KEY_PEM", "CURLIX_GATEWAY_DISPATCH_SERVER_KEY_FILE")
	c.QueryGatewayDNS = envFirst("CURLIX_GATEWAY_DISPATCH_DNS")
	if c.QueryGatewayDNS == "" {
		c.QueryGatewayDNS = c.AgentGatewayDNS
	}
	c.MuxListen = envFirst("CURLIX_GATEWAY_MUX_LISTEN")
	if c.MuxListen == "" {
		if port := envPort("CURLIX_AGENT_MUX_PORT", "CURLIX_GATEWAY_MUX_PORT"); port > 0 {
			c.MuxListen = fmt.Sprintf(":%d", port)
		}
	}
	if raw := envFirst("CURLIX_GATEWAY_MUX_ROUTES"); raw != "" {
		c.MuxRoutes = map[string]string{}
		for _, pair := range strings.Split(raw, ",") {
			k, v, ok := strings.Cut(strings.TrimSpace(pair), "=")
			if ok && strings.TrimSpace(k) != "" && strings.TrimSpace(v) != "" {
				c.MuxRoutes[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
			}
		}
	}
	if v := envFirst("CURLIX_GATEWAY_MUX_MAX_CONNS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			c.MuxMaxConns = n
		}
	}
	return c
}

func replicaIDFromEnv() string {
	if v := envFirst("CURLIX_GATEWAY_REPLICA_ID"); v != "" {
		if len(v) > 128 {
			v = v[:128]
		}
		return v
	}
	host, _ := os.Hostname()
	var b [4]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("%s:%d:%s", host, os.Getpid(), hex.EncodeToString(b[:]))
}

func newSessionID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
