// Package rdpproxy is a governed TCP proxy for RDP sessions.
//
// Scope, honestly: this is not an RDP protocol terminator. RDP
// payloads after connection setup are encrypted (TLS/CredSSP), so a
// proxy cannot decode keystrokes, screens, or clipboard without
// terminating the client's TLS with a trusted certificate — a
// different product decision. What this listener does govern:
//
//   - the cleartext connection-request phase (TPKT + X.224 +
//     RDP Negotiation Request, MS-RDPBCGR §2.2.1.1): the routing
//     cookie user (mstshash), requested security protocols, and
//     malformed handshakes are parsed before any byte reaches the
//     upstream;
//   - user allow/block lists and a require-NLA policy (CredSSP
//     protocol bits) enforced on that negotiation;
//   - session audit + recording metadata: who connected, from
//     where, which protocols were requested, duration, and byte
//     counts in each direction;
//   - idle and maximum session duration limits.
//
// Denied or malformed (in strict mode) connection requests never
// reach the upstream. Recording failure on an allow path refuses
// the session (fail closed).
package rdpproxy

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/curlix-io/curlix/internal/recording"
	"github.com/curlix-io/curlix/internal/statementgate"
)

// RDP negotiation requestedProtocols bits (MS-RDPBCGR §2.2.1.1.1).
const (
	ProtocolRDP       = 0x00000000
	ProtocolSSL       = 0x00000001
	ProtocolHybrid    = 0x00000002 // CredSSP (NLA)
	ProtocolRDSTLS    = 0x00000004
	ProtocolHybridEx  = 0x00000008 // CredSSP early user auth
	protocolKnownMask = ProtocolSSL | ProtocolHybrid | ProtocolRDSTLS | ProtocolHybridEx
)

// Config is one agent.rdpListeners[] entry (JSON in
// CURLIX_AGENT_RDP_LISTENERS).
type Config struct {
	Name     string `json:"name"`
	Listen   string `json:"listen"`
	Upstream string `json:"upstream"`
	// AllowedUsers / BlockedUsers are regex lists matched against
	// the mstshash cookie user. Blocked wins. A non-empty
	// AllowedUsers denies users that match none of it (including
	// connections with no cookie).
	AllowedUsers []string `json:"allowedUsers,omitempty"`
	BlockedUsers []string `json:"blockedUsers,omitempty"`
	// RequireNLA demands the CredSSP protocol bit in the
	// negotiation request.
	RequireNLA bool `json:"requireNla,omitempty"`
	// Strict refuses malformed connection requests instead of
	// proxying them with unknown metadata. Default true when
	// omitted from YAML; JSON carries the resolved value.
	Strict *bool `json:"strict,omitempty"`
	// HandshakeTimeout bounds reading the connection request
	// (default 10s). DialTimeout bounds the upstream dial
	// (default 10s). IdleTimeout closes idle sessions (default
	// off). MaxSessionDuration caps session length (default off).
	HandshakeTimeout   string `json:"handshakeTimeout,omitempty"`
	DialTimeout        string `json:"dialTimeout,omitempty"`
	IdleTimeout        string `json:"idleTimeout,omitempty"`
	MaxSessionDuration string `json:"maxSessionDuration,omitempty"`
	// MaxSessions caps concurrent sessions (default 64).
	MaxSessions int `json:"maxSessions,omitempty"`
}

// StrictOrDefault resolves strict mode (default true).
func (c Config) StrictOrDefault() bool { return c.Strict == nil || *c.Strict }

func (c Config) duration(field, raw string, def time.Duration) (time.Duration, error) {
	if strings.TrimSpace(raw) == "" {
		return def, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("rdp listener %q %s: %w", c.Name, field, err)
	}
	if d < 0 {
		return 0, fmt.Errorf("rdp listener %q %s must be >= 0", c.Name, field)
	}
	return d, nil
}

func (c Config) maxSessions() int {
	if c.MaxSessions == 0 {
		return 64
	}
	return c.MaxSessions
}

// Validate checks one listener config; problems are startup errors.
func (c Config) Validate() error {
	if strings.TrimSpace(c.Name) == "" {
		return errors.New("rdp listener name is required")
	}
	if strings.TrimSpace(c.Listen) == "" {
		return fmt.Errorf("rdp listener %q listen is required", c.Name)
	}
	if strings.TrimSpace(c.Upstream) == "" {
		return fmt.Errorf("rdp listener %q upstream is required", c.Name)
	}
	for _, p := range append(append([]string{}, c.AllowedUsers...), c.BlockedUsers...) {
		if _, err := regexp.Compile(p); err != nil {
			return fmt.Errorf("rdp listener %q user pattern %q: %w", c.Name, p, err)
		}
	}
	for field, raw := range map[string]string{
		"handshakeTimeout": c.HandshakeTimeout, "dialTimeout": c.DialTimeout,
		"idleTimeout": c.IdleTimeout, "maxSessionDuration": c.MaxSessionDuration,
	} {
		if _, err := c.duration(field, raw, 0); err != nil {
			return err
		}
	}
	if c.MaxSessions < 0 {
		return fmt.Errorf("rdp listener %q maxSessions must be >= 0", c.Name)
	}
	return nil
}

// ParseConfigs decodes CURLIX_AGENT_RDP_LISTENERS JSON.
func ParseConfigs(raw string) ([]Config, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var cfgs []Config
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfgs); err != nil {
		return nil, fmt.Errorf("rdp listeners config: %w", err)
	}
	seen := map[string]bool{}
	for _, c := range cfgs {
		if err := c.Validate(); err != nil {
			return nil, err
		}
		if seen[c.Name] {
			return nil, fmt.Errorf("rdp listener name %q is duplicated", c.Name)
		}
		seen[c.Name] = true
	}
	return cfgs, nil
}

// ConnectionRequest is the parsed cleartext handshake metadata.
type ConnectionRequest struct {
	// User is the mstshash cookie value ("" when absent).
	User string
	// RequestedProtocols is the negotiation bitmask; HasNegotiation
	// is false for requests without a negotiation block.
	RequestedProtocols uint32
	HasNegotiation     bool
	// Raw is the exact TPKT packet, forwarded verbatim upstream.
	Raw []byte
}

// ParseConnectionRequest parses one TPKT/X.224 Connection Request
// packet from r (bounded to 64KiB by the TPKT length field).
func ParseConnectionRequest(r io.Reader) (ConnectionRequest, error) {
	header := make([]byte, 4)
	if _, err := io.ReadFull(r, header); err != nil {
		return ConnectionRequest{}, fmt.Errorf("tpkt header: %w", err)
	}
	if header[0] != 0x03 || header[1] != 0x00 {
		return ConnectionRequest{}, errors.New("not a TPKT packet")
	}
	length := int(binary.BigEndian.Uint16(header[2:4]))
	if length < 11 {
		return ConnectionRequest{}, errors.New("tpkt packet too short")
	}
	body := make([]byte, length-4)
	if _, err := io.ReadFull(r, body); err != nil {
		return ConnectionRequest{}, fmt.Errorf("tpkt body: %w", err)
	}
	raw := append(header, body...)
	// X.224 Connection Request: LI, code 0xE0, dst-ref(2), src-ref(2),
	// class(1), then variable part (cookie and/or negotiation).
	li := int(body[0])
	if li+1 > len(body) || body[1] != 0xE0 {
		return ConnectionRequest{}, errors.New("not an X.224 connection request")
	}
	variable := body[7 : li+1]
	req := ConnectionRequest{Raw: raw}
	// Optional routing cookie: "Cookie: mstshash=<user>\r\n".
	if idx := bytes.Index(variable, []byte("\r\n")); idx >= 0 {
		line := string(variable[:idx])
		if strings.HasPrefix(line, "Cookie: mstshash=") {
			req.User = strings.TrimPrefix(line, "Cookie: mstshash=")
			variable = variable[idx+2:]
		}
	}
	// Optional RDP Negotiation Request: type 0x01, flags, length(2 LE)=8,
	// requestedProtocols(4 LE).
	if len(variable) >= 8 && variable[0] == 0x01 {
		if binary.LittleEndian.Uint16(variable[2:4]) != 8 {
			return ConnectionRequest{}, errors.New("malformed rdp negotiation request")
		}
		req.HasNegotiation = true
		req.RequestedProtocols = binary.LittleEndian.Uint32(variable[4:8])
	}
	return req, nil
}

// ProtocolNames renders a requestedProtocols bitmask for audit.
func ProtocolNames(mask uint32) []string {
	var names []string
	if mask&ProtocolSSL != 0 {
		names = append(names, "ssl")
	}
	if mask&ProtocolHybrid != 0 {
		names = append(names, "hybrid-nla")
	}
	if mask&ProtocolRDSTLS != 0 {
		names = append(names, "rdstls")
	}
	if mask&ProtocolHybridEx != 0 {
		names = append(names, "hybrid-ex")
	}
	if mask&^protocolKnownMask != 0 {
		names = append(names, "unknown")
	}
	if len(names) == 0 {
		names = append(names, "rdp")
	}
	return names
}

// Options wires shared agent services into a listener.
type Options struct {
	Audit    *slog.Logger
	Recorder *recording.Store
}

// Server is one governed RDP listener.
type Server struct {
	cfg      Config
	audit    *slog.Logger
	recorder *recording.Store
	allowed  []*regexp.Regexp
	blocked  []*regexp.Regexp
	sem      chan struct{}

	handshakeTimeout time.Duration
	dialTimeout      time.Duration
	idleTimeout      time.Duration
	maxDuration      time.Duration

	// dialUpstream is a seam for tests.
	dialUpstream func(addr string, timeout time.Duration) (net.Conn, error)
	now          func() time.Time
}

// Seams for fault-injection tests.
var (
	netListen = net.Listen
	netDial   = func(addr string, timeout time.Duration) (net.Conn, error) {
		return net.DialTimeout("tcp", addr, timeout)
	}
)

// New builds a Server without listening.
func New(cfg Config, opts Options) (*Server, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	audit := opts.Audit
	if audit == nil {
		audit = slog.Default()
	}
	s := &Server{
		cfg: cfg, audit: audit, recorder: opts.Recorder,
		sem:          make(chan struct{}, cfg.maxSessions()),
		dialUpstream: netDial,
		now:          time.Now,
	}
	for _, p := range cfg.AllowedUsers {
		s.allowed = append(s.allowed, regexp.MustCompile(p))
	}
	for _, p := range cfg.BlockedUsers {
		s.blocked = append(s.blocked, regexp.MustCompile(p))
	}
	s.handshakeTimeout, _ = cfg.duration("handshakeTimeout", cfg.HandshakeTimeout, 10*time.Second)
	s.dialTimeout, _ = cfg.duration("dialTimeout", cfg.DialTimeout, 10*time.Second)
	s.idleTimeout, _ = cfg.duration("idleTimeout", cfg.IdleTimeout, 0)
	s.maxDuration, _ = cfg.duration("maxSessionDuration", cfg.MaxSessionDuration, 0)
	return s, nil
}

// Run listens until ctx ends.
func (s *Server) Run(ctx context.Context) error {
	lis, err := netListen("tcp", s.cfg.Listen)
	if err != nil {
		return fmt.Errorf("rdp listener %q listen: %w", s.cfg.Name, err)
	}
	return s.Serve(ctx, lis)
}

// Serve accepts sessions on lis until ctx ends.
func (s *Server) Serve(ctx context.Context, lis net.Listener) error {
	go func() {
		<-ctx.Done()
		lis.Close()
	}()
	for {
		conn, err := lis.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("rdp listener %q accept: %w", s.cfg.Name, err)
		}
		select {
		case s.sem <- struct{}{}:
			go func() {
				defer func() { <-s.sem }()
				s.handleConn(ctx, conn)
			}()
		default:
			s.audit.Warn("rdp session refused: max sessions reached",
				"event", "rdp_proxy", "listener", s.cfg.Name,
				"remote", conn.RemoteAddr().String(), "decision", "deny_capacity")
			conn.Close()
		}
	}
}

// RunAll runs every configured listener until ctx ends or one fails.
func RunAll(ctx context.Context, cfgs []Config, opts Options) error {
	if len(cfgs) == 0 {
		<-ctx.Done()
		return nil
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	errCh := make(chan error, len(cfgs))
	for _, cfg := range cfgs {
		srv, err := New(cfg, opts)
		if err != nil {
			return err
		}
		go func() { errCh <- srv.Run(ctx) }()
	}
	err := <-errCh
	cancel()
	return err
}

// decide applies user lists and the NLA requirement. It returns a
// deny reason, or "" to allow.
func (s *Server) decide(req ConnectionRequest) string {
	for _, re := range s.blocked {
		if re.MatchString(req.User) {
			return "blocked user"
		}
	}
	if len(s.allowed) > 0 {
		ok := false
		for _, re := range s.allowed {
			if re.MatchString(req.User) {
				ok = true
			}
		}
		if !ok {
			return "user not allowed"
		}
	}
	if s.cfg.RequireNLA && req.RequestedProtocols&(ProtocolHybrid|ProtocolHybridEx) == 0 {
		return "nla required"
	}
	return ""
}

func (s *Server) handleConn(ctx context.Context, client net.Conn) {
	defer client.Close()
	remote := client.RemoteAddr().String()
	sessionID := "rdp-" + s.cfg.Name + "-" + statementgate.HashBytes([]byte(remote+s.now().UTC().Format(time.RFC3339Nano)))
	start := s.now()

	client.SetReadDeadline(s.now().Add(s.handshakeTimeout))
	var captured bytes.Buffer
	req, err := ParseConnectionRequest(io.TeeReader(client, &captured))
	client.SetReadDeadline(time.Time{})
	if err != nil {
		if s.cfg.StrictOrDefault() {
			s.audit.Info("rdp connection request refused", "event", "rdp_proxy",
				"listener", s.cfg.Name, "remote", remote,
				"decision", "deny_malformed", "error", err.Error())
			s.record(sessionID, "", "connect", "deny_malformed", "malformed connection request")
			return
		}
		// Non-strict: metadata unknown, policy lists cannot match a
		// user; RequireNLA still fails closed via decide().
		s.audit.Warn("rdp connection request unparsed (non-strict proxy)",
			"event", "rdp_proxy", "listener", s.cfg.Name, "remote", remote,
			"decision", "allow_unparsed", "error", err.Error())
		req = ConnectionRequest{Raw: captured.Bytes()}
	}
	if reason := s.decide(req); reason != "" {
		s.audit.Info("rdp session denied", "event", "rdp_proxy",
			"listener", s.cfg.Name, "remote", remote, "user", req.User,
			"protocols", ProtocolNames(req.RequestedProtocols),
			"decision", "block", "reason", reason)
		s.record(sessionID, req.User, "connect", "block", "rdp session denied: "+reason)
		return
	}
	summary := fmt.Sprintf("rdp session user=%s protocols=%s remote=%s",
		req.User, strings.Join(ProtocolNames(req.RequestedProtocols), ","), remote)
	if err := s.record(sessionID, req.User, "connect", "allow", summary); err != nil {
		s.audit.Error("rdp session refused: recording unavailable", "event", "rdp_proxy",
			"listener", s.cfg.Name, "remote", remote, "decision", "deny_recording",
			"error", err.Error())
		return
	}
	upstream, err := s.dialUpstream(s.cfg.Upstream, s.dialTimeout)
	if err != nil {
		s.audit.Error("rdp upstream dial failed", "event", "rdp_proxy",
			"listener", s.cfg.Name, "remote", remote, "user", req.User,
			"decision", "deny_upstream", "error", err.Error())
		s.record(sessionID, req.User, "connect", "deny_upstream", "upstream dial failed")
		return
	}
	defer upstream.Close()
	if len(req.Raw) > 0 {
		if _, err := upstream.Write(req.Raw); err != nil {
			s.audit.Error("rdp upstream write failed", "event", "rdp_proxy",
				"listener", s.cfg.Name, "remote", remote, "decision", "deny_upstream",
				"error", err.Error())
			return
		}
	}
	s.audit.Info("rdp session start", "event", "rdp_proxy",
		"listener", s.cfg.Name, "remote", remote, "user", req.User,
		"protocols", ProtocolNames(req.RequestedProtocols), "decision", "allow")

	if s.maxDuration > 0 {
		timer := time.AfterFunc(s.maxDuration, func() {
			client.Close()
			upstream.Close()
		})
		defer timer.Stop()
	}
	stop := context.AfterFunc(ctx, func() {
		client.Close()
		upstream.Close()
	})
	defer stop()

	var toUpstream, toClient int64
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		toUpstream = s.copyWithIdle(upstream, client)
		upstream.Close()
	}()
	go func() {
		defer wg.Done()
		toClient = s.copyWithIdle(client, upstream)
		client.Close()
	}()
	wg.Wait()

	duration := s.now().Sub(start)
	s.audit.Info("rdp session end", "event", "rdp_proxy",
		"listener", s.cfg.Name, "remote", remote, "user", req.User,
		"decision", "allow", "duration_ms", duration.Milliseconds(),
		"bytes_to_upstream", toUpstream, "bytes_to_client", toClient)
	s.record(sessionID, req.User, "disconnect", "allow",
		fmt.Sprintf("rdp session end duration_ms=%d bytes_to_upstream=%d bytes_to_client=%d",
			duration.Milliseconds(), toUpstream, toClient))
}

// copyWithIdle copies src->dst, refreshing the read deadline on
// every chunk when an idle timeout is configured.
func (s *Server) copyWithIdle(dst, src net.Conn) int64 {
	buf := make([]byte, 32<<10)
	var total int64
	for {
		if s.idleTimeout > 0 {
			src.SetReadDeadline(s.now().Add(s.idleTimeout))
		}
		n, err := src.Read(buf)
		if n > 0 {
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return total
			}
			total += int64(n)
		}
		if err != nil {
			return total
		}
	}
}

func (s *Server) record(sessionID, user, action, decision, summary string) error {
	if s.recorder == nil {
		return nil
	}
	_, err := s.recorder.Record(recording.Input{
		SessionID: sessionID, Actor: user, Resource: s.cfg.Name,
		Protocol: "rdp", Action: action, Decision: decision, Summary: summary,
	})
	return err
}
