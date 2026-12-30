// Package sshproxy is a governed SSH listener: it terminates the
// client SSH session, authenticates the caller, dials the upstream
// SSH server with agent-held credentials, and forwards session
// channels under policy.
//
// Policy per exec command and per interactive shell line:
//   - blockedPatterns / holdPatterns (regex) decide first;
//   - the local rules analyzer scores the command and configured
//     holdAt/blockAt thresholds tighten the decision;
//   - WASM safety rule plugins (when wired) can only tighten further;
//   - a hold goes through the shared statement gate approver flow
//     and the command never reaches the upstream until approved.
//
// Blocked exec commands are refused before any upstream channel is
// opened. Blocked interactive lines are interrupted (Ctrl-C) before
// the Enter that would run them is forwarded; the typed characters
// themselves were already echoed by the upstream shell, so shell
// safety rules are a safety net, not a secrecy boundary — exec and
// subsystem policy are the hard boundary. Port forwarding and agent
// forwarding are denied unless explicitly enabled.
//
// Every session, command decision, subsystem, and forwarding attempt
// is audited (hash + score + decision, never command text) and,
// when a recorder is wired, captured to the hash-chained session
// recording. Recording failure on an allow path blocks the command
// (fail closed), matching the statement gate.
package sshproxy

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/curlix-io/curlix/internal/analyzer"
	"github.com/curlix-io/curlix/internal/listeneropts"
	"github.com/curlix-io/curlix/internal/recording"
	"github.com/curlix-io/curlix/internal/safetyrules"
	"github.com/curlix-io/curlix/internal/statementgate"
	"github.com/curlix-io/curlix/internal/wasmplugin"
)

// Caller is one authenticated SSH identity.
type Caller struct {
	Name string `json:"name"`
	// AuthorizedKeys are OpenSSH public key lines accepted for
	// this caller.
	AuthorizedKeys []string `json:"authorizedKeys,omitempty"`
	// Password is the accepted password (secret ref in YAML).
	Password string `json:"password,omitempty"`
}

// Config is one agent.sshListeners[] entry (JSON in
// CURLIX_AGENT_SSH_LISTENERS).
type Config struct {
	listeneropts.Options
	Name   string `json:"name"`
	Listen string `json:"listen"`
	// Upstream is the SSH server host:port.
	Upstream string `json:"upstream"`
	// UpstreamUser / UpstreamPassword / UpstreamKeyFile are the
	// agent-held upstream credentials (never the caller's).
	UpstreamUser     string `json:"upstreamUser"`
	UpstreamPassword string `json:"upstreamPassword,omitempty"`
	UpstreamKeyFile  string `json:"upstreamKeyFile,omitempty"`
	// UpstreamHostKey is the pinned upstream host public key
	// (OpenSSH line). Required unless UpstreamInsecureSkipVerify
	// is set for local development.
	UpstreamHostKey            string   `json:"upstreamHostKey,omitempty"`
	UpstreamInsecureSkipVerify bool     `json:"upstreamInsecureSkipVerify,omitempty"`
	HostKeyFile                string   `json:"hostKeyFile,omitempty"`
	Callers                    []Caller `json:"callers"`
	// SafetyRules: regex lists matched against each command.
	BlockedPatterns []string `json:"blockedPatterns,omitempty"`
	HoldPatterns    []string `json:"holdPatterns,omitempty"`
	// RulePolicy is the global typed Safety Rule policy;
	// ssh_command and metadata rules judge every command, merged
	// with this listener's tighten-only policyOverride.
	RulePolicy safetyrules.Policy `json:"rulePolicy,omitempty"`
	// Analyzer thresholds (1..100); zero disables.
	HoldAt  int `json:"holdAt,omitempty"`
	BlockAt int `json:"blockAt,omitempty"`
	// Approver flow for holds (shared statement gate shape).
	ApproverToken  string `json:"approverToken,omitempty"`
	ApproverListen string `json:"approverListen,omitempty"`
	ApprovalTTL    string `json:"approvalTtl,omitempty"`
	MaxPending     int    `json:"maxPending,omitempty"`
	// AllowedSubsystems lists subsystem names that may pass
	// (e.g. "sftp"). Empty denies every subsystem.
	AllowedSubsystems []string `json:"allowedSubsystems,omitempty"`
	// AllowPortForward permits direct-tcpip channels.
	AllowPortForward bool `json:"allowPortForward,omitempty"`
	// DialTimeout bounds the upstream SSH handshake (default 10s).
	DialTimeout string `json:"dialTimeout,omitempty"`
	// MaxSessions caps concurrent client sessions (default 64).
	MaxSessions int `json:"maxSessions,omitempty"`
}

func (c Config) dialTimeout() (time.Duration, error) {
	if strings.TrimSpace(c.DialTimeout) == "" {
		return 10 * time.Second, nil
	}
	d, err := time.ParseDuration(c.DialTimeout)
	if err != nil {
		return 0, fmt.Errorf("ssh listener %q dialTimeout: %w", c.Name, err)
	}
	if d <= 0 {
		return 0, fmt.Errorf("ssh listener %q dialTimeout must be positive", c.Name)
	}
	return d, nil
}

func (c Config) maxSessions() int {
	if c.MaxSessions == 0 {
		return 64
	}
	return c.MaxSessions
}

func (c Config) needsGate() bool {
	return len(c.HoldPatterns) > 0 || c.HoldAt > 0 || !c.EffectivePolicy().Empty()
}

// EffectivePolicy is the global rule policy merged with this
// listener's tighten-only override.
func (c Config) EffectivePolicy() safetyrules.Policy {
	effective, _ := c.Options.EffectivePolicy(c.RulePolicy) // validated
	return effective
}

// Validate checks one listener config; problems are startup errors.
func (c Config) Validate() error {
	if strings.TrimSpace(c.Name) == "" {
		return errors.New("ssh listener name is required")
	}
	if strings.TrimSpace(c.Listen) == "" {
		return fmt.Errorf("ssh listener %q listen is required", c.Name)
	}
	if c.DownstreamTLS != nil {
		return fmt.Errorf("ssh listener %q downstreamTls does not apply (SSH is already encrypted)", c.Name)
	}
	if c.IdentityHeader != "" || c.CallerTokenHeader != "" || len(c.PassthroughUsers) > 0 {
		return fmt.Errorf("ssh listener %q identityHeader/callerTokenHeader/passthroughUsers apply to http/mcp listeners only", c.Name)
	}
	if c.GoogleIdentity != nil || c.MaskOverride != nil {
		return fmt.Errorf("ssh listener %q google_identity/mask_override apply to http/mcp listeners only", c.Name)
	}
	if _, err := c.Options.EffectivePolicy(c.RulePolicy); err != nil {
		return fmt.Errorf("ssh listener %q: %w", c.Name, err)
	}
	if c.CredentialPool != nil {
		if c.UpstreamUser != "" || c.UpstreamPassword != "" {
			return fmt.Errorf("ssh listener %q: set only one of upstreamUser/upstreamPassword or credentialPool", c.Name)
		}
		for _, cred := range c.CredentialPool.Credentials {
			if cred.Username == "" || cred.Password == "" {
				return fmt.Errorf("ssh listener %q credential_pool credential %q needs username and password", c.Name, cred.Name)
			}
		}
	}
	if err := c.Options.Validate(c.Listen); err != nil {
		return fmt.Errorf("ssh listener %q: %w", c.Name, err)
	}
	if strings.TrimSpace(c.Upstream) == "" {
		return fmt.Errorf("ssh listener %q upstream is required", c.Name)
	}
	if c.CredentialPool == nil && strings.TrimSpace(c.UpstreamUser) == "" {
		return fmt.Errorf("ssh listener %q upstreamUser is required", c.Name)
	}
	if c.CredentialPool == nil && c.UpstreamPassword == "" && c.UpstreamKeyFile == "" {
		return fmt.Errorf("ssh listener %q needs upstreamPassword or upstreamKeyFile", c.Name)
	}
	if c.UpstreamHostKey == "" && !c.UpstreamInsecureSkipVerify {
		return fmt.Errorf("ssh listener %q needs upstreamHostKey (or upstreamInsecureSkipVerify for local development only)", c.Name)
	}
	if len(c.Callers) == 0 {
		return fmt.Errorf("ssh listener %q needs at least one caller", c.Name)
	}
	seen := map[string]bool{}
	for _, caller := range c.Callers {
		if strings.TrimSpace(caller.Name) == "" {
			return fmt.Errorf("ssh listener %q caller name is required", c.Name)
		}
		if seen[caller.Name] {
			return fmt.Errorf("ssh listener %q caller %q is duplicated", c.Name, caller.Name)
		}
		seen[caller.Name] = true
		if len(caller.AuthorizedKeys) == 0 && caller.Password == "" {
			return fmt.Errorf("ssh listener %q caller %q needs authorizedKeys or password", c.Name, caller.Name)
		}
		for _, line := range caller.AuthorizedKeys {
			if _, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line)); err != nil {
				return fmt.Errorf("ssh listener %q caller %q authorized key: %w", c.Name, caller.Name, err)
			}
		}
	}
	for _, p := range append(append([]string{}, c.BlockedPatterns...), c.HoldPatterns...) {
		if _, err := regexp.Compile(p); err != nil {
			return fmt.Errorf("ssh listener %q pattern %q: %w", c.Name, p, err)
		}
	}
	if !(analyzer.Thresholds{HoldAt: c.HoldAt, BlockAt: c.BlockAt}).Validate() {
		return fmt.Errorf("ssh listener %q holdAt/blockAt must be 1..100 with holdAt below blockAt", c.Name)
	}
	if c.needsGate() {
		pol := c.EffectivePolicy()
		gateCfg := statementgate.Config{
			HoldAt: c.HoldAt, BlockAt: c.BlockAt, ApproverToken: c.ApproverToken,
			ApproverListen: c.ApproverListen, ApprovalTTL: c.ApprovalTTL,
			MaxPending: c.MaxPending, AllowForceOnly: true,
			Mode: pol.Mode, Rules: pol.Rules,
			// Deny/observe-only rules need no approver; Validate
			// still rejects hold rules/thresholds without one.
			ForceOnlyNoApprover: c.ApproverToken == "" && c.HoldAt == 0 && len(c.HoldPatterns) == 0 &&
				!pol.HasHoldFor(safetyrules.TypeSSHCommand, safetyrules.TypeMetadata, safetyrules.TypePII),
		}
		if err := gateCfg.Validate(); err != nil {
			return fmt.Errorf("ssh listener %q: %w", c.Name, err)
		}
	}
	if _, err := c.dialTimeout(); err != nil {
		return err
	}
	if c.MaxSessions < 0 {
		return fmt.Errorf("ssh listener %q maxSessions must be >= 0", c.Name)
	}
	return nil
}

// ParseConfigs decodes CURLIX_AGENT_SSH_LISTENERS JSON.
func ParseConfigs(raw string) ([]Config, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var cfgs []Config
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfgs); err != nil {
		return nil, fmt.Errorf("ssh listeners config: %w", err)
	}
	seen := map[string]bool{}
	for _, c := range cfgs {
		if err := c.Validate(); err != nil {
			return nil, err
		}
		if seen[c.Name] {
			return nil, fmt.Errorf("ssh listener name %q is duplicated", c.Name)
		}
		seen[c.Name] = true
	}
	return cfgs, nil
}

// Options wires shared agent services into a listener.
type Options struct {
	Audit    *slog.Logger
	Recorder *recording.Store
	Plugins  *wasmplugin.Set
}

// Server is one governed SSH listener.
type Server struct {
	cfg      Config
	audit    *slog.Logger
	recorder *recording.Store
	plugins  *wasmplugin.Set
	gate     *statementgate.Gate

	serverCfg   *ssh.ServerConfig
	clientCfg   *ssh.ClientConfig
	pool        *listeneropts.Pool
	keySigner   ssh.Signer
	dialTimeout time.Duration
	blocked     []*regexp.Regexp
	held        []*regexp.Regexp
	callers     map[string]Caller
	keyCallers  map[string]string // marshaled pubkey -> caller name
	sem         chan struct{}

	// dialUpstream is a seam for tests.
	dialUpstream func(addr string, cfg *ssh.ClientConfig) (*ssh.Client, error)
}

// Seams for fault-injection tests.
var (
	osReadFile       = os.ReadFile
	randReader       = rand.Reader
	netListen        = net.Listen
	sshDial          = ssh.Dial
	generateKey      = ed25519.GenerateKey
	newSignerFromKey = ssh.NewSignerFromKey
)

// New builds a Server (host key, upstream auth, gate) without
// listening.
func New(cfg Config, opts Options) (*Server, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	audit := opts.Audit
	if audit == nil {
		audit = slog.Default()
	}
	s := &Server{
		cfg: cfg, audit: audit, recorder: opts.Recorder, plugins: opts.Plugins,
		callers: map[string]Caller{}, keyCallers: map[string]string{},
		sem: make(chan struct{}, cfg.maxSessions()),
		dialUpstream: func(addr string, c *ssh.ClientConfig) (*ssh.Client, error) {
			return sshDial("tcp", addr, c)
		},
	}
	s.dialTimeout, _ = cfg.dialTimeout() // validated
	for _, p := range cfg.BlockedPatterns {
		s.blocked = append(s.blocked, regexp.MustCompile(p))
	}
	for _, p := range cfg.HoldPatterns {
		s.held = append(s.held, regexp.MustCompile(p))
	}
	for _, caller := range cfg.Callers {
		s.callers[caller.Name] = caller
		for _, line := range caller.AuthorizedKeys {
			pub, _, _, _, _ := ssh.ParseAuthorizedKey([]byte(line)) // validated
			s.keyCallers[string(pub.Marshal())] = caller.Name
		}
	}
	signer, err := s.hostSigner()
	if err != nil {
		return nil, err
	}
	s.serverCfg = &ssh.ServerConfig{
		PasswordCallback:  s.passwordAuth,
		PublicKeyCallback: s.publicKeyAuth,
		ServerVersion:     "SSH-2.0-curlix",
	}
	s.serverCfg.AddHostKey(signer)
	clientCfg, err := s.upstreamClientConfig()
	if err != nil {
		return nil, err
	}
	s.clientCfg = clientCfg
	if cfg.CredentialPool != nil {
		// Validate() above already accepted the pool config.
		s.pool, _ = listeneropts.NewPool(*cfg.CredentialPool, nil)
	}
	if cfg.needsGate() || opts.Plugins != nil {
		pol := cfg.EffectivePolicy()
		gate, err := statementgate.New(statementgate.Config{
			HoldAt: cfg.HoldAt, BlockAt: cfg.BlockAt,
			ApproverToken: cfg.ApproverToken, ApproverListen: cfg.ApproverListen,
			ApprovalTTL: cfg.ApprovalTTL, MaxPending: cfg.MaxPending,
			AllowForceOnly: true, Mode: pol.Mode, Rules: pol.Rules,
			ForceOnlyNoApprover: cfg.ApproverToken == "" && cfg.HoldAt == 0 && len(cfg.HoldPatterns) == 0 &&
				!pol.HasHoldFor(safetyrules.TypeSSHCommand, safetyrules.TypeMetadata, safetyrules.TypePII),
		}, audit, nil)
		// When only plugins are configured and no approver exists,
		// gate construction fails and s.gate stays nil: a plugin
		// hold then fails closed per command in authorize. When
		// hold patterns/thresholds are configured, Validate has
		// already enforced the approver, so construction succeeds.
		if err == nil {
			if len(cfg.Labels) > 0 {
				gate, _ = gate.WithListener(nil, cfg.Labels, statementgate.Config{})
			}
			s.gate = gate
		}
	}
	return s, nil
}

func (s *Server) hostSigner() (ssh.Signer, error) {
	if s.cfg.HostKeyFile != "" {
		raw, err := osReadFile(s.cfg.HostKeyFile)
		if err != nil {
			return nil, fmt.Errorf("ssh listener %q host key: %w", s.cfg.Name, err)
		}
		signer, err := ssh.ParsePrivateKey(raw)
		if err != nil {
			return nil, fmt.Errorf("ssh listener %q host key: %w", s.cfg.Name, err)
		}
		return signer, nil
	}
	_, priv, err := generateKey(randReader)
	if err != nil {
		return nil, fmt.Errorf("ssh listener %q host key generate: %w", s.cfg.Name, err)
	}
	signer, err := newSignerFromKey(priv)
	if err != nil {
		return nil, fmt.Errorf("ssh listener %q host key: %w", s.cfg.Name, err)
	}
	s.audit.Warn("ssh listener using ephemeral host key; set hostKeyFile for a stable identity",
		"event", "ssh_proxy", "listener", s.cfg.Name)
	return signer, nil
}

func (s *Server) upstreamClientConfig() (*ssh.ClientConfig, error) {
	var methods []ssh.AuthMethod
	if s.cfg.UpstreamPassword != "" {
		methods = append(methods, ssh.Password(s.cfg.UpstreamPassword))
	}
	if s.cfg.UpstreamKeyFile != "" {
		raw, err := osReadFile(s.cfg.UpstreamKeyFile)
		if err != nil {
			return nil, fmt.Errorf("ssh listener %q upstream key: %w", s.cfg.Name, err)
		}
		signer, err := ssh.ParsePrivateKey(raw)
		if err != nil {
			return nil, fmt.Errorf("ssh listener %q upstream key: %w", s.cfg.Name, err)
		}
		s.keySigner = signer
		methods = append(methods, ssh.PublicKeys(signer))
	}
	var hostKeyCallback ssh.HostKeyCallback
	var hostKeyAlgorithms []string
	if s.cfg.UpstreamInsecureSkipVerify {
		// Local development only; Validate requires the explicit flag.
		hostKeyCallback = ssh.InsecureIgnoreHostKey()
		s.audit.Warn("ssh listener upstream host key verification disabled (local development only)",
			"event", "ssh_proxy", "listener", s.cfg.Name)
	} else {
		pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(s.cfg.UpstreamHostKey))
		if err != nil {
			return nil, fmt.Errorf("ssh listener %q upstreamHostKey: %w", s.cfg.Name, err)
		}
		hostKeyCallback = ssh.FixedHostKey(pub)
		// Pin negotiation to the pinned key's algorithm family.
		// FixedHostKey alone only checks the key the upstream
		// chooses to present: a multi-key upstream (the common
		// OpenSSH default offers RSA, ECDSA, and Ed25519 host
		// keys) can negotiate a different key type than the
		// pinned one and every session then fails the host-key
		// check. Restricting HostKeyAlgorithms makes the
		// upstream present the pinned key or fail the handshake.
		hostKeyAlgorithms = pinnedHostKeyAlgorithms(pub)
	}
	return &ssh.ClientConfig{
		User:              s.cfg.UpstreamUser,
		Auth:              methods,
		HostKeyCallback:   hostKeyCallback,
		HostKeyAlgorithms: hostKeyAlgorithms,
		Timeout:           s.dialTimeout,
	}, nil
}

// pinnedHostKeyAlgorithms returns the host-key algorithms that can
// present pub. RSA keys are the one family whose signature
// algorithms differ from the key type: a pinned ssh-rsa key must
// also accept the rsa-sha2-* signature algorithms (RFC 8332), or
// modern OpenSSH upstreams that refuse SHA-1 ssh-rsa signatures
// could never present the pinned key. The presented key blob is
// still compared byte-for-byte by FixedHostKey.
func pinnedHostKeyAlgorithms(pub ssh.PublicKey) []string {
	switch pub.Type() {
	case ssh.KeyAlgoRSA:
		return []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA}
	case ssh.CertAlgoRSAv01:
		return []string{ssh.CertAlgoRSASHA512v01, ssh.CertAlgoRSASHA256v01, ssh.CertAlgoRSAv01}
	default:
		return []string{pub.Type()}
	}
}

func (s *Server) passwordAuth(meta ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
	caller, ok := s.callers[meta.User()]
	if !ok || caller.Password == "" || !constantTimeEqual(caller.Password, string(password)) {
		return nil, errors.New("permission denied")
	}
	return &ssh.Permissions{Extensions: map[string]string{"caller": caller.Name}}, nil
}

func (s *Server) publicKeyAuth(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
	name, ok := s.keyCallers[string(key.Marshal())]
	if !ok || name != meta.User() {
		return nil, errors.New("permission denied")
	}
	return &ssh.Permissions{Extensions: map[string]string{"caller": name}}, nil
}

func constantTimeEqual(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	var diff byte
	for i := 0; i < len(a); i++ {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}

// Run listens until ctx ends. The approver API (when a gate exists)
// runs alongside.
func (s *Server) Run(ctx context.Context) error {
	var lis net.Listener
	var err error
	if s.cfg.Options.NetworkOrDefault() == "unix" {
		lis, err = s.cfg.Options.ListenPlain(s.cfg.Listen)
	} else {
		lis, err = netListen("tcp", s.cfg.Listen)
	}
	if err != nil {
		return fmt.Errorf("ssh listener %q listen: %w", s.cfg.Name, err)
	}
	return s.Serve(ctx, lis)
}

// Serve accepts sessions on lis until ctx ends.
func (s *Server) Serve(ctx context.Context, lis net.Listener) error {
	lis = s.cfg.Options.Wrap(lis)
	if s.gate != nil {
		go func() {
			if err := s.gate.ServeApprover(ctx); err != nil && ctx.Err() == nil {
				s.audit.Error("ssh approver api ended", "event", "ssh_proxy",
					"listener", s.cfg.Name, "error", err.Error())
			}
		}()
	}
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
			return fmt.Errorf("ssh listener %q accept: %w", s.cfg.Name, err)
		}
		select {
		case s.sem <- struct{}{}:
			go func() {
				defer func() { <-s.sem }()
				s.handleConn(ctx, conn)
			}()
		default:
			s.audit.Warn("ssh session refused: max sessions reached",
				"event", "ssh_proxy", "listener", s.cfg.Name,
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

func (s *Server) handleConn(ctx context.Context, nConn net.Conn) {
	sconn, chans, reqs, err := ssh.NewServerConn(nConn, s.serverCfg)
	if err != nil {
		s.audit.Info("ssh handshake failed", "event", "ssh_proxy",
			"listener", s.cfg.Name, "remote", nConn.RemoteAddr().String(),
			"decision", "deny_auth")
		nConn.Close()
		return
	}
	caller := sconn.User()
	if sconn.Permissions != nil && sconn.Permissions.Extensions["caller"] != "" {
		caller = sconn.Permissions.Extensions["caller"]
	}
	sessionID := "ssh-" + s.cfg.Name + "-" + statementgate.HashBytes([]byte(sconn.SessionID()))
	s.record(sessionID, caller, "session", "allow", 0, "ssh session start")
	s.audit.Info("ssh session start", "event", "ssh_proxy", "listener", s.cfg.Name,
		"caller", caller, "remote", sconn.RemoteAddr().String(), "decision", "allow")

	clientCfg := s.clientCfg
	poolCred := ""
	if s.pool != nil {
		cred, err := s.pool.Next()
		if err != nil {
			s.audit.Error("ssh credential pool unavailable", "event", "ssh_proxy",
				"listener", s.cfg.Name, "caller", caller, "decision", "deny_credential_pool")
			s.record(sessionID, caller, "session", "deny_credential_pool", 0, "credential pool unavailable")
			sconn.Close()
			return
		}
		poolCred = cred.Name
		clone := *s.clientCfg
		clone.User = cred.Username
		clone.Auth = []ssh.AuthMethod{ssh.Password(cred.Password)}
		if s.keySigner != nil {
			clone.Auth = append(clone.Auth, ssh.PublicKeys(s.keySigner))
		}
		clientCfg = &clone
	}
	upstream, err := s.dialUpstream(s.cfg.Upstream, clientCfg)
	if err != nil {
		if poolCred != "" {
			s.pool.MarkFailure(poolCred)
		}
		s.audit.Error("ssh upstream dial failed", "event", "ssh_proxy",
			"listener", s.cfg.Name, "caller", caller, "decision", "deny_upstream",
			"error", err.Error())
		s.record(sessionID, caller, "session", "deny_upstream", 0, "upstream dial failed")
		sconn.Close()
		return
	}
	if poolCred != "" {
		s.pool.MarkSuccess(poolCred)
	}
	defer upstream.Close()
	go ssh.DiscardRequests(reqs)

	var wg sync.WaitGroup
	for chReq := range chans {
		switch chReq.ChannelType() {
		case "session":
			wg.Add(1)
			go func(req ssh.NewChannel) {
				defer wg.Done()
				s.handleSession(ctx, sessionID, caller, upstream, req)
			}(chReq)
		case "direct-tcpip":
			if !s.cfg.AllowPortForward {
				s.audit.Info("ssh port forward denied", "event", "ssh_proxy",
					"listener", s.cfg.Name, "caller", caller, "decision", "block",
					"action", "direct-tcpip")
				s.record(sessionID, caller, "direct-tcpip", "block", 0, "port forward denied")
				chReq.Reject(ssh.Prohibited, "port forwarding is disabled")
				continue
			}
			wg.Add(1)
			go func(req ssh.NewChannel) {
				defer wg.Done()
				s.handleForward(sessionID, caller, upstream, req)
			}(chReq)
		default:
			s.audit.Info("ssh channel denied", "event", "ssh_proxy",
				"listener", s.cfg.Name, "caller", caller, "decision", "block",
				"action", chReq.ChannelType())
			chReq.Reject(ssh.UnknownChannelType, "channel type not allowed")
		}
	}
	wg.Wait()
	s.record(sessionID, caller, "session", "allow", 0, "ssh session end")
	s.audit.Info("ssh session end", "event", "ssh_proxy", "listener", s.cfg.Name,
		"caller", caller, "decision", "allow")
}

func (s *Server) handleForward(sessionID, caller string, upstream *ssh.Client, req ssh.NewChannel) {
	upCh, upReqs, err := upstream.OpenChannel("direct-tcpip", req.ExtraData())
	if err != nil {
		s.record(sessionID, caller, "direct-tcpip", "deny_upstream", 0, "port forward upstream refused")
		req.Reject(ssh.ConnectionFailed, "upstream refused forwarding")
		return
	}
	ch, reqs, err := req.Accept()
	if err != nil {
		upCh.Close()
		return
	}
	s.record(sessionID, caller, "direct-tcpip", "allow", 0, "port forward opened")
	go ssh.DiscardRequests(reqs)
	go ssh.DiscardRequests(upReqs)
	proxyChannels(ch, upCh)
}

// decide applies patterns, analyzer thresholds, and plugins to one
// command. It returns the forced action for the gate plus the risk
// result; block decisions never reach the gate.
func (s *Server) decide(ctx context.Context, caller, command string) (analyzer.Action, analyzer.Result, string) {
	risk := analyzer.AnalyzeCommand(command)
	action := (analyzer.Thresholds{HoldAt: s.cfg.HoldAt, BlockAt: s.cfg.BlockAt}).Decide(risk.Score)
	reason := ""
	for _, re := range s.blocked {
		if re.MatchString(command) {
			action, reason = analyzer.ActionBlock, "blocked pattern"
		}
	}
	if action != analyzer.ActionBlock {
		for _, re := range s.held {
			if re.MatchString(command) && action == analyzer.ActionAllow {
				action, reason = analyzer.ActionHold, "held pattern"
			}
		}
	}
	if s.plugins != nil && action != analyzer.ActionBlock {
		decision, pluginReason, err := s.plugins.EvaluateAll(ctx, wasmplugin.Input{
			Protocol: "ssh", Actor: caller, Resource: s.cfg.Name,
			Action: "exec", Text: command,
		})
		if err != nil {
			s.audit.Warn("ssh plugin evaluation failed", "event", "ssh_proxy",
				"listener", s.cfg.Name, "caller", caller,
				"decision", string(decision), "error", err.Error())
		}
		switch decision {
		case wasmplugin.Block:
			action, reason = analyzer.ActionBlock, "plugin: "+pluginReason
		case wasmplugin.Hold:
			if action == analyzer.ActionAllow {
				action, reason = analyzer.ActionHold, "plugin: "+pluginReason
			}
		}
	}
	return action, risk, reason
}

// authorize runs the full policy for one command: nil means it may
// execute (allowed, or held then approved). Typed Safety Rules
// (ssh_command/metadata, global + tighten-only override) judge in
// the gate alongside patterns/thresholds/plugins: deny blocks,
// hold waits for the approver, observe audits would-deny/would-hold
// and forwards.
func (s *Server) authorize(ctx context.Context, sessionID, caller, command string) error {
	action, risk, reason := s.decide(ctx, caller, command)
	hash := statementgate.HashBytes([]byte(command))
	if action == analyzer.ActionBlock {
		s.auditDecision(caller, hash, risk, "block", reason)
		s.record(sessionID, caller, "exec", "block", risk.Score, "command blocked sha256:"+hash)
		return fmt.Errorf("command blocked by policy")
	}
	if s.gate != nil {
		if action == analyzer.ActionHold {
			s.auditDecision(caller, hash, risk, "hold", reason)
		}
		err := s.gate.CheckRequest(ctx, statementgate.Request{
			Protocol: "ssh", Summary: "ssh exec sha256:" + hash,
			Hash: hash, Risk: risk, Force: action,
			RuleContext: safetyrules.Context{Command: command},
			Labels:      s.cfg.Labels,
			Metadata:    map[string]string{"caller": caller, "listener": s.cfg.Name},
		})
		if err != nil {
			s.auditDecision(caller, hash, risk, "block", reason)
			s.record(sessionID, caller, "exec", "block", risk.Score, "command not approved sha256:"+hash)
			return err
		}
		decision := "allow"
		if action == analyzer.ActionHold {
			decision = "approved"
		}
		s.auditDecision(caller, hash, risk, decision, reason)
		if err := s.record(sessionID, caller, "exec", decision, risk.Score, "command "+decision+" sha256:"+hash); err != nil {
			return fmt.Errorf("recording unavailable: %w", err)
		}
		return nil
	}
	if action == analyzer.ActionHold {
		s.auditDecision(caller, hash, risk, "deny_hold_unavailable", reason)
		s.record(sessionID, caller, "exec", "deny_hold_unavailable", risk.Score, "hold unavailable sha256:"+hash)
		return fmt.Errorf("command held but no approver is configured")
	}
	s.auditDecision(caller, hash, risk, "allow", reason)
	if err := s.record(sessionID, caller, "exec", "allow", risk.Score, "command allowed sha256:"+hash); err != nil {
		return fmt.Errorf("recording unavailable: %w", err)
	}
	return nil
}

func (s *Server) auditDecision(caller, hash string, risk analyzer.Result, decision, reason string) {
	s.audit.Info("ssh command decision", "event", "ssh_proxy",
		"listener", s.cfg.Name, "caller", caller, "command_hash", hash,
		"risk_score", risk.Score, "risk_rules", risk.Rules(),
		"decision", decision, "reason", reason, "labels", s.cfg.Labels)
}

// record writes one recording event; nil recorder is a no-op. The
// error matters on allow paths (fail closed) and is ignored by
// callers on deny paths.
func (s *Server) record(sessionID, caller, action, decision string, risk int, summary string) error {
	if s.recorder == nil {
		return nil
	}
	_, err := s.recorder.Record(recording.Input{
		SessionID: sessionID, Actor: caller, Resource: s.cfg.Name,
		Protocol: "ssh", Action: action, Decision: decision,
		RiskScore: risk, Summary: summary,
	})
	return err
}

type execPayload struct{ Command string }
type subsystemPayload struct{ Name string }
type signalPayload struct{ Signal string }
type exitStatusPayload struct{ Status uint32 }
type envPayload struct{ Name, Value string }
type ptyPayload struct {
	Term     string
	Width    uint32
	Height   uint32
	WidthPx  uint32
	HeightPx uint32
	Modelist string
}
type windowChangePayload struct {
	Width    uint32
	Height   uint32
	WidthPx  uint32
	HeightPx uint32
}

func (s *Server) handleSession(ctx context.Context, sessionID, caller string, upstream *ssh.Client, req ssh.NewChannel) {
	ch, reqs, err := req.Accept()
	if err != nil {
		return
	}
	defer ch.Close()

	var (
		upCh       ssh.Channel
		upReqs     <-chan *ssh.Request
		started    bool
		pty        *ptyPayload
		envs       []envPayload
		lineBuf    []byte
		shell      bool
		upReqsDone chan struct{}
		mu         sync.Mutex
	)
	openUpstream := func() error {
		c, r, err := upstream.OpenChannel("session", nil)
		if err != nil {
			return err
		}
		upCh, upReqs = c, r
		upReqsDone = make(chan struct{})
		go func() {
			s.forwardUpstreamRequests(ch, upReqs)
			close(upReqsDone)
		}()
		go func() {
			io.Copy(ch.Stderr(), upCh.Stderr())
		}()
		return nil
	}
	// Client -> upstream data pump starts once a shell/exec/subsystem
	// is running; before that there is nothing to forward to.
	startPump := func() {
		go func() {
			buf := make([]byte, 8192)
			for {
				n, err := ch.Read(buf)
				if n > 0 {
					mu.Lock()
					isShell := shell
					mu.Unlock()
					if isShell {
						s.forwardShellInput(ctx, sessionID, caller, ch, upCh, &lineBuf, buf[:n])
					} else {
						upCh.Write(buf[:n])
					}
				}
				if err != nil {
					upCh.CloseWrite()
					return
				}
			}
		}()
		go func() {
			io.Copy(ch, upCh)
			// Wait for exit-status forwarding, then close so the
			// client's session wait can return.
			<-upReqsDone
			ch.Close()
		}()
	}

	for r := range reqs {
		switch r.Type {
		case "pty-req":
			var p ptyPayload
			if err := ssh.Unmarshal(r.Payload, &p); err != nil {
				r.Reply(false, nil)
				continue
			}
			pty = &p
			r.Reply(true, nil)
		case "env":
			var e envPayload
			if err := ssh.Unmarshal(r.Payload, &e); err != nil {
				r.Reply(false, nil)
				continue
			}
			envs = append(envs, e)
			r.Reply(true, nil)
		case "window-change":
			if upCh != nil {
				upCh.SendRequest("window-change", false, r.Payload)
			}
			if r.WantReply {
				r.Reply(true, nil)
			}
		case "signal":
			if upCh != nil {
				upCh.SendRequest("signal", false, r.Payload)
			}
			if r.WantReply {
				r.Reply(true, nil)
			}
		case "exec":
			if started {
				r.Reply(false, nil)
				continue
			}
			var p execPayload
			if err := ssh.Unmarshal(r.Payload, &p); err != nil {
				r.Reply(false, nil)
				continue
			}
			if err := s.authorize(ctx, sessionID, caller, p.Command); err != nil {
				fmt.Fprintf(ch.Stderr(), "curlix: %s\r\n", err.Error())
				r.Reply(false, nil)
				ch.SendRequest("exit-status", false, ssh.Marshal(exitStatusPayload{Status: 1}))
				return
			}
			if err := openUpstream(); err != nil {
				r.Reply(false, nil)
				return
			}
			s.replaySessionSetup(upCh, pty, envs)
			ok, err := upCh.SendRequest("exec", true, r.Payload)
			if err != nil || !ok {
				r.Reply(false, nil)
				return
			}
			started = true
			r.Reply(true, nil)
			startPump()
		case "shell":
			if started {
				r.Reply(false, nil)
				continue
			}
			if err := openUpstream(); err != nil {
				r.Reply(false, nil)
				return
			}
			s.replaySessionSetup(upCh, pty, envs)
			ok, err := upCh.SendRequest("shell", true, nil)
			if err != nil || !ok {
				r.Reply(false, nil)
				return
			}
			started, shell = true, true
			s.record(sessionID, caller, "shell", "allow", 0, "interactive shell opened")
			r.Reply(true, nil)
			startPump()
		case "subsystem":
			if started {
				r.Reply(false, nil)
				continue
			}
			var p subsystemPayload
			if err := ssh.Unmarshal(r.Payload, &p); err != nil {
				r.Reply(false, nil)
				continue
			}
			if !containsString(s.cfg.AllowedSubsystems, p.Name) {
				s.audit.Info("ssh subsystem denied", "event", "ssh_proxy",
					"listener", s.cfg.Name, "caller", caller,
					"action", "subsystem:"+p.Name, "decision", "block")
				s.record(sessionID, caller, "subsystem:"+p.Name, "block", 0, "subsystem denied")
				r.Reply(false, nil)
				continue
			}
			if err := openUpstream(); err != nil {
				r.Reply(false, nil)
				return
			}
			ok, err := upCh.SendRequest("subsystem", true, r.Payload)
			if err != nil || !ok {
				r.Reply(false, nil)
				return
			}
			started = true
			s.record(sessionID, caller, "subsystem:"+p.Name, "allow", 0, "subsystem opened")
			r.Reply(true, nil)
			startPump()
		default:
			// agent forwarding (auth-agent-req@openssh.com), x11, and
			// anything else: denied.
			s.audit.Info("ssh request denied", "event", "ssh_proxy",
				"listener", s.cfg.Name, "caller", caller,
				"action", r.Type, "decision", "block")
			if r.WantReply {
				r.Reply(false, nil)
			}
		}
	}
	if upCh != nil {
		upCh.Close()
	}
}

func (s *Server) replaySessionSetup(upCh ssh.Channel, pty *ptyPayload, envs []envPayload) {
	for _, e := range envs {
		upCh.SendRequest("env", false, ssh.Marshal(e))
	}
	if pty != nil {
		upCh.SendRequest("pty-req", false, ssh.Marshal(*pty))
	}
}

func (s *Server) forwardUpstreamRequests(ch ssh.Channel, reqs <-chan *ssh.Request) {
	for r := range reqs {
		// exit-status / exit-signal pass through verbatim.
		ch.SendRequest(r.Type, r.WantReply, r.Payload)
		if r.WantReply {
			r.Reply(true, nil)
		}
	}
}

// forwardShellInput inspects one chunk of interactive input. Lines
// are evaluated when Enter arrives; a blocked/held-not-approved
// line is interrupted with Ctrl-C instead of forwarding the Enter.
// Other bytes forward immediately so interactive programs keep
// working.
func (s *Server) forwardShellInput(ctx context.Context, sessionID, caller string, ch, upCh ssh.Channel, lineBuf *[]byte, data []byte) {
	for _, b := range data {
		switch b {
		case '\r', '\n':
			line := strings.TrimSpace(string(*lineBuf))
			*lineBuf = (*lineBuf)[:0]
			if line == "" {
				upCh.Write([]byte{b})
				continue
			}
			if err := s.authorize(ctx, sessionID, caller, line); err != nil {
				// Interrupt the typed line upstream and tell the
				// caller; the Enter never reaches the shell.
				upCh.Write([]byte{0x03})
				fmt.Fprintf(ch, "\r\ncurlix: %s\r\n", err.Error())
				continue
			}
			upCh.Write([]byte{b})
		case 0x7f, 0x08: // backspace
			if n := len(*lineBuf); n > 0 {
				*lineBuf = (*lineBuf)[:n-1]
			}
			upCh.Write([]byte{b})
		case 0x03: // Ctrl-C clears the line
			*lineBuf = (*lineBuf)[:0]
			upCh.Write([]byte{b})
		default:
			if b >= 0x20 && len(*lineBuf) < 8192 {
				*lineBuf = append(*lineBuf, b)
			}
			upCh.Write([]byte{b})
		}
	}
}

func proxyChannels(a, b ssh.Channel) {
	done := make(chan struct{}, 2)
	go func() { io.Copy(a, b); a.CloseWrite(); done <- struct{}{} }()
	go func() { io.Copy(b, a); b.CloseWrite(); done <- struct{}{} }()
	<-done
	a.Close()
	b.Close()
	<-done
}

func containsString(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}
