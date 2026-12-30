// Package listeneropts carries the per-listener knobs shared by every
// popular-resource listener (databases, HTTP, MCP, SSH, Kubernetes):
// connection cap, idle timeout, tcp/unix network, downstream (client
// facing) TLS, and — for the HTTP-shaped listeners — identity-header
// attribution with an optional passthrough-user allowlist.
//
// Everything fails closed: an invalid cap, timeout, network, TLS pair,
// or header name is a startup error, never a silent fallback to a
// weaker listener. Exceeding the connection cap rejects the new
// connection only; established connections are never disturbed.
package listeneropts

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/curlix-io/curlix/internal/identity"
	"github.com/curlix-io/curlix/internal/safetyrules"
)

// DefaultMaxConns caps concurrent connections per listener when
// max_conns is unset. Set max_conns: -1 for unlimited.
const DefaultMaxConns = 200

// MaxMaxConns bounds max_conns so a typo cannot force an unbounded
// semaphore allocation at startup. -1 remains unlimited (no semaphore).
const MaxMaxConns = 100000

// MaxIdleTimeout bounds idle_timeout so a typo cannot pin connections
// for effectively forever.
const MaxIdleTimeout = 24 * time.Hour

// TLS is the downstream (client-facing) TLS material for one listener.
// Exactly one cert source and one key source: a file path, or PEM
// resolved from a secret reference by the config layer. PEM values are
// secrets and must never be logged.
type TLS struct {
	CertFile string `json:"certFile,omitempty"`
	KeyFile  string `json:"keyFile,omitempty"`
	CertPEM  string `json:"certPem,omitempty"`
	KeyPEM   string `json:"keyPem,omitempty"`
}

// Options is one listener's shared knobs. The zero value is valid:
// tcp, DefaultMaxConns, no idle timeout, no downstream TLS.
type Options struct {
	// MaxConns caps concurrent connections. Nil selects
	// DefaultMaxConns; -1 is unlimited; 0, values below -1, and
	// values above MaxMaxConns are rejected.
	MaxConns *int `json:"maxConns,omitempty"`
	// IdleTimeout is a Go duration (e.g. "5m"). Empty disables it.
	// A connection with no read or write activity for this long is
	// closed; activity resets the clock.
	IdleTimeout string `json:"idleTimeout,omitempty"`
	// Network is "tcp" (default) or "unix". For unix, the listen
	// address is an absolute socket path created with 0600
	// permissions and removed on close.
	Network string `json:"network,omitempty"`
	// DownstreamTLS terminates client TLS on this listener
	// (TLS 1.2 floor). For database/Kubernetes listeners the wire
	// engine terminates it in-band; for HTTP/MCP it wraps the socket.
	DownstreamTLS *TLS `json:"downstreamTls,omitempty"`
	// IdentityHeader names a request header carrying the end-user
	// identity for audit attribution (HTTP/MCP only). It is NOT
	// authentication: the caller token still gates every request,
	// and the header is only trustworthy when the downstream hop is
	// trusted (a caller holding the token can claim any identity).
	// The header is stripped before forwarding upstream.
	IdentityHeader string `json:"identityHeader,omitempty"`
	// CallerTokenHeader names the header the caller token is read
	// from (HTTP/MCP only). Empty keeps the default
	// Authorization: Bearer / X-Curlix-Caller-Token behavior. When
	// set, only that header is honored and it is stripped upstream.
	CallerTokenHeader string `json:"callerTokenHeader,omitempty"`
	// PassthroughUsers, when non-empty, is the allowlist of
	// identity-header values that may pass through this listener;
	// any other identity is refused. Requires IdentityHeader.
	// Masking and Safety Rules still apply to listed users.
	PassthroughUsers []string `json:"passthroughUsers,omitempty"`
	// Labels is the listener context map: operator-set metadata
	// (e.g. env=prod, team=payments) propagated to audit records
	// and metadata Safety Rules on every call through this
	// listener. Keys must not shadow reserved metadata keys
	// (protocol, caller, listener, ...). Values are config, never
	// caller-supplied, so rules can trust them.
	Labels map[string]string `json:"labels,omitempty"`
	// CredentialPool rotates agent-held upstream credentials
	// (http/mcp bearer tokens, ssh username/password). See
	// extensions.go. Database/Kubernetes listeners reject it:
	// their upstream identity is per-session, never pooled.
	CredentialPool *PoolConfig `json:"credentialPool,omitempty"`
	// GoogleIdentity enables Google ID-token caller auth
	// (http/mcp only), mapping a verified subject in an allowed
	// domain to one configured caller entry.
	GoogleIdentity *identity.GoogleConfig `json:"googleIdentity,omitempty"`
	// PolicyOverride adds typed Safety Rules for this listener
	// only. Tighten-only against the global policy: rules are
	// additive, observe never loosens an enforced global, and a
	// global rule name cannot be redefined (safetyrules.MergeTighten).
	PolicyOverride *safetyrules.Policy `json:"policyOverride,omitempty"`
	// MaskOverride adds masking entities/fields for this listener
	// only (http/mcp response masking). Tighten-only: it can add
	// entities/fields, never remove global ones or disable masking.
	MaskOverride *MaskOverride `json:"maskOverride,omitempty"`
}

// EffectiveMaxConns resolves the cap: 0 means unlimited.
func (o Options) EffectiveMaxConns() int {
	if o.MaxConns == nil {
		return DefaultMaxConns
	}
	if *o.MaxConns == -1 {
		return 0
	}
	return *o.MaxConns
}

// Idle resolves the idle timeout; 0 means disabled. Call Validate
// first: an unparseable value also returns 0 here.
func (o Options) Idle() time.Duration {
	d, err := time.ParseDuration(o.IdleTimeout)
	if err != nil || d <= 0 {
		return 0
	}
	return d
}

// NetworkOrDefault resolves the network name.
func (o Options) NetworkOrDefault() string {
	if o.Network == "" {
		return "tcp"
	}
	return o.Network
}

// ValidHeaderName reports whether s is a usable HTTP header name.
func ValidHeaderName(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case strings.ContainsRune("!#$%&'*+-.^_`|~", r):
		default:
			return false
		}
	}
	return true
}

var reservedIdentityHeaders = map[string]bool{
	"Authorization": true, "Cookie": true, "Host": true,
	"X-Curlix-Caller-Token": true, "X-Curlix-Approver-Token": true,
	"X-Curlix-Agent-Identity": true, "X-Curlix-Listener": true,
}

// Validate checks the options against the listener's listen address.
// TLS material is loaded here so a bad pair fails startup (and
// --validate), not the first client handshake.
func (o Options) Validate(listen string) error {
	_, err := o.ValidateAndTLS(listen)
	return err
}

// ValidateAndTLS is Validate plus the loaded downstream TLS config
// (nil when unset), so a caller that terminates TLS itself loads the
// pair exactly once: no second load that could fail (or silently
// pick up different material) after validation passed.
func (o Options) ValidateAndTLS(listen string) (*tls.Config, error) {
	if err := o.validate(listen); err != nil {
		return nil, err
	}
	return o.TLSConfig()
}

func (o Options) validate(listen string) error {
	if o.MaxConns != nil && (*o.MaxConns == 0 || *o.MaxConns < -1 || *o.MaxConns > MaxMaxConns) {
		return fmt.Errorf("max_conns %d is invalid (want 1..%d, or -1 for unlimited; omit for the default %d)", *o.MaxConns, MaxMaxConns, DefaultMaxConns)
	}
	if o.IdleTimeout != "" {
		d, err := time.ParseDuration(o.IdleTimeout)
		if err != nil {
			return fmt.Errorf("idle_timeout %q is not a duration (e.g. 5m): %w", o.IdleTimeout, err)
		}
		if d <= 0 || d > MaxIdleTimeout {
			return fmt.Errorf("idle_timeout %q must be positive and at most %s", o.IdleTimeout, MaxIdleTimeout)
		}
	}
	switch o.NetworkOrDefault() {
	case "tcp":
		if _, _, err := net.SplitHostPort(listen); err != nil {
			return fmt.Errorf("listen %q is not host:port", listen)
		}
	case "unix":
		if err := validateUnixPath(listen); err != nil {
			return err
		}
	default:
		return fmt.Errorf("network %q is invalid (want tcp or unix)", o.Network)
	}
	if o.IdentityHeader != "" {
		if !ValidHeaderName(o.IdentityHeader) {
			return fmt.Errorf("identity_header %q is not a valid header name", o.IdentityHeader)
		}
		if reservedIdentityHeaders[http.CanonicalHeaderKey(o.IdentityHeader)] {
			return fmt.Errorf("identity_header %q is reserved; pick the header your trusted downstream sets", o.IdentityHeader)
		}
	}
	if o.CallerTokenHeader != "" && !ValidHeaderName(o.CallerTokenHeader) {
		return fmt.Errorf("caller_token header %q is not a valid header name", o.CallerTokenHeader)
	}
	if o.IdentityHeader != "" && o.CallerTokenHeader != "" &&
		strings.EqualFold(o.IdentityHeader, o.CallerTokenHeader) {
		return errors.New("identity_header and the caller_token header must differ")
	}
	if len(o.PassthroughUsers) > 0 && o.IdentityHeader == "" {
		return errors.New("passthrough_users requires identity_header (the header carrying each user identity)")
	}
	if err := o.validateExtensions(); err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, u := range o.PassthroughUsers {
		if strings.TrimSpace(u) == "" || u != strings.TrimSpace(u) {
			return fmt.Errorf("passthrough_users entry %q is empty or padded", u)
		}
		if seen[u] {
			return fmt.Errorf("passthrough_users entry %q is duplicated", u)
		}
		seen[u] = true
	}
	return nil
}

func validateUnixPath(path string) error {
	if !filepath.IsAbs(path) {
		return fmt.Errorf("network unix: listen %q must be an absolute socket path (e.g. /run/curlix/api.sock)", path)
	}
	if len(path) > 100 {
		return fmt.Errorf("network unix: socket path %q is too long (max 100 bytes)", path)
	}
	if strings.ContainsRune(path, '\x00') {
		return errors.New("network unix: socket path contains NUL")
	}
	parent := filepath.Dir(path)
	if info, err := os.Stat(parent); err != nil || !info.IsDir() {
		return fmt.Errorf("network unix: parent directory %q does not exist", parent)
	}
	return nil
}

// TLSConfig builds the downstream TLS config (TLS 1.2 floor), loading
// the cert/key pair fail-closed. Returns (nil, nil) when unset.
func (o Options) TLSConfig() (*tls.Config, error) {
	if o.DownstreamTLS == nil {
		return nil, nil
	}
	t := o.DownstreamTLS
	// Presence/conflict for both halves first, so a missing key is
	// reported as such even when the cert file is also unreadable.
	for _, half := range []struct{ kind, file, pem string }{
		{"cert", t.CertFile, t.CertPEM}, {"key", t.KeyFile, t.KeyPEM},
	} {
		if half.file != "" && half.pem != "" {
			return nil, fmt.Errorf("downstream_tls: set only one %s source (file or secret reference)", half.kind)
		}
		if half.file == "" && half.pem == "" {
			return nil, fmt.Errorf("downstream_tls: %s is required (cert and key, each a file or a secret reference)", half.kind)
		}
	}
	certPEM, err := tlsMaterial("cert", t.CertFile, t.CertPEM)
	if err != nil {
		return nil, err
	}
	keyPEM, err := tlsMaterial("key", t.KeyFile, t.KeyPEM)
	if err != nil {
		return nil, err
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("downstream_tls: cert/key pair does not load (mismatched or malformed PEM): %w", err)
	}
	return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}, nil
}

// tlsMaterial reads one half of the pair. TLSConfig's presence check
// runs first and guarantees exactly one of file/pem is set, so there
// is no conflict/missing case left to handle here.
func tlsMaterial(kind, file, pem string) ([]byte, error) {
	if file == "" {
		return []byte(pem), nil
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, fmt.Errorf("downstream_tls: read %s file: %w", kind, err)
	}
	return b, nil
}

// Listen binds the listener and applies every knob: network (unix
// sockets are created 0600 and removed on Close), downstream TLS
// wrapping, idle timeout, and the connection cap. Use ListenPlain
// where the wire engine terminates TLS in-band (databases,
// Kubernetes) so TLS is not applied twice.
func (o Options) Listen(addr string) (net.Listener, error) {
	return o.listen(addr, true)
}

// ListenPlain is Listen without the TLS wrap; the caller terminates
// downstream TLS itself via TLSConfig.
func (o Options) ListenPlain(addr string) (net.Listener, error) {
	return o.listen(addr, false)
}

// Seams for the unix-socket filesystem checks, so their failure
// branches are testable (a permission error cannot be staged
// portably, e.g. when tests run as root).
var (
	unixLstat = os.Lstat
	unixChmod = os.Chmod
)

func (o Options) listen(addr string, wrapTLS bool) (net.Listener, error) {
	// Load TLS material even when not wrapping (ListenPlain): a bad
	// pair must fail startup, never silently serve plaintext.
	tlsCfg, err := o.ValidateAndTLS(addr)
	if err != nil {
		return nil, err
	}
	network := o.NetworkOrDefault()
	if network == "unix" {
		// Fail closed: never unlink or reuse an existing path. It may
		// be a live listener (ours or someone else's); the operator
		// removes a stale socket explicitly.
		if _, err := unixLstat(addr); err == nil {
			return nil, fmt.Errorf("network unix: socket path %q already exists; remove it if it is stale, or pick another path", addr)
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("network unix: stat socket path %q: %w", addr, err)
		}
	}
	ln, err := net.Listen(network, addr)
	if err != nil {
		return nil, err
	}
	if network == "unix" {
		if err := unixChmod(addr, 0o600); err != nil {
			_ = ln.Close()
			_ = os.Remove(addr)
			return nil, fmt.Errorf("network unix: chmod 0600 %q: %w", addr, err)
		}
		if info, err := os.Stat(addr); err != nil || info.Mode().Perm() != 0o600 {
			_ = ln.Close()
			_ = os.Remove(addr)
			return nil, fmt.Errorf("network unix: socket %q is not 0600 after chmod; refusing to serve", addr)
		}
		ln = &unixListener{Listener: ln, path: addr}
	}
	if wrapTLS && tlsCfg != nil {
		// Idle wrap sits under TLS so a stalled handshake also times out.
		ln = tls.NewListener(o.wrapIdle(ln), tlsCfg)
		return o.Wrap(ln), nil
	}
	return o.Wrap(ln), nil
}

// Wrap applies the connection cap and idle timeout to an already-bound
// listener. It is idempotent, so a Serve(lis) path and a Run path that
// already listened through Options do not double-count.
func (o Options) Wrap(ln net.Listener) net.Listener {
	if _, ok := ln.(*limitedListener); ok {
		return ln
	}
	ln = o.wrapIdle(ln)
	max := o.EffectiveMaxConns()
	if max <= 0 {
		return ln
	}
	if max > MaxMaxConns {
		max = MaxMaxConns
	}
	return &limitedListener{Listener: ln, sem: make(chan struct{}, max)}
}

func (o Options) wrapIdle(ln net.Listener) net.Listener {
	idle := o.Idle()
	if idle <= 0 {
		return ln
	}
	if _, ok := ln.(*idleListener); ok {
		return ln
	}
	return &idleListener{Listener: ln, idle: idle}
}

// CallerToken reads the caller token from the configured header, or
// the defaults (X-Curlix-Caller-Token, then Authorization: Bearer).
// A custom header's value may carry an optional Bearer prefix.
func (o Options) CallerToken(r *http.Request) string {
	if o.CallerTokenHeader != "" {
		v := strings.TrimSpace(r.Header.Get(o.CallerTokenHeader))
		if len(v) > 7 && strings.EqualFold(v[:7], "Bearer ") {
			return strings.TrimSpace(v[7:])
		}
		return v
	}
	h := r.Header.Get("Authorization")
	if len(h) > 7 && strings.EqualFold(h[:7], "Bearer ") {
		if v := strings.TrimSpace(h[7:]); v != "" {
			return v
		}
	}
	return strings.TrimSpace(r.Header.Get("X-Curlix-Caller-Token"))
}

// Identity resolves the identity-header attribution for one request.
// configured is false when no identity_header is set. When configured,
// a missing/oversized identity or one outside passthrough_users is an
// error: the request is refused, never attributed to a fallback user.
func (o Options) Identity(r *http.Request) (identity string, configured bool, err error) {
	if o.IdentityHeader == "" {
		return "", false, nil
	}
	identity = strings.TrimSpace(r.Header.Get(o.IdentityHeader))
	if identity == "" {
		return "", true, fmt.Errorf("missing %s identity header", o.IdentityHeader)
	}
	if len(identity) > 256 || strings.ContainsAny(identity, "\r\n\x00") {
		return "", true, fmt.Errorf("invalid %s identity header", o.IdentityHeader)
	}
	if len(o.PassthroughUsers) > 0 {
		for _, u := range o.PassthroughUsers {
			if u == identity {
				return identity, true, nil
			}
		}
		return "", true, errors.New("identity is not in passthrough_users")
	}
	return identity, true, nil
}

// StripIdentityHeaders removes the identity and caller-token headers
// from an outbound header set so neither leaks upstream.
func (o Options) StripIdentityHeaders(h http.Header) {
	if o.IdentityHeader != "" {
		h.Del(o.IdentityHeader)
	}
	if o.CallerTokenHeader != "" {
		h.Del(o.CallerTokenHeader)
	}
}

type unixListener struct {
	net.Listener
	path string
	once sync.Once
}

func (l *unixListener) Close() error {
	err := l.Listener.Close()
	l.once.Do(func() { _ = os.Remove(l.path) })
	return err
}

// limitedListener rejects new connections beyond the cap (accept then
// close, so the client sees a refused connection and existing
// connections keep serving) instead of queueing them unboundedly.
type limitedListener struct {
	net.Listener
	sem chan struct{}
}

func (l *limitedListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		select {
		case l.sem <- struct{}{}:
			return &limitedConn{Conn: conn, release: func() { <-l.sem }}, nil
		default:
			_ = conn.Close() // over cap: reject the new connection only
		}
	}
}

type limitedConn struct {
	net.Conn
	release func()
	once    sync.Once
}

func (c *limitedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}

type idleListener struct {
	net.Listener
	idle time.Duration
}

func (l *idleListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &idleConn{Conn: conn, idle: l.idle}, nil
}

// idleConn bounds inactivity: each read/write gets a fresh deadline,
// so an active connection lives indefinitely and a silent one is
// closed after the idle timeout.
type idleConn struct {
	net.Conn
	idle time.Duration
}

func (c *idleConn) Read(b []byte) (int, error) {
	_ = c.Conn.SetReadDeadline(time.Now().Add(c.idle))
	return c.Conn.Read(b)
}

func (c *idleConn) Write(b []byte) (int, error) {
	_ = c.Conn.SetWriteDeadline(time.Now().Add(c.idle))
	return c.Conn.Write(b)
}
