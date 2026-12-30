package listeneropts

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func intp(v int) *int { return &v }

func testCertPEM(t *testing.T) (certPEM, keyPEM string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
}

func TestValidate(t *testing.T) {
	certPEM, keyPEM := testCertPEM(t)
	good := []Options{
		{},
		{MaxConns: intp(-1)},
		{MaxConns: intp(1), IdleTimeout: "5m"},
		{DownstreamTLS: &TLS{CertPEM: certPEM, KeyPEM: keyPEM}},
		{IdentityHeader: "X-User", PassthroughUsers: []string{"alice"}},
		{CallerTokenHeader: "X-Api-Key"},
	}
	for i, o := range good {
		if err := o.Validate("127.0.0.1:8080"); err != nil {
			t.Errorf("good[%d]: %v", i, err)
		}
	}
	if got := (Options{}).EffectiveMaxConns(); got != DefaultMaxConns {
		t.Errorf("default max = %d, want %d", got, DefaultMaxConns)
	}
	if got := (Options{MaxConns: intp(-1)}).EffectiveMaxConns(); got != 0 {
		t.Errorf("unlimited max = %d, want 0", got)
	}
	bad := []struct {
		opts   Options
		listen string
		want   string
	}{
		{Options{MaxConns: intp(0)}, "127.0.0.1:8080", "max_conns"},
		{Options{MaxConns: intp(-2)}, "127.0.0.1:8080", "max_conns"},
		{Options{MaxConns: intp(MaxMaxConns + 1)}, "127.0.0.1:8080", "max_conns"},
		{Options{IdleTimeout: "soon"}, "127.0.0.1:8080", "idle_timeout"},
		{Options{IdleTimeout: "-5m"}, "127.0.0.1:8080", "idle_timeout"},
		{Options{IdleTimeout: "25h"}, "127.0.0.1:8080", "idle_timeout"},
		{Options{Network: "udp"}, "127.0.0.1:8080", "network"},
		{Options{Network: "unix"}, "relative.sock", "absolute"},
		{Options{Network: "unix"}, "/no/such/dir/api.sock", "parent directory"},
		{Options{}, "not-a-port", "host:port"},
		{Options{DownstreamTLS: &TLS{CertPEM: certPEM}}, "127.0.0.1:8080", "key is required"},
		{Options{DownstreamTLS: &TLS{CertPEM: "junk", KeyPEM: keyPEM}}, "127.0.0.1:8080", "does not load"},
		{Options{DownstreamTLS: &TLS{CertFile: "/nope.pem", KeyPEM: keyPEM}}, "127.0.0.1:8080", "read cert file"},
		{Options{DownstreamTLS: &TLS{CertFile: "/x.pem", CertPEM: certPEM, KeyPEM: keyPEM}}, "127.0.0.1:8080", "only one cert source"},
		{Options{IdentityHeader: "Bad Header"}, "127.0.0.1:8080", "identity_header"},
		{Options{IdentityHeader: "Authorization"}, "127.0.0.1:8080", "reserved"},
		{Options{PassthroughUsers: []string{"alice"}}, "127.0.0.1:8080", "requires identity_header"},
		{Options{IdentityHeader: "X-User", PassthroughUsers: []string{"alice", "alice"}}, "127.0.0.1:8080", "duplicated"},
		{Options{IdentityHeader: "X-Same", CallerTokenHeader: "x-same"}, "127.0.0.1:8080", "must differ"},
	}
	for i, tc := range bad {
		err := tc.opts.Validate(tc.listen)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("bad[%d]: err = %v, want containing %q", i, err, tc.want)
		}
	}
}

// Over-cap connections are rejected; the established one keeps working,
// and a slot frees when it closes.
func TestMaxConnsRejectsNewNotExisting(t *testing.T) {
	ln, err := (Options{MaxConns: intp(1)}).Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 4)
				for {
					n, err := c.Read(buf)
					if err != nil {
						return
					}
					_, _ = c.Write(buf[:n])
				}
			}(c)
		}
	}()
	first, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	echo := func(c net.Conn) error {
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := c.Write([]byte("ping")); err != nil {
			return err
		}
		buf := make([]byte, 4)
		_, err := c.Read(buf)
		return err
	}
	if err := echo(first); err != nil {
		t.Fatalf("first conn: %v", err)
	}
	second, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if err := echo(second); err == nil {
		t.Fatal("second conn over cap was served")
	}
	_ = second.Close()
	if err := echo(first); err != nil {
		t.Fatalf("existing conn disturbed by rejection: %v", err)
	}
	_ = first.Close()
	deadline := time.Now().Add(2 * time.Second)
	for {
		third, err := net.Dial("tcp", ln.Addr().String())
		if err == nil && echo(third) == nil {
			_ = third.Close()
			break
		}
		if third != nil {
			_ = third.Close()
		}
		if time.Now().After(deadline) {
			t.Fatal("slot never freed after close")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestUnixSocket0600ExistsAndCleanup(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "cx")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "api.sock")
	ln, err := (Options{Network: "unix"}).Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("socket perm = %o, want 600", info.Mode().Perm())
	}
	if _, err := (Options{Network: "unix"}).Listen(path); err == nil ||
		!strings.Contains(err.Error(), "already exists") {
		t.Fatalf("second bind on existing socket: err = %v", err)
	}
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("socket file not removed on close: %v", err)
	}
	// A pre-existing regular file is never unlinked.
	if err := os.WriteFile(path, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := (Options{Network: "unix"}).Listen(path); err == nil {
		t.Fatal("bind over existing file succeeded")
	}
	if b, _ := os.ReadFile(path); string(b) != "keep" {
		t.Fatal("existing file was modified")
	}
}

func TestDownstreamTLSFloor(t *testing.T) {
	certPEM, keyPEM := testCertPEM(t)
	opts := Options{DownstreamTLS: &TLS{CertPEM: certPEM, KeyPEM: keyPEM}}
	ln, err := opts.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 4)
				n, _ := c.Read(buf)
				_, _ = c.Write(buf[:n])
			}(c)
		}
	}()
	good, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}) //nolint:gosec // test cert
	if err != nil {
		t.Fatalf("TLS1.2 dial: %v", err)
	}
	if _, err := good.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := good.Read(buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo = %q, %v", buf, err)
	}
	_ = good.Close()
	old, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{InsecureSkipVerify: true, MaxVersion: tls.VersionTLS11}) //nolint:gosec // negative test
	if err == nil {
		_ = old.SetDeadline(time.Now().Add(2 * time.Second))
		_, werr := old.Write([]byte("ping"))
		_, rerr := old.Read(buf)
		_ = old.Close()
		if werr == nil && rerr == nil {
			t.Fatal("TLS1.1 client was served below the floor")
		}
	}
	// Plaintext to a TLS listener must not be served as plaintext.
	plain, err := net.Dial("tcp", ln.Addr().String())
	if err == nil {
		_ = plain.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = plain.Write([]byte("ping"))
		n, rerr := plain.Read(buf)
		_ = plain.Close()
		if rerr == nil && string(buf[:n]) == "ping" {
			t.Fatal("plaintext was echoed by TLS listener")
		}
	}
}

func TestIdleTimeoutClosesSilentConn(t *testing.T) {
	ln, err := (Options{IdleTimeout: "100ms"}).Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 4)
		for {
			if _, err := c.Read(buf); err != nil {
				return
			}
		}
	}()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	start := time.Now()
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("silent connection was not closed")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("idle close took %v", elapsed)
	}
}

func TestIdentityAndCallerTokenHeaders(t *testing.T) {
	opts := Options{
		IdentityHeader: "X-User", CallerTokenHeader: "X-Api-Key",
		PassthroughUsers: []string{"alice"},
	}
	req := func(headers map[string]string) *http.Request {
		r, _ := http.NewRequest(http.MethodGet, "http://x/", nil)
		for k, v := range headers {
			r.Header.Set(k, v)
		}
		return r
	}
	if got := opts.CallerToken(req(map[string]string{"X-Api-Key": "tok"})); got != "tok" {
		t.Errorf("custom header token = %q", got)
	}
	if got := opts.CallerToken(req(map[string]string{"Authorization": "Bearer tok"})); got != "" {
		t.Errorf("default header honored despite custom header: %q", got)
	}
	if id, configured, err := opts.Identity(req(map[string]string{"X-User": "alice"})); id != "alice" || !configured || err != nil {
		t.Errorf("identity alice = %q %v %v", id, configured, err)
	}
	for name, headers := range map[string]map[string]string{
		"missing":  {},
		"unlisted": {"X-User": "mallory"},
	} {
		if _, _, err := opts.Identity(req(headers)); err == nil {
			t.Errorf("%s identity accepted", name)
		}
	}
	h := http.Header{"X-User": {"alice"}, "X-Api-Key": {"tok"}, "X-Keep": {"1"}}
	opts.StripIdentityHeaders(h)
	if h.Get("X-User") != "" || h.Get("X-Api-Key") != "" || h.Get("X-Keep") != "1" {
		t.Errorf("strip = %v", h)
	}
	if _, configured, err := (Options{}).Identity(req(nil)); configured || err != nil {
		t.Errorf("unconfigured identity = %v %v", configured, err)
	}
}

// Header-name, caller-token-header, passthrough padding, and unix
// path length/NUL validation branches.
func TestValidateMoreBranches(t *testing.T) {
	if ValidHeaderName("") || ValidHeaderName(strings.Repeat("a", 129)) {
		t.Error("empty/oversized header name accepted")
	}
	if !ValidHeaderName("X-Custom_Header.1") || ValidHeaderName("X Header") {
		t.Error("header name validity wrong")
	}
	bad := []struct {
		opts   Options
		listen string
		want   string
	}{
		{Options{CallerTokenHeader: "Bad Header"}, "127.0.0.1:8080", "caller_token header"},
		{Options{IdentityHeader: "X-User", PassthroughUsers: []string{" alice"}}, "127.0.0.1:8080", "empty or padded"},
		{Options{IdentityHeader: "X-User", PassthroughUsers: []string{""}}, "127.0.0.1:8080", "empty or padded"},
		{Options{Network: "unix"}, "/" + strings.Repeat("a", 100) + ".sock", "too long"},
		{Options{Network: "unix"}, "/tmp/curlix\x00.sock", "NUL"},
	}
	for i, tc := range bad {
		if err := tc.opts.Validate(tc.listen); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("bad[%d]: err = %v, want containing %q", i, err, tc.want)
		}
	}
}

// TLS pair from files, key-file read failure, and the unset case.
func TestTLSConfigFilesAndUnset(t *testing.T) {
	if cfg, err := (Options{}).TLSConfig(); cfg != nil || err != nil {
		t.Errorf("unset TLSConfig = %v, %v", cfg, err)
	}
	certPEM, keyPEM := testCertPEM(t)
	dir := t.TempDir()
	certFile := filepath.Join(dir, "cert.pem")
	keyFile := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certFile, []byte(certPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, []byte(keyPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := (Options{DownstreamTLS: &TLS{CertFile: certFile, KeyFile: keyFile}}).TLSConfig()
	if err != nil || cfg == nil || cfg.MinVersion != tls.VersionTLS12 || len(cfg.Certificates) != 1 {
		t.Errorf("file TLSConfig = %+v, %v", cfg, err)
	}
	if _, err := (Options{DownstreamTLS: &TLS{CertPEM: certPEM, KeyFile: filepath.Join(dir, "nope.pem")}}).TLSConfig(); err == nil ||
		!strings.Contains(err.Error(), "read key file") {
		t.Errorf("missing key file: err = %v", err)
	}
	// ValidateAndTLS loads once and returns the config; a bad pair is
	// an error there, not at first handshake.
	cfg, err = (Options{DownstreamTLS: &TLS{CertPEM: certPEM, KeyPEM: keyPEM}}).ValidateAndTLS("127.0.0.1:8080")
	if err != nil || cfg == nil {
		t.Errorf("ValidateAndTLS = %v, %v", cfg, err)
	}
	if _, err := (Options{DownstreamTLS: &TLS{CertPEM: "junk", KeyPEM: keyPEM}}).ValidateAndTLS("127.0.0.1:8080"); err == nil {
		t.Error("ValidateAndTLS accepted a junk cert")
	}
}

// ListenPlain binds without the TLS wrap but still fails closed on a
// bad pair; Listen rejects invalid options and a taken address.
func TestListenPlainAndBindErrors(t *testing.T) {
	ln, err := (Options{}).ListenPlain("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if _, err := (Options{MaxConns: intp(0)}).Listen("127.0.0.1:0"); err == nil {
		t.Error("Listen accepted max_conns 0")
	}
	if _, err := (Options{}).Listen(ln.Addr().String()); err == nil {
		t.Error("Listen on a taken address succeeded")
	}
	certPEM, _ := testCertPEM(t)
	bad := Options{DownstreamTLS: &TLS{CertPEM: certPEM, KeyPEM: "junk"}}
	if _, err := bad.ListenPlain("127.0.0.1:0"); err == nil {
		t.Error("ListenPlain served plaintext despite a bad TLS pair")
	}
	if _, err := bad.Listen("127.0.0.1:0"); err == nil {
		t.Error("Listen accepted a bad TLS pair")
	}
}

// Unix socket filesystem failures fail closed and clean up: stat
// error (not existence), chmod error, and a socket that is not 0600
// after chmod.
func TestUnixSocketFilesystemFailures(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "cx")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "api.sock")

	origLstat, origChmod := unixLstat, unixChmod
	defer func() { unixLstat, unixChmod = origLstat, origChmod }()

	unixLstat = func(string) (os.FileInfo, error) { return nil, os.ErrPermission }
	if _, err := (Options{Network: "unix"}).Listen(path); err == nil ||
		!strings.Contains(err.Error(), "stat socket path") {
		t.Errorf("lstat failure: err = %v", err)
	}
	unixLstat = origLstat

	unixChmod = func(string, os.FileMode) error { return os.ErrPermission }
	if _, err := (Options{Network: "unix"}).Listen(path); err == nil ||
		!strings.Contains(err.Error(), "chmod 0600") {
		t.Errorf("chmod failure: err = %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("socket left behind after chmod failure: %v", err)
	}

	// Chmod "succeeds" but leaves the socket world-readable: the
	// post-chmod permission check must refuse to serve.
	unixChmod = func(p string, _ os.FileMode) error { return os.Chmod(p, 0o644) }
	if _, err := (Options{Network: "unix"}).Listen(path); err == nil ||
		!strings.Contains(err.Error(), "is not 0600") {
		t.Errorf("non-0600 socket: err = %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("socket left behind after perm refusal: %v", err)
	}
}

// Wrap is idempotent and unlimited means no cap wrapper; the idle
// wrapper is not stacked twice either.
func TestWrapIdempotentAndUnlimited(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	huge := (Options{MaxConns: intp(MaxMaxConns + 1)}).Wrap(ln)
	if ll, ok := huge.(*limitedListener); !ok || cap(ll.sem) != MaxMaxConns {
		t.Errorf("huge Wrap cap = %T, want semaphore capped at %d", huge, MaxMaxConns)
	}
	capped := (Options{MaxConns: intp(2)}).Wrap(ln)
	if again := (Options{MaxConns: intp(2)}).Wrap(capped); again != capped {
		t.Error("Wrap double-counted a capped listener")
	}
	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln2.Close()
	idle := Options{MaxConns: intp(-1), IdleTimeout: "1m"}
	wrapped := idle.Wrap(ln2)
	if _, ok := wrapped.(*idleListener); !ok {
		t.Fatalf("unlimited+idle Wrap = %T, want *idleListener", wrapped)
	}
	if again := idle.Wrap(wrapped); again != wrapped {
		t.Error("Wrap stacked a second idle wrapper")
	}
}

// Caller-token header spellings: custom header with optional Bearer
// prefix, default Authorization: Bearer, and the X-Curlix-Caller-Token
// fallback (including an empty Bearer value falling through).
func TestCallerTokenSpellings(t *testing.T) {
	req := func(headers map[string]string) *http.Request {
		r, _ := http.NewRequest(http.MethodGet, "http://x/", nil)
		for k, v := range headers {
			r.Header.Set(k, v)
		}
		return r
	}
	custom := Options{CallerTokenHeader: "X-Api-Key"}
	if got := custom.CallerToken(req(map[string]string{"X-Api-Key": "Bearer tok-1"})); got != "tok-1" {
		t.Errorf("custom Bearer token = %q", got)
	}
	def := Options{}
	if got := def.CallerToken(req(map[string]string{"Authorization": "Bearer tok-2"})); got != "tok-2" {
		t.Errorf("default Bearer token = %q", got)
	}
	if got := def.CallerToken(req(map[string]string{"X-Curlix-Caller-Token": "tok-3"})); got != "tok-3" {
		t.Errorf("fallback token = %q", got)
	}
	if got := def.CallerToken(req(map[string]string{
		"Authorization": "Bearer ", "X-Curlix-Caller-Token": "tok-4",
	})); got != "tok-4" {
		t.Errorf("empty Bearer fallthrough = %q", got)
	}
}

// Identity without a passthrough allowlist, and an oversized identity.
func TestIdentityNoAllowlistAndOversized(t *testing.T) {
	opts := Options{IdentityHeader: "X-User"}
	r, _ := http.NewRequest(http.MethodGet, "http://x/", nil)
	r.Header.Set("X-User", "alice")
	if id, configured, err := opts.Identity(r); id != "alice" || !configured || err != nil {
		t.Errorf("identity = %q %v %v", id, configured, err)
	}
	r.Header.Set("X-User", strings.Repeat("a", 257))
	if _, _, err := opts.Identity(r); err == nil || !strings.Contains(err.Error(), "invalid") {
		t.Errorf("oversized identity: err = %v", err)
	}
}

// Idle wrapper: echo write path, and Accept error after close.
func TestIdleEchoWriteAndAcceptError(t *testing.T) {
	ln, err := (Options{IdleTimeout: "5s", MaxConns: intp(-1)}).Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 4)
		if n, err := c.Read(buf); err == nil {
			_, _ = c.Write(buf[:n])
		}
	}()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := c.Read(buf); err != nil || string(buf) != "ping" {
		t.Fatalf("idle echo = %q, %v", buf, err)
	}
	_ = c.Close()
	_ = ln.Close()
	if _, err := ln.Accept(); err == nil {
		t.Error("Accept on a closed idle listener succeeded")
	}
}

func TestUpstreamTLSConfig(t *testing.T) {
	// System roots default, TLS 1.2 floor.
	cfg, err := UpstreamTLSConfig("", false)
	if err != nil || cfg != nil {
		t.Fatalf("default: %+v %v", cfg, err)
	}
	cfg, err = UpstreamTLSConfig("", true)
	if err != nil || !cfg.InsecureSkipVerify {
		t.Fatalf("insecure opt-in: %+v %v", cfg, err)
	}
	if _, err := UpstreamTLSConfig("not pem", false); err == nil {
		t.Fatal("bad bundle accepted")
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7),
		Subject: pkix.Name{CommonName: "test-ca"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	cfg, err = UpstreamTLSConfig(caPEM, false)
	if err != nil || cfg.RootCAs == nil {
		t.Fatalf("ca bundle: %+v %v", cfg, err)
	}
	if _, err := UpstreamTLSConfig(caPEM, true); err == nil {
		t.Fatal("ca bundle + insecureSkipVerify accepted")
	}
	if err := ValidateUpstreamCA(caPEM, false); err != nil {
		t.Fatal(err)
	}
}
