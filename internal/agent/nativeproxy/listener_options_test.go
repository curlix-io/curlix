package nativeproxy

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/curlix-io/curlix/internal/config"
	"github.com/curlix-io/curlix/internal/listeneropts"
)

func intpListener(v int) *int { return &v }

// bindListener: invalid options fail closed, unix sockets bind 0600
// and are removed on close, tcp binds through the seam.
func TestBindListenerUnixOptionAndTLS(t *testing.T) {
	if _, err := bindListener(listeneropts.Options{MaxConns: intpListener(0)}, "127.0.0.1:0"); err == nil {
		t.Error("bindListener accepted max_conns 0")
	}
	dir, err := os.MkdirTemp("/tmp", "cx")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "db.sock")
	ln, err := bindListener(listeneropts.Options{Network: "unix"}, path)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("socket perm = %o, want 600", info.Mode().Perm())
	}
	conn, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("socket not removed on close: %v", err)
	}
	tcpLn, err := bindListener(listeneropts.Options{}, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_ = tcpLn.Close()
}

// RunListener listener-options failures: parse error carried in
// config, identity knobs on a database listener, options keyed to no
// listener (with the Kubernetes listener name known), and a bad
// downstream TLS pair.
func TestRunListenerOptionErrors(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil))
	base := config.NativeProxy{DBType: "postgres", ListenAddr: "127.0.0.1:0", UpstreamAddr: "db.internal:5432"}

	cfg := base
	cfg.ListenerOptionsErr = errors.New("bad listener options")
	if err := RunListener(context.Background(), cfg, logger); err == nil ||
		!strings.Contains(err.Error(), "bad listener options") {
		t.Errorf("ListenerOptionsErr: err = %v", err)
	}

	cfg = base
	cfg.ListenerOptions = map[string]listeneropts.Options{
		"postgres": {IdentityHeader: "X-User"},
	}
	if err := RunListener(context.Background(), cfg, logger); err == nil ||
		!strings.Contains(err.Error(), "http/mcp listeners only") {
		t.Errorf("identity on database listener: err = %v", err)
	}

	cfg = base
	cfg.K8sListenerName = "cluster"
	cfg.ListenerOptions = map[string]listeneropts.Options{
		"cluster": {MaxConns: intpListener(5)},
		"bogus":   {MaxConns: intpListener(5)},
	}
	if err := RunListener(context.Background(), cfg, logger); err == nil ||
		!strings.Contains(err.Error(), `"bogus" match no listener`) {
		t.Errorf("unknown listener options: err = %v", err)
	}

	cfg = base
	cfg.ListenerOptions = map[string]listeneropts.Options{
		"postgres": {DownstreamTLS: &listeneropts.TLS{CertPEM: "junk", KeyPEM: "junk"}},
	}
	if err := RunListener(context.Background(), cfg, logger); err == nil ||
		!strings.Contains(err.Error(), "downstream_tls") {
		t.Errorf("bad downstream TLS: err = %v", err)
	}
}

// A per-listener downstream_tls pair serves as that listener's
// client TLS (loaded once at validation); RunListener stops on
// cancel.
func TestRunListenerDownstreamTLSOption(t *testing.T) {
	certPEM, keyPEM, err := selfSignedCertPEMForTest(t)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.NativeProxy{
		DBType: "postgres", ListenAddr: "127.0.0.1:0", UpstreamAddr: "db.internal:5432",
		ListenerOptions: map[string]listeneropts.Options{
			"postgres": {DownstreamTLS: &listeneropts.TLS{CertPEM: string(certPEM), KeyPEM: string(keyPEM)}},
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- RunListener(ctx, cfg, slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)))
	}()
	time.Sleep(200 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("RunListener = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("RunListener did not stop on cancel")
	}
}

// RunK8sAPIListener listener-options failures and the downstream_tls
// alternative cert source (no client_tls_* configured).
func TestRunK8sListenerOptionErrorsAndDownstreamTLS(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil))

	cfg := config.NativeProxy{K8sAPIListenAddr: "127.0.0.1:0", ListenerOptionsErr: errors.New("bad listener options")}
	if err := RunK8sAPIListener(context.Background(), cfg, logger); err == nil ||
		!strings.Contains(err.Error(), "bad listener options") {
		t.Errorf("ListenerOptionsErr: err = %v", err)
	}

	cfg = config.NativeProxy{
		K8sAPIListenAddr: "127.0.0.1:0",
		ListenerOptions: map[string]listeneropts.Options{
			"kubernetes": {IdentityHeader: "X-User"},
		},
	}
	if err := RunK8sAPIListener(context.Background(), cfg, logger); err == nil ||
		!strings.Contains(err.Error(), "http/mcp listeners only") {
		t.Errorf("identity on k8s listener: err = %v", err)
	}

	cfg.ListenerOptions = map[string]listeneropts.Options{
		"kubernetes": {DownstreamTLS: &listeneropts.TLS{CertPEM: "junk", KeyPEM: "junk"}},
	}
	if err := RunK8sAPIListener(context.Background(), cfg, logger); err == nil ||
		!strings.Contains(err.Error(), "downstream_tls") {
		t.Errorf("bad downstream TLS: err = %v", err)
	}

	// Valid downstream_tls with no client_tls_* and no credential
	// exchange: TLS is accepted as the cert source, so startup gets
	// past TLS and fails on the missing exchange URL.
	certPEM, keyPEM, err := selfSignedCertPEMForTest(t)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ListenerOptions = map[string]listeneropts.Options{
		"kubernetes": {DownstreamTLS: &listeneropts.TLS{CertPEM: string(certPEM), KeyPEM: string(keyPEM)}},
	}
	if err := RunK8sAPIListener(context.Background(), cfg, logger); err == nil ||
		!strings.Contains(err.Error(), "CURLIX_AGENT_K8S_CREDENTIAL_EXCHANGE_URL") {
		t.Errorf("downstream_tls as cert source: err = %v", err)
	}
}
