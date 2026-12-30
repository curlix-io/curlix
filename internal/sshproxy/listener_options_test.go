package sshproxy

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/curlix-io/curlix/internal/listeneropts"
)

// downstreamTls and identity knobs do not apply to SSH listeners.
func TestValidateRejectsTLSAndIdentityKnobs(t *testing.T) {
	up := startUpstream(t)
	good, _ := baseConfig(t, up)

	cfg := good
	cfg.DownstreamTLS = &listeneropts.TLS{CertFile: "/etc/curlix/cert.pem", KeyFile: "/etc/curlix/key.pem"}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "downstreamTls does not apply") {
		t.Errorf("downstreamTls on ssh: err = %v", err)
	}
	badCap := 0
	cfg = good
	cfg.MaxConns = &badCap
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "max_conns") {
		t.Errorf("max_conns 0 on ssh: err = %v", err)
	}
	for name, mutate := range map[string]func(*Config){
		"identityHeader":    func(c *Config) { c.IdentityHeader = "X-User" },
		"callerTokenHeader": func(c *Config) { c.CallerTokenHeader = "X-Api-Key" },
		"passthroughUsers":  func(c *Config) { c.PassthroughUsers = []string{"alice"} },
	} {
		cfg := good
		mutate(&cfg)
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "http/mcp listeners only") {
			t.Errorf("%s on ssh: err = %v", name, err)
		}
	}
}

// Run on a unix socket: serves, is 0600, and the socket file is
// removed when the context ends.
func TestRunUnixSocketListener(t *testing.T) {
	up := startUpstream(t)
	cfg, _ := baseConfig(t, up)
	dir, err := os.MkdirTemp("/tmp", "cx")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	cfg.Listen = filepath.Join(dir, "ssh.sock")
	cfg.Network = "unix"
	srv, err := New(cfg, Options{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Run(ctx) }()

	var conn net.Conn
	deadline := time.Now().Add(2 * time.Second)
	for {
		conn, err = net.Dial("unix", cfg.Listen)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("dial unix socket: %v", err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	info, err := os.Stat(cfg.Listen)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("socket perm = %o, want 600", info.Mode().Perm())
	}
	_ = conn.Close()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not stop on cancel")
	}
	if _, err := os.Stat(cfg.Listen); !os.IsNotExist(err) {
		t.Errorf("socket file not removed on shutdown: %v", err)
	}
}
