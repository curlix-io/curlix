package nativeproxy

import (
	"context"
	"io"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/curlix-io/curlix/internal/config"
	"github.com/curlix-io/curlix/internal/tunnel"
)

func TestListenerSpecs(t *testing.T) {
	// Legacy single-target settings.
	specs, err := listenerSpecs(config.NativeProxy{DBType: "postgres", ListenAddr: "127.0.0.1:15432", UpstreamAddr: "db:5432"})
	if err != nil || len(specs) != 1 || specs[0].upstream != "db:5432" {
		t.Fatalf("legacy specs = %+v, %v", specs, err)
	}
	// No upstream and no targets: clear error, unchanged.
	if _, err := listenerSpecs(config.NativeProxy{}); err == nil || !strings.Contains(err.Error(), "CURLIX_AGENT_UPSTREAM") {
		t.Fatalf("empty config error = %v", err)
	}
	// Many targets, each with its own listen address.
	specs, err = listenerSpecs(config.NativeProxy{Targets: []tunnel.Target{
		{Name: "orders", Addr: "db:5432", DBType: "postgres", Listen: "127.0.0.1:15432"},
		{Name: "events", Addr: "mongo:27017", DBType: "mongodb", Listen: "127.0.0.1:27018"},
		{Addr: "mysql:3306", DBType: "mysql", Listen: "127.0.0.1:13306"},
	}})
	if err != nil || len(specs) != 3 || specs[2].name != "mysql" {
		t.Fatalf("multi specs = %+v, %v", specs, err)
	}
	// First target may fall back to the seeded listen address.
	specs, err = listenerSpecs(config.NativeProxy{
		ListenAddr: "127.0.0.1:15432",
		Targets: []tunnel.Target{
			{Name: "a", Addr: "db1:5432", DBType: "postgres"},
			{Name: "b", Addr: "db2:5432", DBType: "postgres", Listen: "127.0.0.1:15433"},
		},
	})
	if err != nil || specs[0].listen != "127.0.0.1:15432" {
		t.Fatalf("fallback specs = %+v, %v", specs, err)
	}
	for name, cfg := range map[string]config.NativeProxy{
		"missing listen": {Targets: []tunnel.Target{
			{Name: "a", Addr: "db1:5432", DBType: "postgres", Listen: "127.0.0.1:15432"},
			{Name: "b", Addr: "db2:5432", DBType: "postgres"},
		}},
		"duplicate listen": {Targets: []tunnel.Target{
			{Name: "a", Addr: "db1:5432", DBType: "postgres", Listen: "127.0.0.1:15432"},
			{Name: "b", Addr: "db2:5432", DBType: "postgres", Listen: "127.0.0.1:15432"},
		}},
		"duplicate name": {Targets: []tunnel.Target{
			{Name: "db", Addr: "db1:5432", DBType: "postgres", Listen: "127.0.0.1:15432"},
			{Name: "db", Addr: "db2:3306", DBType: "mysql", Listen: "127.0.0.1:13306"},
		}},
		"missing addr": {Targets: []tunnel.Target{
			{Name: "a", DBType: "postgres", Listen: "127.0.0.1:15432"},
			{Name: "b", Addr: "db2:5432", DBType: "postgres", Listen: "127.0.0.1:15433"},
		}},
	} {
		if _, err := listenerSpecs(cfg); err == nil {
			t.Errorf("%s: listenerSpecs must fail closed", name)
		}
	}
}

// TestRunListenerMultiDatabaseOneProcess binds two native listeners
// (MongoDB + MySQL engines) in one RunListener call and proves a
// client connection on each reaches its own upstream.
func TestRunListenerMultiDatabaseOneProcess(t *testing.T) {
	upstreams := make([]net.Listener, 2)
	accepted := make([]chan struct{}, 2)
	for i := range upstreams {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		upstreams[i] = ln
		accepted[i] = make(chan struct{}, 1)
		go func(ln net.Listener, ch chan struct{}) {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				ch <- struct{}{}
				_ = c.Close()
			}
		}(ln, accepted[i])
	}
	listenAddrs := []string{freeTCPAddr(t), freeTCPAddr(t)}
	cfg := config.NativeProxy{Targets: []tunnel.Target{
		{Name: "events", Addr: upstreams[0].Addr().String(), DBType: "mongodb", Listen: listenAddrs[0]},
		{Name: "billing", Addr: upstreams[1].Addr().String(), DBType: "mysql", Listen: listenAddrs[1]},
	}}
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() { errc <- RunListener(ctx, cfg, slog.New(slog.NewTextHandler(io.Discard, nil))) }()
	for i, addr := range listenAddrs {
		var client net.Conn
		var err error
		for j := 0; j < 50; j++ {
			client, err = net.Dial("tcp", addr)
			if err == nil {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if err != nil {
			cancel()
			t.Fatalf("dial listener %d: %v", i, err)
		}
		defer client.Close()
		select {
		case <-accepted[i]:
		case <-time.After(3 * time.Second):
			cancel()
			t.Fatalf("upstream %d never saw a connection", i)
		}
	}
	cancel()
	select {
	case err := <-errc:
		if err != nil {
			t.Fatalf("RunListener err = %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("RunListener did not stop after ctx cancellation")
	}
}

// TestRunListenerMultiBindFailureClosesFirst: when the second listen
// address is taken, startup fails and the first listener is closed —
// no partial surface serving one database while another is missing.
func TestRunListenerMultiBindFailureClosesFirst(t *testing.T) {
	blocker, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Close()
	first := freeTCPAddr(t)
	cfg := config.NativeProxy{Targets: []tunnel.Target{
		{Name: "a", Addr: "127.0.0.1:1", DBType: "mongodb", Listen: first},
		{Name: "b", Addr: "127.0.0.1:2", DBType: "mongodb", Listen: blocker.Addr().String()},
	}}
	err = RunListener(context.Background(), cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err == nil || !strings.Contains(err.Error(), "listen") {
		t.Fatalf("bind failure error = %v", err)
	}
	if conn, derr := net.DialTimeout("tcp", first, 500*time.Millisecond); derr == nil {
		_ = conn.Close()
		t.Fatal("first listener still serving after second bind failed")
	}
}
