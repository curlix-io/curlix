package rdpproxy

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/curlix-io/curlix/internal/recording"
)

// buildRequest crafts a TPKT/X.224 connection request with optional
// cookie and negotiation block.
func buildRequest(user string, protocols *uint32) []byte {
	variable := []byte{}
	if user != "" {
		variable = append(variable, []byte("Cookie: mstshash="+user+"\r\n")...)
	}
	if protocols != nil {
		neg := make([]byte, 8)
		neg[0] = 0x01
		binary.LittleEndian.PutUint16(neg[2:4], 8)
		binary.LittleEndian.PutUint32(neg[4:8], *protocols)
		variable = append(variable, neg...)
	}
	body := []byte{byte(6 + len(variable)), 0xE0, 0, 0, 0, 0, 0}
	body = append(body, variable...)
	pkt := []byte{0x03, 0x00, 0, byte(4 + len(body))}
	return append(pkt, body...)
}

func u32(v uint32) *uint32 { return &v }

func TestParseConnectionRequest(t *testing.T) {
	req, err := ParseConnectionRequest(bytes.NewReader(buildRequest("alice", u32(ProtocolHybrid|ProtocolSSL))))
	if err != nil {
		t.Fatal(err)
	}
	if req.User != "alice" || !req.HasNegotiation || req.RequestedProtocols != ProtocolHybrid|ProtocolSSL {
		t.Errorf("parsed = %+v", req)
	}
	if len(req.Raw) == 0 {
		t.Error("Raw must carry the packet")
	}
	// No cookie, no negotiation.
	req, err = ParseConnectionRequest(bytes.NewReader(buildRequest("", nil)))
	if err != nil || req.User != "" || req.HasNegotiation {
		t.Errorf("bare = %+v,%v", req, err)
	}
	// Cookie only.
	req, err = ParseConnectionRequest(bytes.NewReader(buildRequest("bob", nil)))
	if err != nil || req.User != "bob" || req.HasNegotiation {
		t.Errorf("cookie only = %+v,%v", req, err)
	}
	// Negotiation only.
	req, err = ParseConnectionRequest(bytes.NewReader(buildRequest("", u32(ProtocolRDP))))
	if err != nil || !req.HasNegotiation || req.RequestedProtocols != 0 {
		t.Errorf("neg only = %+v,%v", req, err)
	}
	bad := [][]byte{
		{},                 // empty
		{0x03, 0x00, 0x00}, // short header
		{0x04, 0x00, 0x00, 0x0b, 1, 2, 3, 4, 5, 6, 7}, // not TPKT
		{0x03, 0x00, 0x00, 0x08, 1, 2, 3, 4},          // too short
		{0x03, 0x00, 0x00, 0x0b, 6, 0xE0, 0, 0},       // truncated body
	}
	for i, pkt := range bad {
		if _, err := ParseConnectionRequest(bytes.NewReader(pkt)); err == nil {
			t.Errorf("bad[%d] must error", i)
		}
	}
	// Wrong X.224 code.
	pkt := buildRequest("alice", nil)
	pkt[5] = 0xD0
	if _, err := ParseConnectionRequest(bytes.NewReader(pkt)); err == nil {
		t.Error("wrong X.224 code must error")
	}
	// LI overruns body.
	pkt = buildRequest("alice", nil)
	pkt[4] = 0xFF
	if _, err := ParseConnectionRequest(bytes.NewReader(pkt)); err == nil {
		t.Error("LI overrun must error")
	}
	// Malformed negotiation length.
	pkt = buildRequest("", u32(ProtocolHybrid))
	pkt[len(pkt)-6] = 9 // length field low byte
	if _, err := ParseConnectionRequest(bytes.NewReader(pkt)); err == nil {
		t.Error("bad negotiation length must error")
	}
}

func TestProtocolNames(t *testing.T) {
	cases := map[uint32]string{
		0: "rdp", ProtocolSSL: "ssl", ProtocolHybrid: "hybrid-nla",
		ProtocolRDSTLS: "rdstls", ProtocolHybridEx: "hybrid-ex",
		0x80000000: "unknown", ProtocolSSL | ProtocolHybrid: "ssl,hybrid-nla",
	}
	for mask, want := range cases {
		if got := strings.Join(ProtocolNames(mask), ","); got != want {
			t.Errorf("ProtocolNames(%#x) = %s want %s", mask, got, want)
		}
	}
}

func TestConfigValidateAndParse(t *testing.T) {
	bad := []Config{
		{Listen: "x", Upstream: "y"},
		{Name: "a", Upstream: "y"},
		{Name: "a", Listen: "x"},
		{Name: "a", Listen: "x", Upstream: "y", AllowedUsers: []string{"["}},
		{Name: "a", Listen: "x", Upstream: "y", BlockedUsers: []string{"["}},
		{Name: "a", Listen: "x", Upstream: "y", IdleTimeout: "soon"},
		{Name: "a", Listen: "x", Upstream: "y", IdleTimeout: "-1s"},
		{Name: "a", Listen: "x", Upstream: "y", MaxSessions: -1},
	}
	for _, c := range bad {
		if err := c.Validate(); err == nil {
			t.Errorf("Validate(%+v) = nil", c)
		}
		if _, err := New(c, Options{}); err == nil {
			t.Errorf("New(%+v) = nil", c)
		}
	}
	good := Config{Name: "a", Listen: "127.0.0.1:0", Upstream: "127.0.0.1:3389"}
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	if !good.StrictOrDefault() || good.maxSessions() != 64 {
		t.Error("defaults mismatch")
	}
	off := false
	good.Strict = &off
	if good.StrictOrDefault() {
		t.Error("strict=false must resolve false")
	}
	if cfgs, err := ParseConfigs(""); err != nil || cfgs != nil {
		t.Errorf("empty = %v,%v", cfgs, err)
	}
	if _, err := ParseConfigs(`{`); err == nil {
		t.Error("malformed must error")
	}
	if _, err := ParseConfigs(`[{"name":"a","listen":"x","upstream":"y","bogus":1}]`); err == nil {
		t.Error("unknown field must error")
	}
	if _, err := ParseConfigs(`[{"listen":"x"}]`); err == nil {
		t.Error("invalid entry must error")
	}
	if _, err := ParseConfigs(`[{"name":"a","listen":"x","upstream":"y"},{"name":"a","listen":"x","upstream":"y"}]`); err == nil {
		t.Error("duplicates must error")
	}
	cfgs, err := ParseConfigs(`[{"name":"a","listen":"x","upstream":"y","requireNla":true}]`)
	if err != nil || len(cfgs) != 1 || !cfgs[0].RequireNLA {
		t.Errorf("parse = %+v,%v", cfgs, err)
	}
}

// echoUpstream accepts one conn, reads the handshake, echoes the rest.
func startProxy(t *testing.T, cfg Config, opts Options) (addr string, upstreamGot chan []byte, cancel context.CancelFunc) {
	t.Helper()
	upLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { upLis.Close() })
	upstreamGot = make(chan []byte, 4)
	go func() {
		for {
			conn, err := upLis.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 4096)
				for {
					n, err := c.Read(buf)
					if n > 0 {
						upstreamGot <- append([]byte{}, buf[:n]...)
						c.Write(buf[:n])
					}
					if err != nil {
						return
					}
				}
			}(conn)
		}
	}()
	cfg.Upstream = upLis.Addr().String()
	if cfg.Name == "" {
		cfg.Name = "test"
	}
	cfg.Listen = "127.0.0.1:0"
	srv, err := New(cfg, opts)
	if err != nil {
		t.Fatal(err)
	}
	lis, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancelFn := context.WithCancel(context.Background())
	go srv.Serve(ctx, lis)
	t.Cleanup(cancelFn)
	return lis.Addr().String(), upstreamGot, cancelFn
}

func TestProxyAllowAndEcho(t *testing.T) {
	addr, got, _ := startProxy(t, Config{AllowedUsers: []string{"^alice$"}, RequireNLA: true}, Options{})
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	pkt := buildRequest("alice", u32(ProtocolHybrid))
	if _, err := conn.Write(pkt); err != nil {
		t.Fatal(err)
	}
	// Upstream receives the verbatim handshake, echoed back.
	buf := make([]byte, len(pkt))
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf, pkt) {
		t.Error("handshake not forwarded verbatim")
	}
	select {
	case b := <-got:
		if !bytes.Equal(b, pkt) {
			t.Error("upstream got different bytes")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("upstream received nothing")
	}
	// Payload echoes both ways.
	conn.Write([]byte("hello"))
	buf = make([]byte, 5)
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "hello" {
		t.Errorf("echo = %q,%v", buf, err)
	}
}

func TestProxyDenies(t *testing.T) {
	cases := []struct {
		name string
		cfg  Config
		pkt  []byte
	}{
		{"blocked user", Config{BlockedUsers: []string{"mallory"}}, buildRequest("mallory", u32(ProtocolHybrid))},
		{"user not allowed", Config{AllowedUsers: []string{"^alice$"}}, buildRequest("bob", u32(ProtocolHybrid))},
		{"no cookie with allowlist", Config{AllowedUsers: []string{"^alice$"}}, buildRequest("", u32(ProtocolHybrid))},
		{"nla required", Config{RequireNLA: true}, buildRequest("alice", u32(ProtocolSSL))},
		{"nla required no negotiation", Config{RequireNLA: true}, buildRequest("alice", nil)},
		{"malformed strict", Config{}, []byte("GET / HTTP/1.0\r\n\r\n")},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			addr, got, _ := startProxy(t, c.cfg, Options{})
			conn, err := net.Dial("tcp", addr)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			conn.Write(c.pkt)
			conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			buf := make([]byte, 64)
			n, err := conn.Read(buf)
			if n != 0 || err == nil {
				t.Errorf("denied session read n=%d err=%v, want closed", n, err)
			}
			select {
			case b := <-got:
				t.Errorf("upstream must receive nothing on deny, got %q", b)
			case <-time.After(100 * time.Millisecond):
			}
		})
	}
}

func TestProxyNonStrictMalformed(t *testing.T) {
	off := false
	addr, got, _ := startProxy(t, Config{Strict: &off}, Options{})
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.Write([]byte("garbage-bytes"))
	// Captured handshake bytes plus the live stream must both reach
	// the upstream (chunking is not guaranteed).
	received := ""
	deadline := time.After(2 * time.Second)
	for !strings.Contains(received, "garbage-bytes") {
		select {
		case b := <-got:
			received += string(b)
		case <-deadline:
			t.Fatalf("non-strict malformed must proxy captured+streamed bytes, got %q", received)
		}
	}
	// Non-strict + RequireNLA still fails closed.
	addr2, _, _ := startProxy(t, Config{Strict: &off, RequireNLA: true}, Options{})
	conn2, err := net.Dial("tcp", addr2)
	if err != nil {
		t.Fatal(err)
	}
	defer conn2.Close()
	conn2.Write([]byte("garbage-bytes"))
	conn2.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, err := conn2.Read(make([]byte, 8)); n != 0 || err == nil {
		t.Errorf("non-strict+NLA read n=%d err=%v, want closed", n, err)
	}
}

func TestProxyRecording(t *testing.T) {
	dir := t.TempDir()
	store, err := recording.NewStore(recording.Config{Enabled: true, Dir: dir}, nil)
	if err != nil {
		t.Fatal(err)
	}
	addr, _, _ := startProxy(t, Config{}, Options{Recorder: store})
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	pkt := buildRequest("alice", u32(ProtocolHybrid))
	conn.Write(pkt)
	buf := make([]byte, len(pkt))
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	io.ReadFull(conn, buf)
	conn.Close()
	// Wait for session-end recording.
	deadline := time.Now().Add(2 * time.Second)
	for {
		sessions, err := store.List()
		if err == nil && len(sessions) == 1 && sessions[0].Events >= 2 {
			events, err := store.Replay(sessions[0].SessionID)
			if err != nil {
				t.Fatal(err)
			}
			if err := store.Verify(sessions[0].SessionID); err != nil {
				t.Fatal(err)
			}
			if events[0].Protocol != "rdp" || events[0].Actor != "alice" || events[0].Decision != "allow" {
				t.Errorf("event = %+v", events[0])
			}
			if !strings.Contains(events[1].Summary, "bytes_to_upstream") {
				t.Errorf("end event = %+v", events[1])
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("recording sessions = %+v,%v", sessions, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestProxyUpstreamDownAndCapacity(t *testing.T) {
	// Upstream dial failure.
	srv, err := New(Config{Name: "t", Listen: "127.0.0.1:0", Upstream: "127.0.0.1:1"}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	srv.dialUpstream = func(string, time.Duration) (net.Conn, error) { return nil, errors.New("refused") }
	lis, _ := net.Listen("tcp", "127.0.0.1:0")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go srv.Serve(ctx, lis)
	conn, err := net.Dial("tcp", lis.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.Write(buildRequest("alice", u32(ProtocolHybrid)))
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, err := conn.Read(make([]byte, 8)); n != 0 || err == nil {
		t.Errorf("upstream-down read n=%d err=%v", n, err)
	}

	// Capacity: MaxSessions=1, second conn refused while first held.
	addr, _, _ := startProxy(t, Config{MaxSessions: 1}, Options{})
	c1, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	pkt := buildRequest("alice", u32(ProtocolHybrid))
	c1.Write(pkt)
	buf := make([]byte, len(pkt))
	c1.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(c1, buf); err != nil {
		t.Fatal(err)
	}
	c2, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	c2.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, err := c2.Read(make([]byte, 8)); n != 0 || err == nil {
		t.Errorf("capacity read n=%d err=%v, want refused", n, err)
	}
}

func TestRunAndRunAll(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- RunAll(ctx, nil, Options{}) }()
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := RunAll(context.Background(), []Config{{Name: "x"}}, Options{}); err == nil {
		t.Error("RunAll invalid config must error")
	}
	// Listen failure via seam.
	orig := netListen
	defer func() { netListen = orig }()
	netListen = func(string, string) (net.Listener, error) { return nil, errors.New("bind boom") }
	srv, err := New(Config{Name: "t", Listen: "x", Upstream: "y"}, Options{Audit: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Run(context.Background()); err == nil || !strings.Contains(err.Error(), "bind boom") {
		t.Errorf("Run listen error = %v", err)
	}
	netListen = orig
	// RunAll with a real listener that then ctx-cancels.
	ctx2, cancel2 := context.WithCancel(context.Background())
	done2 := make(chan error, 1)
	go func() {
		done2 <- RunAll(ctx2, []Config{{Name: "t", Listen: "127.0.0.1:0", Upstream: "127.0.0.1:3389"}}, Options{})
	}()
	time.Sleep(100 * time.Millisecond)
	cancel2()
	select {
	case err := <-done2:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("RunAll did not stop on ctx cancel")
	}
	// Accept error (listener closed externally, ctx alive).
	srv2, _ := New(Config{Name: "t", Listen: "127.0.0.1:0", Upstream: "y"}, Options{})
	lis, _ := net.Listen("tcp", "127.0.0.1:0")
	serveDone := make(chan error, 1)
	go func() { serveDone <- srv2.Serve(context.Background(), lis) }()
	lis.Close()
	if err := <-serveDone; err == nil || !strings.Contains(err.Error(), "accept") {
		t.Errorf("Serve accept error = %v", err)
	}
}

func TestIdleAndMaxDuration(t *testing.T) {
	// Idle timeout closes a silent session.
	addr, _, _ := startProxy(t, Config{IdleTimeout: "150ms"}, Options{})
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	pkt := buildRequest("alice", u32(ProtocolHybrid))
	conn.Write(pkt)
	buf := make([]byte, len(pkt))
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	io.ReadFull(conn, buf)
	start := time.Now()
	if n, err := conn.Read(make([]byte, 8)); n != 0 || err == nil {
		t.Errorf("idle read n=%d err=%v", n, err)
	}
	if time.Since(start) > 1500*time.Millisecond {
		t.Errorf("idle close took %v", time.Since(start))
	}
	// Max duration closes an active session.
	addr2, _, _ := startProxy(t, Config{MaxSessionDuration: "150ms"}, Options{})
	conn2, err := net.Dial("tcp", addr2)
	if err != nil {
		t.Fatal(err)
	}
	defer conn2.Close()
	conn2.Write(pkt)
	io.ReadFull(conn2, buf)
	conn2.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, err := conn2.Read(make([]byte, 8)); n != 0 || err == nil {
		t.Errorf("max-duration read n=%d err=%v", n, err)
	}
}
