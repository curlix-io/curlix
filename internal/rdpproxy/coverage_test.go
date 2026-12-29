package rdpproxy

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/curlix-io/curlix/internal/recording"
)

func brokenRecorder(t *testing.T) *recording.Store {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "rec")
	store, err := recording.NewStore(recording.Config{Enabled: true, Dir: dir}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir, []byte("not a dir"), 0o600); err != nil {
		t.Fatal(err)
	}
	return store
}

func TestRecordingFailureRefusesSession(t *testing.T) {
	addr, got, _ := startProxy(t, Config{}, Options{Recorder: brokenRecorder(t)})
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.Write(buildRequest("alice", u32(ProtocolHybrid)))
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, err := conn.Read(make([]byte, 8)); n != 0 || err == nil {
		t.Errorf("recording-failure read n=%d err=%v, want refused", n, err)
	}
	select {
	case b := <-got:
		t.Errorf("upstream must receive nothing, got %q", b)
	case <-time.After(100 * time.Millisecond):
	}
}

type writeFailConn struct{ net.Conn }

func (writeFailConn) Write([]byte) (int, error) { return 0, errors.New("write boom") }

func TestUpstreamWriteFailure(t *testing.T) {
	srv, err := New(Config{Name: "t", Listen: "127.0.0.1:0", Upstream: "x"}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	srv.dialUpstream = func(string, time.Duration) (net.Conn, error) {
		a, b := net.Pipe()
		b.Close()
		return writeFailConn{a}, nil
	}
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
		t.Errorf("write-failure read n=%d err=%v, want closed", n, err)
	}
}

func TestCopyWithIdleWriteError(t *testing.T) {
	srv, err := New(Config{Name: "t", Listen: "x", Upstream: "y"}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	src, peer := net.Pipe()
	go peer.Write([]byte("hello"))
	dst := writeFailConn{}
	if total := srv.copyWithIdle(dst, src); total != 0 {
		t.Errorf("total = %d, want 0 on write error", total)
	}
	peer.Close()
	src.Close()
}
