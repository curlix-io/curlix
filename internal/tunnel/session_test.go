package tunnel

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

func TestFrameRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	payload := []byte("hello frame")
	if err := writeFrameTo(&buf, frameData, 42, payload); err != nil {
		t.Fatal(err)
	}
	f, err := readFrame(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if f.typ != frameData || f.connID != 42 || !bytes.Equal(f.payload, payload) {
		t.Fatalf("round-trip mismatch: %+v", f)
	}
}

func TestFrameRejectsBadMagic(t *testing.T) {
	if _, err := readFrame(bytes.NewReader(make([]byte, headerLen))); err == nil {
		t.Fatal("expected bad-magic error")
	}
}

// pair returns a connected client/server Session backed by net.Pipe.
func pair(t *testing.T) (*Session, *Session) {
	t.Helper()
	c, s := net.Pipe()
	cs := Client(c)
	ss := Server(s)
	t.Cleanup(func() { cs.Close(); ss.Close() })
	return cs, ss
}

func TestStreamOpenDataClose(t *testing.T) {
	client, server := pair(t)

	go func() {
		st, err := server.Accept()
		if err != nil {
			return
		}
		if got := string(st.Meta()); got != "meta-1" {
			t.Errorf("meta = %q", got)
		}
		io.Copy(st, st) // echo
	}()

	st, err := client.Open([]byte("meta-1"))
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("ping over the tunnel")
	if _, err := st.Write(msg); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(st, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("echo mismatch: %q", got)
	}

	// Closing the local stream should surface EOF to the peer's Read.
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestStreamRemoteCloseEOF(t *testing.T) {
	client, server := pair(t)
	go func() {
		st, err := server.Accept()
		if err != nil {
			return
		}
		st.Write([]byte("bye"))
		st.Close()
	}()

	st, err := client.Open(nil)
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(st)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if string(data) != "bye" {
		t.Fatalf("got %q", data)
	}
}

func TestConcurrentStreams(t *testing.T) {
	client, server := pair(t)

	go func() {
		for {
			st, err := server.Accept()
			if err != nil {
				return
			}
			go io.Copy(st, st)
		}
	}()

	const n = 20
	var wg sync.WaitGroup
	wg.Add(n)
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		go func(i int) {
			defer wg.Done()
			st, err := client.Open([]byte(fmt.Sprintf("s%d", i)))
			if err != nil {
				errs <- err
				return
			}
			defer st.Close()
			want := []byte(fmt.Sprintf("payload-%d-%d", i, i*7))
			if _, err := st.Write(want); err != nil {
				errs <- err
				return
			}
			got := make([]byte, len(want))
			if _, err := io.ReadFull(st, got); err != nil {
				errs <- err
				return
			}
			if !bytes.Equal(got, want) {
				errs <- fmt.Errorf("stream %d: got %q want %q", i, got, want)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
}

func TestControlChannel(t *testing.T) {
	client, server := pair(t)

	if err := client.SendControl(Control{Kind: KindRegister, AgentID: "a1", OrgID: "org-1"}); err != nil {
		t.Fatal(err)
	}
	got, err := server.NextControl()
	if err != nil {
		t.Fatal(err)
	}
	if got.Kind != KindRegister || got.AgentID != "a1" || got.OrgID != "org-1" {
		t.Fatalf("control mismatch: %+v", got)
	}
}

func TestOpenMetaRoundTrip(t *testing.T) {
	m := OpenMeta{
		Target:         "prod-users",
		Addr:           "db.internal:5432",
		DBType:         "postgres",
		ResourceRoleID: "role-1",
		ActorEmail:     "owner@example.com",
	}
	got, err := DecodeOpenMeta(m.Encode())
	if err != nil {
		t.Fatal(err)
	}
	if got != m {
		t.Fatalf("round-trip mismatch: got %+v want %+v", got, m)
	}
}

func TestSessionCloseUnblocksAccept(t *testing.T) {
	_, server := pair(t)
	done := make(chan struct{})
	go func() {
		_, err := server.Accept()
		if err == nil {
			t.Error("expected error after close")
		}
		close(done)
	}()
	time.Sleep(10 * time.Millisecond)
	server.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Accept did not unblock on close")
	}
}

func TestReadDeadline(t *testing.T) {
	client, server := pair(t)
	go server.Accept()
	st, err := client.Open(nil)
	if err != nil {
		t.Fatal(err)
	}
	st.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
	buf := make([]byte, 4)
	_, err = st.Read(buf)
	if err == nil {
		t.Fatal("expected deadline error")
	}
}

// TestNextControlReturnsQueuedAckAfterPeerClose is the regression test for
// the CI flake in gateway's TestListenAgents_RejectsPlainTCPAndStopsOnCancel:
// the gateway sends a registration-reject ack and immediately closes, so the
// client's read loop queues the ack and then closes the session on EOF. With
// both channels ready, NextControl's select could pick the closed case and
// report EOF instead of the ack. The queued ack must win.
func TestNextControlReturnsQueuedAckAfterPeerClose(t *testing.T) {
	for i := 0; i < 20; i++ {
		client, server := pair(t)
		if err := server.SendControl(Control{Kind: KindRegisterAck, OK: false, Error: "unauthorized"}); err != nil {
			t.Fatal(err)
		}
		server.Close()
		select {
		case <-client.Closed():
		case <-time.After(2 * time.Second):
			t.Fatal("client session did not close after peer close")
		}
		ack, err := client.NextControl()
		if err != nil {
			t.Fatalf("iteration %d: queued ack lost to session close: %v", i, err)
		}
		if ack.Kind != KindRegisterAck || ack.OK {
			t.Fatalf("iteration %d: unexpected ack %+v", i, ack)
		}
		client.Close()
	}
}

// TestAcceptReturnsQueuedStreamAfterPeerClose covers the same queued-then-
// closed race on the stream-accept path.
func TestAcceptReturnsQueuedStreamAfterPeerClose(t *testing.T) {
	for i := 0; i < 20; i++ {
		client, server := pair(t)
		if _, err := client.Open([]byte("meta-queued")); err != nil {
			t.Fatal(err)
		}
		client.Close()
		select {
		case <-server.Closed():
		case <-time.After(2 * time.Second):
			t.Fatal("server session did not close after peer close")
		}
		st, err := server.Accept()
		if err != nil {
			t.Fatalf("iteration %d: queued stream lost to session close: %v", i, err)
		}
		if got := string(st.Meta()); got != "meta-queued" {
			t.Fatalf("iteration %d: meta = %q", i, got)
		}
		server.Close()
	}
}
