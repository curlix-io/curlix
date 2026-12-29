package tunnel

import (
	"errors"
	"net"
	"testing"
	"time"
)

// A session closed without a recorded cause reports ErrSessionClosed, and
// writes against it fail with that error instead of touching the connection.
func TestClosedSessionWritesCoverage100(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	s := &Session{
		conn:      client,
		streams:   make(map[uint64]*Stream),
		accept:    make(chan *Stream),
		controlCh: make(chan Control),
		closed:    make(chan struct{}),
	}
	close(s.closed)

	if err := s.errOrClosed(); !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("errOrClosed = %v, want ErrSessionClosed", err)
	}
	if err := s.writeFrame(frameData, 1, []byte("x")); !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("writeFrame on closed session = %v, want ErrSessionClosed", err)
	}
	if n, err := s.writeData(1, []byte("hello")); n != 0 || !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("writeData on closed session = %d, %v, want 0, ErrSessionClosed", n, err)
	}
}

// When the session closes while a control frame is being delivered to a
// consumer that is not reading, the read loop exits instead of blocking.
func TestReadLoopControlDeliveryClosedCoverage100(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	s := &Session{
		conn:      client,
		streams:   make(map[uint64]*Stream),
		accept:    make(chan *Stream),
		controlCh: make(chan Control), // unbuffered, nobody receiving
		closed:    make(chan struct{}),
	}
	close(s.closed)

	done := make(chan struct{})
	go func() {
		defer close(done)
		s.readLoop()
	}()
	if err := writeFrameTo(server, frameControl, 0, Control{Kind: KindHeartbeat}.encode()); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("readLoop did not exit after session close during control delivery")
	}
}

// Same for a stream-open frame whose accept queue nobody is draining.
func TestReadLoopOpenDeliveryClosedCoverage100(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	s := &Session{
		conn:      client,
		streams:   make(map[uint64]*Stream),
		accept:    make(chan *Stream), // unbuffered, nobody receiving
		controlCh: make(chan Control),
		closed:    make(chan struct{}),
	}
	close(s.closed)

	done := make(chan struct{})
	go func() {
		defer close(done)
		s.readLoop()
	}()
	if err := writeFrameTo(server, frameOpen, 7, []byte("meta")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("readLoop did not exit after session close during open delivery")
	}
}
