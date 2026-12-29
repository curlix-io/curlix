package tunnel

import (
	"net"
	"testing"
	"time"
)

// A peer that stops reading must not block a frame write (and, via wmu, every heartbeat
// behind it) forever: WriteTimeout bounds each write.
func TestSendControlTimesOutWhenPeerNeverReads(t *testing.T) {
	old := WriteTimeout
	WriteTimeout = 150 * time.Millisecond
	defer func() { WriteTimeout = old }()

	clientEnd, peerEnd := net.Pipe()
	defer clientEnd.Close()
	defer peerEnd.Close()
	// Nobody reads peerEnd; net.Pipe is unbuffered, so the write blocks until deadline.

	sess := Client(clientEnd)
	defer sess.Close()

	start := time.Now()
	err := sess.SendControl(Control{Kind: KindHeartbeat})
	if err == nil {
		t.Fatal("expected write to time out when peer never reads")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("write timeout took too long: %v", elapsed)
	}
}
