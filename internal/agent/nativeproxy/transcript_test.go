package nativeproxy

import (
	"bytes"
	"log/slog"
	"net"
	"testing"
	"time"

	"github.com/curlix-io/curlix/internal/config"
	"github.com/curlix-io/curlix/internal/tunnel"
	"github.com/curlix-io/curlix/internal/wire"
)

func TestNewTranscriptRecorderNoopWhenDisabled(t *testing.T) {
	r := newTranscriptRecorder("sess-1", config.NativeProxy{})
	if _, ok := r.(wire.NoopRecorder); !ok {
		t.Fatalf("expected wire.NoopRecorder when replay is disabled, got %T", r)
	}
}

func TestNewTranscriptRecorderNoopWhenNoSessionID(t *testing.T) {
	r := newTranscriptRecorder("", config.NativeProxy{SessionReplayEnabled: true})
	if _, ok := r.(wire.NoopRecorder); !ok {
		t.Fatalf("expected wire.NoopRecorder when session id is empty, got %T", r)
	}
}

func TestNewTranscriptRecorderLiveWhenEnabled(t *testing.T) {
	r := newTranscriptRecorder("sess-1", config.NativeProxy{SessionReplayEnabled: true})
	tr, ok := r.(*transcriptRecorder)
	if !ok {
		t.Fatalf("expected *transcriptRecorder, got %T", r)
	}
	if tr.sessionID != "sess-1" || tr.maxBytes != 5<<20 {
		t.Fatalf("unexpected recorder: %+v", tr)
	}
}

func TestNewTranscriptRecorderRespectsMaxBytesOverride(t *testing.T) {
	r := newTranscriptRecorder("sess-1", config.NativeProxy{SessionReplayEnabled: true, SessionReplayMaxBytes: 100})
	tr := r.(*transcriptRecorder)
	if tr.maxBytes != 100 {
		t.Fatalf("expected overridden maxBytes=100, got %d", tr.maxBytes)
	}
}

func TestTranscriptRecorderRecordInputAndOutput(t *testing.T) {
	r := newTranscriptRecorder("sess-1", config.NativeProxy{SessionReplayEnabled: true}).(*transcriptRecorder)
	r.RecordInput(5)
	r.RecordOutput(5)
	r.RecordInput(0)  // no-op
	r.RecordOutput(0) // no-op

	if len(r.chunks) != 2 {
		t.Fatalf("expected 2 chunks, got %d: %+v", len(r.chunks), r.chunks)
	}
	if r.chunks[0].Direction != "input" || r.chunks[0].Text != "" || r.chunks[0].Bytes != 5 {
		t.Fatalf("unexpected first chunk: %+v", r.chunks[0])
	}
	if r.chunks[1].Direction != "output" || r.chunks[1].Text != "" || r.chunks[1].Bytes != 5 {
		t.Fatalf("unexpected second chunk: %+v", r.chunks[1])
	}
}

func TestTranscriptRecorderTruncatesPastMaxBytes(t *testing.T) {
	r := newTranscriptRecorder("sess-1", config.NativeProxy{SessionReplayEnabled: true, SessionReplayMaxBytes: 5}).(*transcriptRecorder)
	r.RecordInput(5) // exactly at the cap, fits
	r.RecordInput(4) // pushes past the cap -> truncated
	r.RecordOutput(24)

	if !r.truncated {
		t.Fatal("expected recorder to be marked truncated")
	}
	if len(r.chunks) != 1 {
		t.Fatalf("expected only the first chunk to be recorded, got %d", len(r.chunks))
	}
}

func TestFlushTranscriptNoopForNonTranscriptRecorder(t *testing.T) {
	agentEnd, peerEnd := net.Pipe()
	defer agentEnd.Close()
	defer peerEnd.Close()
	sess := tunnel.Client(agentEnd)
	defer sess.Close()

	// Must not panic or block for wire.NoopRecorder{}.
	flushTranscript(wire.NoopRecorder{}, sess, slog.Default())
}

func TestFlushTranscriptNoopWhenNoChunksRecorded(t *testing.T) {
	agentEnd, peerEnd := net.Pipe()
	defer agentEnd.Close()
	defer peerEnd.Close()
	sess := tunnel.Client(agentEnd)
	defer sess.Close()

	r := newTranscriptRecorder("sess-1", config.NativeProxy{SessionReplayEnabled: true})
	// No RecordInput/RecordOutput calls -> nothing to flush.
	flushTranscript(r, sess, slog.Default())
}

func TestFlushTranscriptSendsAccumulatedChunks(t *testing.T) {
	agentEnd, peerEnd := net.Pipe()
	defer agentEnd.Close()

	clientSess := tunnel.Client(agentEnd)
	defer clientSess.Close()
	serverSess := tunnel.Server(peerEnd)
	defer serverSess.Close()

	r := newTranscriptRecorder("sess-1", config.NativeProxy{SessionReplayEnabled: true}).(*transcriptRecorder)
	r.RecordInput(2)
	r.RecordOutput(3)

	done := make(chan tunnel.Control, 1)
	go func() {
		ctrl, err := serverSess.NextControl()
		if err != nil {
			return
		}
		done <- ctrl
	}()

	flushTranscript(r, clientSess, slog.Default())

	select {
	case ctrl := <-done:
		if ctrl.Kind != tunnel.KindTranscript || ctrl.SessionID != "sess-1" || len(ctrl.TranscriptChunks) != 2 {
			t.Fatalf("unexpected transcript control: %+v", ctrl)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for transcript control message")
	}
}

func TestFlushTranscriptLogsFailureWithoutPanicking(t *testing.T) {
	agentEnd, peerEnd := net.Pipe()
	defer agentEnd.Close()
	sess := tunnel.Client(agentEnd)
	_ = peerEnd.Close() // break the pipe so SendControl fails
	_ = sess.Close()

	r := newTranscriptRecorder("sess-1", config.NativeProxy{SessionReplayEnabled: true}).(*transcriptRecorder)
	r.RecordInput(2)

	var buf bytes.Buffer
	flushTranscript(r, sess, slog.New(slog.NewTextHandler(&buf, nil)))
	if !bytes.Contains(buf.Bytes(), []byte("transcript flush failed")) {
		t.Fatalf("expected a flush-failure log line, got %q", buf.String())
	}
}
