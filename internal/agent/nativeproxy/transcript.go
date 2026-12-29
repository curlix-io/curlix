package nativeproxy

import (
	"fmt"
	"log/slog"
	"sync"

	"github.com/curlix-io/curlix/internal/config"
	"github.com/curlix-io/curlix/internal/tunnel"
	"github.com/curlix-io/curlix/internal/wire"
)

// transcriptRecorder implements wire.Recorder by buffering direction and byte-count metadata only.
// Query text, request bodies, result values, credentials, and protocol payloads are never retained
// or sent over the tunnel. Chunks are flushed as one KindTranscript control message when the session
// ends. Safe for concurrent use by the two wire directions.

type transcriptRecorder struct {
	sessionID string
	maxBytes  int

	mu        sync.Mutex
	chunks    []tunnel.TranscriptChunk
	totalSize int
	truncated bool
}

// newTranscriptRecorder returns a live recorder when replay is enabled and the gateway assigned a
// session id, or wire.NoopRecorder{} otherwise (disabled, or a deployment running without control-
// plane session recording).
func newTranscriptRecorder(sessionID string, cfg config.NativeProxy) wire.Recorder {
	if !cfg.SessionReplayEnabled || sessionID == "" {
		return wire.NoopRecorder{}
	}
	maxBytes := cfg.SessionReplayMaxBytes
	if maxBytes <= 0 {
		maxBytes = 5 << 20
	}
	return &transcriptRecorder{sessionID: sessionID, maxBytes: maxBytes}
}

func (r *transcriptRecorder) append(direction string, n int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.truncated {
		return
	}
	if n <= 0 {
		return
	}
	if r.totalSize+n > r.maxBytes {
		r.truncated = true
		return
	}
	r.totalSize += n
	r.chunks = append(r.chunks, tunnel.TranscriptChunk{
		Seq:       len(r.chunks),
		Direction: direction,
		Text:      "", // intentionally content-free; only direction and byte count are retained
		Bytes:     n,
	})
}

// RecordInput implements wire.Recorder.
func (r *transcriptRecorder) RecordInput(bytes int) {
	r.append("input", bytes)
}

// RecordOutput implements wire.Recorder.
func (r *transcriptRecorder) RecordOutput(bytes int) {
	r.append("output", bytes)
}

// flushTranscript sends a recorder's accumulated chunks to the gateway as one control message,
// best-effort — a flush failure must never affect the already-completed database session. No-op
// for wire.NoopRecorder{} (replay disabled) or when there is no metadata to send.
func flushTranscript(recorder wire.Recorder, sess *tunnel.Session, logger *slog.Logger) {
	var r *transcriptRecorder
	switch rec := recorder.(type) {
	case *transcriptRecorder:
		r = rec
	case *replayRecorder:
		r = rec.transcriptRecorder
	default:
		return
	}
	r.mu.Lock()
	chunks := r.chunks
	truncated := r.truncated
	r.mu.Unlock()
	if len(chunks) == 0 {
		return
	}
	err := sess.SendControl(tunnel.Control{
		Kind:             tunnel.KindTranscript,
		SessionID:        r.sessionID,
		TranscriptChunks: chunks,
		Truncated:        truncated,
	})
	if err != nil && logger != nil {
		logger.Warn(fmt.Sprintf("session transcript flush failed session=%q: %v", r.sessionID, err))
	}
}
