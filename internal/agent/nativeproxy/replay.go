package nativeproxy

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"sync"

	"github.com/curlix-io/curlix/internal/config"
	"github.com/curlix-io/curlix/internal/mask"
	"github.com/curlix-io/curlix/internal/tunnel"
	"github.com/curlix-io/curlix/internal/wire"
)

// Session-replay emission from the Agent (card #743). Content-free by
// construction, same contract as the transcript recorder: the wire
// engines expose only byte counts to a Recorder, and the counting masker
// below sees cell values only to compare before/after for a masked-cell
// count — values are never retained or sent. Events therefore carry
// kinds, protocol/resource attribution, and counts only: no call text,
// no output sample, no raw rows, no secrets. Exact call text is NOT
// emitted on the native path (the engines deliberately never expose it
// to a recorder); that gap is stated in the PR, not papered over.
//
// Emission policy: fail-soft buffered. Events accumulate in memory for
// the session and flush once at session end (tunnel control message in
// tunnel mode, the existing listener transcript report in listener
// mode). A flush failure logs and drops; it never affects governed
// traffic, which has already completed. Gated by the existing
// CURLIX_AGENT_SESSION_REPLAY_ENABLED opt-in, same as transcripts.

type replaySummary struct {
	mu           sync.Mutex
	inputBytes   int64
	outputBytes  int64
	inputChunks  int64
	outputChunks int64
	denied       []string
	rows         int64
	colsMax      int64
	maskedCells  int64
	maskCalls    int64
}

func (s *replaySummary) recordInput(n int) {
	if n <= 0 {
		return
	}
	s.mu.Lock()
	s.inputBytes += int64(n)
	s.inputChunks++
	s.mu.Unlock()
}

func (s *replaySummary) recordOutput(n int) {
	if n <= 0 {
		return
	}
	s.mu.Lock()
	s.outputBytes += int64(n)
	s.outputChunks++
	s.mu.Unlock()
}

func (s *replaySummary) recordDenied(reason string) {
	if len(reason) > 512 {
		reason = reason[:512]
	}
	s.mu.Lock()
	if len(s.denied) < 64 { // bounded; a denied-spam session cannot grow this unbounded
		s.denied = append(s.denied, reason)
	}
	s.mu.Unlock()
}

// countingMasker wraps the session masker and counts rows / columns /
// masked cells (cells whose bytes changed). It retains no values: the
// pre-mask snapshot exists only for the duration of one MaskRow call.
// Single-column "payload" calls are diagnostic/notification masking in
// the Postgres engine, not result rows, and are excluded from counts.
type countingMasker struct {
	next mask.Masker
	sum  *replaySummary
}

func (c countingMasker) MaskRow(ctx context.Context, cols []mask.Column, row [][]byte) ([][]byte, error) {
	if c.next == nil {
		return row, nil
	}
	before := make([][]byte, len(row))
	for i, cell := range row {
		if cell != nil {
			before[i] = append([]byte(nil), cell...)
		}
	}
	out, err := c.next.MaskRow(ctx, cols, row)
	if err != nil || c.sum == nil {
		return out, err
	}
	if len(cols) == 1 && cols[0].Name == "payload" {
		return out, nil
	}
	var masked int64
	for i := range out {
		if i >= len(before) {
			break
		}
		if before[i] != nil && !bytes.Equal(before[i], out[i]) {
			masked++
		}
	}
	c.sum.mu.Lock()
	c.sum.rows++
	c.sum.maskCalls++
	if int64(len(cols)) > c.sum.colsMax {
		c.sum.colsMax = int64(len(cols))
	}
	c.sum.maskedCells += masked
	c.sum.mu.Unlock()
	return out, nil
}

// replayRecorder is the tunnel-mode Recorder: transcript chunks (existing
// behavior, embedded) plus the replay summary flushed as KindReplayEvents.
type replayRecorder struct {
	*transcriptRecorder
	sum        *replaySummary
	protocol   string
	resourceID string
	actorID    string
}

func (r *replayRecorder) RecordInput(n int) {
	r.transcriptRecorder.RecordInput(n)
	r.sum.recordInput(n)
}

func (r *replayRecorder) RecordOutput(n int) {
	r.transcriptRecorder.RecordOutput(n)
	r.sum.recordOutput(n)
}

// RecordDenied implements wire.DeniedRecorder (Kubernetes policy blocks).
func (r *replayRecorder) RecordDenied(reason string) { r.sum.recordDenied(reason) }

// newReplayRecorder returns a live recorder when replay is enabled and
// the gateway propagated a session id on OpenMeta, else NoopRecorder.
func newReplayRecorder(meta tunnel.OpenMeta, cfg config.NativeProxy) wire.Recorder {
	base := newTranscriptRecorder(meta.SessionID, cfg)
	tr, ok := base.(*transcriptRecorder)
	if !ok {
		return base
	}
	resourceID := meta.ResourceRoleID
	if resourceID == "" {
		resourceID = meta.Target
	}
	return &replayRecorder{
		transcriptRecorder: tr,
		sum:                &replaySummary{},
		protocol:           meta.DBType,
		resourceID:         resourceID,
		actorID:            meta.ActorEmail,
	}
}

// wrapMaskerForReplay returns the masker to run the session with: a
// counting wrapper when the recorder is a replay recorder, else next.
func wrapMaskerForReplay(recorder wire.Recorder, next mask.Masker) mask.Masker {
	switch r := recorder.(type) {
	case *replayRecorder:
		return countingMasker{next: next, sum: r.sum}
	case *httpReplayRecorder:
		return countingMasker{next: next, sum: r.sum}
	default:
		return next
	}
}

func i64p(v int64) *int64 { return &v }

// events builds the ordered, content-free event batch for one session.
// path is stamped by the receiver (gateway forces "agent" on the
// tunnel channel; the listener report route does the same), so it is
// not carried here. Row/column counts are only claimed for protocols
// whose engines mask whole rows (postgres/mysql); Mongo masks per leaf,
// so its row count would be a leaf count and is omitted.
func (s *replaySummary) events(protocol, resourceID, actorID string, truncated bool) []tunnel.ReplayEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	ev := func(kind string) tunnel.ReplayEvent {
		return tunnel.ReplayEvent{Kind: kind, Protocol: protocol, ResourceID: resourceID, ActorID: actorID}
	}
	out := []tunnel.ReplayEvent{ev("session_start")}
	for _, reason := range s.denied {
		e := ev("denied")
		e.Error = reason
		out = append(out, e)
	}
	if s.inputBytes > 0 {
		e := ev("statement")
		e.Detail = map[string]any{
			"content_free": true,
			"input_bytes":  float64(s.inputBytes),
			"input_chunks": float64(s.inputChunks),
		}
		out = append(out, e)
	}
	if s.outputBytes > 0 {
		e := ev("output_chunk")
		e.Detail = map[string]any{
			"content_free":  true,
			"output_bytes":  float64(s.outputBytes),
			"output_chunks": float64(s.outputChunks),
			"truncated":     truncated,
		}
		out = append(out, e)
	}
	if s.maskCalls > 0 {
		e := ev("masked")
		e.MaskedCellCount = i64p(s.maskedCells)
		out = append(out, e)
		r := ev("result")
		r.MaskedCellCount = i64p(s.maskedCells)
		if protocol == "postgres" || protocol == "mysql" {
			r.RowCount = i64p(s.rows)
			r.ColumnCount = i64p(s.colsMax)
		}
		r.Detail = map[string]any{"mask_calls": float64(s.maskCalls)}
		out = append(out, r)
	}
	out = append(out, ev("session_end"))
	return out
}

// flushReplayEvents sends the session's replay batch to the gateway as
// one control message, best-effort. Call before flushTranscript / stream
// close so the gateway can order agent events before its own
// session_end. No-op for non-replay recorders.
func flushReplayEvents(recorder wire.Recorder, sess *tunnel.Session, logger *slog.Logger) {
	r, ok := recorder.(*replayRecorder)
	if !ok {
		return
	}
	r.transcriptRecorder.mu.Lock()
	truncated := r.transcriptRecorder.truncated
	r.transcriptRecorder.mu.Unlock()
	events := r.sum.events(r.protocol, r.resourceID, r.actorID, truncated)
	err := sess.SendControl(tunnel.Control{
		Kind:         tunnel.KindReplayEvents,
		SessionID:    r.sessionID,
		ReplayEvents: events,
	})
	if err != nil && logger != nil {
		logger.Warn(fmt.Sprintf("session replay flush failed session=%q: %v", r.sessionID, err))
	}
}

// httpReplayRecorder is the listener-mode counterpart: transcript chunks
// plus replay summary, flushed together in the existing authenticated
// listener transcript report (no new URL or token config).
type httpReplayRecorder struct {
	*httpTranscriptRecorder
	sum     *replaySummary
	actorID string
}

func (r *httpReplayRecorder) RecordInput(n int) {
	r.httpTranscriptRecorder.RecordInput(n)
	r.sum.recordInput(n)
}

func (r *httpReplayRecorder) RecordOutput(n int) {
	r.httpTranscriptRecorder.RecordOutput(n)
	r.sum.recordOutput(n)
}

// RecordDenied implements wire.DeniedRecorder (Kubernetes policy blocks).
func (r *httpReplayRecorder) RecordDenied(reason string) { r.sum.recordDenied(reason) }

func newHTTPReplayRecorder(cfg config.NativeProxy, driver string) wire.Recorder {
	base := newHTTPTranscriptRecorder(cfg, driver)
	hr, ok := base.(*httpTranscriptRecorder)
	if !ok {
		return base
	}
	return &httpReplayRecorder{httpTranscriptRecorder: hr, sum: &replaySummary{}, actorID: cfg.AgentID}
}
