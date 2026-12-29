package gateway

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/curlix-io/curlix/internal/tunnel"
)

type replayCaptureStore struct {
	mu     sync.Mutex
	events []ReplayEvent
	ids    []string
}

func (s *replayCaptureStore) SessionStarted(context.Context, SessionRecord) (string, error) {
	return "sess-1", nil
}
func (s *replayCaptureStore) SessionEnded(context.Context, string, SessionResult) error { return nil }
func (s *replayCaptureStore) SessionTranscript(context.Context, string, TranscriptChunks) error {
	return nil
}
func (s *replayCaptureStore) ReplayEvent(_ context.Context, id string, ev ReplayEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ids = append(s.ids, id)
	s.events = append(s.events, ev)
	return nil
}
func (s *replayCaptureStore) waitEvents(n int) []ReplayEvent {
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		s.mu.Lock()
		if len(s.events) >= n {
			out := append([]ReplayEvent(nil), s.events...)
			s.mu.Unlock()
			return out
		}
		s.mu.Unlock()
		time.Sleep(5 * time.Millisecond)
	}
	return nil
}

// Agent events are forwarded with org/path forced from the
// authenticated agent connection; bad kinds and raw-material detail
// keys are dropped, never forwarded.
func TestHandleReplayEventsForcesOrgPathAndDropsBad(t *testing.T) {
	g := New(silentLogger())
	rec := &replayCaptureStore{}
	g.SetStore(rec)
	ac := &agentConn{id: "a1", orgID: "org-1"}
	masked := int64(3)
	g.handleReplayEvents(ac, tunnel.Control{
		Kind: tunnel.KindReplayEvents, SessionID: "sess-1",
		ReplayEvents: []tunnel.ReplayEvent{
			{Kind: "masked", Protocol: "postgres", MaskedCellCount: &masked},
			{Kind: "bogus"},
			{Kind: "result", Detail: map[string]any{"raw_rows": "secret"}},
			{Kind: "result", Detail: map[string]any{"nested": map[string]any{"x": 1}}},
		},
	})
	events := rec.waitEvents(1)
	if len(events) != 1 {
		t.Fatalf("expected exactly 1 forwarded event, got %+v", events)
	}
	ev := events[0]
	if ev.OrganizationID != "org-1" || ev.Path != "agent" || ev.Kind != "masked" ||
		ev.ActorID != "a1" || ev.ActorType != "service" || !ev.Masked ||
		ev.MaskedCellCount == nil || *ev.MaskedCellCount != 3 {
		t.Fatalf("forwarded event wrong: %+v", ev)
	}
	if rec.ids[0] != "sess-1" {
		t.Fatalf("session id = %q", rec.ids[0])
	}
}

// Emission is fail-soft: a store without ReplayStore and an empty
// session id are silent no-ops, never a block or panic.
func TestEmitReplayNoopWithoutReplayStore(t *testing.T) {
	g := New(silentLogger()) // NoopStore does not implement ReplayStore
	g.emitReplay("sess-1", ReplayEvent{OrganizationID: "org-1", Kind: "session_start", Path: "gateway"})
	g.emitReplay("", ReplayEvent{OrganizationID: "org-1", Kind: "session_start", Path: "gateway"})
	if g.ReplayDropped() != 0 {
		t.Fatalf("dropped = %d", g.ReplayDropped())
	}
}
