package recording

import (
	"strings"
	"testing"
	"time"
)

// Recordings survive restart: a fresh Store on the same directory
// replays, verifies, and continues the hash chain.
func TestRecordingSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	now := func() time.Time { return time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC) }
	s, err := NewStore(Config{Dir: dir}, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Record(Input{
		SessionID: "s1", Actor: "alice", Resource: "demo-api", Protocol: "http",
		Action: "GET /orders", Decision: "allow", Summary: "mail alice@example.com",
	}); err != nil {
		t.Fatal(err)
	}
	s2, err := NewStore(Config{Dir: dir}, now)
	if err != nil {
		t.Fatal(err)
	}
	events, err := s2.Replay("s1")
	if err != nil || len(events) != 1 {
		t.Fatalf("replay after restart: %v %v", events, err)
	}
	if strings.Contains(events[0].Summary, "alice@example.com") {
		t.Fatalf("summary not redacted: %q", events[0].Summary)
	}
	if err := s2.Verify("s1"); err != nil {
		t.Fatal(err)
	}
	ev, err := s2.Record(Input{
		SessionID: "s1", Actor: "alice", Resource: "demo-api", Protocol: "http",
		Action: "GET /orders/1", Decision: "allow",
	})
	if err != nil || ev.Seq != 2 || ev.PrevHash != events[0].Hash {
		t.Fatalf("chain continuation: %+v %v", ev, err)
	}
	sessions, err := s2.List()
	if err != nil || len(sessions) != 1 || sessions[0].Events != 2 {
		t.Fatalf("list after restart: %v %v", sessions, err)
	}
}
