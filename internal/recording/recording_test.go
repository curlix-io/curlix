package recording

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testStore(t *testing.T) (*Store, *time.Time) {
	t.Helper()
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	s, err := NewStore(Config{Enabled: true, Dir: t.TempDir(), Retention: "48h"}, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	return s, &now
}

func input(session string) Input {
	return Input{
		SessionID: session, Actor: "reader-agent", Resource: "demo-api",
		Protocol: "http", Action: "GET /orders", Decision: "allow", Status: 200,
		RiskScore: 5, Summary: "ok",
	}
}

func TestConfigValidateAndParse(t *testing.T) {
	if err := (Config{}).Validate(); err != nil {
		t.Fatal(err)
	}
	for _, cfg := range []Config{
		{Enabled: true},
		{Enabled: true, Dir: "/tmp/x", Retention: "nope"},
		{Enabled: true, Dir: "/tmp/x", Retention: "-1h"},
		{Enabled: true, Dir: "/tmp/x", MaxSummaryBytes: 10},
		{Enabled: true, Dir: "/tmp/x", MaxSummaryBytes: 70000},
	} {
		if err := cfg.Validate(); err == nil {
			t.Fatalf("want error for %+v", cfg)
		}
	}
	if err := (Config{Enabled: true, Dir: "/tmp/x", Retention: "1h", MaxSummaryBytes: 128}).Validate(); err != nil {
		t.Fatal(err)
	}
	if c, err := ParseConfig(""); c != nil || err != nil {
		t.Fatalf("empty: %v %v", c, err)
	}
	if c, err := ParseConfig(`{"enabled":false}`); c != nil || err != nil {
		t.Fatalf("disabled: %v %v", c, err)
	}
	if _, err := ParseConfig(`{bad`); err == nil {
		t.Fatal("bad json")
	}
	if _, err := ParseConfig(`{"enabled":true,"dir":"/tmp/x","bogus":1}`); err == nil {
		t.Fatal("unknown field")
	}
	if _, err := ParseConfig(`{"enabled":true}`); err == nil {
		t.Fatal("missing dir")
	}
	c, err := ParseConfig(`{"enabled":true,"dir":"/tmp/x","retention":"24h"}`)
	if err != nil || c.Dir != "/tmp/x" {
		t.Fatalf("ok parse: %+v %v", c, err)
	}
}

func TestRedact(t *testing.T) {
	cases := []struct{ in, banned string }{
		{"mail me at jane.doe@example.com please", "jane.doe@example.com"},
		{"ssn 123-45-6789", "123-45-6789"},
		{"Authorization: Bearer abcdef0123456789", "abcdef0123456789"},
		{"password=hunter2secret", "hunter2secret"},
		{"token: abcdef0123456789", "abcdef0123456789"},
		{"postgres://user:s3cretpass@db.internal:5432/app", "s3cretpass"},
		{"jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart", "eyJhbGciOiJIUzI1NiJ9"},
		{"key AKIAIOSFODNN7EXAMPLE here", "AKIAIOSFODNN7EXAMPLE"},
		{"-----BEGIN PRIVATE KEY-----\nMIIsecret\n-----END PRIVATE KEY-----", "MIIsecret"},
	}
	for _, c := range cases {
		out := Redact(c.in, 1024)
		if strings.Contains(out, c.banned) {
			t.Errorf("Redact(%q) = %q, still contains %q", c.in, out, c.banned)
		}
	}
	if out := Redact(strings.Repeat("é", 100), 65); len(out) > 70 || !strings.HasSuffix(out, "…") {
		t.Fatalf("truncate utf8: %q (%d bytes)", out, len(out))
	}
	if out := Redact("short", 0); out != "short" {
		t.Fatal(out)
	}
	old := maskText
	maskText = func(string) (string, error) { return "", errors.New("boom") }
	defer func() { maskText = old }()
	if out := Redact("anything", 100); out != "[REDACTED]" {
		t.Fatal(out)
	}
}

func TestRecordReplayVerifyChain(t *testing.T) {
	s, now := testStore(t)
	if s.Dir() == "" {
		t.Fatal("dir")
	}
	ev1, err := s.Record(input("sess-1"))
	if err != nil {
		t.Fatal(err)
	}
	if ev1.Seq != 1 || ev1.PrevHash != "" || ev1.Hash == "" {
		t.Fatalf("ev1 %+v", ev1)
	}
	*now = now.Add(time.Minute)
	in2 := input("sess-1")
	in2.Decision, in2.Summary = "block", "contact jane.doe@example.com token=abcdef0123456789"
	ev2, err := s.Record(in2)
	if err != nil {
		t.Fatal(err)
	}
	if ev2.Seq != 2 || ev2.PrevHash != ev1.Hash {
		t.Fatalf("ev2 %+v", ev2)
	}
	if strings.Contains(ev2.Summary, "jane.doe@example.com") || strings.Contains(ev2.Summary, "abcdef0123456789") {
		t.Fatalf("summary not redacted: %q", ev2.Summary)
	}
	events, err := s.Replay("sess-1")
	if err != nil || len(events) != 2 {
		t.Fatalf("replay %v %v", events, err)
	}
	if err := s.Verify("sess-1"); err != nil {
		t.Fatal(err)
	}
	// A second Store on the same dir continues the chain (external append).
	s2, err := NewStore(Config{Dir: s.Dir()}, func() time.Time { return *now })
	if err != nil {
		t.Fatal(err)
	}
	ev3, err := s2.Record(input("sess-1"))
	if err != nil || ev3.Seq != 3 || ev3.PrevHash != ev2.Hash {
		t.Fatalf("ev3 %+v %v", ev3, err)
	}
	// First store notices the size change and reloads the tail.
	ev4, err := s.Record(input("sess-1"))
	if err != nil || ev4.Seq != 4 {
		t.Fatalf("ev4 %+v %v", ev4, err)
	}
	// Traversal-ish session ids are hashed into the dir.
	if _, err := s.Record(input("../../etc/passwd")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Replay("../../etc/passwd"); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(s.Dir())
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".jsonl") {
			t.Fatalf("unexpected file %s", e.Name())
		}
	}
}

func TestRecordValidationAndErrors(t *testing.T) {
	s, _ := testStore(t)
	for _, in := range []Input{
		{}, {SessionID: "x"}, {SessionID: "x", Actor: "a"},
		{SessionID: "x", Actor: "a", Resource: "r"},
		{SessionID: "x", Actor: "a", Resource: "r", Action: "GET /"},
	} {
		if _, err := s.Record(in); err == nil {
			t.Fatalf("want error for %+v", in)
		}
	}
	if _, err := s.Replay(""); err == nil {
		t.Fatal("empty session")
	}
	if _, err := s.Replay("missing"); err == nil {
		t.Fatal("missing session")
	}
	if err := s.Verify("missing"); err == nil {
		t.Fatal("verify missing")
	}
	// Empty file = not found.
	if err := os.WriteFile(filepath.Join(s.Dir(), "empty.jsonl"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Replay("empty"); err == nil {
		t.Fatal("empty session file")
	}
}

type fakeFile struct {
	writeErr, syncErr, closeErr error
}

func (f fakeFile) Write(p []byte) (int, error) { return len(p), f.writeErr }
func (f fakeFile) Sync() error                 { return f.syncErr }
func (f fakeFile) Close() error                { return f.closeErr }

func TestRecordFaultInjection(t *testing.T) {
	s, _ := testStore(t)
	boom := errors.New("boom")

	oldMarshal := marshalJSON
	marshalJSON = func(any) ([]byte, error) { return nil, boom }
	if _, err := s.Record(input("a")); err == nil {
		t.Fatal("marshal")
	}
	marshalJSON = oldMarshal

	oldOpen := osOpenFile
	osOpenFile = func(string, int, os.FileMode) (recordingFile, error) { return nil, boom }
	if _, err := s.Record(input("a")); err == nil {
		t.Fatal("open")
	}
	for _, ff := range []fakeFile{
		{writeErr: boom}, {syncErr: boom}, {closeErr: boom},
	} {
		f := ff
		osOpenFile = func(string, int, os.FileMode) (recordingFile, error) { return f, nil }
		if _, err := s.Record(input("a")); err == nil {
			t.Fatalf("want error for %+v", ff)
		}
	}
	osOpenFile = oldOpen

	oldStat := osStat
	osStat = func(string) (os.FileInfo, error) { return nil, boom }
	if _, err := s.Record(input("a")); err == nil {
		t.Fatal("stat")
	}
	osStat = oldStat

	oldMkdir := osMkdirAll
	osMkdirAll = func(string, os.FileMode) error { return boom }
	if _, err := NewStore(Config{Dir: t.TempDir()}, nil); err == nil {
		t.Fatal("mkdir")
	}
	osMkdirAll = oldMkdir
	if _, err := NewStore(Config{Enabled: true}, nil); err == nil {
		t.Fatal("validate")
	}
	// nil clock defaults.
	s2, err := NewStore(Config{Dir: t.TempDir()}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s2.Record(input("x")); err != nil {
		t.Fatal(err)
	}
}

func TestTamperDetection(t *testing.T) {
	s, _ := testStore(t)
	if _, err := s.Record(input("sess")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Record(input("sess")); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(s.Dir(), "sess.jsonl")
	raw, _ := os.ReadFile(path)
	lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")

	write := func(content string) {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		// Fresh store: no cached tail.
		fresh, err := NewStore(Config{Dir: s.Dir()}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fresh.Replay("sess"); err == nil {
			t.Fatalf("tamper not detected: %q", content)
		}
		if _, err := fresh.Record(input("sess")); err == nil {
			t.Fatalf("append to corrupt chain allowed: %q", content)
		}
	}
	write(strings.Replace(lines[0], `"allow"`, `"block"`, 1) + "\n" + lines[1] + "\n") // hash mismatch
	write(lines[1] + "\n")                                                             // seq mismatch
	write(lines[0] + "\n\n" + lines[1] + "\n")                                         // blank line
	write("{not json}\n")                                                              // bad json
	// prevHash mismatch with recomputed hash.
	ev, _ := s.Replay("sess")
	_ = ev
	bad := strings.Replace(lines[1], `"prevHash":"`, `"prevHash":"0`, 1)
	write(lines[0] + "\n" + bad + "\n")
	// Session mismatch: second event from another session, chain recomputed.
	other, _ := testStore(t)
	if _, err := other.Record(input("other")); err != nil {
		t.Fatal(err)
	}
	rawOther, _ := os.ReadFile(filepath.Join(other.Dir(), "other.jsonl"))
	_ = rawOther
	// Build a chained pair with different session ids directly.
	e1 := Event{Seq: 1, SessionID: "sess", Time: "2026-12-27T12:00:00Z", Actor: "a", Resource: "r", Action: "GET /", Decision: "allow"}
	e1.Hash = eventHash(e1)
	e2 := Event{Seq: 2, SessionID: "other", Time: e1.Time, Actor: "a", Resource: "r", Action: "GET /", Decision: "allow", PrevHash: e1.Hash}
	e2.Hash = eventHash(e2)
	b1, _ := marshalJSON(e1)
	b2, _ := marshalJSON(e2)
	write(string(b1) + "\n" + string(b2) + "\n")
}

func TestListAndPrune(t *testing.T) {
	s, now := testStore(t)
	if _, err := s.Record(input("b-sess")); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(time.Hour)
	if _, err := s.Record(input("a-sess")); err != nil {
		t.Fatal(err)
	}
	// Non-recording entries are ignored; empty files skipped.
	if err := os.MkdirAll(filepath.Join(s.Dir(), "subdir.jsonl"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.Dir(), "notes.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.Dir(), "empty.jsonl"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	list, err := s.List()
	if err != nil || len(list) != 2 || list[0].SessionID != "b-sess" || list[1].SessionID != "a-sess" {
		t.Fatalf("list %+v %v", list, err)
	}
	if list[0].Events != 1 || list[0].Actor != "reader-agent" || list[0].Resource != "demo-api" {
		t.Fatalf("info %+v", list[0])
	}
	// Same start time: tie-break by session id.
	same, _ := testStore(t)
	_, _ = same.Record(input("z"))
	_, _ = same.Record(input("y"))
	l2, err := same.List()
	if err != nil || l2[0].SessionID != "y" {
		t.Fatalf("tie list %+v %v", l2, err)
	}

	// Prune: retention 48h; b-sess is 49h old at prune time, a-sess 48h.
	*now = now.Add(48 * time.Hour)
	removed, err := s.Prune()
	if err != nil || removed != 1 {
		t.Fatalf("prune %d %v", removed, err)
	}
	if _, err := s.Replay("b-sess"); err == nil {
		t.Fatal("pruned session still replayable")
	}
	if _, err := s.Replay("a-sess"); err != nil {
		t.Fatal(err)
	}
	// Recording again after prune starts a fresh chain.
	ev, err := s.Record(input("b-sess"))
	if err != nil || ev.Seq != 1 {
		t.Fatalf("re-record %+v %v", ev, err)
	}
}

func TestListPruneErrors(t *testing.T) {
	s, now := testStore(t)
	if _, err := s.Record(input("sess")); err != nil {
		t.Fatal(err)
	}
	boom := errors.New("boom")
	oldReadDir := osReadDir
	osReadDir = func(string) ([]os.DirEntry, error) { return nil, boom }
	if _, err := s.List(); err == nil {
		t.Fatal("list readdir")
	}
	if _, err := s.Prune(); err == nil {
		t.Fatal("prune readdir")
	}
	osReadDir = oldReadDir

	// Corrupt file: list and prune fail, file kept.
	path := filepath.Join(s.Dir(), "sess.jsonl")
	if err := os.WriteFile(path, []byte("{bad}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.List(); err == nil {
		t.Fatal("list corrupt")
	}
	*now = now.Add(100 * time.Hour)
	if _, err := s.Prune(); err == nil {
		t.Fatal("prune corrupt")
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal("corrupt file must be kept")
	}

	// Bad event time with a valid hash.
	e1 := Event{Seq: 1, SessionID: "sess", Time: "not-a-time", Actor: "a", Resource: "r", Action: "GET /", Decision: "allow"}
	e1.Hash = eventHash(e1)
	b, _ := marshalJSON(e1)
	if err := os.WriteFile(path, append(b, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Prune(); err == nil {
		t.Fatal("prune bad time")
	}

	// Remove failure.
	old, _ := testStore(t)
	oldNow := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	_ = oldNow
	if _, err := old.Record(input("old")); err != nil {
		t.Fatal(err)
	}
	oldRemove := osRemove
	osRemove = func(string) error { return boom }
	// Advance the store clock past retention via a fresh store.
	future, err := NewStore(Config{Dir: old.Dir(), Retention: "1h"},
		func() time.Time { return time.Now().Add(2 * time.Hour) })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := future.Prune(); err == nil {
		t.Fatal("prune remove")
	}
	osRemove = oldRemove

	// Read error seam.
	oldRead := osReadFile
	osReadFile = func(string) ([]byte, error) { return nil, boom }
	if _, err := s.Replay("sess"); err == nil {
		t.Fatal("replay read")
	}
	osReadFile = oldRead
}

func TestMaxSummaryBytesConfig(t *testing.T) {
	s, err := NewStore(Config{Dir: t.TempDir(), MaxSummaryBytes: 128}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ev, err := s.Record(Input{
		SessionID: "s", Actor: "a", Resource: "r", Action: "GET /",
		Decision: "allow", Summary: strings.Repeat("x", 500),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(ev.Summary) > 140 {
		t.Fatalf("summary not truncated: %d bytes", len(ev.Summary))
	}
}
