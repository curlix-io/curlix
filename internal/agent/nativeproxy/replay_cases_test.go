package nativeproxy

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/curlix-io/curlix/internal/config"
	"github.com/curlix-io/curlix/internal/mask"
	"github.com/curlix-io/curlix/internal/wire"
)

func TestReplaySummaryRecordGuardsAndDeniedBounds(t *testing.T) {
	s := &replaySummary{}
	s.recordInput(0)
	s.recordInput(-5)
	s.recordOutput(0)
	if s.inputBytes != 0 || s.outputBytes != 0 || s.inputChunks != 0 || s.outputChunks != 0 {
		t.Fatalf("non-positive records counted: %+v", s)
	}
	s.recordInput(10)
	s.recordInput(5)
	s.recordOutput(7)
	if s.inputBytes != 15 || s.inputChunks != 2 || s.outputBytes != 7 || s.outputChunks != 1 {
		t.Fatalf("summary = %+v", s)
	}
	s.recordDenied(strings.Repeat("x", 600))
	if len(s.denied) != 1 || len(s.denied[0]) != 512 {
		t.Fatalf("denied reason not truncated to 512: %d entries", len(s.denied))
	}
	for i := 0; i < 100; i++ {
		s.recordDenied("no")
	}
	if len(s.denied) != 64 {
		t.Fatalf("denied list = %d, want capped at 64", len(s.denied))
	}
}

func TestReplaySummaryEventsShapes(t *testing.T) {
	// Empty session: just start/end.
	ev := (&replaySummary{}).events("postgres", "res1", "actor", false)
	if len(ev) != 2 || ev[0].Kind != "session_start" || ev[1].Kind != "session_end" {
		t.Fatalf("empty events = %+v", ev)
	}
	// Mongo: masked/result events carry no row/column counts.
	s := &replaySummary{inputBytes: 3, inputChunks: 1, outputBytes: 4, outputChunks: 1,
		denied: []string{"blocked"}, rows: 9, colsMax: 3, maskedCells: 2, maskCalls: 1}
	ev = s.events("mongo", "res1", "actor", true)
	kinds := make([]string, len(ev))
	for i, e := range ev {
		kinds[i] = e.Kind
		if e.Protocol != "mongo" || e.ResourceID != "res1" || e.ActorID != "actor" {
			t.Fatalf("event attribution wrong: %+v", e)
		}
	}
	want := []string{"session_start", "denied", "statement", "output_chunk", "masked", "result", "session_end"}
	if strings.Join(kinds, ",") != strings.Join(want, ",") {
		t.Fatalf("kinds = %v, want %v", kinds, want)
	}
	result := ev[5]
	if result.RowCount != nil || result.ColumnCount != nil {
		t.Fatalf("mongo result must omit row/col counts: %+v", result)
	}
	if result.MaskedCellCount == nil || *result.MaskedCellCount != 2 {
		t.Fatalf("masked count = %+v", result)
	}
	if ev[3].Detail["truncated"] != true {
		t.Fatalf("output_chunk truncated flag = %v", ev[3].Detail)
	}
	// Postgres: row/column counts claimed.
	ev = s.events("postgres", "res1", "actor", false)
	result = ev[len(ev)-2]
	if result.RowCount == nil || *result.RowCount != 9 || result.ColumnCount == nil || *result.ColumnCount != 3 {
		t.Fatalf("postgres result counts = %+v", result)
	}
}

type changingMasker struct{ err error }

func (m changingMasker) MaskRow(_ context.Context, _ []mask.Column, row [][]byte) ([][]byte, error) {
	if m.err != nil {
		return nil, m.err
	}
	out := make([][]byte, len(row))
	for i, cell := range row {
		if cell == nil {
			continue
		}
		out[i] = []byte("MASKED")
	}
	return out, nil
}

func TestCountingMaskerCountsAndExclusions(t *testing.T) {
	sum := &replaySummary{}
	cm := countingMasker{next: changingMasker{}, sum: sum}
	cols := []mask.Column{{Name: "email"}, {Name: "name"}}
	out, err := cm.MaskRow(context.Background(), cols, [][]byte{[]byte("a@example.com"), nil})
	if err != nil || string(out[0]) != "MASKED" || out[1] != nil {
		t.Fatalf("MaskRow = %q %v", out, err)
	}
	if sum.rows != 1 || sum.maskCalls != 1 || sum.colsMax != 2 || sum.maskedCells != 1 {
		t.Fatalf("sum = %+v (nil cell must not count as masked)", sum)
	}
	// Single-column payload diagnostics are excluded from counts.
	if _, err := cm.MaskRow(context.Background(), []mask.Column{{Name: "payload"}}, [][]byte{[]byte("x")}); err != nil {
		t.Fatalf("payload MaskRow: %v", err)
	}
	if sum.rows != 1 || sum.maskCalls != 1 {
		t.Fatalf("payload call counted: %+v", sum)
	}
	// Unchanged cells do not count as masked.
	cmNoop := countingMasker{next: mask.Noop{}, sum: sum}
	if _, err := cmNoop.MaskRow(context.Background(), cols, [][]byte{[]byte("a"), []byte("b")}); err != nil {
		t.Fatalf("noop MaskRow: %v", err)
	}
	if sum.maskedCells != 1 || sum.rows != 2 {
		t.Fatalf("unchanged cells counted: %+v", sum)
	}
}

func TestCountingMaskerNilAndErrorPaths(t *testing.T) {
	row := [][]byte{[]byte("a")}
	// Nil next masker: passthrough.
	out, err := countingMasker{sum: &replaySummary{}}.MaskRow(context.Background(), nil, row)
	if err != nil || string(out[0]) != "a" {
		t.Fatalf("nil next = %q %v", out, err)
	}
	// Nil summary: masking still runs, nothing counted (and no panic).
	out, err = countingMasker{next: changingMasker{}}.MaskRow(
		context.Background(), []mask.Column{{Name: "email"}}, row)
	if err != nil || string(out[0]) != "MASKED" {
		t.Fatalf("nil sum = %q %v", out, err)
	}
	// Masker error propagates and is not counted.
	sum := &replaySummary{}
	boom := errors.New("boom")
	if _, err := (countingMasker{next: changingMasker{err: boom}, sum: sum}).
		MaskRow(context.Background(), []mask.Column{{Name: "email"}}, row); !errors.Is(err, boom) {
		t.Fatalf("masker error = %v", err)
	}
	if sum.maskCalls != 0 || sum.rows != 0 {
		t.Fatalf("failed call counted: %+v", sum)
	}
}

func TestHTTPReplayRecorderRecordsAndWraps(t *testing.T) {
	cfg := config.NativeProxy{
		SessionReplayEnabled:       true,
		SessionTranscriptReportURL: "https://example.invalid/report",
		AgentID:                    "agent-1",
	}
	rec := newHTTPReplayRecorder(cfg, "postgres")
	hr, ok := rec.(*httpReplayRecorder)
	if !ok {
		t.Fatalf("expected httpReplayRecorder, got %T", rec)
	}
	if hr.actorID != "agent-1" {
		t.Fatalf("actorID = %q", hr.actorID)
	}
	hr.RecordInput(10)
	hr.RecordOutput(20)
	hr.RecordDenied("blocked by policy")
	if hr.sum.inputBytes != 10 || hr.sum.outputBytes != 20 || len(hr.sum.denied) != 1 {
		t.Fatalf("http summary = %+v", hr.sum)
	}
	wrapped := wrapMaskerForReplay(rec, mask.Noop{})
	cm, ok := wrapped.(countingMasker)
	if !ok || cm.sum != hr.sum {
		t.Fatalf("wrapMaskerForReplay(http) = %T", wrapped)
	}
	// Disabled / unconfigured: noop recorder, masker unwrapped.
	for _, c := range []config.NativeProxy{
		{},
		{SessionReplayEnabled: true},
		{SessionTranscriptReportURL: "https://example.invalid/report"},
	} {
		r := newHTTPReplayRecorder(c, "postgres")
		if _, ok := r.(wire.NoopRecorder); !ok {
			t.Fatalf("cfg %+v: expected NoopRecorder, got %T", c, r)
		}
		next := mask.Noop{}
		if got := wrapMaskerForReplay(r, next); got != mask.Masker(next) {
			t.Fatalf("noop recorder must not wrap masker: %T", got)
		}
	}
	if got := wrapMaskerForReplay(nil, mask.Noop{}); got == nil {
		t.Fatal("nil recorder must return next masker")
	}
}

func TestFlushReplayEventsNoopRecorder(t *testing.T) {
	// Must not touch the (nil) session for non-replay recorders.
	flushReplayEvents(wire.NoopRecorder{}, nil, nil)
	flushReplayEvents(nil, nil, nil)
}
