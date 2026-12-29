package nativeproxy

import (
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/curlix-io/curlix/internal/config"
	"github.com/curlix-io/curlix/internal/mask"
	"github.com/curlix-io/curlix/internal/tunnel"
	"github.com/curlix-io/curlix/internal/wire"
)

type starMasker struct{}

func (starMasker) MaskRow(_ context.Context, _ []mask.Column, row [][]byte) ([][]byte, error) {
	out := make([][]byte, len(row))
	for i, cell := range row {
		if cell == nil {
			continue
		}
		out[i] = []byte("***")
	}
	return out, nil
}

// Masked read summary: ordered content-free events, masked-cell count
// recorded, seeded secret never present in the serialized batch.
func TestReplayRecorderMaskedSummaryNoRaw(t *testing.T) {
	meta := tunnel.OpenMeta{Target: "db", DBType: "postgres", SessionID: "sess-9", ActorEmail: "owner@example.com"}
	rec := newReplayRecorder(meta, config.NativeProxy{SessionReplayEnabled: true})
	rr, ok := rec.(*replayRecorder)
	if !ok {
		t.Fatalf("expected *replayRecorder, got %T", rec)
	}
	rec.RecordInput(len("SELECT email FROM users"))
	m := wrapMaskerForReplay(rec, starMasker{})
	cols := []mask.Column{{Name: "email", Text: true, FreeText: true}, {Name: "id", Text: true}}
	if _, err := m.MaskRow(context.Background(), cols, [][]byte{[]byte("seeded-secret@example.com"), []byte("42")}); err != nil {
		t.Fatal(err)
	}
	rec.RecordOutput(128)
	rr.RecordDenied("command blocked by policy: delete")

	events := rr.sum.events(rr.protocol, rr.resourceID, rr.actorID, false)
	kinds := make([]string, len(events))
	for i, e := range events {
		kinds[i] = e.Kind
	}
	want := "session_start,denied,statement,output_chunk,masked,result,session_end"
	if strings.Join(kinds, ",") != want {
		t.Fatalf("kinds = %v want %s", kinds, want)
	}
	result := events[5]
	if result.RowCount == nil || *result.RowCount != 1 ||
		result.ColumnCount == nil || *result.ColumnCount != 2 ||
		result.MaskedCellCount == nil || *result.MaskedCellCount != 2 {
		t.Fatalf("result counts wrong: %+v", result)
	}
	raw, _ := json.Marshal(events)
	if strings.Contains(string(raw), "seeded-secret") || strings.Contains(string(raw), "SELECT") {
		t.Fatalf("raw material leaked into replay events: %s", raw)
	}
}

func TestReplayRecorderNoopWhenDisabledOrNoSession(t *testing.T) {
	meta := tunnel.OpenMeta{Target: "db", DBType: "postgres", SessionID: "sess-9"}
	if _, ok := newReplayRecorder(meta, config.NativeProxy{}).(wire.NoopRecorder); !ok {
		t.Fatal("expected noop when replay disabled")
	}
	meta.SessionID = ""
	if _, ok := newReplayRecorder(meta, config.NativeProxy{SessionReplayEnabled: true}).(wire.NoopRecorder); !ok {
		t.Fatal("expected noop when gateway propagated no session id")
	}
}

// Flush rides the tunnel control channel tagged with the propagated
// session id, so gateway and agent events share one session.
func TestFlushReplayEventsOverTunnel(t *testing.T) {
	agentEnd, peerEnd := net.Pipe()
	defer agentEnd.Close()
	clientSess := tunnel.Client(agentEnd)
	defer clientSess.Close()
	serverSess := tunnel.Server(peerEnd)
	defer serverSess.Close()

	meta := tunnel.OpenMeta{Target: "db", DBType: "postgres", SessionID: "sess-9"}
	rec := newReplayRecorder(meta, config.NativeProxy{SessionReplayEnabled: true})
	rec.RecordInput(10)
	rec.RecordOutput(20)

	done := make(chan tunnel.Control, 1)
	go func() {
		ctrl, err := serverSess.NextControl()
		if err == nil {
			done <- ctrl
		}
	}()
	flushReplayEvents(rec, clientSess, slog.Default())
	select {
	case ctrl := <-done:
		if ctrl.Kind != tunnel.KindReplayEvents || ctrl.SessionID != "sess-9" || len(ctrl.ReplayEvents) == 0 {
			t.Fatalf("unexpected control: %+v", ctrl)
		}
		if ctrl.ReplayEvents[0].Kind != "session_start" {
			t.Fatalf("first event = %+v", ctrl.ReplayEvents[0])
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for replay control message")
	}
	// Transcript flush still works for the embedded recorder.
	flushTranscript(rec, clientSess, slog.Default())
}
