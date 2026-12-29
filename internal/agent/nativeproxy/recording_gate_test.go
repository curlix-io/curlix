package nativeproxy

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/curlix-io/curlix/internal/config"
	"github.com/curlix-io/curlix/internal/recording"
)

func TestBuildStatementGateRecording(t *testing.T) {
	ctx := context.Background()
	// Bad recording config fails closed.
	if gate, err := buildStatementGate(ctx, config.NativeProxy{
		StatementGateJSON: `{"blockAt":90}`, RecordingJSON: `{bad`,
	}, covLogger(), nil); err == nil || gate != nil {
		t.Fatalf("bad recording: %v %v", gate, err)
	}
	// Recording without a statement gate: a record-only gate records
	// native decisions (even blocked-class statements) without
	// governing them.
	buf := &syncBuffer{}
	logger := slog.New(slog.NewTextHandler(buf, nil))
	recDir := t.TempDir()
	gate, err := buildStatementGate(ctx, config.NativeProxy{
		RecordingJSON: `{"enabled":true,"dir":"` + recDir + `"}`,
	}, logger, nil)
	if err != nil || gate == nil || !gate.RecordOnly() {
		t.Fatalf("recording only: %v %v", gate, err)
	}
	if err := gate.Check(ctx, "postgres", "DROP TABLE users; GRANT ALL ON users TO x"); err != nil {
		t.Fatalf("record-only gate must forward: %v", err)
	}
	recStore, err := recording.NewStore(recording.Config{Dir: recDir}, nil)
	if err != nil {
		t.Fatal(err)
	}
	recEvents, err := recStore.Replay("statement-gate-postgres")
	if err != nil || len(recEvents) != 1 || recEvents[0].Decision != "allow" {
		t.Fatalf("record-only events %+v %v", recEvents, err)
	}
	// Neither recording nor gate nor plugins: no gate.
	if gate, err := buildStatementGate(ctx, config.NativeProxy{}, covLogger(), nil); err != nil || gate != nil {
		t.Fatalf("no config: %v %v", gate, err)
	}
	// Gate + recording: decisions land in the session log.
	buf = &syncBuffer{}
	logger = slog.New(slog.NewTextHandler(buf, nil))
	gateRecorderDir := t.TempDir()
	gate, err = buildStatementGate(ctx, config.NativeProxy{
		StatementGateJSON: `{"blockAt":90}`,
		RecordingJSON:     `{"enabled":true,"dir":"` + gateRecorderDir + `"}`,
	}, logger, nil)
	if err != nil || gate == nil {
		t.Fatalf("gate+recording: %v %v", gate, err)
	}
	if err := gate.Check(ctx, "postgres", "SELECT id FROM t WHERE id = 1 LIMIT 1"); err != nil {
		t.Fatal(err)
	}
	store, err := recording.NewStore(recording.Config{Dir: gateRecorderDir}, nil)
	if err != nil {
		t.Fatal(err)
	}
	events, err := store.Replay("statement-gate-postgres")
	if err != nil || len(events) != 1 || events[0].Decision != "allow" {
		t.Fatalf("events %+v %v", events, err)
	}
	// Recording dir under a file: startup error.
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if gate, err := buildStatementGate(ctx, config.NativeProxy{
		StatementGateJSON: `{"blockAt":90}`,
		RecordingJSON:     `{"enabled":true,"dir":"` + filepath.Join(file, "rec") + `"}`,
	}, covLogger(), nil); err == nil || gate != nil {
		t.Fatalf("recording dir under file: %v %v", gate, err)
	}
	_ = bytes.MinRead
}
