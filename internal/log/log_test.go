package log

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
)

func TestParseLevelKnownValues(t *testing.T) {
	for raw, want := range map[string]slog.Level{
		"debug": slog.LevelDebug, "DEBUG": slog.LevelDebug, " Debug ": slog.LevelDebug,
		"warn": slog.LevelWarn, "warning": slog.LevelWarn, "WARNING": slog.LevelWarn,
		"error": slog.LevelError, "info": slog.LevelInfo,
	} {
		if got := ParseLevel(raw); got != want {
			t.Errorf("ParseLevel(%q)=%v want %v", raw, got, want)
		}
	}
}

func TestParseLevelDefaultsToInfo(t *testing.T) {
	for _, raw := range []string{"", " ", "trace", "verbose", "0", "debugger", "err"} {
		if got := ParseLevel(raw); got != slog.LevelInfo {
			t.Errorf("ParseLevel(%q)=%v want info", raw, got)
		}
	}
}

func TestNewTagsComponent(t *testing.T) {
	var buf bytes.Buffer
	New(&buf, "curlix", slog.LevelInfo).Info("hello")
	if !strings.Contains(buf.String(), "component=curlix") || !strings.Contains(buf.String(), "msg=hello") {
		t.Fatalf("unexpected log line: %s", buf.String())
	}
}

func TestNewGatesBelowLevel(t *testing.T) {
	var buf bytes.Buffer
	l := New(&buf, "c", slog.LevelWarn)
	l.Debug("d")
	l.Info("i")
	if buf.Len() != 0 {
		t.Fatalf("below-level lines emitted: %s", buf.String())
	}
	l.Warn("w")
	l.Error("e")
	if !strings.Contains(buf.String(), "msg=w") || !strings.Contains(buf.String(), "msg=e") {
		t.Fatalf("warn/error missing: %s", buf.String())
	}
}

func TestNewDebugLevelEmitsDebug(t *testing.T) {
	var buf bytes.Buffer
	New(&buf, "c", ParseLevel("debug")).Debug("dbg")
	if !strings.Contains(buf.String(), "level=DEBUG") {
		t.Fatalf("got %s", buf.String())
	}
}

func TestNewDynamicLevelChange(t *testing.T) {
	var buf bytes.Buffer
	var level slog.LevelVar
	level.Set(slog.LevelWarn)
	l := NewDynamic(&buf, "c", &level)
	l.Info("hidden")
	if buf.Len() != 0 {
		t.Fatalf("below-level line emitted: %s", buf.String())
	}
	level.Set(slog.LevelInfo)
	l.Info("shown")
	if !strings.Contains(buf.String(), "component=c") || !strings.Contains(buf.String(), "msg=shown") {
		t.Fatalf("unexpected log line: %s", buf.String())
	}
}
