package wire

import "testing"

type deniedRecorder100 struct {
	NoopRecorder
	reasons []string
}

func (d *deniedRecorder100) RecordDenied(reason string) { d.reasons = append(d.reasons, reason) }

func TestRecordDeniedForwardsOnlyWhenSupported(t *testing.T) {
	dr := &deniedRecorder100{}
	RecordDenied(dr, "policy label")
	if len(dr.reasons) != 1 || dr.reasons[0] != "policy label" {
		t.Fatalf("reasons = %v, want [policy label]", dr.reasons)
	}
	// A recorder without the extension is left alone (and must not panic).
	RecordDenied(NoopRecorder{}, "policy label")
	RecordDenied(&capturingRecorder{}, "policy label")
}
