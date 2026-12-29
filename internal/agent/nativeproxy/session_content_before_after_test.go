package nativeproxy

import (
	"reflect"
	"testing"

	"github.com/curlix-io/curlix/internal/config"
)

// invokeRecorderBeforeAfter supports both the content-bearing Recorder API and the
// metadata-only API. This lets the exact same regression test run against the pre-fix baseline.
func invokeRecorderBeforeAfter(t *testing.T, recorder any, methodName string, byteCount int, sample string) {
	t.Helper()
	method := reflect.ValueOf(recorder).MethodByName(methodName)
	if !method.IsValid() || method.Type().NumIn() != 1 {
		t.Fatalf("recorder method %s is unavailable", methodName)
	}
	var arg reflect.Value
	switch method.Type().In(0).Kind() {
	case reflect.Int:
		arg = reflect.ValueOf(byteCount)
	case reflect.Slice:
		arg = reflect.ValueOf([]byte(sample))
	case reflect.String:
		arg = reflect.ValueOf(sample)
	default:
		t.Fatalf("unexpected %s argument type: %s", methodName, method.Type().In(0))
	}
	method.Call([]reflect.Value{arg})
}

func TestSessionRecorderDoesNotRetainContentBeforeAfter(t *testing.T) {
	recorder := newTranscriptRecorder("sess-before-after", config.NativeProxy{SessionReplayEnabled: true})
	invokeRecorderBeforeAfter(t, recorder, "RecordInput", len("SELECT synthetic_secret"), "SELECT synthetic_secret")
	invokeRecorderBeforeAfter(t, recorder, "RecordOutput", len("synthetic_result"), "synthetic_result")

	transcript, ok := recorder.(*transcriptRecorder)
	if !ok {
		t.Fatalf("expected transcriptRecorder, got %T", recorder)
	}
	if len(transcript.chunks) != 2 {
		t.Fatalf("expected two activity records, got %d", len(transcript.chunks))
	}
	retained := 0
	for _, chunk := range transcript.chunks {
		if chunk.Text != "" {
			t.Logf("CONTENT_RETAINED direction=%s", chunk.Direction)
			retained++
		}
	}
	if retained > 0 {
		t.Fatalf("%d activity records retained content; expected metadata-only recording", retained)
	}
	if transcript.chunks[0].Bytes != len("SELECT synthetic_secret") ||
		transcript.chunks[1].Bytes != len("synthetic_result") {
		t.Fatalf("byte-count metadata incorrect: %+v", transcript.chunks)
	}
	t.Log("CONTENT_WITHHELD input-and-output")
	t.Log("PRESERVED byte-count-metadata")
}
