package mask

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
)

// This test uses reflection so the exact same source compiles against the baseline RemoteConfig
// (which has no RegexFlags field) and the implementation that adds it.
func TestRemoteAnalyzeRegexFlagsBeforeAfter(t *testing.T) {
	var gotBody map[string]any
	analyzeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		_ = json.NewEncoder(w).Encode([][]detectedSpan{{}})
	}))
	defer analyzeSrv.Close()

	cfg := RemoteConfig{
		AnalyzeURL:     analyzeSrv.URL,
		AnonymizeURL:   analyzeSrv.URL,
		AllowList:      []string{`BING`, `MICROSOFT`},
		AllowListMatch: AllowListMatchRegex,
	}
	field := reflect.ValueOf(&cfg).Elem().FieldByName("RegexFlags")
	if field.IsValid() {
		flags := 0
		field.Set(reflect.ValueOf(&flags))
	}

	r := NewRemote(cfg)
	cols := []Column{{Name: "note", Text: true, FreeText: true}}
	if _, err := r.MaskRow(context.Background(), cols, [][]byte{[]byte("synthetic note")}); err != nil {
		t.Fatal(err)
	}
	if got, ok := gotBody["regex_flags"].(float64); !ok || got != 0 {
		t.Log("REGEX_FLAGS_MISSING before/unsupported")
		t.Fatalf("expected explicit regex_flags=0 in the Presidio analyze request, got %v", gotBody["regex_flags"])
	}
	t.Log("REGEX_FLAGS_SENT explicit-zero")
}
