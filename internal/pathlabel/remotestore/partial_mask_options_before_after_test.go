package remotestore

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/curlix-io/curlix/internal/mask"
	"github.com/curlix-io/curlix/internal/pathlabel/label"
)

// This test intentionally uses only the pre-existing control-plane and Masker APIs. The report
// runner copies this exact file into the baseline worktree, where the new JSON field is ignored and
// the test demonstrates the old fixed last-four behavior.
func TestPathLabelPartialMaskOptionsBeforeAfter(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{
			"organization_id": "org1",
			"labels": [{
				"driver": "postgres",
				"database_name": "app",
				"object_name": "users",
				"field_path": "account",
				"match_mode": "path",
				"category": "financial_fields",
				"profile": "partial_mask",
				"partial_mask_options": {
					"keep_chars": 3,
					"mask_char": "X",
					"keep_from": "start"
				},
				"source": "manual"
			}],
			"count": 1
		}`))
	}))
	defer srv.Close()

	s := New(testConfig(srv.URL), nil)
	labels, err := s.pull(context.Background(), "postgres", "app", "users")
	if err != nil {
		t.Fatal(err)
	}
	store := label.NewMemStore()
	for _, l := range labels {
		if err := store.Put(context.Background(), l); err != nil {
			t.Fatal(err)
		}
	}

	overlay := mask.NewPathOverlay(store)
	cols := []mask.Column{
		{Name: "account", ObjectID: "org1:postgres:app:users", Text: true, FreeText: true},
		{Name: "notes", ObjectID: "org1:postgres:app:users", Text: true, FreeText: true},
	}
	out, err := overlay.MaskRow(context.Background(), cols, [][]byte{[]byte("1234567890"), []byte("safe note")})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(out[0]), "123XXXXXXX"; got != want {
		t.Log("REDACTED path-label-partial-options observed=default-last-four")
		t.Fatalf("configured path-label partial mask: got %q want %q", got, want)
	}
	t.Log("REDACTED path-label-partial-options keep=3 from=start mask=X")
	if got, want := string(out[1]), "safe note"; got != want {
		t.Fatalf("unlabelled value must be preserved: got %q want %q", got, want)
	}
	t.Log("PRESERVED path-label-unlabelled-field")
}
