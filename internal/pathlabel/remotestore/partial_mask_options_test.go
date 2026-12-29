package remotestore

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/curlix-io/curlix/internal/pathlabel/label"
)

func TestStore_PullCarriesPartialMaskOptionsIntoLabel(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("driver"); got != "postgres" {
			t.Errorf("driver query = %q, want postgres", got)
		}
		_ = json.NewEncoder(w).Encode(pullResponse{
			Labels: []labelWire{{
				FieldPath: "account", MatchMode: "path", Category: "financial_fields",
				Profile: "partial_mask", Source: "manual",
				PartialMaskOptions: &label.PartialMaskOptions{KeepChars: 3, MaskChar: "X", KeepFrom: "start"},
			}},
		})
	}))
	defer srv.Close()

	s := New(testConfig(srv.URL), nil)
	labels, err := s.pull(context.Background(), "postgres", "app", "users")
	if err != nil {
		t.Fatal(err)
	}
	if len(labels) != 1 {
		t.Fatalf("got %d labels, want 1", len(labels))
	}
	got := labels[0].PartialMaskOptions
	if got == nil || got.KeepChars != 3 || got.MaskChar != "X" || got.KeepFrom != "start" {
		t.Fatalf("partial-mask options not propagated from control plane: %+v", got)
	}
	t.Log("PRESERVED path-label partial-mask-options control-plane-contract")
}
