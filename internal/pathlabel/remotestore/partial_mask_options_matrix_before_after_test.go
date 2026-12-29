package remotestore

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/curlix-io/curlix/internal/mask"
	"github.com/curlix-io/curlix/internal/pathlabel/label"
)

// This test intentionally uses only APIs already present on main before this test was added.
// The before/after report copies this exact file into the baseline worktree, so both revisions run
// the same behavior matrix. The production masking behavior should remain identical across this
// test-only change; the matrix locks in configured, omitted, invalid, and preservation cases.
// All values are synthetic fixtures.
func TestPathLabelPartialMaskOptionsMatrixBeforeAfter(t *testing.T) {
	type scenario struct {
		name     string
		value    string
		expected string
		profile  string
		options  map[string]any
	}

	cases := []scenario{
		{name: "keep-first-3-X", value: "1234567890", expected: "123XXXXXXX", profile: "partial_mask", options: map[string]any{"keep_chars": 3, "mask_char": "X", "keep_from": "start"}},
		{name: "keep-last-6-hash", value: "1234567890", expected: "####567890", profile: "partial_mask", options: map[string]any{"keep_chars": 6, "mask_char": "#", "keep_from": "end"}},
		{name: "keep-first-1-bang", value: "abcdef", expected: "a!!!!!", profile: "partial_mask", options: map[string]any{"keep_chars": 1, "mask_char": "!", "keep_from": "start"}},
		{name: "unicode-code-points", value: "é猫abc", expected: "###bc", profile: "partial_mask", options: map[string]any{"keep_chars": 2, "mask_char": "#", "keep_from": "end"}},
		{name: "short-value-fully-masked", value: "abc", expected: "!!!", profile: "partial_mask", options: map[string]any{"keep_chars": 4, "mask_char": "!", "keep_from": "end"}},
		{name: "maximum-keep-boundary", value: strings.Repeat("a", 130), expected: strings.Repeat("a", 128) + "XX", profile: "partial_mask", options: map[string]any{"keep_chars": 128, "mask_char": "X", "keep_from": "start"}},
		{name: "invalid-zero-keep-fails-closed", value: "1234567890", expected: "[redacted]", profile: "partial_mask", options: map[string]any{"keep_chars": 0, "mask_char": "*", "keep_from": "end"}},
		{name: "invalid-over-limit-fails-closed", value: "1234567890", expected: "[redacted]", profile: "partial_mask", options: map[string]any{"keep_chars": 129, "mask_char": "*", "keep_from": "end"}},
		{name: "invalid-multibyte-mask-fails-closed", value: "1234567890", expected: "[redacted]", profile: "partial_mask", options: map[string]any{"keep_chars": 2, "mask_char": "é", "keep_from": "end"}},
		{name: "invalid-control-mask-fails-closed", value: "1234567890", expected: "[redacted]", profile: "partial_mask", options: map[string]any{"keep_chars": 2, "mask_char": "\n", "keep_from": "end"}},
		{name: "invalid-direction-fails-closed", value: "1234567890", expected: "[redacted]", profile: "partial_mask", options: map[string]any{"keep_chars": 2, "mask_char": "*", "keep_from": "middle"}},
		{name: "options-omitted", value: "1234567890", expected: "******7890", profile: "partial_mask"},
		{name: "explicit-do-not-mask", value: "keep this value", expected: "keep this value", profile: "do_not_mask"},
		{name: "full-redact", value: "replace this value", expected: "[redacted]", profile: "full_redact"},
		{name: "unlabelled-field", value: "preserve this value", expected: "preserve this value"},
	}

	wireLabels := make([]map[string]any, 0, len(cases)-1)
	for _, tc := range cases {
		if tc.profile == "" {
			continue
		}
		item := map[string]any{
			"driver": "postgres", "database_name": "app", "object_name": "users",
			"field_path": tc.name, "match_mode": "path", "category": "test_fields",
			"profile": tc.profile, "source": "manual",
		}
		if tc.options != nil {
			item["partial_mask_options"] = tc.options
		}
		wireLabels = append(wireLabels, item)
	}
	payload, err := json.Marshal(map[string]any{
		"organization_id": "org1", "labels": wireLabels, "count": len(wireLabels),
	})
	if err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	store := New(testConfig(srv.URL), nil)
	labels, err := store.pull(context.Background(), "postgres", "app", "users")
	if err != nil {
		t.Fatal(err)
	}
	cache := label.NewMemStore()
	for _, l := range labels {
		if err := cache.Put(context.Background(), l); err != nil {
			t.Fatal(err)
		}
	}

	overlay := mask.NewPathOverlay(cache)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cols := []mask.Column{{
				Name: tc.name, Path: tc.name, ObjectID: "org1:postgres:app:users",
				Text: true, FreeText: true,
			}}
			out, err := overlay.MaskRow(context.Background(), cols, [][]byte{[]byte(tc.value)})
			if err != nil {
				t.Fatal(err)
			}
			got := string(out[0])
			if tc.profile == "do_not_mask" || tc.profile == "" {
				t.Logf("PRESERVED scenario=%s", tc.name)
			} else {
				t.Logf("REDACTED scenario=%s", tc.name)
			}
			if got != tc.expected {
				t.Errorf("scenario=%s output did not match expected masking behavior", tc.name)
			}
		})
	}
}
