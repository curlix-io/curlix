package remotestore

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/curlix-io/curlix/internal/pathlabel/label"
)

// Merging a proposal keeps the higher confidence already recorded.
func TestMergeProposedKeepsHigherConfidenceCoverage100(t *testing.T) {
	existing := label.Label{Confidence: 0.9, SampleCount: 4}
	incoming := label.Label{Confidence: 0.5, SampleCount: 2}
	merged := mergeProposed(existing, incoming)
	if merged.Confidence != 0.9 || merged.SampleCount != 6 {
		t.Fatalf("merged = %+v, want confidence 0.9 and sample count 6", merged)
	}
}

// Pull sends the bearer token when configured, and a label with no match
// mode defaults to exact-path matching.
func TestPullTokenAndDefaultMatchModeCoverage100(t *testing.T) {
	var auth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = r.Header.Get("Authorization")
		_ = json.NewEncoder(w).Encode(pullResponse{
			Labels: []labelWire{
				{FieldPath: "profile.email", Category: "email_fields", Source: "manual"},
			},
		})
	}))
	defer srv.Close()

	cfg := testConfig(srv.URL)
	cfg.PathLabelToken = "test-token"
	s := New(cfg, nil)
	labels, err := s.pull(context.Background(), "mongo", "app", "orders")
	if err != nil {
		t.Fatal(err)
	}
	if auth != "Bearer test-token" {
		t.Fatalf("Authorization header = %q, want the configured bearer token", auth)
	}
	if len(labels) != 1 || labels[0].MatchMode != label.MatchPath {
		t.Fatalf("labels = %+v, want one label defaulted to path matching", labels)
	}
}

func TestPullErrorsCoverage100(t *testing.T) {
	// Malformed endpoint URL: request construction fails.
	s := New(testConfig("http://exa mple.invalid/labels"), nil)
	if _, err := s.pull(context.Background(), "mongo", "app", "orders"); err == nil {
		t.Fatal("expected an error for a malformed pull URL")
	}

	// Unreachable endpoint: the HTTP call itself fails.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	url := srv.URL
	srv.Close()
	s = New(testConfig(url), nil)
	if _, err := s.pull(context.Background(), "mongo", "app", "orders"); err == nil {
		t.Fatal("expected an error for an unreachable pull endpoint")
	}

	// A 200 with a non-JSON body is a decode error, not an empty label set.
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("not json"))
	}))
	defer srv.Close()
	s = New(testConfig(srv.URL), nil)
	if _, err := s.pull(context.Background(), "mongo", "app", "orders"); err == nil ||
		!strings.Contains(err.Error(), "decode") {
		t.Fatalf("pull error = %v, want a decode error", err)
	}
}

// Push sends the bearer token, and refuses a batch it cannot encode (a NaN
// confidence) or address (a malformed URL) instead of sending a partial one.
func TestPushTokenAndErrorsCoverage100(t *testing.T) {
	var auth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	cfg := testConfig(srv.URL)
	cfg.PathLabelToken = "test-token"
	s := New(cfg, nil)
	items := []label.Label{{ObjectID: "org1:mongo:app:orders", FieldPath: "email", Confidence: 0.9}}
	if err := s.push(context.Background(), "mongo", "app", "orders", items); err != nil {
		t.Fatal(err)
	}
	if auth != "Bearer test-token" {
		t.Fatalf("Authorization header = %q, want the configured bearer token", auth)
	}

	items[0].Confidence = math.NaN()
	if err := s.push(context.Background(), "mongo", "app", "orders", items); err == nil {
		t.Fatal("expected an encoding error for a NaN confidence")
	}

	s = New(testConfig("http://exa mple.invalid/labels"), nil)
	items[0].Confidence = 0.9
	if err := s.push(context.Background(), "mongo", "app", "orders", items); err == nil {
		t.Fatal("expected an error for a malformed push URL")
	}
}

// Restoring a failed batch into a full pending queue evicts the
// lowest-confidence entry to stay within the bound.
func TestRestorePendingEvictsAtCapCoverage100(t *testing.T) {
	s := New(testConfig("http://unused"), nil)
	for i := 0; i < maxPendingLabels; i++ {
		field := fmt.Sprintf("field-%d", i)
		s.pending[pendingKey{objectID: "org1:mongo:app:orders", fieldPath: field}] = label.Label{
			ObjectID: "org1:mongo:app:orders", FieldPath: field, Confidence: 0.5,
		}
	}
	// One entry is clearly the weakest and should be the one evicted.
	weak := pendingKey{objectID: "org1:mongo:app:orders", fieldPath: "field-0"}
	entry := s.pending[weak]
	entry.Confidence = 0.01
	s.pending[weak] = entry

	s.restorePending("org1:mongo:app:orders", []label.Label{
		{ObjectID: "org1:mongo:app:orders", FieldPath: "restored", Confidence: 0.9},
	})
	if len(s.pending) != maxPendingLabels {
		t.Fatalf("pending = %d, want it capped at %d", len(s.pending), maxPendingLabels)
	}
	if _, ok := s.pending[weak]; ok {
		t.Fatal("lowest-confidence entry should have been evicted")
	}
	if _, ok := s.pending[pendingKey{objectID: "org1:mongo:app:orders", fieldPath: "restored"}]; !ok {
		t.Fatal("restored entry missing from pending")
	}
}

// Start's background loops keep pulling and pushing on their tickers until
// the context is cancelled.
func TestStartTickerLoopsCoverage100(t *testing.T) {
	var pulls, pushes atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			pushes.Add(1)
			w.WriteHeader(http.StatusOK)
			return
		}
		pulls.Add(1)
		// A confirmed label keeps the object in the cache, so the pull
		// ticker keeps refreshing it even after the push flush drains the
		// pending batch.
		_ = json.NewEncoder(w).Encode(pullResponse{Labels: []labelWire{
			{FieldPath: "email", Category: "email_fields", Source: "manual"},
		}})
	}))
	defer srv.Close()

	s := New(testConfig(srv.URL), nil)
	s.pollInterval = 10 * time.Millisecond
	s.pushInterval = 10 * time.Millisecond
	s.SeedObject("org1:mongo:app:orders")
	if err := s.Put(context.Background(), label.Label{
		ObjectID: "org1:mongo:app:orders", FieldPath: "email",
		Source: label.SourceProposed, Confidence: 0.9,
	}); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	s.Start(ctx)
	// The initial pull is synchronous in Start; the ticker must drive at
	// least one more pull, and the push ticker must flush the pending label.
	deadline := time.Now().Add(5 * time.Second)
	for pulls.Load() < 2 || pushes.Load() < 1 {
		if time.Now().After(deadline) {
			cancel()
			t.Fatalf("pulls=%d pushes=%d, want ticker-driven pulls and a push", pulls.Load(), pushes.Load())
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
}
