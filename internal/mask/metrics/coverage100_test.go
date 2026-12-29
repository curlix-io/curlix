package metrics

import (
	"context"
	"errors"
	"testing"
)

func pendingBuckets() map[bucketKey]*bucketCounts {
	return map[bucketKey]*bucketCounts{
		{connectionKey: "postgres__primary", entityType: "EMAIL_ADDRESS", source: "recognizer"}: {countMasked: 1},
	}
}

// A batch-encoding failure is returned so flush retains the buckets for the
// next attempt instead of dropping them.
func TestPushEncodingErrorCoverage100(t *testing.T) {
	orig := marshalJSON
	marshalJSON = func(any) ([]byte, error) { return nil, errors.New("encode failed") }
	defer func() { marshalJSON = orig }()

	r := New(Config{URL: "https://control-plane.example/metrics"}, nil)
	if err := r.push(context.Background(), pendingBuckets()); err == nil || err.Error() != "encode failed" {
		t.Fatalf("push error = %v, want the encoding error", err)
	}
}

// A malformed endpoint URL is a request-construction error, not a send.
func TestPushBadURLCoverage100(t *testing.T) {
	r := New(Config{URL: "http://exa mple.invalid/metrics"}, nil)
	if err := r.push(context.Background(), pendingBuckets()); err == nil {
		t.Fatal("expected an error for a malformed endpoint URL")
	}
}
