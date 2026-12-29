package label

import (
	"context"
	"testing"
	"time"
)

// Merging a proposal never moves its timestamps backwards: an out-of-order
// older observation keeps the later LastObservedAt/UpdatedAt already stored.
func TestMemStoreMergeKeepsLaterTimestampsCoverage100(t *testing.T) {
	store := NewMemStore()
	later := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	earlier := later.Add(-time.Hour)
	base := Label{
		ObjectID: "org1:postgres:app:users", FieldPath: "email",
		Category: "email_fields", Source: SourceProposed, Confidence: 0.8,
		SampleCount: 3, LastObservedAt: later, UpdatedAt: later,
	}
	if err := store.Put(context.Background(), base); err != nil {
		t.Fatal(err)
	}
	older := base
	older.SampleCount = 2
	older.LastObservedAt = earlier
	older.UpdatedAt = earlier
	if err := store.Put(context.Background(), older); err != nil {
		t.Fatal(err)
	}
	got, ok, err := store.Lookup(context.Background(), base.ObjectID, base.FieldPath)
	if err != nil || !ok {
		t.Fatalf("Lookup = %+v, %v, %v", got, ok, err)
	}
	if !got.LastObservedAt.Equal(later) || !got.UpdatedAt.Equal(later) {
		t.Fatalf("merged timestamps = %v/%v, want the later %v kept", got.LastObservedAt, got.UpdatedAt, later)
	}
	if got.SampleCount != 5 {
		t.Fatalf("merged SampleCount = %d, want 5", got.SampleCount)
	}
}
