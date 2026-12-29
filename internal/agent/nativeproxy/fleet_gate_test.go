package nativeproxy

import (
	"context"
	"testing"

	"github.com/curlix-io/curlix/internal/config"
	"github.com/curlix-io/curlix/internal/fleet"
)

// Fleet configured with no local policy: the statement gate must
// exist so central thresholds/deny words apply live. Invalid fleet
// env fails closed at gate build.
func TestBuildStatementGateFleet(t *testing.T) {
	ctx := context.Background()
	fleet.ResetForTest()
	defer fleet.ResetForTest()
	t.Setenv(config.FleetEnvKey,
		`{"url":"https://control.example.com","enrollment_token":"x","heartbeat_seconds":30,"config_pull":true}`)
	gate, err := buildStatementGate(ctx, config.NativeProxy{}, covLogger(), nil)
	if err != nil || gate == nil {
		t.Fatalf("fleet gate: gate=%v err=%v", gate, err)
	}
	if err := gate.Check(ctx, "postgres", "SELECT 1"); err != nil {
		t.Fatalf("no overlay yet, safe statement must pass: %v", err)
	}
	fleet.SetApplied(fleet.Effective{DenyWords: []string{"vacuum"}}, "v1")
	if err := gate.Check(ctx, "postgres", "VACUUM t"); err == nil {
		t.Fatal("fleet deny word must block through native gate")
	}
	t.Setenv(config.FleetEnvKey, "{bad")
	if gate, err := buildStatementGate(ctx, config.NativeProxy{}, covLogger(), nil); err == nil || gate != nil {
		t.Fatalf("invalid fleet config must fail closed: gate=%v err=%v", gate, err)
	}
}
