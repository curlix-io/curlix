package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/curlix-io/curlix/internal/config"
	"github.com/curlix-io/curlix/internal/fleet"
)

func fleetTestLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestStartFleet(t *testing.T) {
	origRun, origHost, origCfg := fleetRun, osHostname, fleetConfig
	defer func() { fleetRun, osHostname, fleetConfig = origRun, origHost, origCfg }()
	var started *fleet.Client
	done := make(chan struct{}, 1)
	fleetRun = func(ctx context.Context, c *fleet.Client) { started = c; done <- struct{}{} }
	osHostname = func() (string, error) { return "host-1", nil }

	cfg := config.Agent{}
	cfg.NativeProxy.UpstreamAddr = "db.internal:5432"
	cfg.NativeProxy.DBType = "postgres"
	cfg.NativeProxy.MaskEntities = []string{"EMAIL_ADDRESS"}
	cfg.NativeProxy.StatementGateJSON = `{"holdAt":50,"blockAt":90,"approverToken":"approver-token-123456","approverListen":"127.0.0.1:18091"}`

	// Agent role: also starts (control_plane configured), role=agent.
	fleetConfig = func() (*fleet.Settings, error) {
		return &fleet.Settings{URL: "https://control.example.com", EnrollmentToken: "x", HeartbeatSeconds: 30, ConfigPull: true}, nil
	}
	startFleet(context.Background(), false, cfg, nil, nil, nil, fleetTestLogger())
	<-done
	if started == nil || started.Role != "agent" {
		t.Fatalf("fleet did not start in agent role: %+v", started)
	}
	started = nil
	// Absent block: standalone.
	fleetConfig = func() (*fleet.Settings, error) { return nil, nil }
	startFleet(context.Background(), true, cfg, nil, nil, nil, fleetTestLogger())
	if started != nil {
		t.Fatal("fleet started without control_plane")
	}
	// Invalid block: logged, standalone.
	fleetConfig = func() (*fleet.Settings, error) { return nil, errors.New("bad") }
	startFleet(context.Background(), true, cfg, nil, nil, nil, fleetTestLogger())
	if started != nil {
		t.Fatal("fleet started with invalid config")
	}
	// Valid: starts, name defaults to hostname, floor from local config.
	fleetConfig = func() (*fleet.Settings, error) {
		return &fleet.Settings{URL: "https://control.example.com", EnrollmentToken: "x", HeartbeatSeconds: 30, ConfigPull: true}, nil
	}
	startFleet(context.Background(), true, cfg, []string{"api"}, []string{"tools"}, []string{"shell"}, fleetTestLogger())
	<-done
	if started == nil {
		t.Fatal("fleet not started")
	}
	if started.Role != "sidecar" {
		t.Fatalf("role = %q, want sidecar", started.Role)
	}
	if started.Settings.Name != "host-1" {
		t.Fatalf("name = %q, want hostname default", started.Settings.Name)
	}
	if started.Floor.HoldAt != 50 || started.Floor.BlockAt != 90 ||
		len(started.Floor.MaskEntities) != 1 {
		t.Fatalf("floor = %+v", started.Floor)
	}
	wantListeners := []fleet.ListenerInfo{
		{Name: "postgres", Protocol: "postgres"},
		{Name: "api", Protocol: "http"},
		{Name: "tools", Protocol: "mcp"},
		{Name: "shell", Protocol: "ssh"},
	}
	if len(started.Listeners) != len(wantListeners) {
		t.Fatalf("listeners = %+v", started.Listeners)
	}
	for i, want := range wantListeners {
		if started.Listeners[i] != want {
			t.Fatalf("listeners[%d] = %+v, want %+v", i, started.Listeners[i], want)
		}
	}
	// Hostname failure leaves name empty; explicit name kept; bad
	// gate JSON leaves thresholds unset.
	osHostname = func() (string, error) { return "", errors.New("no host") }
	started = nil
	cfg.NativeProxy.StatementGateJSON = "{bad"
	startFleet(context.Background(), true, cfg, nil, nil, nil, fleetTestLogger())
	<-done
	if started.Settings.Name != "" || started.Floor.HoldAt != 0 {
		t.Fatalf("hostname-failure client = %+v floor %+v", started.Settings, started.Floor)
	}
	fleetConfig = func() (*fleet.Settings, error) {
		return &fleet.Settings{URL: "https://control.example.com", EnrollmentToken: "x", Name: "orders-db", HeartbeatSeconds: 30}, nil
	}
	started = nil
	startFleet(context.Background(), true, cfg, nil, nil, nil, fleetTestLogger())
	<-done
	if started.Settings.Name != "orders-db" {
		t.Fatalf("explicit name overwritten: %q", started.Settings.Name)
	}
}

func TestFleetRunDefaultSeam(t *testing.T) {
	// Production seam: runs the client until its sleep is interrupted.
	client := &fleet.Client{
		Settings: fleet.Settings{URL: "http://127.0.0.1:1", EnrollmentToken: "x",
			HeartbeatSeconds: 30, ConfigPull: true},
		Logger: fleetTestLogger(),
		Sleep:  func(ctx context.Context, d time.Duration) error { return context.Canceled },
	}
	fleetRun(context.Background(), client)
}

func TestFleetListenersFromTargets(t *testing.T) {
	config.ResetResolutionForTest()
	defer config.ResetResolutionForTest()
	t.Setenv("CURLIX_AGENT_TARGETS", `[{"name":"orders-db","addr":"db.internal:5432","db_type":"postgres"}]`)
	cfg := config.Agent{}
	cfg.NativeProxy.UpstreamAddr = "db.internal:5432"
	cfg.NativeProxy.DBType = "postgres"
	got := fleetListeners(cfg, nil, nil, nil)
	if len(got) != 1 || got[0] != (fleet.ListenerInfo{Name: "orders-db", Protocol: "postgres"}) {
		t.Fatalf("listeners = %+v", got)
	}
	// No upstream and no targets: only named listeners.
	t.Setenv("CURLIX_AGENT_TARGETS", "")
	got = fleetListeners(config.Agent{}, []string{"api"}, nil, nil)
	if len(got) != 1 || got[0].Protocol != "http" {
		t.Fatalf("listeners = %+v", got)
	}
}
