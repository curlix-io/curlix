package main

import (
	"context"
	"encoding/json"
	"log/slog"
	"os"

	"github.com/curlix-io/curlix/internal/config"
	"github.com/curlix-io/curlix/internal/fleet"
	"github.com/curlix-io/curlix/internal/statementgate"
)

// Seams for fleet wiring tests.
var (
	fleetRun    = func(ctx context.Context, c *fleet.Client) { c.Run(ctx) }
	osHostname  = os.Hostname
	fleetConfig = config.FleetSettings
)

// fleetListeners reports listener name/protocol pairs only (never
// upstream addresses) for enroll/heartbeat.
func fleetListeners(cfg config.Agent, httpNames, mcpNames, sshNames []string) []fleet.ListenerInfo {
	var out []fleet.ListenerInfo
	var targets []struct {
		Name   string `json:"name"`
		DBType string `json:"db_type"`
	}
	if raw := config.LookupEnv("CURLIX_AGENT_TARGETS"); raw != "" {
		_ = json.Unmarshal([]byte(raw), &targets)
	}
	for _, t := range targets {
		out = append(out, fleet.ListenerInfo{Name: t.Name, Protocol: t.DBType})
	}
	if len(targets) == 0 && cfg.NativeProxy.UpstreamAddr != "" {
		out = append(out, fleet.ListenerInfo{Name: cfg.NativeProxy.DBType, Protocol: cfg.NativeProxy.DBType})
	}
	for _, n := range httpNames {
		out = append(out, fleet.ListenerInfo{Name: n, Protocol: "http"})
	}
	for _, n := range mcpNames {
		out = append(out, fleet.ListenerInfo{Name: n, Protocol: "mcp"})
	}
	for _, n := range sshNames {
		out = append(out, fleet.ListenerInfo{Name: n, Protocol: "ssh"})
	}
	return out
}

// startFleet launches the outbound fleet client when a
// control_plane block is configured, in both Sidecar and Agent
// roles (the role is reported at enroll/heartbeat). Absent block
// means fully standalone: nothing starts. Enrollment/heartbeat
// failure never stops the listeners (see fleet.Client.Run).
func startFleet(ctx context.Context, sidecar bool, cfg config.Agent, httpNames, mcpNames, sshNames []string, logger *slog.Logger) {
	role := "agent"
	if sidecar {
		role = "sidecar"
	}
	settings, err := fleetConfig()
	if err != nil {
		// Doctor already rejects this before listeners bind; log
		// and stay standalone rather than crash the data plane.
		logger.Error("fleet: invalid control_plane config, serving standalone", "error", err)
		return
	}
	if settings == nil {
		return
	}
	if settings.Name == "" {
		if host, err := osHostname(); err == nil {
			settings.Name = host
		}
	}
	floor := fleet.LocalFloor{MaskEntities: cfg.NativeProxy.MaskEntities}
	if gate, err := statementgate.ParseConfig(cfg.NativeProxy.StatementGateJSON); err == nil && gate != nil {
		floor.HoldAt = gate.HoldAt
		floor.BlockAt = gate.BlockAt
	}
	client := &fleet.Client{
		Settings:  *settings,
		Role:      role,
		Version:   version,
		Listeners: fleetListeners(cfg, httpNames, mcpNames, sshNames),
		Floor:     floor,
		Logger:    logger,
	}
	logger.Info("fleet: control_plane configured, enrolling outbound", "url", settings.URL, "name", settings.Name, "role", role)
	go fleetRun(ctx, client)
}
