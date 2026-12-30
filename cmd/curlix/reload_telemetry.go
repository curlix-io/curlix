package main

import (
	"context"
	"log/slog"
	"strings"
	"time"

	"github.com/curlix-io/curlix/internal/config"
	skylog "github.com/curlix-io/curlix/internal/log"
	"github.com/curlix-io/curlix/internal/telemetry"
)

// startLiveConfigFn is a test seam: validateLiveConfig already
// checked the same values, so a start failure is defensive only.
var startLiveConfigFn = startLiveConfig

// newExporter is a test seam: settings are validated before this
// point, so construction failure is defensive only.
var newExporter = telemetry.New

// startLiveConfig wires the two live-config surfaces after startup
// config is loaded: the opt-in OTLP telemetry exporter (off unless
// telemetry.endpoint is set) and hot reload of the config file
// (poll; validate-then-swap; last-good kept on error). Reload
// decisions are audit events (key names only, never values) and, when
// telemetry is on, a metric + span with outcome labels only.
func startLiveConfig(ctx context.Context, role string, logger, auditLogger *slog.Logger, levelVar *slog.LevelVar) error {
	settings, err := config.LoadTelemetrySettings()
	if err != nil {
		return err
	}
	var exporter *telemetry.Exporter
	if settings.Enabled {
		pool, err := config.TrustCAPool()
		if err != nil {
			return err
		}
		service := settings.ServiceName
		if service == "curlix" {
			service = "curlix-" + role
		}
		exporter, err = newExporter(telemetry.Config{
			Endpoint: settings.Endpoint, ServiceName: service,
			SampleRatio: settings.SampleRatio, Headers: settings.Headers, RootCAs: pool,
		})
		if err != nil {
			return err
		}
		exporter.RecordSpan(telemetry.Span{Operation: "process.start", Protocol: role, Outcome: "ok"})
		go exporter.Run(ctx, func(err error) {
			logger.Warn("telemetry export failed (governed paths unaffected)", "error", err)
		})
		logger.Info("telemetry OTLP exporter enabled", "endpoint", settings.Endpoint,
			"service_name", service, "sample_ratio", settings.SampleRatio)
	}
	path := config.ConfigPath()
	reload := config.LoadReloadSettings()
	if path == "" || !reload.Enabled {
		return nil
	}
	go config.WatchConfigFile(ctx, path, time.Duration(reload.PollSeconds)*time.Second, config.LoadedConfigHash(),
		func(event config.ReloadEvent) {
			applyReloadEvent(event, logger, auditLogger, levelVar, exporter)
		})
	logger.Info("config hot reload enabled", "path", path, "poll_seconds", reload.PollSeconds)
	return nil
}

// applyReloadEvent records one reload decision and applies the
// reloadable fields after a successful swap. Restart-required and
// rejected reloads change nothing live.
func applyReloadEvent(event config.ReloadEvent, logger, auditLogger *slog.Logger,
	levelVar *slog.LevelVar, exporter *telemetry.Exporter) {
	attrs := []any{
		"event", "config_reload",
		"outcome", event.Outcome,
		"path", event.Path,
		"changed_keys", strings.Join(event.ChangedKeys, ","),
		"restart_keys", strings.Join(event.RestartKeys, ","),
	}
	if event.Error != "" {
		attrs = append(attrs, "error", event.Error)
	}
	switch event.Outcome {
	case config.ReloadApplied:
		auditLogger.Info("config reloaded", attrs...)
		// Precedence still applies: CLI/env log level wins over the
		// file, and LookupEnv resolves that for us.
		levelVar.Set(skylog.ParseLevel(config.LookupEnv("CURLIX_AGENT_LOG_LEVEL")))
		if exporter != nil {
			if settings, err := config.LoadTelemetrySettings(); err == nil && settings.Enabled {
				exporter.SetSampleRatio(settings.SampleRatio)
			}
		}
	case config.ReloadRestartRequired:
		auditLogger.Warn("config change needs a restart; last-good config kept", attrs...)
	default:
		auditLogger.Warn("config reload rejected; last-good config kept", attrs...)
	}
	for _, w := range event.Warnings {
		logger.Warn("config warning", "warning", w)
	}
	if exporter != nil {
		exporter.RecordReload(event.Outcome)
		exporter.RecordSpan(telemetry.Span{
			Operation: "config.reload", Outcome: event.Outcome,
			Error: event.Outcome == config.ReloadRejected,
		})
	}
}

// validateLiveConfig checks telemetry/trust resolved values for
// --validate (the file blocks were already validated at parse; this
// covers env: escape-hatch values).
func validateLiveConfig() error {
	if _, err := config.LoadTelemetrySettings(); err != nil {
		return err
	}
	_, err := config.TrustCAPool()
	return err
}
