package config

// Hot reload of the config file: poll for content changes,
// validate the whole new file first, then swap atomically — or not
// at all. A file that fails validation keeps the last-good config
// serving (never a partial apply) and produces an event. Only
// reloadable fields apply live; a change touching any
// restart-required field is not swapped at all (the running process
// and the resolved snapshot stay consistent) and the event names the
// keys that need a restart. Key names only ever appear in events —
// never values, so secrets cannot leak through reload reporting.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"sort"
	"strconv"
	"time"
)

// Reload outcomes.
const (
	ReloadApplied         = "applied"
	ReloadRejected        = "rejected"         // validation failed; last-good kept
	ReloadRestartRequired = "restart_required" // valid, but not swapped
	ReloadUnchanged       = "unchanged"
)

// reloadableKeys are the resolved keys that take effect live on
// reload. Everything else is restart-required: listeners, upstreams,
// identity, masking, policy, trust, telemetry endpoint/headers,
// admin/audit, and the reload settings themselves are captured at
// startup, so pretending they changed would mislead the operator.
var reloadableKeys = map[string]bool{
	"CURLIX_AGENT_LOG_LEVEL":              true, // dynamic slog level
	"CURLIX_AGENT_TELEMETRY_SAMPLE_RATIO": true, // exporter sampling
}

// IsReloadableKey reports whether a resolved key applies live.
func IsReloadableKey(key string) bool { return reloadableKeys[key] }

// ReloadEvent is one reload decision, for audit/log/telemetry.
type ReloadEvent struct {
	Outcome     string
	Path        string
	ChangedKeys []string // resolved key names only, never values
	RestartKeys []string // subset of ChangedKeys needing a restart
	Error       string   // validation error (names fields, never secret values)
	Warnings    []string
}

// ReloadSettings is the resolved hot-reload configuration.
type ReloadSettings struct {
	Enabled     bool
	PollSeconds int
}

// LoadReloadSettings reads reload settings (default: enabled, 2s).
func LoadReloadSettings() ReloadSettings {
	s := ReloadSettings{Enabled: true, PollSeconds: 2}
	if v := LookupEnv("CURLIX_AGENT_CONFIG_RELOAD_ENABLED"); v != "" {
		s.Enabled = truthy(v)
	}
	if v := LookupEnv("CURLIX_AGENT_CONFIG_RELOAD_POLL_SECONDS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 1 && n <= 60 {
			s.PollSeconds = n
		}
	}
	return s
}

// configFileHash is the change detector: content hash, so an editor
// rewriting identical content (or touching mtime) is not a reload.
func configFileHash(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// ReloadConfigFile validates the file at path and, when every
// changed key is reloadable, swaps the resolved snapshot atomically.
// It returns the decision event; a rejected/restart-required reload
// leaves the last-good snapshot untouched.
func ReloadConfigFile(path string) ReloadEvent {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ReloadEvent{Outcome: ReloadRejected, Path: path,
			Error: fmt.Sprintf("read config file: %v", err)}
	}
	values, role, warnings, err := ParseConfigFile(raw, path)
	if err != nil {
		return ReloadEvent{Outcome: ReloadRejected, Path: path, Error: err.Error()}
	}
	resolveMu.Lock()
	defer resolveMu.Unlock()
	if role != yamlRole {
		return ReloadEvent{Outcome: ReloadRestartRequired, Path: path,
			ChangedKeys: []string{"role"}, RestartKeys: []string{"role"}, Warnings: warnings}
	}
	var changed, restart []string
	keys := map[string]bool{}
	for k := range values {
		keys[k] = true
	}
	for k := range yamlValues {
		keys[k] = true
	}
	for k := range keys {
		if values[k].value != yamlValues[k].value {
			changed = append(changed, k)
			if !reloadableKeys[k] {
				restart = append(restart, k)
			}
		}
	}
	sort.Strings(changed)
	sort.Strings(restart)
	if len(changed) == 0 {
		// Still refresh warnings/sources: the file may have been
		// reformatted without changing resolved values.
		yamlWarnings = warnings
		yamlHash = configFileHash(raw)
		return ReloadEvent{Outcome: ReloadUnchanged, Path: path, Warnings: warnings}
	}
	if len(restart) > 0 {
		return ReloadEvent{Outcome: ReloadRestartRequired, Path: path,
			ChangedKeys: changed, RestartKeys: restart, Warnings: warnings}
	}
	yamlValues = values
	yamlWarnings = warnings
	yamlHash = configFileHash(raw)
	return ReloadEvent{Outcome: ReloadApplied, Path: path, ChangedKeys: changed, Warnings: warnings}
}

// LoadedConfigHash returns the content hash captured when the
// config file was loaded, so the watcher baseline is exactly what
// the process started with (a change between load and watch start
// is still detected).
func LoadedConfigHash() string {
	resolveMu.Lock()
	defer resolveMu.Unlock()
	return yamlHash
}

// WatchConfigFile polls path for content changes until ctx ends and
// reports each distinct decision via onEvent (applied events are
// delivered after the swap, so the callback can apply live fields).
// The same bad content is reported once, not every poll; a deleted
// file is reported once and the last-good config keeps serving.
// initialHash is the baseline (LoadedConfigHash); empty reads the
// current file as the baseline.
func WatchConfigFile(ctx context.Context, path string, poll time.Duration, initialHash string, onEvent func(ReloadEvent)) {
	if poll <= 0 {
		poll = 2 * time.Second
	}
	lastHash := initialHash
	if lastHash == "" {
		if raw, err := os.ReadFile(path); err == nil {
			lastHash = configFileHash(raw)
		}
	}
	ticker := time.NewTicker(poll)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			if lastHash != "\x00missing" {
				lastHash = "\x00missing"
				onEvent(ReloadEvent{Outcome: ReloadRejected, Path: path,
					Error: fmt.Sprintf("read config file: %v (last-good config kept)", err)})
			}
			continue
		}
		hash := configFileHash(raw)
		if hash == lastHash {
			continue
		}
		lastHash = hash
		event := ReloadConfigFile(path)
		if event.Outcome != ReloadUnchanged {
			onEvent(event)
		}
	}
}
