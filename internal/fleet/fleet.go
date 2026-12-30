// Package fleet is the optional outbound-only fleet client for the
// Curlix Sidecar: enrollment, heartbeat, and central config pull from
// a control plane. It is off unless the operator configures a
// control_plane block; absent that block the Sidecar is fully
// standalone and this package never runs.
//
// Trust model: the Sidecar dials out over TLS (https, loopback http
// only for local development) and authenticates heartbeat with the
// bearer fleet token issued at enrollment. Pulled config is not
// signed; TLS plus the bearer token authenticate the channel, and
// the tighten-only merge below bounds what a pulled config can do:
// it can only add mask entities and deny words and lower hold/block
// thresholds relative to the local floor, never loosen them. The
// fleet token lives in memory only — never on disk, in logs, or in
// audit records. Control-plane loss never stops the listeners: the
// last good config keeps applying and enrollment/heartbeat retry
// with capped exponential backoff.
package fleet

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/curlix-io/curlix/internal/secretref"
)

// Settings is the resolved control_plane block. EnrollmentToken is
// the resolved secret value (from an {env:}/{file:} reference in
// YAML); it is sent only to the enroll endpoint.
type Settings struct {
	URL              string `json:"url"`
	EnrollmentToken  string `json:"enrollment_token"`
	Name             string `json:"name,omitempty"`
	HeartbeatSeconds int    `json:"heartbeat_seconds"`
	ConfigPull       bool   `json:"config_pull"`
}

// ListenerInfo is one listener reported at enroll/heartbeat: name
// and protocol only, never upstream addresses or payloads.
type ListenerInfo struct {
	Name     string `json:"name"`
	Protocol string `json:"protocol"`
}

// CentralConfig is the config object the control plane returns from
// enroll/heartbeat. Version is opaque and reported back as
// config_version once actually applied.
type CentralConfig struct {
	Version      string   `json:"version"`
	MaskEntities []string `json:"mask_entities"`
	HoldAt       int      `json:"hold_at"`
	BlockAt      int      `json:"block_at"`
	DenyWords    []string `json:"deny_words"`
	// SecretRefs maps a purpose (masking_llm, analyzer, presidio) to a
	// reference only: "ssm:/path", "secrets-manager:name#key",
	// "vault:secret/data/path#key", "env:NAME", or "file:/path".
	// Values never travel central; this Sidecar resolves each path
	// customer-side with its own identity. Endpoints stay YAML-only.
	SecretRefs map[string]string `json:"secret_refs,omitempty"`
}

// LocalFloor is the operator's local config: the floor central
// config can only tighten against.
type LocalFloor struct {
	MaskEntities []string
	HoldAt       int
	BlockAt      int
	DenyWords    []string
}

// Effective is the tighten-only merge of the local floor and a
// central config.
type Effective struct {
	MaskEntities []string
	HoldAt       int
	BlockAt      int
	DenyWords    []string
}

// ValidateCentral checks a pulled config before it is applied.
// Thresholds are analyzer scores: 0 means unset, otherwise 1..100,
// and a set hold must sit below a set block. Entities and deny
// words must be non-empty entries. Version must be present so the
// applied config can be reported honestly.
func ValidateCentral(c CentralConfig) error {
	if strings.TrimSpace(c.Version) == "" {
		return errors.New("fleet config: version is required")
	}
	for _, t := range []struct {
		name string
		v    int
	}{{"hold_at", c.HoldAt}, {"block_at", c.BlockAt}} {
		if t.v < 0 || t.v > 100 {
			return fmt.Errorf("fleet config: %s %d out of range 0..100", t.name, t.v)
		}
	}
	if c.HoldAt > 0 && c.BlockAt > 0 && c.HoldAt >= c.BlockAt {
		return errors.New("fleet config: hold_at must be below block_at")
	}
	for _, e := range c.MaskEntities {
		if strings.TrimSpace(e) == "" {
			return errors.New("fleet config: mask_entities entry is empty")
		}
	}
	for _, w := range c.DenyWords {
		if strings.TrimSpace(w) == "" {
			return errors.New("fleet config: deny_words entry is empty")
		}
	}
	if len(c.SecretRefs) > 32 {
		return errors.New("fleet config: secret_refs has too many entries")
	}
	for purpose, ref := range c.SecretRefs {
		if purpose == "" || len(purpose) > 64 || strings.ContainsAny(purpose, " \t") {
			return fmt.Errorf("fleet config: secret_refs purpose %q is invalid", purpose)
		}
		if _, _, err := secretref.ParseCentralRef(ref); err != nil {
			return fmt.Errorf("fleet config: secret_refs[%s]: %w", purpose, err)
		}
	}
	return nil
}

// resolveSecretRefs resolves every central reference customer-side.
// Any failure rejects the whole pulled config (last good keeps
// applying); resolved values are held in memory only.
func resolveSecretRefs(refs map[string]string) (map[string]string, error) {
	if len(refs) == 0 {
		return nil, nil
	}
	out := make(map[string]string, len(refs))
	for purpose, ref := range refs {
		kind, path, err := secretref.ParseCentralRef(ref)
		if err != nil {
			return nil, err
		}
		v, err := secretref.Resolve(context.Background(), kind, path)
		if err != nil {
			return nil, fmt.Errorf("secret_refs[%s]: %w", purpose, err)
		}
		out[purpose] = v
	}
	return out, nil
}

// MergeTightenOnly merges central config over the local floor
// without ever loosening it: mask entities and deny words union,
// thresholds take the minimum of the set values. The result is
// normalized (entities upper-cased, deny words lower-cased, both
// deduplicated and sorted) so equal configs compare equal.
func MergeTightenOnly(local LocalFloor, central CentralConfig) Effective {
	return Effective{
		MaskEntities: unionNormalized(local.MaskEntities, central.MaskEntities, strings.ToUpper),
		HoldAt:       minSet(local.HoldAt, central.HoldAt),
		BlockAt:      minSet(local.BlockAt, central.BlockAt),
		DenyWords:    unionNormalized(local.DenyWords, central.DenyWords, strings.ToLower),
	}
}

// TightenThreshold returns the stricter (lower) of two thresholds;
// 0 means unset and never loosens a set value.
func TightenThreshold(local, central int) int { return minSet(local, central) }

func minSet(a, b int) int {
	switch {
	case a == 0:
		return b
	case b == 0:
		return a
	case a < b:
		return a
	default:
		return b
	}
}

func unionNormalized(a, b []string, norm func(string) string) []string {
	seen := map[string]bool{}
	var out []string
	for _, list := range [][]string{a, b} {
		for _, v := range list {
			v = norm(strings.TrimSpace(v))
			if v == "" || seen[v] {
				continue
			}
			seen[v] = true
			out = append(out, v)
		}
	}
	sort.Strings(out)
	return out
}

// appliedState is the process-wide live overlay consulted per
// statement (statement gate thresholds/deny words) and per mask
// (mask entities). It only ever holds a validated tighten-only
// merge; link loss leaves it untouched (last good keeps applying).
type appliedState struct {
	effective Effective
	version   string
	central   *CentralConfig
	secrets   map[string]string
}

// ResolvedSecret returns a customer-side resolved central secret
// reference value by purpose (masking_llm, analyzer, presidio).
// The value never came from central config; only its path did.
func ResolvedSecret(purpose string) (string, bool) {
	st := applied.Load()
	if st == nil {
		return "", false
	}
	v, ok := st.secrets[purpose]
	return v, ok && v != ""
}

var applied atomic.Pointer[appliedState]

// SetApplied installs a validated effective config as the live
// overlay and records the central version it came from.
func SetApplied(eff Effective, version string) {
	applied.Store(&appliedState{effective: eff, version: version})
}

// Current returns the live overlay and its central version.
// ok=false means no central config has been applied.
func Current() (Effective, string, bool) {
	s := applied.Load()
	if s == nil {
		return Effective{}, "", false
	}
	return s.effective, s.version, true
}

// HasMaskEntity reports whether the applied overlay masks entity
// (case-insensitive). Maskers union this with their local set.
func HasMaskEntity(entity string) bool {
	s := applied.Load()
	if s == nil {
		return false
	}
	entity = strings.ToUpper(strings.TrimSpace(entity))
	for _, e := range s.effective.MaskEntities {
		if e == entity {
			return true
		}
	}
	return false
}

// ResetForTest clears the live overlay. Test helper.
func ResetForTest() { applied.Store(nil) }

// Client enrolls and heartbeats against one control plane. The
// zero-value seams (HTTP, Sleep, Now) default to production values;
// tests inject fakes.
type Client struct {
	Settings  Settings
	Version   string // binary version reported at enroll/heartbeat
	Listeners []ListenerInfo
	Floor     LocalFloor
	Logger    *slog.Logger
	HTTP      *http.Client
	// Sleep waits d or until ctx is done; returns ctx.Err() when
	// interrupted. Nil uses a timer.
	Sleep func(ctx context.Context, d time.Duration) error

	sidecarID  string
	fleetToken string
	interval   time.Duration
	appliedVer string
}

type enrollRequest struct {
	EnrollmentToken string         `json:"enrollment_token"`
	Name            string         `json:"name"`
	Version         string         `json:"version"`
	Listeners       []ListenerInfo `json:"listeners"`
}

type enrollResponse struct {
	SidecarID        string         `json:"sidecar_id"`
	FleetToken       string         `json:"fleet_token"`
	HeartbeatSeconds int            `json:"heartbeat_seconds"`
	Config           *CentralConfig `json:"config"`
}

type heartbeatRequest struct {
	SidecarID     string         `json:"sidecar_id"`
	Version       string         `json:"version"`
	Listeners     []ListenerInfo `json:"listeners"`
	ConfigVersion string         `json:"config_version"`
	Status        string         `json:"status"`
}

type heartbeatResponse struct {
	HeartbeatSeconds int            `json:"heartbeat_seconds"`
	Config           *CentralConfig `json:"config"`
}

// errUnauthorized marks a 401/403 so the loop re-enrolls instead of
// heartbeating with a dead fleet token.
var errUnauthorized = errors.New("fleet: unauthorized")

const (
	maxResponseBytes = 1 << 20
	minBackoff       = time.Second
	maxBackoff       = 5 * time.Minute
)

func (c *Client) logger() *slog.Logger {
	if c.Logger != nil {
		return c.Logger
	}
	return slog.Default()
}

func (c *Client) httpClient() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{Timeout: 30 * time.Second}
}

func (c *Client) sleep(ctx context.Context, d time.Duration) error {
	if c.Sleep != nil {
		return c.Sleep(ctx, d)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (c *Client) baseURL() string {
	return strings.TrimRight(c.Settings.URL, "/")
}

// post sends one JSON request and decodes the JSON response. Errors
// carry the status only, never response bodies or tokens.
func (c *Client) post(ctx context.Context, path, bearer string, req, resp any) error {
	body, err := json.Marshal(req)
	if err != nil {
		return err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL()+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		httpReq.Header.Set("Authorization", "Bearer "+bearer)
	}
	httpResp, err := c.httpClient().Do(httpReq)
	if err != nil {
		return err
	}
	defer httpResp.Body.Close()
	if httpResp.StatusCode == http.StatusUnauthorized || httpResp.StatusCode == http.StatusForbidden {
		return errUnauthorized
	}
	if httpResp.StatusCode != http.StatusOK {
		return fmt.Errorf("fleet: %s returned status %d", path, httpResp.StatusCode)
	}
	dec := json.NewDecoder(io.LimitReader(httpResp.Body, maxResponseBytes))
	if err := dec.Decode(resp); err != nil {
		return fmt.Errorf("fleet: decode %s response: %w", path, err)
	}
	return nil
}

// applyConfig validates and installs a pulled config as the live
// overlay. Invalid config keeps the last good overlay and is
// reported payload-free; config_pull=false ignores pulled config.
func (c *Client) applyConfig(cfg *CentralConfig) {
	if cfg == nil || !c.Settings.ConfigPull {
		return
	}
	if err := ValidateCentral(*cfg); err != nil {
		c.logger().Warn("fleet: ignoring invalid central config, keeping last good", "error", err)
		return
	}
	secrets, err := resolveSecretRefs(cfg.SecretRefs)
	if err != nil {
		c.logger().Warn("fleet: ignoring central config, secret reference did not resolve customer-side, keeping last good", "error", err)
		return
	}
	SetAppliedCentral(MergeTightenOnly(c.Floor, *cfg), *cfg)
	if st := applied.Load(); st != nil {
		cp := *st
		cp.secrets = secrets
		applied.Store(&cp)
	}
	c.appliedVer = cfg.Version
	c.logger().Info("fleet: applied central config", "config_version", cfg.Version)
}

// adoptInterval takes a server-suggested heartbeat interval when it
// is inside the accepted 5..3600 second range.
func (c *Client) adoptInterval(seconds int) {
	if seconds >= 5 && seconds <= 3600 {
		c.interval = time.Duration(seconds) * time.Second
	}
}

func (c *Client) enroll(ctx context.Context) error {
	var resp enrollResponse
	req := enrollRequest{
		EnrollmentToken: c.Settings.EnrollmentToken,
		Name:            c.Settings.Name,
		Version:         c.Version,
		Listeners:       c.listeners(),
	}
	if err := c.post(ctx, "/api/fleet/enroll", "", req, &resp); err != nil {
		return err
	}
	if resp.SidecarID == "" || resp.FleetToken == "" {
		return errors.New("fleet: enroll response missing sidecar_id or fleet_token")
	}
	c.sidecarID = resp.SidecarID
	c.fleetToken = resp.FleetToken
	c.adoptInterval(resp.HeartbeatSeconds)
	c.applyConfig(resp.Config)
	c.logger().Info("fleet: enrolled", "sidecar_id", c.sidecarID, "name", c.Settings.Name)
	return nil
}

func (c *Client) heartbeat(ctx context.Context) error {
	var resp heartbeatResponse
	req := heartbeatRequest{
		SidecarID:     c.sidecarID,
		Version:       c.Version,
		Listeners:     c.listeners(),
		ConfigVersion: c.appliedVer,
		Status:        "ok",
	}
	if err := c.post(ctx, "/api/fleet/heartbeat", c.fleetToken, req, &resp); err != nil {
		return err
	}
	c.adoptInterval(resp.HeartbeatSeconds)
	c.applyConfig(resp.Config)
	return nil
}

func (c *Client) listeners() []ListenerInfo {
	if c.Listeners == nil {
		return []ListenerInfo{}
	}
	return c.Listeners
}

// Run enrolls and heartbeats until ctx is done. It never returns an
// error for control-plane trouble: enrollment or heartbeat failure
// logs, backs off exponentially (capped), and retries while the
// Sidecar keeps serving with the last good config. A 401/403 on
// heartbeat drops the fleet token and re-enrolls.
func (c *Client) Run(ctx context.Context) {
	c.interval = time.Duration(c.Settings.HeartbeatSeconds) * time.Second
	backoff := minBackoff
	for {
		var err error
		var wait time.Duration
		if c.fleetToken == "" {
			err = c.enroll(ctx)
			wait = c.interval
			if err != nil {
				c.logger().Error("fleet: enrollment failed, serving standalone and retrying", "error", err)
			}
		} else {
			err = c.heartbeat(ctx)
			wait = c.interval
			if errors.Is(err, errUnauthorized) {
				c.logger().Warn("fleet: heartbeat unauthorized, re-enrolling")
				c.fleetToken = ""
				c.sidecarID = ""
				wait = minBackoff
				err = nil
			} else if err != nil {
				c.logger().Warn("fleet: heartbeat failed, keeping last good config", "error", err)
			}
		}
		if err != nil {
			wait = backoff
			backoff = min(backoff*2, maxBackoff)
		} else {
			backoff = minBackoff
		}
		if err := c.sleep(ctx, wait); err != nil {
			return
		}
	}
}
