// Package accessgrant implements time-bound access grants for the
// agent: an actor requests access to a resource, a separate approver
// approves or rejects it, and enforcement checks fail closed when no
// approved, unexpired, unrevoked grant exists.
//
// Grants persist in one JSON file in the configured directory
// (0600, atomic rewrite, versioned envelope; a bare-array
// file is migrated on the next write), so the agent process and
// the local CLI share one store and grants survive restart. Every
// operation reloads the file, so CLI decisions take effect without
// restarting the agent. A corrupt or future-version store fails
// every operation closed rather than guessing.
//
// The HTTP handler is the network path: requesters authenticate with
// a requester token, approvers with an approver token or an OIDC
// identity in a configured group. Self-approval is refused. Audit
// records carry actor, resource, and transition only — the request
// reason is redacted before storage and never logged.
package accessgrant

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/curlix-io/curlix/internal/identity"
	"github.com/curlix-io/curlix/internal/recording"
	"github.com/curlix-io/curlix/internal/recordingui"
)

const (
	StatusPending  = "pending"
	StatusApproved = "approved"
	StatusRejected = "rejected"
	StatusRevoked  = "revoked"
	StatusExpired  = "expired"

	defaultMaxTTL     = 8 * time.Hour
	defaultTTL        = time.Hour
	defaultRequestTTL = 24 * time.Hour
	maxMaxTTL         = 7 * 24 * time.Hour
	storeFile         = "grants.json"
)

// Config is the agent.accessGrants YAML shape, carried to the agent
// as JSON in CURLIX_AGENT_ACCESS_GRANTS (secret-bearing, redacted in
// config print).
type Config struct {
	Enabled        bool             `json:"enabled,omitempty"`
	Listen         string           `json:"listen,omitempty"` // admin API host:port, e.g. 127.0.0.1:18091
	Dir            string           `json:"dir,omitempty"`
	ApproverToken  string           `json:"approverToken,omitempty"`
	RequesterToken string           `json:"requesterToken,omitempty"`
	ApproverOIDC   *identity.Config `json:"approverOidc,omitempty"`
	MaxTTL         string           `json:"maxTtl,omitempty"`     // default 8h, cap 168h
	DefaultTTL     string           `json:"defaultTtl,omitempty"` // default 1h
	RequestTTL     string           `json:"requestTtl,omitempty"` // pending lifetime, default 24h
	Resources      []string         `json:"resources,omitempty"`  // allowlist; required when enabled ("*" = any, explicit opt-in)
}

// Validate checks the config; problems are startup errors.
func (c Config) Validate() error {
	if !c.Enabled {
		return nil
	}
	if strings.TrimSpace(c.Dir) == "" {
		return errors.New("accessGrants dir is required when enabled")
	}
	if _, _, err := net.SplitHostPort(c.Listen); err != nil {
		return fmt.Errorf("accessGrants listen %q is not host:port", c.Listen)
	}
	if c.ApproverToken == "" && c.ApproverOIDC == nil {
		return errors.New("accessGrants needs approverToken or approverOidc")
	}
	if c.ApproverToken != "" && len(c.ApproverToken) < 16 {
		return errors.New("accessGrants approverToken must be at least 16 characters")
	}
	if c.RequesterToken != "" && len(c.RequesterToken) < 16 {
		return errors.New("accessGrants requesterToken must be at least 16 characters")
	}
	if c.ApproverOIDC != nil {
		if err := c.ApproverOIDC.Validate(); err != nil {
			return fmt.Errorf("accessGrants approverOidc: %w", err)
		}
	}
	if len(c.Resources) == 0 {
		return errors.New("accessGrants resources allowlist is required when enabled (fail closed)")
	}
	for _, r := range c.Resources {
		if strings.TrimSpace(r) == "" {
			return errors.New("accessGrants resources must not contain empty names")
		}
	}
	maxTTL, err := c.maxTTL()
	if err != nil {
		return err
	}
	def, err := c.defaultTTL()
	if err != nil {
		return err
	}
	if def > maxTTL {
		return errors.New("accessGrants defaultTtl must not exceed maxTtl")
	}
	if _, err := c.requestTTL(); err != nil {
		return err
	}
	return nil
}

func parseTTL(name, raw string, def time.Duration) (time.Duration, error) {
	if strings.TrimSpace(raw) == "" {
		return def, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("accessGrants %s: %w", name, err)
	}
	if d <= 0 {
		return 0, fmt.Errorf("accessGrants %s must be positive", name)
	}
	return d, nil
}

func (c Config) maxTTL() (time.Duration, error) {
	d, err := parseTTL("maxTtl", c.MaxTTL, defaultMaxTTL)
	if err == nil && d > maxMaxTTL {
		return 0, fmt.Errorf("accessGrants maxTtl must not exceed %s", maxMaxTTL)
	}
	return d, err
}

func (c Config) defaultTTL() (time.Duration, error) {
	return parseTTL("defaultTtl", c.DefaultTTL, defaultTTL)
}

func (c Config) requestTTL() (time.Duration, error) {
	return parseTTL("requestTtl", c.RequestTTL, defaultRequestTTL)
}

// ParseConfig decodes access-grant config JSON (empty/disabled = nil).
func ParseConfig(raw string) (*Config, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var c Config
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("access grants config: %w", err)
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	if !c.Enabled {
		return nil, nil
	}
	return &c, nil
}

// Grant is one access request and its decision.
type Grant struct {
	ID          string `json:"id"`
	Actor       string `json:"actor"`
	Resource    string `json:"resource"`
	Reason      string `json:"reason"` // redacted before storage
	Status      string `json:"status"`
	TTLSeconds  int64  `json:"ttlSeconds"`
	RequestedAt string `json:"requestedAt"`
	DecidedAt   string `json:"decidedAt,omitempty"`
	DecidedBy   string `json:"decidedBy,omitempty"`
	ExpiresAt   string `json:"expiresAt,omitempty"` // set on approval
}

// ErrNotFound is returned for an unknown grant id.
var ErrNotFound = errors.New("accessgrant: grant not found")

// ErrConflict is returned for a duplicate or invalid transition.
var ErrConflict = errors.New("accessgrant: conflict")

// Seams for fault-injection tests.
var (
	osMkdirAll     = os.MkdirAll
	osReadFile     = os.ReadFile
	osWriteFile    = os.WriteFile
	osRename       = os.Rename
	randRead       = rand.Read
	newVerifier    = identity.NewVerifier
	verifyIdentity = func(v *identity.Verifier, ctx context.Context, token string) (identity.Identity, error) {
		return v.Verify(ctx, token)
	}
	listenAndServe  = func(srv *http.Server) error { return srv.ListenAndServe() }
	shutdownServer  = func(srv *http.Server, ctx context.Context) error { return srv.Shutdown(ctx) }
	shutdownTimeout = 5 * time.Second
	marshalJSON     = json.Marshal
)

// Service owns the grant store and the admin HTTP handler.
type Service struct {
	cfg      Config
	audit    *slog.Logger
	now      func() time.Time
	verifier *identity.Verifier
	recorder *recording.Store // optional, for the replay API

	mu sync.Mutex
}

// Options customizes a Service.
type Options struct {
	Audit    *slog.Logger
	Now      func() time.Time
	Recorder *recording.Store
}

// New validates cfg, creates the store directory (0700), and builds
// the approver OIDC verifier when configured.
func New(cfg Config, opts Options) (*Service, error) {
	if !cfg.Enabled {
		cfg.Enabled = true
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if err := osMkdirAll(cfg.Dir, 0o700); err != nil {
		return nil, fmt.Errorf("accessGrants dir: %w", err)
	}
	audit := opts.Audit
	if audit == nil {
		audit = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	s := &Service{cfg: cfg, audit: audit, now: now, recorder: opts.Recorder}
	if cfg.ApproverOIDC != nil {
		v, err := newVerifier(*cfg.ApproverOIDC, nil, now)
		if err != nil {
			return nil, fmt.Errorf("accessGrants approverOidc: %w", err)
		}
		s.verifier = v
	}
	return s, nil
}

// Dir returns the grant store directory.
func (s *Service) Dir() string { return s.cfg.Dir }

func (s *Service) path() string { return filepath.Join(s.cfg.Dir, storeFile) }

// storeEnvelope is the versioned on-disk form. Version 0 files are
// the bare grant array and migrate on the next save.
type storeEnvelope struct {
	Version int     `json:"version"`
	SavedAt string  `json:"savedAt"`
	Grants  []Grant `json:"grants"`
}

const storeVersion = 1

func (s *Service) loadLocked() ([]Grant, error) {
	raw, err := osReadFile(s.path())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("access grants read: %w", err)
	}
	var env storeEnvelope
	if err := json.Unmarshal(raw, &env); err == nil && env.Version != 0 {
		if env.Version > storeVersion {
			return nil, fmt.Errorf("access grants store version %d is newer than supported %d (failing closed)", env.Version, storeVersion)
		}
		return env.Grants, nil
	}
	var grants []Grant
	if err := json.Unmarshal(raw, &grants); err != nil {
		return nil, fmt.Errorf("access grants store corrupt (failing closed): %w", err)
	}
	return grants, nil
}

func (s *Service) saveLocked(grants []Grant) error {
	sort.Slice(grants, func(i, j int) bool {
		if grants[i].RequestedAt != grants[j].RequestedAt {
			return grants[i].RequestedAt < grants[j].RequestedAt
		}
		return grants[i].ID < grants[j].ID
	})
	raw, err := marshalJSON(storeEnvelope{
		Version: storeVersion,
		SavedAt: s.now().UTC().Format(time.RFC3339Nano),
		Grants:  grants,
	})
	if err != nil {
		return fmt.Errorf("access grants encode: %w", err)
	}
	tmp := s.path() + ".tmp"
	if err := osWriteFile(tmp, append(raw, '\n'), 0o600); err != nil {
		return fmt.Errorf("access grants write: %w", err)
	}
	if err := osRename(tmp, s.path()); err != nil {
		return fmt.Errorf("access grants rename: %w", err)
	}
	return nil
}

// expireLocked derives expiry: pending past requestTTL and approved
// past expiresAt become expired. Returns true when anything changed.
func (s *Service) expireLocked(grants []Grant) bool {
	now := s.now()
	requestTTL, _ := s.cfg.requestTTL() // validated at construction
	changed := false
	for i := range grants {
		g := &grants[i]
		switch g.Status {
		case StatusPending:
			if t, err := time.Parse(time.RFC3339Nano, g.RequestedAt); err == nil && now.After(t.Add(requestTTL)) {
				g.Status = StatusExpired
				changed = true
				s.logTransition("grant_expired", *g, "")
			}
		case StatusApproved:
			if t, err := time.Parse(time.RFC3339Nano, g.ExpiresAt); err == nil && !now.Before(t) {
				g.Status = StatusExpired
				changed = true
				s.logTransition("grant_expired", *g, "")
			}
		}
	}
	return changed
}

func (s *Service) logTransition(event string, g Grant, by string) {
	s.audit.Info("access grant audit",
		"event", event, "grant_id", g.ID, "actor", g.Actor,
		"resource", g.Resource, "status", g.Status, "decided_by", by)
}

// mutate loads, expires, applies fn, and persists when fn reports a
// change. fn errors abort without persisting its change (expiry is
// still persisted so state never goes backwards).
func (s *Service) mutate(fn func(grants []Grant) ([]Grant, bool, error)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	grants, err := s.loadLocked()
	if err != nil {
		return err
	}
	expired := s.expireLocked(grants)
	out, changed, err := fn(grants)
	if err != nil {
		if expired {
			_ = s.saveLocked(grants) // best effort; fn error wins
		}
		return err
	}
	if changed || expired {
		return s.saveLocked(out)
	}
	return nil
}

func (s *Service) resourceAllowed(resource string) bool {
	for _, r := range s.cfg.Resources {
		if r == resource || r == "*" {
			return true
		}
	}
	return false
}

// Request creates a pending grant. The reason is redacted before
// storage. Duplicate pending/active grants for the same
// actor+resource conflict.
func (s *Service) Request(actor, resource, reason string, ttl time.Duration) (Grant, error) {
	actor, resource = strings.TrimSpace(actor), strings.TrimSpace(resource)
	if actor == "" || resource == "" {
		return Grant{}, errors.New("access grant actor and resource are required")
	}
	if strings.TrimSpace(reason) == "" {
		return Grant{}, errors.New("access grant reason is required")
	}
	if !s.resourceAllowed(resource) {
		return Grant{}, fmt.Errorf("access grant resource %q is not in the allowlist", resource)
	}
	maxTTL, _ := s.cfg.maxTTL()
	defTTL, _ := s.cfg.defaultTTL()
	if ttl == 0 {
		ttl = defTTL
	}
	if ttl < 0 || ttl > maxTTL {
		return Grant{}, fmt.Errorf("access grant ttl must be within %s", maxTTL)
	}
	var created Grant
	err := s.mutate(func(grants []Grant) ([]Grant, bool, error) {
		for _, g := range grants {
			if g.Actor == actor && g.Resource == resource &&
				(g.Status == StatusPending || g.Status == StatusApproved) {
				return nil, false, fmt.Errorf("%w: %s already has a %s grant for %s", ErrConflict, actor, g.Status, resource)
			}
		}
		var b [16]byte
		if _, err := randRead(b[:]); err != nil {
			return nil, false, fmt.Errorf("access grant id: %w", err)
		}
		created = Grant{
			ID:          "grant_" + hex.EncodeToString(b[:]),
			Actor:       actor,
			Resource:    resource,
			Reason:      recording.Redact(reason, 512),
			Status:      StatusPending,
			TTLSeconds:  int64(ttl / time.Second),
			RequestedAt: s.now().UTC().Format(time.RFC3339Nano),
		}
		return append(grants, created), true, nil
	})
	if err != nil {
		return Grant{}, err
	}
	s.logTransition("grant_requested", created, "")
	return created, nil
}

func (s *Service) decide(id, by, action string) (Grant, error) {
	if strings.TrimSpace(by) == "" {
		return Grant{}, errors.New("access grant decider identity is required")
	}
	var decided Grant
	err := s.mutate(func(grants []Grant) ([]Grant, bool, error) {
		for i := range grants {
			if grants[i].ID != id {
				continue
			}
			g := &grants[i]
			switch action {
			case StatusApproved, StatusRejected:
				if g.Status != StatusPending {
					return nil, false, fmt.Errorf("%w: grant is %s, not pending", ErrConflict, g.Status)
				}
				if by == g.Actor {
					return nil, false, fmt.Errorf("%w: approver must differ from requester", ErrConflict)
				}
			case StatusRevoked:
				if g.Status != StatusPending && g.Status != StatusApproved {
					return nil, false, fmt.Errorf("%w: grant is %s, cannot revoke", ErrConflict, g.Status)
				}
			}
			now := s.now().UTC()
			g.Status = action
			g.DecidedAt = now.Format(time.RFC3339Nano)
			g.DecidedBy = by
			if action == StatusApproved {
				g.ExpiresAt = now.Add(time.Duration(g.TTLSeconds) * time.Second).Format(time.RFC3339Nano)
			}
			decided = *g
			return grants, true, nil
		}
		return nil, false, ErrNotFound
	})
	if err != nil {
		return Grant{}, err
	}
	s.logTransition("grant_"+action, decided, by)
	return decided, nil
}

// Approve approves a pending grant; expiry is now + requested TTL.
func (s *Service) Approve(id, by string) (Grant, error) { return s.decide(id, by, StatusApproved) }

// Reject rejects a pending grant.
func (s *Service) Reject(id, by string) (Grant, error) { return s.decide(id, by, StatusRejected) }

// Revoke revokes a pending or approved grant, effective immediately.
func (s *Service) Revoke(id, by string) (Grant, error) { return s.decide(id, by, StatusRevoked) }

// Check reports whether actor currently holds an approved, unexpired
// grant for resource. Any store error fails closed (false + error).
func (s *Service) Check(actor, resource string) (bool, error) {
	allowed := false
	err := s.mutate(func(grants []Grant) ([]Grant, bool, error) {
		for _, g := range grants {
			if g.Actor == actor && g.Resource == resource && g.Status == StatusApproved {
				allowed = true
			}
		}
		return grants, false, nil
	})
	if err != nil {
		return false, err
	}
	return allowed, nil
}

// List returns grants (expiry applied), optionally filtered by status.
func (s *Service) List(status string) ([]Grant, error) {
	var out []Grant
	err := s.mutate(func(grants []Grant) ([]Grant, bool, error) {
		for _, g := range grants {
			if status == "" || g.Status == status {
				out = append(out, g)
			}
		}
		return grants, false, nil
	})
	if err != nil {
		return nil, err
	}
	if out == nil {
		out = []Grant{}
	}
	return out, nil
}

// Get returns one grant by id.
func (s *Service) Get(id string) (Grant, error) {
	grants, err := s.List("")
	if err != nil {
		return Grant{}, err
	}
	for _, g := range grants {
		if g.ID == id {
			return g, nil
		}
	}
	return Grant{}, ErrNotFound
}

// --- HTTP admin API ---------------------------------------------------------

func tokenEqual(a, b string) bool {
	ha := sha256.Sum256([]byte(a))
	hb := sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(ha[:], hb[:]) == 1
}

func bearerToken(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if len(h) > 7 && strings.EqualFold(h[:7], "Bearer ") {
		return strings.TrimSpace(h[7:])
	}
	if t := r.Header.Get("X-Curlix-Approver-Token"); t != "" {
		return t
	}
	return r.Header.Get("X-Curlix-Requester-Token")
}

// approverIdentity returns the approver subject, or "" when the
// caller is not an approver.
func (s *Service) approverIdentity(r *http.Request) string {
	token := bearerToken(r)
	if token == "" {
		return ""
	}
	if s.cfg.ApproverToken != "" && tokenEqual(token, s.cfg.ApproverToken) {
		return "approver"
	}
	if s.verifier != nil {
		if id, err := verifyIdentity(s.verifier, r.Context(), token); err == nil {
			return id.Subject
		}
	}
	return ""
}

func (s *Service) isRequester(r *http.Request) bool {
	token := bearerToken(r)
	return token != "" && s.cfg.RequesterToken != "" && tokenEqual(token, s.cfg.RequesterToken)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrNotFound):
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "grant_not_found"})
	case errors.Is(err, ErrConflict):
		writeJSON(w, http.StatusConflict, map[string]any{"error": "conflict", "detail": err.Error()})
	default:
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_request", "detail": err.Error()})
	}
}

// Handler serves the grant + recording replay admin API:
//
//	POST /_curlix/grants                  request (requester or approver)
//	GET  /_curlix/grants?status=pending   list (approver)
//	GET  /_curlix/grants/{id}             get (approver)
//	POST /_curlix/grants/{id}/approve     (approver)
//	POST /_curlix/grants/{id}/reject      (approver)
//	POST /_curlix/grants/{id}/revoke      (approver)
//	GET  /_curlix/recordings              list sessions (approver)
//	GET  /_curlix/recordings/{session}    replay, hash-verified (approver)
func (s *Service) Handler() http.Handler {
	return http.HandlerFunc(s.serve)
}

func (s *Service) serve(w http.ResponseWriter, r *http.Request) {
	// Local recording UI (list/replay/verify, redacted only) on the
	// same approver-authenticated listener.
	if strings.HasPrefix(r.URL.Path, "/_curlix/recordings/ui") {
		var store recordingui.Store
		if s.recorder != nil {
			store = s.recorder
		}
		recordingui.Handler(store, func(req *http.Request) bool {
			return s.approverIdentity(req) != ""
		}).ServeHTTP(w, r)
		return
	}
	approver := s.approverIdentity(r)
	switch {
	case r.URL.Path == "/_curlix/grants" && r.Method == http.MethodPost:
		if approver == "" && !s.isRequester(r) {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
			return
		}
		var body struct {
			Actor    string `json:"actor"`
			Resource string `json:"resource"`
			Reason   string `json:"reason"`
			TTL      string `json:"ttl"`
		}
		dec := json.NewDecoder(io.LimitReader(r.Body, 64<<10))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_request", "detail": err.Error()})
			return
		}
		var ttl time.Duration
		if body.TTL != "" {
			d, err := time.ParseDuration(body.TTL)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_request", "detail": "ttl: " + err.Error()})
				return
			}
			ttl = d
		}
		grant, err := s.Request(body.Actor, body.Resource, body.Reason, ttl)
		if err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusCreated, grant)
	case r.URL.Path == "/_curlix/grants" && r.Method == http.MethodGet:
		if approver == "" {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
			return
		}
		grants, err := s.List(r.URL.Query().Get("status"))
		if err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"grants": grants})
	case strings.HasPrefix(r.URL.Path, "/_curlix/grants/"):
		if approver == "" {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
			return
		}
		parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/_curlix/grants/"), "/")
		if len(parts) == 1 && r.Method == http.MethodGet {
			grant, err := s.Get(parts[0])
			if err != nil {
				writeErr(w, err)
				return
			}
			writeJSON(w, http.StatusOK, grant)
			return
		}
		if len(parts) == 2 && r.Method == http.MethodPost {
			var grant Grant
			var err error
			switch parts[1] {
			case "approve":
				grant, err = s.Approve(parts[0], approver)
			case "reject":
				grant, err = s.Reject(parts[0], approver)
			case "revoke":
				grant, err = s.Revoke(parts[0], approver)
			default:
				writeJSON(w, http.StatusNotFound, map[string]any{"error": "not_found"})
				return
			}
			if err != nil {
				writeErr(w, err)
				return
			}
			writeJSON(w, http.StatusOK, grant)
			return
		}
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method_not_allowed"})
	case r.URL.Path == "/_curlix/recordings" && r.Method == http.MethodGet:
		if approver == "" {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
			return
		}
		if s.recorder == nil {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "recording_disabled"})
			return
		}
		sessions, err := s.recorder.List()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "recording_error", "detail": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"sessions": sessions})
	case strings.HasPrefix(r.URL.Path, "/_curlix/recordings/") && r.Method == http.MethodGet:
		if approver == "" {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
			return
		}
		if s.recorder == nil {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "recording_disabled"})
			return
		}
		session := strings.TrimPrefix(r.URL.Path, "/_curlix/recordings/")
		events, err := s.recorder.Replay(session)
		if err != nil {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "recording_not_found", "detail": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"sessionId": session, "events": events})
	default:
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "not_found"})
	}
}

// Serve runs the admin API until ctx is cancelled.
func (s *Service) Serve(ctx context.Context) error {
	srv := &http.Server{
		Addr:              s.cfg.Listen,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	listen, shutdown := listenAndServe, shutdownServer
	errCh := make(chan error, 1)
	go func() { errCh <- listen(srv) }()
	s.audit.Info("access grant admin api started", "event", "grants_start", "listen", s.cfg.Listen)
	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		if err := shutdown(srv, shutdownCtx); err != nil {
			return err
		}
		if err := <-errCh; !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	case err := <-errCh:
		return err
	}
}
