package dispatch

import (
	"context"
	"crypto/subtle"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// Service holds shared state for both fleets' servicers (bearer + mTLS
// listener instances share registries).
type Service struct {
	cfg      Config
	store    Store
	logger   *slog.Logger
	draining atomic.Bool

	agentCA    *certificateAuthority
	agentCAErr error
	queryCA    *certificateAuthority
	queryCAErr error

	agents  *agentRegistry
	query   *queryRegistry
	cancels *cancelRegistry
}

func NewService(cfg Config, store Store, logger *slog.Logger) *Service {
	if logger == nil {
		logger = slog.Default()
	}
	if cfg.TouchInterval <= 0 {
		cfg.TouchInterval = 20 * time.Second
	}
	if cfg.RunEventTimeout <= 0 {
		cfg.RunEventTimeout = 120 * time.Second
	}
	if cfg.QueryEventTimeout <= 0 {
		cfg.QueryEventTimeout = 300 * time.Second
	}
	if cfg.DescribeTimeout <= 0 {
		cfg.DescribeTimeout = 30 * time.Second
	}
	if cfg.AgentCertTTLDays <= 0 {
		cfg.AgentCertTTLDays = 90
	}
	if cfg.QueryCertTTLDays <= 0 {
		cfg.QueryCertTTLDays = 90
	}
	svc := &Service{cfg: cfg, store: store, logger: logger,
		agents: newAgentRegistry(), query: newQueryRegistry(), cancels: newCancelRegistry()}
	svc.agentCA, svc.agentCAErr = loadCA(cfg.AgentCACertPEM, cfg.AgentCAKeyPEM)
	svc.queryCA, svc.queryCAErr = loadCA(cfg.QueryCACertPEM, cfg.QueryCAKeyPEM)
	return svc
}

// SetDraining flips PreConnect to ok=false/retry_after=10 (shutdown drain).
func (s *Service) SetDraining()   { s.draining.Store(true) }
func (s *Service) Draining() bool { return s.draining.Load() }

type identity struct{ TenantID, ID string } // ID = agent_id or agent_id

func bearerFromContext(ctx context.Context) string {
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return ""
	}
	for _, v := range md.Get("authorization") {
		v = strings.TrimSpace(v)
		if rest, ok := strings.CutPrefix(v, "Bearer "); ok {
			return strings.TrimSpace(rest)
		}
		if rest, ok := strings.CutPrefix(v, "bearer "); ok {
			return strings.TrimSpace(rest)
		}
		return v
	}
	return ""
}

// resolveBearer authenticates a bearer token:
//  1. bound token (SHA-256 record) -> identity bound to record; claim mismatch denied
//  2. flat shared secret -> claim trusted; mismatch unauthenticated
//  3. anything else -> unauthenticated. There is no open mode: a missing
//     flat secret never makes a claimed identity trustworthy, and a store
//     error never falls through to trusting the claim (only a matching
//     flat secret, checked independently, can still authenticate).
func (s *Service) resolveBearer(ctx context.Context, query bool, claimedTenant, claimedID string) (identity, error) {
	token := bearerFromContext(ctx)
	if token == "" {
		return identity{}, status.Error(codes.Unauthenticated, "gateway token required")
	}
	rec, ok, lookupErr := lookupBearer(ctx, s.store, query, token)
	if ok {
		if claimedTenant != "" && rec.TenantID != "" && claimedTenant != rec.TenantID {
			return identity{}, status.Error(codes.PermissionDenied, "token tenant mismatch")
		}
		if claimedID != "" && rec.BoundID(query) != "" && claimedID != rec.BoundID(query) {
			return identity{}, status.Error(codes.PermissionDenied, "token identity mismatch")
		}
		id := rec.BoundID(query)
		if id == "" {
			id = claimedID
		}
		// lookupBearer rejects records with no tenant, so rec.TenantID
		// is authoritative here.
		return identity{TenantID: rec.TenantID, ID: id}, nil
	}
	flat := s.cfg.AgentToken
	if query {
		flat = s.cfg.QueryToken
	}
	if flat != "" && subtle.ConstantTimeCompare([]byte(token), []byte(flat)) == 1 {
		return identity{TenantID: claimedTenant, ID: claimedID}, nil
	}
	if lookupErr != nil {
		s.logger.Warn("dispatch bearer lookup failed, denying", "query", query, "err", lookupErr)
		return identity{}, status.Error(codes.Unavailable, "gateway token lookup unavailable")
	}
	return identity{}, status.Error(codes.Unauthenticated, "invalid gateway token")
}

// resolveIdentity resolves Connect/PreConnect identity for a listener mode.
// mTLS mode: identity comes from the verified cert SAN only; a claimed
// tenant/id that disagrees is denied. Agent agent_id == agent_id.
// Bearer mode: resolveBearer (bound token / flat secret, fail closed).
func (s *Service) resolveIdentity(ctx context.Context, query, mtls bool, claimedTenant, claimedID string) (identity, error) {
	if !mtls {
		return s.resolveBearer(ctx, query, claimedTenant, claimedID)
	}
	certID, ok := certIdentityFromContext(ctx)
	if !ok || certID.Query != query {
		return identity{}, status.Error(codes.Unauthenticated, "client certificate required")
	}
	id := certID.AgentID
	if query {
		id = certID.AgentID
	}
	if claimedTenant = strings.TrimSpace(claimedTenant); claimedTenant != "" && claimedTenant != certID.TenantID {
		return identity{}, status.Error(codes.PermissionDenied, "tenant does not match client certificate")
	}
	if claimedID = strings.TrimSpace(claimedID); claimedID != "" && claimedID != id {
		return identity{}, status.Error(codes.PermissionDenied, "identity does not match client certificate")
	}
	return identity{TenantID: certID.TenantID, ID: id}, nil
}

// preConnect is the shared advisory admission check (bearer mode).
func (s *Service) preConnect(ctx context.Context, query bool, claimedTenant, claimedID string) (ok bool, retry int32, reason string, err error) {
	return s.preConnectMode(ctx, query, false, claimedTenant, claimedID)
}

func (s *Service) preConnectMode(ctx context.Context, query, mtls bool, claimedTenant, claimedID string) (ok bool, retry int32, reason string, err error) {
	if s.Draining() {
		return false, 10, "gateway draining", nil
	}
	id, err := s.resolveIdentity(ctx, query, mtls, claimedTenant, claimedID)
	if err != nil {
		return false, 0, "", err
	}
	if strings.TrimSpace(id.TenantID) == "" {
		return false, 60, "missing tenant_id", nil
	}
	revoked, err := isRevoked(ctx, s.store, id.TenantID, id.ID)
	if err != nil {
		s.logger.Warn("dispatch revocation lookup failed, denying", "query", query, "err", err)
		return false, 60, "revocation check unavailable", status.Error(codes.Unavailable, "revocation check unavailable")
	}
	if revoked {
		return false, 300, "revoked", nil
	}
	return true, 0, "", nil
}

func userTenant(user map[string]any) string {
	for _, k := range []string{"curlix_organization_id", "organization_id"} {
		if v, _ := user[k].(string); strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func userString(user map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, _ := user[k].(string); v != "" {
			return v
		}
	}
	return ""
}

// cancelRegistry tracks in-flight run/session cancel funcs by id.
type cancelRegistry struct {
	mu sync.Mutex
	m  map[string]context.CancelFunc
}

func newCancelRegistry() *cancelRegistry {
	return &cancelRegistry{m: map[string]context.CancelFunc{}}
}
func (c *cancelRegistry) add(id string, fn context.CancelFunc) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.m[id] = fn
}
func (c *cancelRegistry) cancel(id string) {
	c.mu.Lock()
	fn := c.m[id]
	c.mu.Unlock()
	if fn != nil {
		fn()
	}
}
func (c *cancelRegistry) remove(id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.m, id)
}
