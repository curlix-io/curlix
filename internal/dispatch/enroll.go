package dispatch

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Enroll/renew shared logic. Redis contract is byte-compatible with the
// Python backend (§6): record at curlix:{agent|query_gateway}:enroll:record:
// {sha256hex}, single-use claim at ...:enroll:used:{sha256hex} via atomic
// SET NX EX.
//
// The CSR is validated before the token is redeemed, so a malformed CSR
// does not burn a one-time token.

// fleetCA returns the loaded CA for a fleet, or the Python-shaped error:
// FAILED_PRECONDITION when no CA is configured.
func (s *Service) fleetCA(query bool) (*certificateAuthority, error) {
	ca, caErr := s.agentCA, s.agentCAErr
	if query {
		ca, caErr = s.queryCA, s.queryCAErr
	}
	if caErr != nil {
		return nil, status.Errorf(codes.FailedPrecondition, "enrollment CA misconfigured: %v", caErr)
	}
	if ca == nil {
		return nil, status.Error(codes.FailedPrecondition, "enrollment requires a configured CA")
	}
	return ca, nil
}

func enrollKeys(query bool, hash string) (recordKey, usedKey string) {
	if query {
		return queryEnrollRecordKey(hash), queryEnrollUsedKey(hash)
	}
	return agentEnrollRecordKey(hash), agentEnrollUsedKey(hash)
}

// redeemEnrollToken validates and atomically consumes a one-time token.
// claimedID is agent_id (agent) or agent_id (query); claimedAgent is
// the agent request's optional agent_id pin. Binding is enforced only
// when the record pins a value; tenant is always pinned.
func (s *Service) redeemEnrollToken(ctx context.Context, query bool, token, tenant, claimedID, claimedAgent string) (EnrollRecord, error) {
	denied := func(msg string) (EnrollRecord, error) {
		return EnrollRecord{}, status.Error(codes.PermissionDenied, msg)
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return denied("missing enrollment token")
	}
	if s.store == nil {
		return EnrollRecord{}, status.Error(codes.Unavailable, "enrollment store unavailable")
	}
	hash := tokenHash(token)
	recordKey, usedKey := enrollKeys(query, hash)
	raw, ok, err := s.store.Get(ctx, recordKey)
	if err != nil {
		s.logger.Warn("enrollment record read failed", "query", query, "err", err)
		return denied("unknown enrollment token")
	}
	if !ok {
		return denied("unknown enrollment token")
	}
	var rec EnrollRecord
	if json.Unmarshal([]byte(raw), &rec) != nil {
		return denied("unknown enrollment token")
	}
	if rec.Used {
		return denied("enrollment token already used")
	}
	now := time.Now().Unix()
	if rec.NotAfterUnix > 0 && now > rec.NotAfterUnix {
		return denied("enrollment token expired")
	}
	if strings.TrimSpace(tenant) != rec.TenantID {
		return denied("tenant mismatch for enrollment token")
	}
	// Fail closed on unpinned tokens: a tenant-only record would let its
	// holder mint a cert for any agent id in that tenant (and
	// Register then trusts the cert). Human/IAM/SPIFFE mints always pin an
	// id; env seeds must pin one too.
	if query {
		if rec.AgentID == "" {
			return denied("enrollment token is not pinned to an agent")
		}
		if strings.TrimSpace(claimedID) != rec.AgentID {
			return denied("agent mismatch for enrollment token")
		}
	} else {
		pinnedID := rec.AgentID
		if pinnedID == "" {
			pinnedID = rec.AgentID
		}
		if pinnedID == "" {
			return denied("enrollment token is not pinned to an agent")
		}
		if strings.TrimSpace(claimedID) != pinnedID {
			return denied("agent mismatch for enrollment token")
		}
		if rec.AgentID != "" && strings.TrimSpace(claimedAgent) != "" &&
			strings.TrimSpace(claimedAgent) != rec.AgentID {
			return denied("agent mismatch for enrollment token")
		}
	}
	// Atomic single-use claim across replicas. A store error fails closed:
	// double-redeem
	// across replicas is worse than a retryable enroll failure.
	ttl := int64(3600)
	if rec.NotAfterUnix > 0 {
		ttl = rec.NotAfterUnix - now
		if ttl < 1 {
			ttl = 1
		}
	}
	won, err := s.store.SetNX(ctx, usedKey, "1", ttl)
	if err != nil {
		s.logger.Warn("enrollment single-use claim failed", "query", query, "err", err)
		return EnrollRecord{}, status.Error(codes.Unavailable, "enrollment store unavailable")
	}
	if !won {
		return denied("enrollment token already used")
	}
	rec.Used = true
	if b, err := json.Marshal(rec); err == nil {
		// Best-effort write-through; the used-key claim
		// above is the durable single-use gate either way.
		if err := s.store.SetEx(ctx, recordKey, string(b), rec.NotAfterUnix); err != nil {
			s.logger.Warn("enrollment record persist failed", "query", query, "err", err)
		}
	}
	return rec, nil
}

// enroll is the shared Enroll RPC body. Returns cert PEM, CA bundle PEM and
// expiry. Identity baked into the SAN comes from the verified claim/record,
// never from the CSR.
func (s *Service) enroll(ctx context.Context, query bool, token, tenant, claimedID, claimedAgent, csrPEM string) (string, string, int64, error) {
	ca, err := s.fleetCA(query)
	if err != nil {
		return "", "", 0, err
	}
	tenant, claimedID, claimedAgent = strings.TrimSpace(tenant), strings.TrimSpace(claimedID), strings.TrimSpace(claimedAgent)
	revokedMsg := "agent identity is revoked"
	if query {
		revokedMsg = "query agent identity is revoked"
	}
	revoked, err := isRevoked(ctx, s.store, tenant, claimedID)
	if err != nil {
		return "", "", 0, status.Error(codes.Unavailable, "revocation check unavailable")
	}
	if revoked {
		return "", "", 0, status.Error(codes.PermissionDenied, revokedMsg)
	}
	if tenant != "" && !validIdentitySegment(tenant) {
		return "", "", 0, status.Error(codes.InvalidArgument, "tenant_id contains invalid characters")
	}
	if claimedID == "" {
		return "", "", 0, status.Error(codes.InvalidArgument, "agent_id/agent_id is required for enrollment")
	}
	if !validIdentitySegment(claimedID) {
		return "", "", 0, status.Error(codes.InvalidArgument, "identity contains invalid characters")
	}
	if claimedAgent != "" && !validIdentitySegment(claimedAgent) {
		return "", "", 0, status.Error(codes.InvalidArgument, "agent_id contains invalid characters")
	}
	csr, err := parseCSR(csrPEM)
	if err != nil {
		return "", "", 0, err
	}
	rec, err := s.redeemEnrollToken(ctx, query, token, tenant, claimedID, claimedAgent)
	if err != nil {
		return "", "", 0, err
	}
	// Cert identity comes from the token record's pin, never the claim alone
	// (redeem already enforced claim == pin; no generic "agent"/"agent"
	// cert for an empty claim).
	id := rec.AgentID
	if query || id == "" {
		id = rec.AgentID
	}
	var spiffeURI, commonName string
	ttlDays := s.cfg.AgentCertTTLDays
	if query {
		ttlDays = s.cfg.QueryCertTTLDays
		spiffeURI, commonName = querySPIFFE(tenant, id), id
	} else {
		spiffeURI, commonName = agentSPIFFE(tenant, id), id
	}
	certPEM, notAfter, err := ca.issueClientCert(csr, spiffeURI, commonName, ttlDays)
	if err != nil {
		return "", "", 0, status.Errorf(codes.Internal, "%v", err)
	}
	s.logger.Info("enrolled", "query", query, "tenant", tenant, "id", id)
	return string(certPEM), string(ca.certPEM), notAfter.Unix(), nil
}

// renew is the shared Renew RPC body: mTLS only, identity from the calling
// cert's SAN (same shape re-issued), revocation checked.
func (s *Service) renew(ctx context.Context, query bool, csrPEM string) (string, string, int64, error) {
	ca, err := s.fleetCA(query)
	if err != nil {
		// Wording differs for renew when no CA is configured at all; a
		// misconfigured CA keeps the fleetCA diagnostic.
		caErr := s.agentCAErr
		if query {
			caErr = s.queryCAErr
		}
		if caErr == nil {
			return "", "", 0, status.Error(codes.FailedPrecondition, "renewal requires a configured CA")
		}
		return "", "", 0, err
	}
	certID, ok := certIdentityFromContext(ctx)
	if !ok || certID.Query != query {
		return "", "", 0, status.Error(codes.Unauthenticated, "client certificate required")
	}
	id := certID.AgentID
	revokedMsg := "agent identity is revoked"
	if query {
		id = certID.AgentID
		revokedMsg = "query agent identity is revoked"
	}
	revoked, err := isRevoked(ctx, s.store, certID.TenantID, id)
	if err != nil {
		return "", "", 0, status.Error(codes.Unavailable, "revocation check unavailable")
	}
	if revoked {
		return "", "", 0, status.Error(codes.PermissionDenied, revokedMsg)
	}
	csr, err := parseCSR(csrPEM)
	if err != nil {
		return "", "", 0, err
	}
	ttlDays := s.cfg.AgentCertTTLDays
	spiffeURI := agentSPIFFE(certID.TenantID, id)
	if query {
		ttlDays = s.cfg.QueryCertTTLDays
		spiffeURI = querySPIFFE(certID.TenantID, id)
	}
	certPEM, notAfter, err := ca.issueClientCert(csr, spiffeURI, id, ttlDays)
	if err != nil {
		return "", "", 0, status.Errorf(codes.Internal, "%v", err)
	}
	s.logger.Info("cert renewed", "query", query, "tenant", certID.TenantID, "id", id)
	return string(certPEM), string(ca.certPEM), notAfter.Unix(), nil
}

// seedEnrollmentTokens loads hashed token seeds from env JSON into the store
// without overwriting an existing record — a restart
// must not resurrect a redeemed token's record (the used-key claim also
// still blocks it). Returns the number seeded.
func (s *Service) seedEnrollmentTokens(ctx context.Context, query bool, raw string) int {
	raw = strings.TrimSpace(raw)
	if raw == "" || s.store == nil {
		return 0
	}
	var entries []struct {
		TokenSHA256  string `json:"token_sha256"`
		TenantID     string `json:"tenant_id"`
		AgentID      string `json:"agent_id"`
		NotAfterUnix int64  `json:"not_after_unix"`
	}
	if json.Unmarshal([]byte(raw), &entries) != nil {
		s.logger.Warn("enrollment token seed is not valid JSON; ignoring", "query", query)
		return 0
	}
	count := 0
	for _, e := range entries {
		hash := strings.ToLower(strings.TrimSpace(e.TokenSHA256))
		tenant := strings.TrimSpace(e.TenantID)
		if hash == "" || tenant == "" {
			continue
		}
		rec := EnrollRecord{TokenHash: hash, TenantID: tenant,
			AgentID:      strings.TrimSpace(e.AgentID),
			NotAfterUnix: e.NotAfterUnix}
		b, _ := json.Marshal(rec) // plain strings/numbers: cannot fail
		recordKey, _ := enrollKeys(query, hash)
		var ttl int64
		if rec.NotAfterUnix > 0 {
			ttl = rec.NotAfterUnix - time.Now().Unix()
			if ttl < 1 {
				continue // already expired seed
			}
		}
		won, err := s.store.SetNX(ctx, recordKey, string(b), ttl)
		if err == nil && won {
			count++
		}
	}
	if count > 0 {
		s.logger.Info("seeded enrollment tokens from env", "query", query, "count", count)
	}
	return count
}
