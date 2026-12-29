package dispatch

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"
)

// Redis contract (§6) — keys/channels/JSON shapes must stay byte-compatible
// with the Python backend mint + dispatch clients.
const (
	agentNS = "curlix:agent"
	queryNS = "curlix:query_gateway"

	RevokedHashKey    = agentNS + ":revoked:v2"
	AgentDirectoryKey = agentNS + ":directory"
	QueryDirectoryKey = "curlix:query_agents:directory"
)

func agentBearerKey(tokenHash string) string {
	return agentNS + ":bearer:record:" + tokenHash
}
func queryBearerKey(tokenHash string) string { return queryNS + ":bearer:record:" + tokenHash }
func agentWorkChannel(replica string) string {
	return agentNS + ":work:" + replica
}
func agentEventsChannel(runID string) string { return agentNS + ":events:" + runID }
func queryWorkChannel(replica string) string { return queryNS + ":work:" + replica }
func queryEventsChannel(sessionID string) string {
	return queryNS + ":events:" + sessionID
}
func agentEnrollRecordKey(tokenHash string) string {
	return agentNS + ":enroll:record:" + tokenHash
}
func agentEnrollUsedKey(tokenHash string) string {
	return agentNS + ":enroll:used:" + tokenHash
}
func queryEnrollRecordKey(tokenHash string) string {
	return queryNS + ":enroll:record:" + tokenHash
}
func queryEnrollUsedKey(tokenHash string) string {
	return queryNS + ":enroll:used:" + tokenHash
}

// Store is the small Redis surface dispatch needs: GET, SET (EXAT), SET NX
// (EX) for atomic single-use enrollment claims, HSET/HGET/HDEL, PUBLISH,
// SUBSCRIBE. Hand-rolled RESP (redis.go) instead of go-redis keeps the
// gateway lightweight — no new module dependency for ~8 commands.
type Store interface {
	Get(ctx context.Context, key string) (string, bool, error)
	// SetEx sets key=value, expiring at expireAtUnix (0 = no expiry).
	SetEx(ctx context.Context, key, value string, expireAtUnix int64) error
	// SetNX sets key=value only if absent (ttlSeconds 0 = no expiry) and
	// reports whether this caller won the claim. This is the atomic
	// single-use gate for enrollment tokens (Redis SET NX EX).
	SetNX(ctx context.Context, key, value string, ttlSeconds int64) (bool, error)
	HSet(ctx context.Context, key, field, value string) error
	HGet(ctx context.Context, key, field string) (string, bool, error)
	HDel(ctx context.Context, key, field string) error
	Publish(ctx context.Context, channel, payload string) error
	Subscribe(ctx context.Context, channel string) (<-chan string, error)
}

// EnrollRecord mirrors the Python-minted one-time enrollment token JSON
// (hash only, never the raw token). Agent records may pin agent_id
// and/or agent_id; query records may pin agent_id. Binding is enforced only
// when pinned; tenant is always pinned.
type EnrollRecord struct {
	TokenHash    string `json:"token_hash"`
	TenantID     string `json:"tenant_id"`
	AgentID      string `json:"agent_id,omitempty"`
	NotAfterUnix int64  `json:"not_after_unix"`
	Used         bool   `json:"used"`
	CreatedUnix  int64  `json:"created_unix"`
}

// BearerRecord mirrors the Python-minted JSON. Agent records carry
// agent_id; query records carry agent_id (one mint mirrors both).
type BearerRecord struct {
	TokenHash    string `json:"token_hash"`
	TenantID     string `json:"tenant_id"`
	AgentID      string `json:"agent_id,omitempty"`
	NotAfterUnix int64  `json:"not_after_unix"`
	CreatedUnix  int64  `json:"created_unix"`
}

func (r BearerRecord) BoundID(query bool) string {
	if query {
		return r.AgentID
	}
	return r.AgentID
}

func tokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// lookupBearer returns the bound record for a presented token, if any and
// unexpired. A missing or expired record is (zero, false, nil); a store
// error or malformed record is an error so callers fail closed instead of
// treating the token as merely unknown.
func lookupBearer(ctx context.Context, s Store, query bool, token string) (BearerRecord, bool, error) {
	if token == "" {
		return BearerRecord{}, false, nil
	}
	if s == nil {
		return BearerRecord{}, false, fmt.Errorf("bearer token store unavailable")
	}
	hash := tokenHash(token)
	key := agentBearerKey(hash)
	if query {
		key = queryBearerKey(hash)
	}
	raw, ok, err := s.Get(ctx, key)
	if err != nil {
		return BearerRecord{}, false, fmt.Errorf("bearer token lookup: %w", err)
	}
	if !ok {
		return BearerRecord{}, false, nil
	}
	var rec BearerRecord
	if err := json.Unmarshal([]byte(raw), &rec); err != nil {
		return BearerRecord{}, false, fmt.Errorf("malformed bearer token record: %w", err)
	}
	if rec.TenantID == "" || (rec.TokenHash != "" && rec.TokenHash != hash) {
		return BearerRecord{}, false, fmt.Errorf("malformed bearer token record: tenant/hash mismatch")
	}
	if rec.NotAfterUnix > 0 && time.Now().Unix() > rec.NotAfterUnix {
		return BearerRecord{}, false, nil
	}
	return rec, true, nil
}

// IsRevoked checks tenant/id and tenant/* in the shared revocation hash.
// Value shape ({"at":ISO,"by":actor} or plain ISO) is irrelevant —
// presence means revoked. Store errors are returned so callers fail closed.
// Exported for the native gateway path (internal/gateway
// RevocationChecker) sharing this revocation store: a revocation recorded
// here blocks dispatch and native alike.
func IsRevoked(ctx context.Context, s Store, tenant, id string) (bool, error) {
	return isRevoked(ctx, s, tenant, id)
}

func isRevoked(ctx context.Context, s Store, tenant, id string) (bool, error) {
	if tenant == "" {
		return false, nil
	}
	if s == nil {
		return false, fmt.Errorf("revocation store unavailable")
	}
	for _, field := range []string{tenant + "/" + id, tenant + "/*"} {
		_, ok, err := s.HGet(ctx, RevokedHashKey, field)
		if err != nil {
			return false, fmt.Errorf("revocation lookup: %w", err)
		}
		if ok {
			return true, nil
		}
	}
	return false, nil
}

// ParseSPIFFE parses the mTLS identity shapes:
//
//	spiffe://curlix.agent/tenant/<t>/agent/<id>[/agent/<a>]
//	spiffe://curlix.query-agent/tenant/<t>/agent/<id>
//
// Agent agent_id always resolves to agent_id.
type SPIFFEIdentity struct {
	TenantID, AgentID string
	Query             bool
}

func ParseSPIFFE(uri string) (SPIFFEIdentity, error) {
	rest, ok := strings.CutPrefix(uri, "spiffe://")
	if !ok {
		return SPIFFEIdentity{}, fmt.Errorf("not a spiffe uri: %q", uri)
	}
	parts := strings.Split(rest, "/")
	// parts: trust-domain, tenant, <t>, agent|agent, <id>[, agent, <a>]
	if len(parts) < 5 || parts[1] != "tenant" || parts[2] == "" || parts[4] == "" {
		return SPIFFEIdentity{}, fmt.Errorf("malformed spiffe uri: %q", uri)
	}
	switch parts[0] {
	case "curlix.agent":
		if parts[3] != "agent" {
			return SPIFFEIdentity{}, fmt.Errorf("malformed agent spiffe uri: %q", uri)
		}
		return SPIFFEIdentity{TenantID: parts[2], AgentID: parts[4]}, nil
	case "curlix.query-agent":
		if parts[3] != "agent" {
			return SPIFFEIdentity{}, fmt.Errorf("malformed query spiffe uri: %q", uri)
		}
		return SPIFFEIdentity{TenantID: parts[2], AgentID: parts[4], Query: true}, nil
	default:
		return SPIFFEIdentity{}, fmt.Errorf("unknown spiffe trust domain: %q", parts[0])
	}
}

// MemoryStore is the in-memory Store (tests; single-process/no-Redis shape).
type MemoryStore struct {
	mu      sync.Mutex
	kv      map[string]string
	expires map[string]int64 // unix seconds; absent/0 = no expiry
	hashes  map[string]map[string]string
	subs    map[string][]chan string
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{kv: map[string]string{}, expires: map[string]int64{},
		hashes: map[string]map[string]string{}, subs: map[string][]chan string{}}
}

// Set is a test/seed helper (no expiry).
func (m *MemoryStore) Set(key, value string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.kv[key] = value
	delete(m.expires, key)
}

func (m *MemoryStore) liveLocked(key string) (string, bool) {
	v, ok := m.kv[key]
	if !ok {
		return "", false
	}
	if exp := m.expires[key]; exp > 0 && time.Now().Unix() > exp {
		delete(m.kv, key)
		delete(m.expires, key)
		return "", false
	}
	return v, true
}

func (m *MemoryStore) Get(_ context.Context, key string) (string, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.liveLocked(key)
	return v, ok, nil
}
func (m *MemoryStore) SetEx(_ context.Context, key, value string, expireAtUnix int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.kv[key] = value
	if expireAtUnix > 0 {
		m.expires[key] = expireAtUnix
	} else {
		delete(m.expires, key)
	}
	return nil
}
func (m *MemoryStore) SetNX(_ context.Context, key, value string, ttlSeconds int64) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.liveLocked(key); ok {
		return false, nil
	}
	m.kv[key] = value
	if ttlSeconds > 0 {
		m.expires[key] = time.Now().Unix() + ttlSeconds
	} else {
		delete(m.expires, key)
	}
	return true, nil
}
func (m *MemoryStore) HSet(_ context.Context, key, field, value string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.hashes[key] == nil {
		m.hashes[key] = map[string]string{}
	}
	m.hashes[key][field] = value
	return nil
}
func (m *MemoryStore) HGet(_ context.Context, key, field string) (string, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.hashes[key][field]
	return v, ok, nil
}
func (m *MemoryStore) HDel(_ context.Context, key, field string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.hashes[key], field)
	return nil
}
func (m *MemoryStore) Publish(_ context.Context, channel, payload string) error {
	m.mu.Lock()
	subs := append([]chan string(nil), m.subs[channel]...)
	m.mu.Unlock()
	for _, ch := range subs {
		select {
		case ch <- payload:
		default: // fire-and-forget, like Redis pub/sub
		}
	}
	return nil
}
func (m *MemoryStore) Subscribe(ctx context.Context, channel string) (<-chan string, error) {
	ch := make(chan string, 64)
	m.mu.Lock()
	m.subs[channel] = append(m.subs[channel], ch)
	m.mu.Unlock()
	go func() {
		<-ctx.Done()
		m.mu.Lock()
		defer m.mu.Unlock()
		subs := m.subs[channel]
		for i, c := range subs {
			if c == ch {
				m.subs[channel] = append(subs[:i], subs[i+1:]...)
				break
			}
		}
	}()
	return ch, nil
}
