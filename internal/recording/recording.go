// Package recording captures governed calls to a local, append-only,
// hash-chained session log and replays them back.
//
// Each session is one JSON-lines file in the configured directory.
// Every event carries the previous event's SHA-256 hash, so editing,
// reordering, or dropping an event is detected on replay/verify.
// Events store decision metadata and a redacted summary only: entity
// patterns (email, SSN, card, phone, IP, IBAN, crypto) and secret
// shapes (bearer tokens, password/token assignments, URL credentials,
// JWTs, cloud access keys, private keys) are masked before anything
// is written, so raw PII and secrets never land on disk. Callers must
// still pass summaries, not payloads; redaction is defense in depth,
// not a license to record bodies.
//
// Retention prunes whole session files whose last event is older than
// the configured window. A corrupt session file is never pruned or
// appended to: it is evidence, and operations on it fail closed.
package recording

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/curlix-io/curlix/internal/mask"
)

const (
	defaultRetention       = 30 * 24 * time.Hour
	defaultMaxSummaryBytes = 1024
	minMaxSummaryBytes     = 64
	maxMaxSummaryBytes     = 65536
)

// Config is the agent.recording YAML shape, carried to the agent as
// JSON in CURLIX_AGENT_RECORDING.
type Config struct {
	Enabled         bool   `json:"enabled,omitempty"`
	Dir             string `json:"dir,omitempty"`
	Retention       string `json:"retention,omitempty"` // Go duration, default 720h
	MaxSummaryBytes int    `json:"maxSummaryBytes,omitempty"`
}

// Validate checks the config; problems are startup errors.
func (c Config) Validate() error {
	if !c.Enabled {
		return nil
	}
	if strings.TrimSpace(c.Dir) == "" {
		return errors.New("recording dir is required when recording is enabled")
	}
	if _, err := c.retention(); err != nil {
		return err
	}
	if c.MaxSummaryBytes != 0 && (c.MaxSummaryBytes < minMaxSummaryBytes || c.MaxSummaryBytes > maxMaxSummaryBytes) {
		return fmt.Errorf("recording maxSummaryBytes must be %d..%d", minMaxSummaryBytes, maxMaxSummaryBytes)
	}
	return nil
}

func (c Config) retention() (time.Duration, error) {
	if strings.TrimSpace(c.Retention) == "" {
		return defaultRetention, nil
	}
	d, err := time.ParseDuration(c.Retention)
	if err != nil {
		return 0, fmt.Errorf("recording retention: %w", err)
	}
	if d <= 0 {
		return 0, errors.New("recording retention must be positive")
	}
	return d, nil
}

func (c Config) maxSummary() int {
	if c.MaxSummaryBytes == 0 {
		return defaultMaxSummaryBytes
	}
	return c.MaxSummaryBytes
}

// ParseConfig decodes recording config JSON (empty = disabled, nil).
func ParseConfig(raw string) (*Config, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var c Config
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("recording config: %w", err)
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	if !c.Enabled {
		return nil, nil
	}
	return &c, nil
}

// Input is one governed call to capture. Summary is free text that is
// redacted before storage; pass a decision summary, never a payload.
type Input struct {
	SessionID string
	Actor     string
	Resource  string
	Protocol  string // http | postgres | mysql | mssql | ...
	Action    string // e.g. "GET /orders" or "statement"
	Decision  string // allow | block | hold | deny_* | approve | reject
	Status    int
	RiskScore int
	Summary   string
}

// Event is one stored, hash-chained recording entry.
type Event struct {
	Seq       int64  `json:"seq"`
	SessionID string `json:"sessionId"`
	Time      string `json:"time"` // RFC3339Nano UTC
	Actor     string `json:"actor"`
	Resource  string `json:"resource"`
	Protocol  string `json:"protocol"`
	Action    string `json:"action"`
	Decision  string `json:"decision"`
	Status    int    `json:"status,omitempty"`
	RiskScore int    `json:"riskScore,omitempty"`
	Summary   string `json:"summary,omitempty"`
	PrevHash  string `json:"prevHash"`
	Hash      string `json:"hash"`
}

// SessionInfo summarizes one recorded session for listing.
type SessionInfo struct {
	SessionID string `json:"sessionId"`
	Events    int    `json:"events"`
	Actor     string `json:"actor"`
	Resource  string `json:"resource"`
	StartedAt string `json:"startedAt"`
	EndedAt   string `json:"endedAt"`
}

// Seams for fault-injection tests.
type recordingFile interface {
	Write([]byte) (int, error)
	Sync() error
	Close() error
}

var (
	osMkdirAll = os.MkdirAll
	osOpenFile = func(name string, flag int, perm os.FileMode) (recordingFile, error) {
		return os.OpenFile(name, flag, perm)
	}
	osReadFile  = os.ReadFile
	osReadDir   = os.ReadDir
	osRemove    = os.Remove
	osStat      = os.Stat
	maskText    = func(s string) (string, error) { return mask.NewLocal(mask.LocalConfig{}).MaskText(s) }
	marshalJSON = json.Marshal
)

var secretPatterns = []struct {
	re   *regexp.Regexp
	repl string
}{
	{regexp.MustCompile(`(?is)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----`), "[REDACTED:private-key]"},
	{regexp.MustCompile(`(?i)\bbearer\s+\S+`), "Bearer [REDACTED]"},
	{regexp.MustCompile(`(?i)\b(password|passwd|secret|token|api[_-]?key|authorization|cookie)\s*[:=]\s*\S+`), "$1=[REDACTED]"},
	{regexp.MustCompile(`://[^/\s:@]+:[^/\s@]+@`), "://[REDACTED]@"},
	{regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b`), "[REDACTED:jwt]"},
	{regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`), "[REDACTED:access-key]"},
}

// Redact masks secret shapes and entity patterns in s and truncates
// it to max bytes (max <= 0 means the default). A masking failure
// returns a constant placeholder rather than the raw text.
func Redact(s string, max int) string {
	if max <= 0 {
		max = defaultMaxSummaryBytes
	}
	out := s
	for _, p := range secretPatterns {
		out = p.re.ReplaceAllString(out, p.repl)
	}
	masked, err := maskText(out)
	if err != nil {
		return "[REDACTED]"
	}
	out = masked
	if len(out) > max {
		out = out[:max]
		for !utf8.ValidString(out) {
			out = out[:len(out)-1]
		}
		out += "…"
	}
	return out
}

type tail struct {
	seq  int64
	hash string
	size int64
}

// Store is a directory of per-session recording files. Safe for
// concurrent use; multiple Store values on one directory (agent HTTP
// listeners + native statement gate) stay consistent because Record
// reloads the tail whenever the file size changed under it.
type Store struct {
	cfg       Config
	retention time.Duration
	now       func() time.Time

	mu    sync.Mutex
	tails map[string]tail
}

// NewStore validates cfg and creates the recording directory (0700).
func NewStore(cfg Config, now func() time.Time) (*Store, error) {
	if !cfg.Enabled {
		cfg.Enabled = true // a constructed store is an enabled store
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	retention, _ := cfg.retention() // validated above
	if err := osMkdirAll(cfg.Dir, 0o700); err != nil {
		return nil, fmt.Errorf("recording dir: %w", err)
	}
	if now == nil {
		now = time.Now
	}
	return &Store{cfg: cfg, retention: retention, now: now, tails: map[string]tail{}}, nil
}

// Dir returns the recording directory.
func (s *Store) Dir() string { return s.cfg.Dir }

var safeSessionID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$`)

// sessionFile maps a session id to its file path. Ids outside the
// safe alphabet are hashed, so a caller-supplied id can never escape
// the recording directory.
func (s *Store) sessionFile(sessionID string) string {
	name := sessionID
	if !safeSessionID.MatchString(name) {
		sum := sha256.Sum256([]byte(sessionID))
		name = "h-" + hex.EncodeToString(sum[:16])
	}
	return filepath.Join(s.cfg.Dir, name+".jsonl")
}

func eventHash(e Event) string {
	h := sha256.New()
	for _, f := range []string{
		e.PrevHash, strconv.FormatInt(e.Seq, 10), e.SessionID, e.Time,
		e.Actor, e.Resource, e.Protocol, e.Action, e.Decision,
		strconv.Itoa(e.Status), strconv.Itoa(e.RiskScore), e.Summary,
	} {
		h.Write([]byte(f))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Record redacts and appends one governed-call event, returning the
// stored event. It fails closed: a corrupt existing chain, a write
// error, or an invalid input returns an error and stores nothing, so
// callers that require recording can refuse the governed call.
func (s *Store) Record(in Input) (Event, error) {
	for _, req := range []struct{ name, value string }{
		{"sessionId", in.SessionID}, {"actor", in.Actor},
		{"resource", in.Resource}, {"action", in.Action}, {"decision", in.Decision},
	} {
		if strings.TrimSpace(req.value) == "" {
			return Event{}, fmt.Errorf("recording %s is required", req.name)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	path := s.sessionFile(in.SessionID)
	t, err := s.loadTailLocked(path)
	if err != nil {
		return Event{}, err
	}
	max := s.cfg.maxSummary()
	ev := Event{
		Seq:       t.seq + 1,
		SessionID: in.SessionID,
		Time:      s.now().UTC().Format(time.RFC3339Nano),
		Actor:     Redact(in.Actor, 256),
		Resource:  Redact(in.Resource, 256),
		Protocol:  Redact(in.Protocol, 64),
		Action:    Redact(in.Action, max),
		Decision:  in.Decision,
		Status:    in.Status,
		RiskScore: in.RiskScore,
		Summary:   Redact(in.Summary, max),
		PrevHash:  t.hash,
	}
	ev.Hash = eventHash(ev)
	line, err := marshalJSON(ev)
	if err != nil {
		return Event{}, fmt.Errorf("recording encode: %w", err)
	}
	f, err := osOpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return Event{}, fmt.Errorf("recording open: %w", err)
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		_ = f.Close()
		return Event{}, fmt.Errorf("recording write: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return Event{}, fmt.Errorf("recording sync: %w", err)
	}
	if err := f.Close(); err != nil {
		return Event{}, fmt.Errorf("recording close: %w", err)
	}
	s.tails[path] = tail{seq: ev.Seq, hash: ev.Hash, size: t.size + int64(len(line)) + 1}
	return ev, nil
}

// loadTailLocked returns the verified chain tail for path, using the
// cache only when the file size is unchanged.
func (s *Store) loadTailLocked(path string) (tail, error) {
	info, err := osStat(path)
	if errors.Is(err, os.ErrNotExist) {
		delete(s.tails, path)
		return tail{}, nil
	}
	if err != nil {
		return tail{}, fmt.Errorf("recording stat: %w", err)
	}
	if cached, ok := s.tails[path]; ok && cached.size == info.Size() {
		return cached, nil
	}
	events, err := readEvents(path)
	if err != nil {
		return tail{}, err
	}
	t := tail{size: info.Size()}
	if len(events) > 0 {
		last := events[len(events)-1]
		t.seq, t.hash = last.Seq, last.Hash
	}
	s.tails[path] = t
	return t, nil
}

// readEvents parses and integrity-verifies one session file.
func readEvents(path string) ([]Event, error) {
	raw, err := osReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("recording read: %w", err)
	}
	var events []Event
	prevHash := ""
	for i, line := range strings.Split(strings.TrimRight(string(raw), "\n"), "\n") {
		if strings.TrimSpace(line) == "" {
			if len(raw) == 0 {
				return nil, nil
			}
			return nil, fmt.Errorf("recording %s: blank line %d", filepath.Base(path), i+1)
		}
		var ev Event
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			return nil, fmt.Errorf("recording %s line %d: %w", filepath.Base(path), i+1, err)
		}
		if ev.Seq != int64(i+1) {
			return nil, fmt.Errorf("recording %s: seq %d at line %d, chain broken", filepath.Base(path), ev.Seq, i+1)
		}
		if ev.PrevHash != prevHash {
			return nil, fmt.Errorf("recording %s: prevHash mismatch at seq %d, chain broken", filepath.Base(path), ev.Seq)
		}
		if eventHash(ev) != ev.Hash {
			return nil, fmt.Errorf("recording %s: hash mismatch at seq %d, tampered", filepath.Base(path), ev.Seq)
		}
		if len(events) > 0 && ev.SessionID != events[0].SessionID {
			return nil, fmt.Errorf("recording %s: session mismatch at seq %d", filepath.Base(path), ev.Seq)
		}
		prevHash = ev.Hash
		events = append(events, ev)
	}
	return events, nil
}

// Replay returns a session's events in order after verifying the
// hash chain. A missing session is an error.
func (s *Store) Replay(sessionID string) ([]Event, error) {
	if strings.TrimSpace(sessionID) == "" {
		return nil, errors.New("recording sessionId is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	events, err := readEvents(s.sessionFile(sessionID))
	if err != nil {
		return nil, err
	}
	if len(events) == 0 {
		return nil, fmt.Errorf("recording session %q not found", sessionID)
	}
	return events, nil
}

// Verify checks a session's hash chain without returning events.
func (s *Store) Verify(sessionID string) error {
	_, err := s.Replay(sessionID)
	return err
}

// List summarizes every recorded session, oldest first. A corrupt
// session file fails the listing rather than being hidden.
func (s *Store) List() ([]SessionInfo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entries, err := osReadDir(s.cfg.Dir)
	if err != nil {
		return nil, fmt.Errorf("recording list: %w", err)
	}
	var out []SessionInfo
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".jsonl") {
			continue
		}
		events, err := readEvents(filepath.Join(s.cfg.Dir, e.Name()))
		if err != nil {
			return nil, err
		}
		if len(events) == 0 {
			continue
		}
		first, last := events[0], events[len(events)-1]
		out = append(out, SessionInfo{
			SessionID: first.SessionID, Events: len(events),
			Actor: first.Actor, Resource: first.Resource,
			StartedAt: first.Time, EndedAt: last.Time,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].StartedAt != out[j].StartedAt {
			return out[i].StartedAt < out[j].StartedAt
		}
		return out[i].SessionID < out[j].SessionID
	})
	return out, nil
}

// Prune deletes session files whose last event is older than the
// retention window and returns how many were removed. Corrupt files
// are kept and reported as an error.
func (s *Store) Prune() (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entries, err := osReadDir(s.cfg.Dir)
	if err != nil {
		return 0, fmt.Errorf("recording prune: %w", err)
	}
	cutoff := s.now().Add(-s.retention)
	removed := 0
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".jsonl") {
			continue
		}
		path := filepath.Join(s.cfg.Dir, e.Name())
		events, err := readEvents(path)
		if err != nil {
			return removed, err
		}
		if len(events) == 0 {
			continue
		}
		last, err := time.Parse(time.RFC3339Nano, events[len(events)-1].Time)
		if err != nil {
			return removed, fmt.Errorf("recording %s: bad event time: %w", e.Name(), err)
		}
		if last.Before(cutoff) {
			if err := osRemove(path); err != nil {
				return removed, fmt.Errorf("recording prune %s: %w", e.Name(), err)
			}
			delete(s.tails, path)
			removed++
		}
	}
	return removed, nil
}
