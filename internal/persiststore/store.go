// Package persiststore is the embedded, single-node persistent
// store for agent state that must survive restart: approvals,
// access grants, and similar small records. It is deliberately
// standard-library only (no database dependency, no cgo, offline
// build): one JSON file per collection in a 0700 directory, each
// write an atomic tmp-file + fsync + rename at 0600.
//
// Files carry a versioned envelope. A file holding bare JSON
// (the pre-envelope format, or a snapshot exported from the old
// in-memory store) is migrated in place on first load: the data is
// returned and the file rewritten in envelope form. A corrupt or
// future-version file fails closed — callers must not guess at
// approval or grant state.
package persiststore

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// CurrentVersion is the envelope version this build writes.
const CurrentVersion = 1

type envelope struct {
	Version int             `json:"version"`
	SavedAt string          `json:"savedAt"`
	Data    json.RawMessage `json:"data"`
}

// Store is one directory of named collections. Safe for concurrent
// use within a process; across processes the last writer wins, so
// run one agent per directory (the single-node model).
type Store struct {
	dir string
	now func() time.Time
	mu  sync.Mutex
}

// Seams for fault-injection tests.
var (
	osMkdirAll  = os.MkdirAll
	osReadFile  = os.ReadFile
	osWriteFile = os.WriteFile
	osRename    = os.Rename
	osRemove    = os.Remove
	osReadDir   = os.ReadDir
	syncFile    = func(name string) error {
		f, err := os.OpenFile(name, os.O_RDWR, 0)
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()
		return f.Sync()
	}
	marshalJSON = json.Marshal
)

var safeName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)

// Open creates (0700) or opens the store directory.
func Open(dir string) (*Store, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("persiststore: dir is required")
	}
	if err := osMkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("persiststore dir: %w", err)
	}
	return &Store{dir: dir, now: time.Now}, nil
}

// Dir returns the store directory.
func (s *Store) Dir() string { return s.dir }

func (s *Store) path(name string) (string, error) {
	if !safeName.MatchString(name) {
		return "", fmt.Errorf("persiststore: invalid collection name %q", name)
	}
	return filepath.Join(s.dir, name+".json"), nil
}

// Save atomically persists v as collection name.
func (s *Store) Save(name string, v any) error {
	path, err := s.path(name)
	if err != nil {
		return err
	}
	data, err := marshalJSON(v)
	if err != nil {
		return fmt.Errorf("persiststore %s encode: %w", name, err)
	}
	raw, err := marshalJSON(envelope{
		Version: CurrentVersion,
		SavedAt: s.now().UTC().Format(time.RFC3339Nano),
		Data:    data,
	})
	if err != nil {
		return fmt.Errorf("persiststore %s encode: %w", name, err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	tmp := path + ".tmp"
	if err := osWriteFile(tmp, append(raw, '\n'), 0o600); err != nil {
		return fmt.Errorf("persiststore %s write: %w", name, err)
	}
	if err := syncFile(tmp); err != nil {
		return fmt.Errorf("persiststore %s sync: %w", name, err)
	}
	if err := osRename(tmp, path); err != nil {
		return fmt.Errorf("persiststore %s rename: %w", name, err)
	}
	return nil
}

// Load reads collection name into v. found=false means no file yet
// (fresh store). A bare-JSON file is migrated to the
// envelope format before returning. Corrupt data and envelopes
// from a newer version are errors (fail closed).
func (s *Store) Load(name string, v any) (bool, error) {
	path, err := s.path(name)
	if err != nil {
		return false, err
	}
	s.mu.Lock()
	raw, err := osReadFile(path)
	s.mu.Unlock()
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("persiststore %s read: %w", name, err)
	}
	var env envelope
	if err := json.Unmarshal(raw, &env); err == nil && env.Version != 0 && env.Data != nil {
		if env.Version > CurrentVersion {
			return false, fmt.Errorf("persiststore %s: version %d is newer than supported %d (failing closed)", name, env.Version, CurrentVersion)
		}
		if err := json.Unmarshal(env.Data, v); err != nil {
			return false, fmt.Errorf("persiststore %s corrupt (failing closed): %w", name, err)
		}
		return true, nil
	}
	// Bare JSON: decode, then migrate the file in place.
	if err := json.Unmarshal(raw, v); err != nil {
		return false, fmt.Errorf("persiststore %s corrupt (failing closed): %w", name, err)
	}
	if err := s.Save(name, v); err != nil {
		return false, fmt.Errorf("persiststore %s migrate: %w", name, err)
	}
	return true, nil
}

// Delete removes a collection; a missing collection is not an error.
func (s *Store) Delete(name string) error {
	path, err := s.path(name)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := osRemove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("persiststore %s delete: %w", name, err)
	}
	return nil
}

// List returns collection names present in the store, sorted.
func (s *Store) List() ([]string, error) {
	entries, err := osReadDir(s.dir)
	if err != nil {
		return nil, fmt.Errorf("persiststore list: %w", err)
	}
	out := []string{}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		out = append(out, strings.TrimSuffix(e.Name(), ".json"))
	}
	sort.Strings(out)
	return out, nil
}
