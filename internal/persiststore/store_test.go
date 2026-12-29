package persiststore

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type item struct {
	ID     string `json:"id"`
	Status string `json:"status"`
}

func TestRestartRecoveryAndMigration(t *testing.T) {
	dir := t.TempDir()
	// Bare-JSON file (pre-envelope / in-memory export).
	if err := os.WriteFile(filepath.Join(dir, "grants.json"),
		[]byte(`[{"id":"g1","status":"approved"}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	var items []item
	found, err := s.Load("grants", &items)
	if err != nil || !found || len(items) != 1 || items[0].Status != "approved" {
		t.Fatalf("bare-JSON load: %v %v %v", found, items, err)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "grants.json"))
	if !strings.Contains(string(raw), `"version":1`) {
		t.Fatalf("bare file not migrated: %s", raw)
	}
	items = append(items, item{ID: "g2", Status: "pending"})
	if err := s.Save("grants", items); err != nil {
		t.Fatal(err)
	}
	// Simulated restart: a fresh Store on the same directory.
	s2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	var back []item
	found, err = s2.Load("grants", &back)
	if err != nil || !found || len(back) != 2 || back[1].ID != "g2" {
		t.Fatalf("restart load: %v %v %v", found, back, err)
	}
	names, err := s2.List()
	if err != nil || len(names) != 1 || names[0] != "grants" {
		t.Fatalf("list %v %v", names, err)
	}
	if s2.Dir() != dir {
		t.Fatalf("dir %q", s2.Dir())
	}
	if err := s2.Delete("grants"); err != nil {
		t.Fatal(err)
	}
	if err := s2.Delete("grants"); err != nil {
		t.Fatalf("delete missing: %v", err)
	}
	found, err = s2.Load("grants", &back)
	if err != nil || found {
		t.Fatalf("after delete: %v %v", found, err)
	}
}

func TestFailClosed(t *testing.T) {
	if _, err := Open("  "); err == nil {
		t.Fatal("empty dir")
	}
	dir := t.TempDir()
	s, _ := Open(dir)
	for _, bad := range []string{"", "../escape", "a/b", ".hidden"} {
		if err := s.Save(bad, item{}); err == nil {
			t.Errorf("save %q", bad)
		}
		var v item
		if _, err := s.Load(bad, &v); err == nil {
			t.Errorf("load %q", bad)
		}
		if err := s.Delete(bad); err == nil {
			t.Errorf("delete %q", bad)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "bad.json"), []byte("{nope"), 0o600); err != nil {
		t.Fatal(err)
	}
	var v item
	if _, err := s.Load("bad", &v); err == nil {
		t.Fatal("corrupt must fail closed")
	}
	if err := os.WriteFile(filepath.Join(dir, "future.json"),
		[]byte(`{"version":99,"savedAt":"x","data":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load("future", &v); err == nil {
		t.Fatal("future version must fail closed")
	}
	if err := os.WriteFile(filepath.Join(dir, "wrong.json"),
		[]byte(`{"version":1,"savedAt":"x","data":"str"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load("wrong", &v); err == nil {
		t.Fatal("wrong data shape must fail closed")
	}
}

func TestFaultInjection(t *testing.T) {
	boom := errors.New("boom")
	dir := t.TempDir()
	oldMkdir := osMkdirAll
	osMkdirAll = func(string, os.FileMode) error { return boom }
	if _, err := Open(dir); err == nil {
		t.Fatal("mkdir")
	}
	osMkdirAll = oldMkdir
	s, _ := Open(dir)

	oldMarshal := marshalJSON
	marshalJSON = func(any) ([]byte, error) { return nil, boom }
	if err := s.Save("x", item{}); err == nil {
		t.Fatal("marshal")
	}
	marshalJSON = oldMarshal

	oldWrite := osWriteFile
	osWriteFile = func(string, []byte, os.FileMode) error { return boom }
	if err := s.Save("x", item{}); err == nil {
		t.Fatal("write")
	}
	osWriteFile = oldWrite

	oldSync := syncFile
	syncFile = func(string) error { return boom }
	if err := s.Save("x", item{}); err == nil {
		t.Fatal("sync")
	}
	syncFile = oldSync
	if err := syncFile(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("sync missing file")
	}

	oldRename := osRename
	osRename = func(string, string) error { return boom }
	if err := s.Save("x", item{}); err == nil {
		t.Fatal("rename")
	}
	osRename = oldRename

	oldRead := osReadFile
	osReadFile = func(string) ([]byte, error) { return nil, boom }
	var v item
	if _, err := s.Load("x", &v); err == nil {
		t.Fatal("read")
	}
	osReadFile = oldRead

	// Migration rewrite failure surfaces.
	if err := os.WriteFile(filepath.Join(dir, "bare.json"), []byte(`{"id":"a"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	osWriteFile = func(string, []byte, os.FileMode) error { return boom }
	if _, err := s.Load("bare", &v); err == nil {
		t.Fatal("migrate write")
	}
	osWriteFile = oldWrite

	oldRemove := osRemove
	osRemove = func(string) error { return boom }
	if err := s.Delete("x"); err == nil {
		t.Fatal("delete")
	}
	osRemove = oldRemove

	oldReadDir := osReadDir
	osReadDir = func(string) ([]os.DirEntry, error) { return nil, boom }
	if _, err := s.List(); err == nil {
		t.Fatal("list")
	}
	osReadDir = oldReadDir
	// Non-collection entries are skipped.
	if err := os.Mkdir(filepath.Join(dir, "sub.json"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	names, err := s.List()
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range names {
		if n == "sub" || n == "notes" {
			t.Fatalf("list should skip %v", names)
		}
	}
}

func TestSaveEnvelopeMarshalFailure(t *testing.T) {
	s, _ := Open(t.TempDir())
	old := marshalJSON
	defer func() { marshalJSON = old }()
	marshalJSON = func(v any) ([]byte, error) {
		if _, ok := v.(envelope); ok {
			return nil, errors.New("boom")
		}
		return old(v)
	}
	if err := s.Save("x", item{}); err == nil {
		t.Fatal("envelope marshal")
	}
}
