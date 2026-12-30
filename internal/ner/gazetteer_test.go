package ner

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func writeGazetteer(t *testing.T, content string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, GazetteerFile), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestGazetteerLoadAndDetect(t *testing.T) {
	dir := writeGazetteer(t, `{"person":["Ada Lovelace","ada lovelace"],"location":["Springfield"],"organization":["Acme Corp"]}`)
	d, err := LoadGazetteerDir(dir, 2)
	if err != nil {
		t.Fatal(err)
	}
	if d.Threads != 2 {
		t.Fatalf("Threads = %d, want 2", d.Threads)
	}
	text := "ada lovelace visited Springfield and Acme Corp, not Springfieldfield"
	spans, err := d.Detect(text)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, s := range spans {
		got[s.Entity] = text[s.Start:s.End]
	}
	if got[Person] != "ada lovelace" || got[Location] != "Springfield" || got[Organization] != "Acme Corp" {
		t.Fatalf("spans = %+v (%v)", spans, got)
	}
	// Embedded engine still runs alongside the gazetteer.
	spans, err = d.Detect("Dr. Jane Smith lives in Springfield")
	if err != nil || len(spans) == 0 {
		t.Fatalf("embedded+gazetteer: %v %v", spans, err)
	}
	// Word boundary: embedded in a longer word does not match.
	spans, err = d.Detect("xSpringfield Springfieldx")
	if err != nil {
		t.Fatal(err)
	}
	for _, sp := range spans {
		if sp.Entity == Location {
			t.Fatalf("boundary violation: %+v", spans)
		}
	}
	// Loader interface.
	det, err := GazetteerLoader{}.Load(dir, 1)
	if err != nil || det == nil {
		t.Fatalf("GazetteerLoader.Load: %v %v", det, err)
	}
}

func TestGazetteerFailClosed(t *testing.T) {
	cases := map[string]string{
		"corrupt":       `{not json`,
		"unknown field": `{"people":["Ada"]}`,
		"trailing":      `{"person":["Ada"]} {"person":["Bob"]}`,
		"empty entry":   `{"person":["  "]}`,
		"long entry":    `{"person":["` + strings.Repeat("a", 129) + `"]}`,
		"no entries":    `{"person":[],"location":[],"organization":[]}`,
		"empty object":  `{}`,
	}
	for name, content := range cases {
		dir := writeGazetteer(t, content)
		if _, err := LoadGazetteerDir(dir, 1); !errors.Is(err, ErrUnavailable) {
			t.Errorf("%s: err = %v, want ErrUnavailable", name, err)
		}
	}
	// Missing file / missing dir / negative threads.
	if _, err := LoadGazetteerDir(t.TempDir(), 1); !errors.Is(err, ErrUnavailable) {
		t.Errorf("missing file: %v", err)
	}
	if _, err := LoadGazetteerDir(filepath.Join(t.TempDir(), "nope"), 1); !errors.Is(err, ErrUnavailable) {
		t.Errorf("missing dir: %v", err)
	}
	dir := writeGazetteer(t, `{"person":["Ada"]}`)
	if _, err := LoadGazetteerDir(dir, -1); !errors.Is(err, ErrUnavailable) {
		t.Errorf("negative threads: %v", err)
	}
	// gazetteer.json is a directory: read fails closed.
	dirAsFile := t.TempDir()
	if err := os.Mkdir(filepath.Join(dirAsFile, GazetteerFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadGazetteerDir(dirAsFile, 1); !errors.Is(err, ErrUnavailable) {
		t.Errorf("directory as file: %v", err)
	}
	// Too many entries.
	var sb strings.Builder
	sb.WriteString(`{"person":[`)
	for i := 0; i <= maxGazetteerEntries; i++ {
		if i > 0 {
			sb.WriteString(",")
		}
		sb.WriteString(`"person-` + strconv.Itoa(i) + `"`)
	}
	sb.WriteString(`]}`)
	if _, err := LoadGazetteerDir(writeGazetteer(t, sb.String()), 1); !errors.Is(err, ErrUnavailable) {
		t.Errorf("too many entries: %v", err)
	}
	// Oversized file.
	big := writeGazetteer(t, `{"person":["`+strings.Repeat("a", maxGazetteerBytes)+`"]}`)
	if _, err := LoadGazetteerDir(big, 1); !errors.Is(err, ErrUnavailable) {
		t.Errorf("oversized: %v", err)
	}
}

// models_dir wiring: gazetteer.json loads in the stock build;
// a directory with only an unknown model file still fails closed.
func TestModelsDirGazetteerWiring(t *testing.T) {
	enabled := true
	threads := 3
	dir := writeGazetteer(t, `{"person":["Ada Lovelace"]}`)
	d, off, err := NewFromOperatorConfig(OperatorConfig{Enabled: &enabled, ModelsDir: dir, Threads: &threads})
	if err != nil || off || d == nil {
		t.Fatalf("operator config gazetteer: %v %v %v", d, off, err)
	}
	spans, err := d.Detect("met Ada Lovelace today")
	if err != nil || len(spans) != 1 || spans[0].Entity != Person {
		t.Fatalf("detect: %v %v", spans, err)
	}
	// Direct New with the gazetteer file path.
	d, err = New(Config{Mode: ModeModel, ModelPath: filepath.Join(dir, GazetteerFile), Threads: 1})
	if err != nil || d == nil {
		t.Fatalf("New model gazetteer file: %v %v", d, err)
	}
	// Unknown model file only: fail closed, no silent embedded.
	other := t.TempDir()
	if err := os.WriteFile(filepath.Join(other, "model.onnx"), []byte("weights"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := NewFromOperatorConfig(OperatorConfig{Enabled: &enabled, ModelsDir: other}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("unknown model file: err = %v, want ErrUnavailable", err)
	}
	// Corrupt gazetteer via operator config: fail closed.
	bad := writeGazetteer(t, `{broken`)
	if _, _, err := NewFromOperatorConfig(OperatorConfig{Enabled: &enabled, ModelsDir: bad}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("corrupt gazetteer: err = %v, want ErrUnavailable", err)
	}
}

func TestFoldSameLen(t *testing.T) {
	// 'İ' lowercases to a longer encoding; it is kept unchanged so
	// byte offsets stay aligned with the original text.
	if got := foldSameLen("AİB"); got != "aİb" || len(got) != len("AİB") {
		t.Fatalf("foldSameLen = %q", got)
	}
}
