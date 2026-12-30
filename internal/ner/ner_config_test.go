package ner

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func boolPtr(v bool) *bool { return &v }
func intPtr(v int) *int    { return &v }

func TestOperatorConfigUnsetAndOff(t *testing.T) {
	d, off, err := NewFromOperatorConfig(OperatorConfig{})
	if d != nil || off || err != nil {
		t.Fatalf("unset = %v %v %v, want nil/false/nil", d, off, err)
	}
	d, off, err = NewFromOperatorConfig(OperatorConfig{Enabled: boolPtr(false)})
	if d != nil || !off || err != nil {
		t.Fatalf("off = %v %v %v, want nil/true/nil", d, off, err)
	}
}

func TestOperatorConfigEnabledEmbedded(t *testing.T) {
	d, off, err := NewFromOperatorConfig(OperatorConfig{Enabled: boolPtr(true), Threads: intPtr(2)})
	if err != nil || off || d == nil {
		t.Fatalf("enabled embedded = %v %v %v", d, off, err)
	}
	spans, err := d.Detect("Dr. Jane Smith lives in Springfield")
	if err != nil || len(spans) == 0 {
		t.Fatalf("embedded detect = %v %v", spans, err)
	}
}

func TestOperatorConfigFailClosed(t *testing.T) {
	cases := []OperatorConfig{
		{Enabled: boolPtr(true), Threads: intPtr(0)},
		{Enabled: boolPtr(true), Threads: intPtr(-1)},
		{Threads: intPtr(2)},        // threads without enabled
		{ModelsDir: "/nonexistent"}, // models_dir without enabled
		{Enabled: boolPtr(true), ModelsDir: "/nonexistent/curlix-ner"},
		{Enabled: boolPtr(true), ModelsDir: t.TempDir()}, // empty dir: no model file
	}
	for _, c := range cases {
		if _, _, err := NewFromOperatorConfig(c); !errors.Is(err, ErrUnavailable) {
			t.Errorf("%+v: err = %v, want ErrUnavailable", c, err)
		}
	}
	// A non-empty models dir still fails closed in the stock build:
	// no model backend is registered.
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "model.onnx"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := NewFromOperatorConfig(OperatorConfig{Enabled: boolPtr(true), ModelsDir: dir}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("models dir without backend: err = %v, want ErrUnavailable", err)
	}
	// A file where a directory is expected.
	if _, _, err := NewFromOperatorConfig(OperatorConfig{Enabled: boolPtr(true), ModelsDir: filepath.Join(dir, "model.onnx")}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("models_dir is a file: err = %v, want ErrUnavailable", err)
	}
}

func TestNewThreadsAndModelsDirBranches(t *testing.T) {
	if _, err := New(Config{Mode: ModeEmbedded, Threads: -1}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("negative threads: %v", err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "model.onnx"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	// ModelsDir supplies the model path; stock build has no backend.
	if _, err := New(Config{Mode: ModeModel, ModelsDir: dir}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("models dir, no backend: %v", err)
	}
	// Explicit ModelPath plus an unusable ModelsDir fails closed.
	if _, err := New(Config{Mode: ModeModel, ModelPath: "m", ModelsDir: filepath.Join(dir, "missing")}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("missing models dir: %v", err)
	}
	// Directory containing only a subdirectory has no model file.
	only := t.TempDir()
	if err := os.Mkdir(filepath.Join(only, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := checkModelsDir(only); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("subdir-only models dir: %v", err)
	}
	if err := checkModelsDir(dir); err != nil {
		t.Fatalf("valid models dir: %v", err)
	}
}
