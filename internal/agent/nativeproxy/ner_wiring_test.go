package nativeproxy

import (
	"context"
	"errors"
	"testing"

	"github.com/curlix-io/curlix/internal/config"
)

func nerBoolPtr(v bool) *bool { return &v }

func TestNERFromConfigBranches(t *testing.T) {
	// Unset: no detector, not off, no error.
	if d, off, err := nerFromConfig(config.NativeProxy{}); d != nil || off || err != nil {
		t.Fatalf("unset = %v %v %v", d, off, err)
	}
	// Off.
	if d, off, err := nerFromConfig(config.NativeProxy{MaskNEREnabled: nerBoolPtr(false)}); d != nil || !off || err != nil {
		t.Fatalf("off = %v %v %v", d, off, err)
	}
	// Enabled embedded with threads.
	if d, off, err := nerFromConfig(config.NativeProxy{MaskNEREnabled: nerBoolPtr(true), MaskNERThreads: 2}); d == nil || off || err != nil {
		t.Fatalf("enabled = %v %v %v", d, off, err)
	}
	// Enabled with unusable models dir: fail-closed detector.
	d, off, err := nerFromConfig(config.NativeProxy{MaskNEREnabled: nerBoolPtr(true), MaskNERModelsDir: "/nonexistent/curlix-ner"})
	if err == nil || off || d == nil {
		t.Fatalf("bad models dir = %v %v %v", d, off, err)
	}
	if _, derr := d.Detect("Jane Smith"); !errors.Is(derr, err) && derr == nil {
		t.Fatalf("fail-closed detector error = %v, want %v", derr, err)
	}
	// Invalid threads from env parse (-1) also fails closed.
	if _, _, err := nerFromConfig(config.NativeProxy{MaskNEREnabled: nerBoolPtr(true), MaskNERThreads: -1}); err == nil {
		t.Fatal("negative threads must error")
	}
}

func TestBuildMaskerNERWiring(t *testing.T) {
	// NER enabled, no explicit entities: default set + NER types.
	m, _, remote, _, _ := buildMaskerWithOverlay(config.NativeProxy{MaskNEREnabled: nerBoolPtr(true)})
	if m == nil || remote == nil {
		t.Fatal("masker/remote must be built")
	}
	// NER enabled with explicit entities and an ignored type.
	m, _, remote, _, _ = buildMaskerWithOverlay(config.NativeProxy{
		MaskNEREnabled: nerBoolPtr(true),
		MaskEntities:   []string{"EMAIL_ADDRESS"},
		MaskIgnored:    []string{"PHONE_NUMBER"},
	})
	if m == nil || remote == nil {
		t.Fatal("masker/remote must be built")
	}
	// NER enabled, bad models dir: local path fails closed.
	_, _, remote, _, _ = buildMaskerWithOverlay(config.NativeProxy{
		MaskNEREnabled: nerBoolPtr(true), MaskNERModelsDir: "/nonexistent/curlix-ner",
	})
	if remote == nil {
		t.Fatal("remote detector must be built")
	}
	if _, _, ok := remote.Detect(context.Background(), "Dr. Jane Smith lives in Springfield"); ok {
		t.Fatal("fail-closed NER must not report a clean detection")
	}
	// Remote path carries entities + ignored.
	_, _, remote, _, _ = buildMaskerWithOverlay(config.NativeProxy{
		MaskNEREnabled:   nerBoolPtr(true),
		MaskAnalyzeURL:   "https://analyze.invalid",
		MaskAnonymizeURL: "https://anonymize.invalid",
		MaskIgnored:      []string{"PERSON"},
	})
	if remote == nil || !remote.Enabled() {
		t.Fatal("remote detector must be enabled")
	}
}
