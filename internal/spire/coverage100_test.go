package spire

import (
	"bytes"
	"context"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadSVIDEmptyFileCoverage100(t *testing.T) {
	path := filepath.Join(t.TempDir(), "svid.jwt")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewSVIDLoader(path).LoadSVID(context.Background()); err == nil ||
		!strings.Contains(err.Error(), "empty") {
		t.Fatalf("LoadSVID(empty file) error = %v, want an empty-file error", err)
	}
}

func TestLogHelpersCoverage100(t *testing.T) {
	var buf bytes.Buffer
	orig := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(orig)

	logDebug("loaded %s", "svid")
	logWarn("expiring %s", "soon")
	logError("failed %s", "load")

	out := buf.String()
	for _, want := range []string{"[spire] loaded svid", "[spire WARNING] expiring soon", "[spire ERROR] failed load"} {
		if !strings.Contains(out, want) {
			t.Errorf("log output %q missing %q", out, want)
		}
	}
}
