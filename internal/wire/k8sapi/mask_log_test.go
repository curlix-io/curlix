package k8sapi

import (
	"strings"
	"testing"
)

// Pod logs are plain text, not JSON: the masking path pattern-redacts
// them, so no api_key=/password= log lines.
func TestMaskSecretJSONRedactsPodLogText(t *testing.T) {
	const dummy = "dummy-sentinel-12345"
	raw := []byte("dummy-log user=dummy@example.com api_key=" + dummy + " password=" + dummy + " order=900001\n")
	masked, err := maskResponseBody(raw, "text/plain", "/api/v1/namespaces/default/pods/dummy/log")
	if err != nil {
		t.Fatalf("maskResponseBody: %v", err)
	}
	out := string(masked)
	if strings.Contains(out, dummy) || strings.Contains(out, "dummy@example.com") {
		t.Fatalf("pod log leaked: %q", out)
	}
	if !strings.Contains(out, "order=900001") {
		t.Fatalf("ordinary log text should survive: %q", out)
	}
}
