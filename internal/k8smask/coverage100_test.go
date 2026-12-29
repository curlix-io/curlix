package k8smask

import (
	"errors"
	"strings"
	"testing"
)

// A last-applied-configuration value that is not a string (a malformed or
// hand-built document) is masked structurally like any other nested value.
func TestMaskValueLastAppliedNonStringCoverage100(t *testing.T) {
	out := MaskValue(map[string]any{
		"metadata": map[string]any{
			"annotations": map[string]any{
				"kubectl.kubernetes.io/last-applied-configuration": map[string]any{
					"password": "hunter2",
					"name":     "app",
				},
			},
		},
	})
	annotations := out.(map[string]any)["metadata"].(map[string]any)["annotations"].(map[string]any)
	inner := annotations["kubectl.kubernetes.io/last-applied-configuration"].(map[string]any)
	if inner["password"] != Redacted {
		t.Fatalf("nested password = %v, want %q", inner["password"], Redacted)
	}
	if inner["name"] != "app" {
		t.Fatalf("nested name = %v, want it preserved", inner["name"])
	}
}

// A re-encoding failure is an error so callers withhold the body instead of
// forwarding it raw.
func TestMaskJSONReencodeErrorCoverage100(t *testing.T) {
	orig := marshalJSON
	marshalJSON = func(any) ([]byte, error) { return nil, errors.New("encode failed") }
	defer func() { marshalJSON = orig }()

	if _, err := MaskJSON([]byte(`{"name":"app"}`), ""); err == nil ||
		!strings.Contains(err.Error(), "re-encoding") {
		t.Fatalf("MaskJSON error = %v, want a re-encoding error", err)
	}
}

func TestMaskTextCasesCoverage100(t *testing.T) {
	if got := MaskText(""); got != "" {
		t.Fatalf("MaskText(empty) = %q, want empty", got)
	}
	// A bare Bearer credential (no Authorization prefix) is still redacted,
	// keeping the scheme word for readability.
	if got := MaskText("upstream said Bearer abcdefgh1234 today"); got != "upstream said Bearer "+Redacted+" today" {
		t.Fatalf("MaskText(bare bearer) = %q", got)
	}
	// Prose that merely mentions a password with an ordinary short word
	// after it is not a credential and survives untouched.
	if got := MaskText("the password short form is documented"); got != "the password short form is documented" {
		t.Fatalf("MaskText(ordinary prose) = %q, want it unchanged", got)
	}
}
