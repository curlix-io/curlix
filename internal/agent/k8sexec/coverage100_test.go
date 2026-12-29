package k8sexec

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// If tokenizing fails after policy validation passed, run reports a parse
// failure instead of executing anything.
func TestRunParseFailureCoverage100(t *testing.T) {
	orig := shlexSplit
	calls := 0
	shlexSplit = func(command string) ([]string, error) {
		calls++
		if calls == 1 {
			return orig(command) // policy validation tokenizes first and passes
		}
		return nil, errors.New("tokenize failed")
	}
	defer func() { shlexSplit = orig }()

	result, err := New(Options{}).run(context.Background(), map[string]any{"command": "kubectl get pods"})
	if err != nil {
		t.Fatal(err)
	}
	if result["ok"] != false || result["error"] != "could not parse command" {
		t.Fatalf("result = %v, want a parse-failure result", result)
	}
}

func TestResourceKindHintCoverage100(t *testing.T) {
	cases := map[string]string{
		"secret":          "Secret",
		"secrets/app":     "Secret",
		"configmap":       "ConfigMap",
		"configmaps/app":  "ConfigMap",
		"cm/app":          "ConfigMap",
		"pods":            "",
		"deployments/app": "",
	}
	for token, want := range cases {
		if got := resourceKindHint([]string{"get", token}); got != want {
			t.Errorf("resourceKindHint(get %s) = %q, want %q", token, got, want)
		}
	}
	if got := resourceKindHint(nil); got != "" {
		t.Errorf("resourceKindHint(nil) = %q, want empty", got)
	}
}

func TestMaskedOutputHelpersCoverage100(t *testing.T) {
	if got := maskedJSONOutput(`{"kind":"Secret","data":{"password":"hunter2"}}`); got == nil {
		t.Fatal("maskedJSONOutput returned nil for a JSON document")
	} else if s := sprintMasked(got); strings.Contains(s, "hunter2") {
		t.Fatalf("maskedJSONOutput leaked the secret value: %s", s)
	}
	if got := maskedJSONOutput("not json"); got != nil {
		t.Fatalf("maskedJSONOutput(non-JSON) = %v, want nil", got)
	}
	if _, ok := maskedJSONOutputAs("{not json", ""); ok {
		t.Fatal("maskedJSONOutputAs accepted malformed JSON")
	}
	if _, ok := maskedYAMLOutputAs("   ", ""); ok {
		t.Fatal("maskedYAMLOutputAs accepted blank output")
	}
}

func sprintMasked(v any) string {
	m, ok := v.(map[string]any)
	if !ok {
		return ""
	}
	data, _ := m["data"].(map[string]any)
	pw, _ := data["password"].(string)
	return pw
}

// A newline inside the command is reported as the word "newline", not as a
// raw line break in the rejection reason.
func TestValidateKubectlCommandNewlineCoverage100(t *testing.T) {
	allowed, reason, _ := ValidateKubectlCommand("kubectl get pods\nkubectl get secrets")
	if allowed || !strings.Contains(reason, "newline") {
		t.Fatalf("allowed=%v reason=%q, want a newline rejection", allowed, reason)
	}
}

// The compact -o<format> spelling is recognized like the spaced forms.
func TestOutputFormatCompactCoverage100(t *testing.T) {
	if got := outputFormat([]string{"get", "pods", "-ojson"}); got != "json" {
		t.Fatalf("outputFormat(-ojson) = %q, want json", got)
	}
	if allowed, reason, _ := ValidateKubectlCommand("kubectl get pods -oyaml"); !allowed {
		t.Fatalf("kubectl get pods -oyaml rejected: %s", reason)
	}
}
