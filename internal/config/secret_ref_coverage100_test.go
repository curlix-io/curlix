package config

import (
	"testing"

	"gopkg.in/yaml.v3"
)

// Remaining secretRef branches: empty ref has no kind, and a mapping
// whose value is not a string fails to decode.
func TestSecretRefCoverage100Branches(t *testing.T) {
	if kind, ref := (&secretRef{}).kindRef(); kind != "" || ref != "" {
		t.Fatalf("empty secretRef kindRef = %q %q", kind, ref)
	}
	var holder struct {
		Salt *secretRef `yaml:"salt"`
	}
	if err := yaml.Unmarshal([]byte("salt: {env: [A, B]}\n"), &holder); err == nil {
		t.Fatal("secretRef with list value accepted")
	}
}
