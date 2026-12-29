package agent

import "testing"

// Arguments that JSON cannot represent (here a cyclic map) surface as an
// encoding error rather than a malformed envelope.
func TestEncodeToolRequestUnencodableArgumentsCoverage100(t *testing.T) {
	args := map[string]any{}
	args["self"] = args
	if _, err := EncodeToolRequest("tool", args); err == nil {
		t.Fatal("expected an encoding error for cyclic arguments")
	}
	if _, err := EncodeToolRequest("tool", map[string]any{"fn": func() {}}); err == nil {
		t.Fatal("expected an encoding error for a function argument")
	}
}
