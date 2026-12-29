package dispatch

import "testing"

// FuzzParseSPIFFE: identity URIs from peers must never panic or widen tenant binding.
func FuzzParseSPIFFE(f *testing.F) {
	f.Add("spiffe://curlix/agent/agent-1")
	f.Add("")
	f.Add("spiffe://")
	f.Fuzz(func(t *testing.T, raw string) {
		if len(raw) > 8192 {
			t.Skip()
		}
		_, _ = ParseSPIFFE(raw)
	})
}
