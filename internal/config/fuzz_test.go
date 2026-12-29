package config

import "testing"

// FuzzParseConfigYAML: untrusted config must never panic the parser.
func FuzzParseConfigYAML(f *testing.F) {
	f.Add([]byte("agent:\n  gatewayAddr: example:443\n"))
	f.Add([]byte(""))
	f.Add([]byte(":\n- ["))
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 1<<20 {
			t.Skip()
		}
		_, _, _, _ = ParseConfigYAML(raw)
	})
}
