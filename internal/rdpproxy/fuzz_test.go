package rdpproxy

import (
	"bytes"
	"testing"
)

// FuzzParseConnectionRequest: unauthenticated network bytes must never panic the parser.
func FuzzParseConnectionRequest(f *testing.F) {
	f.Add([]byte("Cookie: mstshash=user\r\n"))
	f.Add([]byte(""))
	f.Add([]byte{0x03, 0x00, 0x00, 0x13})
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 1<<20 {
			t.Skip()
		}
		_, _ = ParseConnectionRequest(bytes.NewReader(raw))
	})
}
