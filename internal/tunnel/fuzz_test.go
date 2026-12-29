package tunnel

import "testing"

// FuzzDecodeOpenMeta: wire metadata from a peer must never panic the decoder.
func FuzzDecodeOpenMeta(f *testing.F) {
	f.Add([]byte("{}"))
	f.Add([]byte(""))
	f.Add([]byte{0xff, 0x00, 0x01})
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 1<<20 {
			t.Skip()
		}
		_, _ = DecodeOpenMeta(raw)
	})
}
