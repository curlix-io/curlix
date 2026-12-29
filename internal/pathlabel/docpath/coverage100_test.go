package docpath

import "testing"

// A bare string document is a leaf at the root path, with no key segment.
func TestWalkRootStringCoverage100(t *testing.T) {
	leaves := Walk("hello")
	if len(leaves) != 1 {
		t.Fatalf("Walk(root string) = %v, want one leaf", leaves)
	}
	if leaves[0].Path != "" || leaves[0].Key != "" || leaves[0].Value != "hello" || leaves[0].IsKey {
		t.Fatalf("root leaf = %+v, want an empty path/key value leaf", leaves[0])
	}
	if got := lastSegment(""); got != "" {
		t.Fatalf("lastSegment(empty) = %q, want empty", got)
	}
}
