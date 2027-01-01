package nativeproxy

import (
	"testing"

	"github.com/curlix-io/curlix/internal/config"
	"github.com/curlix-io/curlix/internal/mask"
)

// columnClassifier: customer mask.columns plus every PII-overlay
// column classify as sensitive; invalid rules fail closed to a
// wildcard classifier rather than silently unmasking.
func TestColumnClassifierOverlayAndFailClosed(t *testing.T) {
	clf := columnClassifier(config.NativeProxy{
		MaskColumns: []mask.ColumnRule{{Match: "acct_no", Entity: "ACME_ACCOUNT_NUMBER"}},
		PIIOverlay:  map[string]mask.OverlayRule{"member_id": {Token: "[redacted]"}},
	})
	if cl, ok := clf.Classify("", "acct_no"); !ok || !cl.Custom {
		t.Fatalf("mask.columns rule not classified: %+v %v", cl, ok)
	}
	if cl, ok := clf.Classify("", "member_id"); !ok || !cl.Custom {
		t.Fatalf("PII-overlay column not classified: %+v %v", cl, ok)
	}

	bad := columnClassifier(config.NativeProxy{
		MaskColumns: []mask.ColumnRule{{Match: "[", Entity: "CUSTOM"}},
	})
	if _, ok := bad.Classify("", "anything"); !ok {
		t.Fatal("invalid rules must fail closed: every column classified")
	}
}
