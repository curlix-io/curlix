package mysql

import (
	"strings"
	"testing"

	"github.com/curlix-io/curlix/internal/mask"
	"github.com/curlix-io/curlix/internal/wire"
)

// Strict-mode derived-statement guard: a customer-declared column
// derived in a COM_QUERY is rejected before upstream.
func TestStrictDerivedStatementRejected(t *testing.T) {
	clf, err := mask.NewClassifier([]mask.ColumnRule{{Match: "acct_no", Entity: "ACME_ACCOUNT_NUMBER"}})
	if err != nil {
		t.Fatal(err)
	}
	base := New()
	engine := base.WithStrictMasking(true).WithClassifier(clf)
	if engine == base || base.classifier != nil || engine.classifier != clf {
		t.Fatal("WithClassifier must set the classifier on a copy only")
	}
	s := &state{strictMasking: engine.strictMasking, classifier: engine.classifier}
	payload := append([]byte{comQuery}, []byte("SELECT substr(acct_no,1,2) FROM customers")...)
	err = s.gateCheck(payload, wire.NoopRecorder{})
	if err == nil || !strings.Contains(err.Error(), "strict masking rejects") {
		t.Fatalf("want strict rejection, got %v", err)
	}
	// Bare read of the same column flows.
	payload = append([]byte{comQuery}, []byte("SELECT acct_no FROM customers")...)
	if err := s.gateCheck(payload, wire.NoopRecorder{}); err != nil {
		t.Fatalf("bare read must flow: %v", err)
	}
}
