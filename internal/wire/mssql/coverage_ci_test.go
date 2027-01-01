package mssql

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/curlix-io/curlix/internal/mask"
)

// Strict-mode derived-statement guard: a customer-declared column
// derived in a SQL batch is rejected before upstream; nothing is
// forwarded.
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
	in := covMessage(t, pktSQLBatch, sqlBatch("SELECT SUBSTRING(acct_no,1,2) FROM customers"))
	var upstream bytes.Buffer
	rec := &covRecorder{}
	err = engine.clientToServer(context.Background(), covReader(in), &upstream, rec)
	if err == nil || !strings.Contains(err.Error(), "strict masking rejects") {
		t.Fatalf("want strict rejection, got %v", err)
	}
	if upstream.Len() != 0 {
		t.Fatalf("rejected statement forwarded upstream: %q", upstream.Bytes())
	}
	if len(rec.denied) != 1 || rec.denied[0] != "strict_lineage" {
		t.Fatalf("denied = %v, want [strict_lineage]", rec.denied)
	}
}
