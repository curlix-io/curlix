package postgres

import (
	"bufio"
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/curlix-io/curlix/internal/mask"
	"github.com/curlix-io/curlix/internal/wire"
)

// Strict-mode derived-statement guard: a customer-declared column
// derived in a statement is rejected before upstream, with a clean
// ErrorResponse to the client; nothing is forwarded.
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
	input := pgMessage('Q', "SELECT substr(acct_no,1,2) FROM customers\x00")
	var upstream, client bytes.Buffer
	err = engine.gatedClientToServerClient(context.Background(),
		bufio.NewReader(bytes.NewReader(input)), &client, &upstream, wire.NoopRecorder{}, false)
	if err == nil || !strings.Contains(err.Error(), "strict masking rejects") {
		t.Fatalf("want strict rejection, got %v", err)
	}
	if upstream.Len() != 0 {
		t.Fatalf("rejected statement forwarded upstream: %q", upstream.Bytes())
	}
	if !strings.Contains(client.String(), "strict masking cannot redact") {
		t.Fatalf("client ErrorResponse missing: %q", client.Bytes())
	}
}
