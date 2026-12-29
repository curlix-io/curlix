package postgres

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/curlix-io/curlix/internal/statementgate"
	"github.com/curlix-io/curlix/internal/wire"
)

func pgMessage(typ byte, payload string) []byte {
	b := []byte{typ, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(b[1:5], uint32(len(payload)+4))
	return append(b, payload...)
}

func gateStartupMessage() []byte {
	body := []byte{0, 3, 0, 0}
	body = append(body, []byte("user\x00demo\x00database\x00demo\x00\x00")...)
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, uint32(len(body)+4))
	return append(b, body...)
}

func approvePending(t *testing.T, gate *statementgate.Gate) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for gate.PendingCount() != 1 {
		if time.Now().After(deadline) {
			t.Fatal("statement was not held")
		}
		time.Sleep(5 * time.Millisecond)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/_curlix/statements", nil)
	req.Header.Set("Authorization", "Bearer approver-token-123456")
	gate.Handler().ServeHTTP(rec, req)
	body := rec.Body.String()
	start := strings.Index(body, "stmt_")
	id := body[start : start+37]
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/_curlix/statements/"+id+"/approve", nil)
	req.Header.Set("Authorization", "Bearer approver-token-123456")
	gate.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("approve = %d", rec.Code)
	}
}

// TestGatedClientToServerHoldProof: a held DELETE is not written
// upstream until approved; a blocked DROP is never written.
func TestGatedClientToServerHoldProof(t *testing.T) {
	gate, err := statementgate.New(statementgate.Config{
		HoldAt: 25, BlockAt: 90, ApproverToken: "approver-token-123456",
		ApproverListen: "127.0.0.1:0", ApprovalTTL: "5s",
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	engine := New().WithStatementGate(gate)
	input := append(gateStartupMessage(), pgMessage('Q', "DELETE FROM orders\x00")...)
	var upstream bytes.Buffer
	done := make(chan error, 1)
	go func() {
		done <- engine.gatedClientToServer(context.Background(), bufio.NewReader(bytes.NewReader(input)), &upstream, wire.NoopRecorder{}, true)
	}()
	// While held, only the startup frame may have been forwarded.
	deadline := time.Now().Add(2 * time.Second)
	for gate.PendingCount() != 1 {
		if time.Now().After(deadline) {
			t.Fatal("DELETE was not held")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if bytes.Contains(upstream.Bytes(), []byte("DELETE")) {
		t.Fatal("held DELETE reached upstream")
	}
	approvePending(t, gate)
	if err := <-done; err == nil {
		// EOF after input exhausted is expected; nil would also be fine
		// only if everything forwarded, checked below.
	}
	if !bytes.Contains(upstream.Bytes(), []byte("DELETE FROM orders")) {
		t.Fatal("approved DELETE must be forwarded")
	}

	// Blocked statement: never forwarded, error returned.
	input = pgMessage('P', "s1\x00DROP TABLE users; GRANT ALL ON users TO x\x00\x00\x00")
	upstream.Reset()
	err = engine.gatedClientToServer(context.Background(), bufio.NewReader(bytes.NewReader(input)), &upstream, wire.NoopRecorder{}, false)
	if err == nil {
		t.Fatal("blocked statement must error")
	}
	if upstream.Len() != 0 {
		t.Fatalf("blocked statement forwarded %d bytes", upstream.Len())
	}
	if stmt, ok := clientStatement('Q', []byte("SELECT 1\x00")); !ok || stmt != "SELECT 1" {
		t.Fatalf("clientStatement Q: %q %v", stmt, ok)
	}
}
