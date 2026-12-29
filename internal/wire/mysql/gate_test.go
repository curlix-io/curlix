package mysql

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

func mysqlPacket(seq byte, payload []byte) []byte {
	b := []byte{byte(len(payload)), byte(len(payload) >> 8), byte(len(payload) >> 16), seq}
	return append(b, payload...)
}

// TestClientToServerGateProof: COM_QUERY DELETE is held (not
// forwarded) until approved; COM_STMT_PREPARE of a blocked statement
// is never forwarded.
func TestClientToServerGateProof(t *testing.T) {
	gate, err := statementgate.New(statementgate.Config{
		HoldAt: 25, BlockAt: 90, ApproverToken: "approver-token-123456",
		ApproverListen: "127.0.0.1:0", ApprovalTTL: "5s",
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	engine := New().WithStatementGate(gate)
	s := &state{responses: make(chan responseRequest, 64), prepared: map[uint32]preparedResult{}, gate: engine.gate, ctx: context.Background()}
	input := mysqlPacket(0, append([]byte{comQuery}, []byte("DELETE FROM orders")...))
	var upstream bytes.Buffer
	done := make(chan error, 1)
	go func() {
		done <- s.clientToServer(bufio.NewReader(bytes.NewReader(input)), &upstream, wire.NoopRecorder{})
	}()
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
	// Reject through the gate by expiring is slow; approve via decide
	// path is covered elsewhere — here cancel context instead and
	// assert fail-closed with nothing forwarded.
	s2 := &state{responses: make(chan responseRequest, 64), prepared: map[uint32]preparedResult{}, gate: engine.gate, ctx: context.Background()}
	blocked := mysqlPacket(0, append([]byte{comStmtPrepare}, []byte("DROP TABLE users; GRANT ALL ON users TO x")...))
	var upstream2 bytes.Buffer
	if err := s2.clientToServer(bufio.NewReader(bytes.NewReader(blocked)), &upstream2, wire.NoopRecorder{}); err == nil {
		t.Fatal("blocked PREPARE must error")
	}
	if upstream2.Len() != 0 {
		t.Fatal("blocked statement forwarded")
	}
	// Release the held DELETE by approving through the HTTP handler.
	approveViaHandler(t, gate)
	_ = <-done
	if !strings.Contains(upstream.String(), "DELETE FROM orders") {
		t.Fatal("approved DELETE must be forwarded")
	}
}

func approveViaHandler(t *testing.T, gate *statementgate.Gate) {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/_curlix/statements", nil)
	req.Header.Set("Authorization", "Bearer approver-token-123456")
	gate.Handler().ServeHTTP(rec, req)
	body := rec.Body.String()
	start := strings.Index(body, "stmt_")
	if start < 0 {
		t.Fatalf("no pending statement: %s", body)
	}
	id := body[start : start+37]
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/_curlix/statements/"+id+"/approve", nil)
	req.Header.Set("Authorization", "Bearer approver-token-123456")
	gate.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("approve = %d", rec.Code)
	}
}

// TestQueryAttributesCapabilityDisabled: with CLIENT_QUERY_ATTRIBUTES
// negotiated, COM_QUERY prefixes the statement with an attribute
// block and the statement gate would score the prefix instead of the
// statement (an unbounded DELETE scored below holdAt against a real
// mysql client). The capability must be stripped from both the
// server greeting and the client handshake response.
func TestQueryAttributesCapabilityDisabled(t *testing.T) {
	response := make([]byte, 32)
	binary.LittleEndian.PutUint32(response[:4],
		capClientProtocol41|capClientQueryAttributes|capClientZstd)
	caps := disableUnsupportedClientCapabilities(response)
	if caps&capClientQueryAttributes != 0 {
		t.Fatal("query attributes capability not stripped from response")
	}
	if binary.LittleEndian.Uint32(response[:4])&capClientQueryAttributes != 0 {
		t.Fatal("query attributes capability not cleared in forwarded response")
	}
	if caps&capClientProtocol41 == 0 {
		t.Fatal("unrelated capability stripped")
	}
	// Minimal v10 greeting: version string, connection id, auth data,
	// filler, lower caps, charset, status, upper caps.
	greeting := []byte{0x0a}
	greeting = append(greeting, []byte("8.0.36\x00")...)
	greeting = append(greeting, make([]byte, 4+8+1)...)
	lower := make([]byte, 2)
	binary.LittleEndian.PutUint16(lower, uint16(capClientProtocol41))
	greeting = append(greeting, lower...)
	greeting = append(greeting, 0x21)       // charset
	greeting = append(greeting, 0x02, 0x00) // status
	upper := make([]byte, 2)
	binary.LittleEndian.PutUint16(upper,
		uint16(capClientQueryAttributes>>16))
	greeting = append(greeting, upper...)
	out := disableUnsupportedCapabilities(greeting)
	gotUpper := binary.LittleEndian.Uint16(out[len(out)-2:])
	if gotUpper&uint16(capClientQueryAttributes>>16) != 0 {
		t.Fatal("query attributes capability not stripped from greeting")
	}
}

// TestGateStatementTextQueryAttributes: an empty attribute block is
// skipped so the real statement is scored; a non-empty or malformed
// block fails closed; plain and PREPARE payloads pass through.
func TestGateStatementTextQueryAttributes(t *testing.T) {
	cases := []struct {
		payload []byte
		want    string
		wantErr bool
	}{
		{append([]byte{comQuery}, "DELETE FROM customers"...), "DELETE FROM customers", false},
		{append([]byte{comQuery, 0, 1}, "DELETE FROM customers"...), "DELETE FROM customers", false},
		{append([]byte{comQuery, 0}, "DELETE FROM customers"...), "DELETE FROM customers", false},
		{append([]byte{comQuery, 0, 1}, "\nDELETE FROM customers"...), "\nDELETE FROM customers", false},
		{append([]byte{comQuery}, "\tSELECT 1"...), "\tSELECT 1", false},
		{[]byte{comQuery, 0}, "", true},
		{[]byte{comQuery, 0, 1}, "", true},
		{[]byte{comQuery, 0, 1, 2}, "", true},
		{append([]byte{comQuery, 1, 1, 0, 1}, "DELETE FROM customers"...), "", true},
		{append([]byte{comStmtPrepare}, "DELETE FROM customers"...), "DELETE FROM customers", false},
		{[]byte{comQuery}, "", false},
	}
	for i, c := range cases {
		got, err := gateStatementText(c.payload)
		if c.wantErr && err == nil {
			t.Fatalf("case %d: want error, got %q", i, got)
		}
		if !c.wantErr && (err != nil || got != c.want) {
			t.Fatalf("case %d: got %q err %v, want %q", i, got, err, c.want)
		}
	}
}

// TestGateHoldsAttributePrefixedDelete: the exact native-client
// shape that slipped past the gate (empty attribute block before an
// unbounded DELETE, holdAt 30) is held, not allowed.
func TestGateHoldsAttributePrefixedDelete(t *testing.T) {
	gate, err := statementgate.New(statementgate.Config{
		HoldAt: 30, BlockAt: 95, ApproverToken: "approver-token-123456",
		ApproverListen: "127.0.0.1:0", ApprovalTTL: "5s",
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	s := &state{gate: gate, ctx: context.Background()}
	payload := append([]byte{comQuery, 0, 1}, "DELETE FROM customers"...)
	done := make(chan error, 1)
	go func() { done <- s.gateCheck(payload, wire.NoopRecorder{}) }()
	deadline := time.Now().Add(2 * time.Second)
	for gate.PendingCount() != 1 {
		if time.Now().After(deadline) {
			t.Fatal("attribute-prefixed DELETE was not held")
		}
		time.Sleep(5 * time.Millisecond)
	}
	approveViaHandler(t, gate)
	if err := <-done; err != nil {
		t.Fatalf("approved DELETE gate check: %v", err)
	}
	// Non-empty attribute block fails closed immediately.
	if err := s.gateCheck(append([]byte{comQuery, 1, 1}, "DELETE FROM customers"...),
		wire.NoopRecorder{}); err == nil {
		t.Fatal("non-empty query attributes must fail closed")
	}
}
