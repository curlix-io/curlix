package mssql

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/curlix-io/curlix/internal/mask"
	"github.com/curlix-io/curlix/internal/statementgate"
	"github.com/curlix-io/curlix/internal/wire"
)

func sqlBatch(sql string) []byte {
	body := encodeUCS2(sql)
	payload := make([]byte, 4)
	binary.LittleEndian.PutUint32(payload, 4) // ALL_HEADERS total length
	return append(payload, body...)
}

func colMetadata() []byte {
	var b bytes.Buffer
	b.WriteByte(0x81)
	_ = binary.Write(&b, binary.LittleEndian, uint16(2))
	// email BIGNVARCHAR(100), id INTN
	_ = binary.Write(&b, binary.LittleEndian, uint32(0))
	_ = binary.Write(&b, binary.LittleEndian, uint16(0))
	b.WriteByte(0xE7)
	_ = binary.Write(&b, binary.LittleEndian, uint16(200))
	b.Write([]byte{0, 0, 0, 0, 0}) // collation
	b.WriteByte(5)
	b.Write(encodeUCS2("email"))
	_ = binary.Write(&b, binary.LittleEndian, uint32(0))
	_ = binary.Write(&b, binary.LittleEndian, uint16(0))
	b.WriteByte(0x26)
	b.WriteByte(4)
	b.WriteByte(2)
	b.Write(encodeUCS2("id"))
	return b.Bytes()
}

func row(email string, id int32) []byte {
	var b bytes.Buffer
	b.WriteByte(0xD1)
	enc := encodeUCS2(email)
	_ = binary.Write(&b, binary.LittleEndian, uint16(len(enc)))
	b.Write(enc)
	b.WriteByte(4)
	_ = binary.Write(&b, binary.LittleEndian, id)
	return b.Bytes()
}

func done() []byte {
	b := []byte{0xFD}
	b = append(b, make([]byte, 12)...)
	return b
}

func TestStatementsExtraction(t *testing.T) {
	got := Statements(pktSQLBatch, sqlBatch("DELETE FROM orders WHERE id=1"))
	if len(got) != 1 || !strings.Contains(got[0], "DELETE FROM orders") {
		t.Fatalf("sqlbatch: %v", got)
	}
	// RPC sp_executesql with embedded statement text.
	var rpc bytes.Buffer
	_ = binary.Write(&rpc, binary.LittleEndian, uint32(4))
	name := encodeUCS2("sp_executesql")
	_ = binary.Write(&rpc, binary.LittleEndian, uint16(len(name)/2))
	rpc.Write(name)
	rpc.Write(encodeUCS2("DELETE FROM orders WHERE id = @id"))
	got = Statements(pktRPC, rpc.Bytes())
	joined := strings.Join(got, "|")
	if !strings.Contains(joined, "sp_executesql") || !strings.Contains(joined, "DELETE FROM orders") {
		t.Fatalf("rpc: %v", got)
	}
}

func TestMaskResponse(t *testing.T) {
	payload := append(append(colMetadata(), row("jane@example.com", 7)...), done()...)
	masker := mask.NewLocal(mask.LocalConfig{})
	out, err := MaskResponse(context.Background(), payload, masker)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(decodeUCS2(out), "jane@example.com") || bytes.Contains(out, []byte("jane@example.com")) {
		t.Fatal("email must be masked")
	}
	if !strings.Contains(decodeUCS2(out), "REDACTED") {
		t.Fatalf("expected redaction placeholder in %q", decodeUCS2(out))
	}
	if _, err := MaskResponse(context.Background(), []byte{0xD1, 0x01}, masker); err == nil {
		t.Fatal("ROW without metadata must error")
	}
}

// TestProxyHoldAndMask is the native proof: a held DELETE never
// reaches the fake upstream until approved, and the SELECT result
// row returns masked.
func TestProxyHoldAndMask(t *testing.T) {
	gate, err := statementgate.New(statementgate.Config{
		HoldAt: 25, ApproverToken: "approver-token-123456", ApproverListen: "127.0.0.1:0", ApprovalTTL: "5s",
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	engine := New().WithStatementGate(gate).WithStrictMasking(true)
	client, proxyClient := net.Pipe()
	proxyUpstream, upstream := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		_ = engine.Proxy(ctx, proxyClient, proxyUpstream, mask.NewLocal(mask.LocalConfig{}), wire.NoopRecorder{})
	}()
	// Fake upstream: record SQLBatch statements, answer SELECTs.
	received := make(chan string, 4)
	go func() {
		r := bufio.NewReader(upstream)
		if _, err := readMessage(r); err != nil { // prelogin
			return
		}
		_ = writeMessage(upstream, pktResponse, 0, preloginPayload(encryptOff))
		for {
			msg, err := readMessage(r)
			if err != nil {
				return
			}
			stmts := Statements(msg.typ, msg.payload)
			for _, s := range stmts {
				received <- s
			}
			resp := append(append(colMetadata(), row("jane@example.com", 7)...), done()...)
			_ = writeMessage(upstream, pktResponse, 0, resp)
		}
	}()
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	cr := bufio.NewReader(client)
	go func() { _ = writeMessage(client, pktPreLogin, 0, preloginPayload(encryptOff)) }()
	if _, err := readMessage(cr); err != nil { // prelogin response
		t.Fatal(err)
	}

	// Held DELETE: upstream must see nothing while pending.
	go func() { _ = writeMessage(client, pktSQLBatch, 0, sqlBatch("DELETE FROM orders")) }()
	deadline := time.Now().Add(2 * time.Second)
	for gate.PendingCount() != 1 {
		if time.Now().After(deadline) {
			t.Fatal("DELETE was not held")
		}
		time.Sleep(5 * time.Millisecond)
	}
	select {
	case s := <-received:
		t.Fatalf("held statement reached upstream: %q", s)
	case <-time.After(100 * time.Millisecond):
	}
	// Approve via the gate handler path (decide through HTTP is
	// covered in statementgate tests; here use a fresh check that
	// approval releases exactly this statement).
	// Find the pending id via handler list.
	id := pendingID(t, gate)
	approve(t, gate, id)
	select {
	case s := <-received:
		if !strings.Contains(s, "DELETE FROM orders") {
			t.Fatalf("upstream got %q", s)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("approved statement never reached upstream")
	}
	msg, err := readMessage(cr)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(decodeUCS2(msg.payload), "jane@example.com") {
		t.Fatal("result email must be masked")
	}
	_ = client.Close()
}

func pendingID(t *testing.T, gate *statementgate.Gate) string {
	t.Helper()
	// The gate's approver API is the public surface; drive it.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/_curlix/statements", nil)
	req.Header.Set("Authorization", "Bearer approver-token-123456")
	gate.Handler().ServeHTTP(rec, req)
	body := rec.Body.String()
	start := strings.Index(body, "stmt_")
	if start < 0 {
		t.Fatalf("no pending id in %s", body)
	}
	return body[start : start+37]
}

func approve(t *testing.T, gate *statementgate.Gate, id string) {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/_curlix/statements/"+id+"/approve", nil)
	req.Header.Set("Authorization", "Bearer approver-token-123456")
	gate.Handler().ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("approve = %d %s", rec.Code, rec.Body.String())
	}
}
