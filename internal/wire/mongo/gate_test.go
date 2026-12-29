package mongo

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/curlix-io/curlix/internal/analyzer"
	"github.com/curlix-io/curlix/internal/mask"
	"github.com/curlix-io/curlix/internal/statementgate"
	"github.com/curlix-io/curlix/internal/wire"
)

func deleteCommand(filter []byte, limit int32) []byte {
	entry := bdoc(enested(bsonDoc, "q", filter), eint32("limit", limit))
	body := bdoc(estring("delete", "users"), estring("$db", "app"))
	return opMsgRequestWithSequences(body, 7, documentSequence("deletes", entry))
}

func TestMongoGateRequestShapes(t *testing.T) {
	// Delete with a PII-bearing filter: held, summary value-free.
	msg := deleteCommand(bdoc(estring("email", "alice@example.com")), 1)
	req, err := mongoGateRequest(msg)
	if err != nil {
		t.Fatal(err)
	}
	if req.Force != analyzer.ActionHold || req.Protocol != "mongodb" {
		t.Fatalf("delete must force hold: %+v", req)
	}
	if strings.Contains(req.Summary, "alice@example.com") || !strings.Contains(req.Summary, "mongodb delete app.users") {
		t.Fatalf("summary must be value-free: %q", req.Summary)
	}
	if req.Hash != statementgate.HashBytes(msg) {
		t.Fatal("hash must bind exact message")
	}
	// Unbounded multi delete scores 90: held at holdAt 30, not
	// blocked at blockAt 95, so approval can release it.
	req, err = mongoGateRequest(deleteCommand(bdoc(), 0))
	if err != nil || req.Risk.Score != 90 {
		t.Fatalf("unbounded delete score: %+v %v", req.Risk, err)
	}
	if got := (analyzer.Thresholds{HoldAt: 30, BlockAt: 95}).Decide(req.Risk.Score); got != analyzer.ActionHold {
		t.Fatalf("unbounded delete decision = %s, want hold", got)
	}
	// Find is scored, not forced.
	find := opMsgRequest(bdoc(estring("find", "users"),
		enested(bsonDoc, "filter", bdoc(estring("email", "alice@example.com"))),
		eint32("limit", 10), estring("$db", "app")), 8)
	req, err = mongoGateRequest(find)
	if err != nil || req.Force != "" || req.Risk.Score != 5 {
		t.Fatalf("find: %+v %v", req, err)
	}
	// Insert via sequence.
	insBody := bdoc(estring("insert", "users"), estring("$db", "app"))
	ins := opMsgRequestWithSequences(insBody, 9,
		documentSequence("documents", bdoc(estring("email", "alice@example.com"))))
	req, err = mongoGateRequest(ins)
	if err != nil || req.Force != analyzer.ActionHold || !strings.Contains(req.Summary, "documents=1") {
		t.Fatalf("insert: %+v %v", req, err)
	}
	// Update multi/upsert/unbounded.
	updEntry := bdoc(enested(bsonDoc, "q", bdoc()),
		enested(bsonDoc, "u", bdoc(enested(bsonDoc, "$set", bdoc(estring("x", "y"))))),
		ebool("multi", true), ebool("upsert", true))
	upd := opMsgRequestWithSequences(bdoc(estring("update", "users"), estring("$db", "app")), 10,
		documentSequence("updates", updEntry))
	req, err = mongoGateRequest(upd)
	if err != nil || req.Risk.Score != 85 || !strings.Contains(req.Summary, "$set") {
		t.Fatalf("update: %+v %v", req, err)
	}
	// Aggregate with $out is held even though aggregate is a read.
	pipeline := bdoc(enested(bsonDoc, "0", bdoc(enested(bsonDoc, "$match", bdoc()))),
		enested(bsonDoc, "1", bdoc(estring("$out", "copy"))))
	agg := opMsgRequest(bdoc(estring("aggregate", "users"),
		enested(bsonArray, "pipeline", pipeline), estring("$db", "app")), 11)
	req, err = mongoGateRequest(agg)
	if err != nil || req.Force != analyzer.ActionHold {
		t.Fatalf("aggregate $out must hold: %+v %v", req, err)
	}
	// bulkWrite with a delete op.
	op := bdoc(eint32("delete", 0), enested(bsonDoc, "filter", bdoc()))
	ns := bdoc(estring("ns", "app.users"))
	bulk := opMsgRequestWithSequences(bdoc(eint32("bulkWrite", 1), estring("$db", "admin")), 12,
		documentSequence("ops", op), documentSequence("nsInfo", ns))
	req, err = mongoGateRequest(bulk)
	if err != nil || req.Force != analyzer.ActionHold || !strings.Contains(req.Summary, "app.users") {
		t.Fatalf("bulkWrite: %+v %v", req, err)
	}
	// findAndModify remove.
	fam := opMsgRequest(bdoc(estring("findAndModify", "users"),
		enested(bsonDoc, "query", bdoc(estring("email", "alice@example.com"))),
		ebool("remove", true), estring("$db", "app")), 13)
	req, err = mongoGateRequest(fam)
	if err != nil || req.Force != analyzer.ActionHold {
		t.Fatalf("findAndModify: %+v %v", req, err)
	}
	// Unknown command held; hello not.
	unk := opMsgRequest(bdoc(eint32("frobnicate", 1), estring("$db", "app")), 14)
	if req, err = mongoGateRequest(unk); err != nil || req.Force != analyzer.ActionHold {
		t.Fatalf("unknown must hold: %+v %v", req, err)
	}
	hello := opMsgRequest(bdoc(eint32("hello", 1), estring("$db", "admin")), 15)
	if req, err = mongoGateRequest(hello); err != nil || req.Force != "" || req.Risk.Score != 0 {
		t.Fatalf("hello: %+v %v", req, err)
	}
}

func TestMongoGateRequestMalformedFailsClosed(t *testing.T) {
	oldOpcode := make([]byte, 16)
	binary.LittleEndian.PutUint32(oldOpcode[0:4], 16)
	binary.LittleEndian.PutUint32(oldOpcode[12:16], 2004) // OP_QUERY
	if _, err := mongoGateRequest(oldOpcode); err == nil {
		t.Fatal("old opcode must fail closed")
	}
	if _, err := mongoGateRequest([]byte{1, 2, 3}); err == nil {
		t.Fatal("truncated message must fail closed")
	}
	garbage := opMsgRequest([]byte{5, 0, 0, 0, 0}, 1) // empty body doc
	if _, err := mongoGateRequest(garbage); err == nil {
		t.Fatal("empty command must fail closed")
	}
}

func gateForTest(t *testing.T, ttl string) *statementgate.Gate {
	t.Helper()
	g, err := statementgate.New(statementgate.Config{
		HoldAt: 25, BlockAt: 90, ApproverToken: "approver-token-123456",
		ApproverListen: "127.0.0.1:0", ApprovalTTL: ttl,
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// TestMongoGateHoldApproveRejectExpiry drives the client pump against
// a fake upstream buffer: a held delete reaches upstream only after
// approval; rejection and expiry never forward it.
func TestMongoGateHoldApproveRejectExpiry(t *testing.T) {
	msg := deleteCommand(bdoc(estring("email", "alice@example.com")), 1)
	for _, action := range []string{"approve", "reject", "expire"} {
		t.Run(action, func(t *testing.T) {
			ttl := "5s"
			if action == "expire" {
				ttl = "30ms"
			}
			gate := gateForTest(t, ttl)
			engine := New().WithStatementGate(gate)
			var upstream bytes.Buffer
			done := make(chan error, 1)
			go func() {
				done <- engine.proxyClientRequests(context.Background(),
					bufio.NewReader(bytes.NewReader(msg)), &upstream,
					wire.NoopRecorder{}, newRequestTracker())
			}()
			if action != "expire" {
				deadline := time.Now().Add(2 * time.Second)
				for gate.PendingCount() != 1 {
					if time.Now().After(deadline) {
						t.Fatal("delete was not held")
					}
					time.Sleep(5 * time.Millisecond)
				}
				if upstream.Len() != 0 {
					t.Fatal("held delete reached upstream before approval")
				}
				// Decide through the approver handler.
				approveViaHandler(t, gate, action)
			}
			err := <-done
			switch action {
			case "approve":
				if err != nil && !errors.Is(err, io.EOF) {
					t.Fatalf("approved pump error: %v", err)
				}
				if !bytes.Equal(upstream.Bytes(), msg) {
					t.Fatalf("approved delete must forward byte-identical, got %d bytes", upstream.Len())
				}
			default:
				if !errors.Is(err, statementgate.ErrBlocked) {
					t.Fatalf("%s must fail closed, got %v", action, err)
				}
				if upstream.Len() != 0 {
					t.Fatalf("%s delete must never reach upstream", action)
				}
			}
		})
	}
}

func approveViaHandler(t *testing.T, gate *statementgate.Gate, action string) {
	t.Helper()
	// List pending, extract id, then approve/reject.
	req := newApproverRequest("GET", "/_curlix/statements")
	rec := serveGate(gate, req)
	id := extractApprovalID(t, rec)
	req = newApproverRequest("POST", "/_curlix/statements/"+id+"/"+action)
	rec = serveGate(gate, req)
	if rec.Code != 200 {
		t.Fatalf("%s via approver API = %d %s", action, rec.Code, rec.Body.String())
	}
}

// TestMongoGateProxyEndToEnd runs Engine.Proxy over net.Pipe: a find
// flows (masked reply), a delete is held then rejected and the
// session closes without the upstream seeing it.
func TestMongoGateProxyEndToEnd(t *testing.T) {
	gate := gateForTest(t, "5s")
	engine := New().WithStatementGate(gate)
	client, proxyClient := net.Pipe()
	proxyUpstream, upstream := net.Pipe()
	done := make(chan error, 1)
	go func() {
		done <- engine.Proxy(context.Background(), proxyClient, proxyUpstream, mask.Noop{}, wire.NoopRecorder{})
	}()
	// Upstream echoes nothing; just record what arrives.
	received := make(chan []byte, 4)
	go func() {
		r := bufio.NewReader(upstream)
		for {
			msg, err := readMessage(r)
			if err != nil {
				return
			}
			received <- msg
		}
	}()
	find := opMsgRequest(findCommand("users", "app"), 21)
	if _, err := client.Write(find); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-received:
		if !bytes.Equal(got, find) {
			t.Fatal("find must forward byte-identical")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("find did not reach upstream")
	}
	del := deleteCommand(bdoc(estring("email", "alice@example.com")), 1)
	go func() { _, _ = client.Write(del) }()
	deadline := time.Now().Add(2 * time.Second)
	for gate.PendingCount() != 1 {
		if time.Now().After(deadline) {
			t.Fatal("delete was not held")
		}
		time.Sleep(5 * time.Millisecond)
	}
	select {
	case got := <-received:
		t.Fatalf("held delete reached upstream: %d bytes", len(got))
	case <-time.After(50 * time.Millisecond):
	}
	approveViaHandler(t, gate, "reject")
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("rejected delete must close the session with an error")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("proxy did not end after rejection")
	}
	_ = client.Close()
	_ = upstream.Close()
}

func newApproverRequest(method, path string) *http.Request {
	req := httptest.NewRequest(method, path, nil)
	req.Header.Set("Authorization", "Bearer approver-token-123456")
	return req
}

func serveGate(gate *statementgate.Gate, req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	gate.Handler().ServeHTTP(rec, req)
	return rec
}

func extractApprovalID(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var body struct {
		Pending []map[string]any `json:"pending"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil || len(body.Pending) != 1 {
		t.Fatalf("list pending: %v %+v", err, body)
	}
	summary, _ := body.Pending[0]["summary"].(string)
	if strings.Contains(summary, "alice@example.com") {
		t.Fatalf("approver summary leaked payload: %q", summary)
	}
	id, _ := body.Pending[0]["approval_id"].(string)
	if id == "" {
		t.Fatalf("no approval_id in %+v", body.Pending[0])
	}
	return id
}

// mongosh sends buildInfo on connect; strict mode must allow it (its
// reply is server version metadata, no application documents) or the
// driver pool is cleared and later commands never reach the gate.
func TestStrictAllowsBuildInfo(t *testing.T) {
	e := &Engine{strictMasking: true}
	for _, name := range []string{"buildInfo", "getParameter", "atlasVersion"} {
		msg := opMsgRequest(bdoc(eint32(name, 1), estring("$db", "admin")), 12)
		if err := e.checkStrict(msg); err != nil {
			t.Fatalf("strict mode must allow %s: %v", name, err)
		}
		req, err := mongoGateRequest(msg)
		if err != nil || req.Force != "" || req.Risk.Score != 0 {
			t.Fatalf("%s gate request: %+v %v", name, req, err)
		}
	}
}

// Legacy OP_QUERY hello handshake parsing rejects malformed shapes and
// the tracker tolerates a nil handshake map / missing tracker.
func TestLegacyHandshakeMalformedShapes(t *testing.T) {
	hello := func() []byte {
		doc := []byte{0x10, 'h', 'e', 'l', 'l', 'o', 0, 1, 0, 0, 0, 0}
		body := []byte{0, 0, 0, 0} // flags
		body = append(body, []byte("admin.$cmd\x00")...)
		body = append(body, 0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF) // skip, return
		docLen := make([]byte, 4)
		binary.LittleEndian.PutUint32(docLen, uint32(len(doc)+4))
		body = append(body, docLen...)
		body = append(body, doc...)
		msg := make([]byte, headerLen)
		binary.LittleEndian.PutUint32(msg[4:8], 7)
		binary.LittleEndian.PutUint32(msg[12:16], uint32(opQuery))
		msg = append(msg, body...)
		binary.LittleEndian.PutUint32(msg[:4], uint32(len(msg)))
		return msg
	}
	if name, ok := parseLegacyHandshake(hello()); !ok || name != "hello" {
		t.Fatalf("valid hello rejected: %q %v", name, ok)
	}
	// Truncated after the namespace.
	trunc := hello()[:40]
	binary.LittleEndian.PutUint32(trunc[:4], uint32(len(trunc)))
	if _, ok := parseLegacyHandshake(trunc); ok {
		t.Fatal("truncated handshake accepted")
	}
	// Invalid query document length.
	badLen := hello()
	binary.LittleEndian.PutUint32(badLen[len(badLen)-16:], 4)
	if _, ok := parseLegacyHandshake(badLen); ok {
		t.Fatal("bad document length accepted")
	}
	// Malformed return-fields selector document.
	badRest := append(hello(), 6, 0, 0, 0, 0x10, 0)
	binary.LittleEndian.PutUint32(badRest[:4], uint32(len(badRest)))
	if _, ok := parseLegacyHandshake(badRest); ok {
		t.Fatal("bad selector document accepted")
	}
	// Tracker with a nil handshake map records the request.
	tracker := &requestTracker{}
	tracker.observe(hello())
	if !tracker.handshakes[7] {
		t.Fatal("handshake request not tracked")
	}
	// Consume with no tracker or a short message is a miss.
	if (&bsonMasker{}).consumeHandshake(make([]byte, headerLen)) {
		t.Fatal("nil tracker consume must miss")
	}
	if (&bsonMasker{tracker: tracker}).consumeHandshake([]byte{1}) {
		t.Fatal("short message consume must miss")
	}
}
