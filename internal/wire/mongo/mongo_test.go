package mongo

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"testing"

	"github.com/curlix-io/curlix/internal/mask"
	"github.com/curlix-io/curlix/internal/pathlabel/label"
	"github.com/curlix-io/curlix/internal/wire"
)

// errMasker always fails, simulating a masking-service outage under strict mode.
type errMasker struct{}

func (errMasker) MaskRow(context.Context, []mask.Column, [][]byte) ([][]byte, error) {
	return nil, mask.ErrMaskerUnavailable
}

func cstr(s string) []byte { return append([]byte(s), 0x00) }

func estring(name, val string) []byte {
	e := []byte{bsonString}
	e = append(e, cstr(name)...)
	v := make([]byte, 4)
	binary.LittleEndian.PutUint32(v, uint32(len(val)+1))
	v = append(v, val...)
	v = append(v, 0x00)
	return append(e, v...)
}

func eint32(name string, val int32) []byte {
	e := []byte{bsonInt32}
	e = append(e, cstr(name)...)
	b := make([]byte, 4)
	binary.LittleEndian.PutUint32(b, uint32(val))
	return append(e, b...)
}

func enested(typ byte, name string, doc []byte) []byte {
	e := []byte{typ}
	e = append(e, cstr(name)...)
	return append(e, doc...)
}

func bdoc(elems ...[]byte) []byte {
	var body []byte
	for _, e := range elems {
		body = append(body, e...)
	}
	out := make([]byte, 4, 5+len(body))
	out = append(out, body...)
	out = append(out, 0x00)
	binary.LittleEndian.PutUint32(out, uint32(len(out)))
	return out
}

func opMsgReply(body []byte) []byte {
	return opMsgReplyTo(body, 0)
}

// opMsgReplyTo builds an OP_MSG reply whose header's responseTo field is responseTo.
func opMsgReplyTo(body []byte, responseTo int32) []byte {
	msg := make([]byte, 20)
	binary.LittleEndian.PutUint32(msg[8:12], uint32(responseTo))
	binary.LittleEndian.PutUint32(msg[12:16], opMsg)
	msg = append(msg, 0) // section kind 0 (body)
	msg = append(msg, body...)
	binary.LittleEndian.PutUint32(msg[0:4], uint32(len(msg)))
	return msg
}

// opMsgRequest builds an OP_MSG client request whose header's requestID field is requestID.
func opMsgRequest(body []byte, requestID int32) []byte {
	msg := make([]byte, 20)
	binary.LittleEndian.PutUint32(msg[4:8], uint32(requestID))
	binary.LittleEndian.PutUint32(msg[12:16], opMsg)
	msg = append(msg, 0) // section kind 0 (body)
	msg = append(msg, body...)
	binary.LittleEndian.PutUint32(msg[0:4], uint32(len(msg)))
	return msg
}

func documentSequence(identifier string, docs ...[]byte) []byte {
	payload := cstr(identifier)
	for _, doc := range docs {
		payload = append(payload, doc...)
	}
	section := []byte{1}
	size := make([]byte, 4)
	binary.LittleEndian.PutUint32(size, uint32(4+len(payload)))
	section = append(section, size...)
	return append(section, payload...)
}

func opMsgRequestWithSequences(body []byte, requestID int32, sequences ...[]byte) []byte {
	msg := opMsgRequest(body, requestID)
	for _, section := range sequences {
		msg = append(msg, section...)
	}
	binary.LittleEndian.PutUint32(msg[:4], uint32(len(msg)))
	return msg
}

// findCommand builds a { find: collection, filter: {}, $db: db } command body.
func findCommand(collection, db string) []byte {
	return bdoc(estring("find", collection), enested(bsonDoc, "filter", bdoc()), estring("$db", db))
}

// getMoreCommand builds a { getMore: cursorID, collection: collection, $db: db } command body.
func getMoreCommand(cursorID int64, collection, db string) []byte {
	e := []byte{bsonInt64}
	e = append(e, cstr("getMore")...)
	b := make([]byte, 8)
	binary.LittleEndian.PutUint64(b, uint64(cursorID))
	e = append(e, b...)
	return bdoc(e, estring("collection", collection), estring("$db", db))
}

// findReplyBody builds the body document a findReply wraps in an OP_MSG.
func findReplyBody() []byte {
	doc0 := bdoc(estring("email", "alice@example.com"), estring("name", "Alice"))
	doc1 := bdoc(estring("email", "bob@example.com"))
	batch := bdoc(enested(bsonDoc, "0", doc0), enested(bsonDoc, "1", doc1))
	cursor := bdoc(enested(bsonArray, "firstBatch", batch), estring("ns", "test.users"))
	return bdoc(enested(bsonDoc, "cursor", cursor), eint32("ok", 1))
}

// findReply builds a realistic find reply: { cursor: { firstBatch: [ {email,name}, {email} ],
// ns: "test.users" }, ok: 1 }.
func findReply() []byte {
	doc0 := bdoc(estring("email", "alice@example.com"), estring("name", "Alice"))
	doc1 := bdoc(estring("email", "bob@example.com"))
	batch := bdoc(enested(bsonDoc, "0", doc0), enested(bsonDoc, "1", doc1))
	cursor := bdoc(enested(bsonArray, "firstBatch", batch), estring("ns", "test.users"))
	body := bdoc(enested(bsonDoc, "cursor", cursor), eint32("ok", 1))
	return opMsgReply(body)
}

func TestTransformMessageMasksBatch(t *testing.T) {
	bm := &bsonMasker{ctx: context.Background(), masker: mask.NewOverlay(map[string]string{"email": "[redacted]"})}
	out, err := transformMessage(bm, findReply())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if bytes.Contains(out, []byte("alice@example.com")) || bytes.Contains(out, []byte("bob@example.com")) {
		t.Fatal("output still contains plaintext emails")
	}
	if bytes.Count(out, []byte("[redacted]")) != 2 {
		t.Fatalf("want 2 redactions, got %d", bytes.Count(out, []byte("[redacted]")))
	}
	// Non-PII fields must survive: the row name and the namespace string.
	if !bytes.Contains(out, []byte("Alice")) {
		t.Fatal("non-PII field 'Alice' lost")
	}
	if !bytes.Contains(out, []byte("test.users")) {
		t.Fatal("namespace string was masked (should only touch batch rows)")
	}
	// Re-framed length must match actual size.
	if int(binary.LittleEndian.Uint32(out[0:4])) != len(out) {
		t.Fatal("message length header not recomputed")
	}
}

func TestTransformMessageNoopUnchanged(t *testing.T) {
	bm := &bsonMasker{ctx: context.Background(), masker: mask.Noop{}}
	in := findReply()
	out, err := transformMessage(bm, in)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !bytes.Equal(out, in) {
		t.Fatal("Noop masker must leave the message byte-identical")
	}
}

func TestTransformMessageNonOpMsgPassthrough(t *testing.T) {
	bm := &bsonMasker{ctx: context.Background(), masker: mask.NewOverlay(map[string]string{"email": "x"})}
	// opcode 1 (OP_REPLY) must pass through untouched.
	msg := make([]byte, 20)
	binary.LittleEndian.PutUint32(msg[12:16], 1)
	binary.LittleEndian.PutUint32(msg[0:4], uint32(len(msg)))
	out, err := transformMessage(bm, msg)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !bytes.Equal(out, msg) {
		t.Fatal("non OP_MSG opcode was modified")
	}
}

func TestTransformMessageChecksumDropped(t *testing.T) {
	in := findReply()
	// Set checksumPresent flag and append a fake 4-byte CRC.
	binary.LittleEndian.PutUint32(in[16:20], flagChecksumPresent)
	in = append(in, 0xDE, 0xAD, 0xBE, 0xEF)
	binary.LittleEndian.PutUint32(in[0:4], uint32(len(in)))

	bm := &bsonMasker{ctx: context.Background(), masker: mask.NewOverlay(map[string]string{"email": "[redacted]"})}
	out, err := transformMessage(bm, in)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if binary.LittleEndian.Uint32(out[16:20])&flagChecksumPresent != 0 {
		t.Fatal("checksumPresent flag should be cleared after modification")
	}
	if int(binary.LittleEndian.Uint32(out[0:4])) != len(out) {
		t.Fatal("length header mismatch")
	}
	if bytes.Contains(out, []byte("alice@example.com")) {
		t.Fatal("email not masked")
	}
}

func TestTransformMessageErrorsOnMaskerFailure(t *testing.T) {
	bm := &bsonMasker{ctx: context.Background(), masker: errMasker{}}
	_, err := transformMessage(bm, findReply())
	if !errors.Is(err, mask.ErrMaskerUnavailable) {
		t.Fatalf("expected ErrMaskerUnavailable, got %v", err)
	}
}

func TestMaskServerAbortsOnMaskerFailure(t *testing.T) {
	in := findReply()
	var out bytes.Buffer
	r := bufio.NewReader(bytes.NewReader(in))
	err := maskServer(context.Background(), r, &out, errMasker{}, wire.NoopRecorder{}, newRequestTracker(), "", nil)
	if !errors.Is(err, mask.ErrMaskerUnavailable) {
		t.Fatalf("expected ErrMaskerUnavailable, got %v", err)
	}
	if bytes.Contains(out.Bytes(), []byte("alice@example.com")) {
		t.Fatal("unmasked email must never reach the client when the masker fails in strict mode")
	}
}

func TestMaskServerEndToEnd(t *testing.T) {
	in := findReply()
	var out bytes.Buffer
	r := bufio.NewReader(bytes.NewReader(in))
	overlay := mask.NewOverlay(map[string]string{"email": "[redacted]"})
	_ = maskServer(context.Background(), r, &out, overlay, wire.NoopRecorder{}, newRequestTracker(), "", nil)

	if bytes.Contains(out.Bytes(), []byte("alice@example.com")) {
		t.Fatal("email leaked through maskServer")
	}
	if !bytes.Contains(out.Bytes(), []byte("[redacted]")) {
		t.Fatal("masking not applied")
	}
}

// colCapturingMasker records the mask.Column slice it was called with (per invocation) and applies
// no masking, so tests can assert on ObjectID/Path without depending on Overlay/PathOverlay.
type colCapturingMasker struct {
	calls [][]mask.Column
}

func (m *colCapturingMasker) MaskRow(_ context.Context, cols []mask.Column, row [][]byte) ([][]byte, error) {
	m.calls = append(m.calls, append([]mask.Column(nil), cols...))
	return row, nil
}

func TestStrictClientRequestsRejectUnknownCommandBeforeForwarding(t *testing.T) {
	req := opMsgRequest(bdoc(eint32("listCollections", 1), estring("$db", "shop")), 90)
	var out bytes.Buffer
	err := proxyClientRequestsWithStrict(bufio.NewReader(bytes.NewReader(req)), &out, wire.NoopRecorder{}, newRequestTracker(), true)
	if err == nil {
		t.Fatal("strict mode must reject commands whose result shape has no supported collection identity")
	}
	if out.Len() != 0 {
		t.Fatalf("strict mode forwarded %d bytes before rejecting the command", out.Len())
	}
}

func TestStrictClientRequestsAllowValidBulkWrite(t *testing.T) {
	body := bdoc(eint32("bulkWrite", 1), estring("$db", "admin"))
	req := opMsgRequestWithSequences(body, 901,
		documentSequence("ops", bdoc(eint32("insert", 0))),
		documentSequence("nsInfo", bdoc(estring("ns", "shop.orders"))),
	)
	var out bytes.Buffer
	err := proxyClientRequestsWithStrict(bufio.NewReader(bytes.NewReader(req)), &out, wire.NoopRecorder{}, newRequestTracker(), true)
	if err != io.EOF {
		t.Fatalf("strict mode error = %v, want EOF after forwarding valid bulkWrite", err)
	}
	if !bytes.Equal(out.Bytes(), req) {
		t.Fatal("strict mode changed a valid bulkWrite request")
	}
}

func TestStrictClientRequestsRejectBulkWriteWithInvalidNamespaceIndex(t *testing.T) {
	body := bdoc(eint32("bulkWrite", 1), estring("$db", "admin"))
	req := opMsgRequestWithSequences(body, 902,
		documentSequence("ops", bdoc(eint32("insert", 4))),
		documentSequence("nsInfo", bdoc(estring("ns", "shop.orders"))),
	)
	var out bytes.Buffer
	err := proxyClientRequestsWithStrict(bufio.NewReader(bytes.NewReader(req)), &out, wire.NoopRecorder{}, newRequestTracker(), true)
	if err == nil {
		t.Fatal("strict mode must reject a bulkWrite operation with an invalid namespace index")
	}
	if out.Len() != 0 {
		t.Fatalf("strict mode forwarded %d bytes before rejecting invalid bulkWrite mapping", out.Len())
	}
}

func TestStrictClientRequestsRejectMalformedOPMsgCommand(t *testing.T) {
	body := bdoc(estring("find", "users"), estring("$db", "shop"))
	body[len(body)-1] = 0x7f // invalidate the BSON terminator
	req := opMsgRequest(body, 91)
	var out bytes.Buffer
	err := proxyClientRequestsWithStrict(bufio.NewReader(bytes.NewReader(req)), &out, wire.NoopRecorder{}, newRequestTracker(), true)
	if err == nil {
		t.Fatal("strict mode must reject malformed command BSON")
	}
	if out.Len() != 0 {
		t.Fatalf("strict mode forwarded %d bytes before rejecting malformed BSON", out.Len())
	}
}

func TestStrictClientRequestsAllowKnownControlAndTrackedCommands(t *testing.T) {
	for name, body := range map[string][]byte{
		"ping":        bdoc(eint32("ping", 1), estring("$db", "admin")),
		"find":        findCommand("users", "shop"),
		"listIndexes": bdoc(estring("listIndexes", "users"), estring("$db", "shop")),
	} {
		t.Run(name, func(t *testing.T) {
			req := opMsgRequest(body, 92)
			var out bytes.Buffer
			err := proxyClientRequestsWithStrict(bufio.NewReader(bytes.NewReader(req)), &out, wire.NoopRecorder{}, newRequestTracker(), true)
			if err != io.EOF {
				t.Fatalf("proxy error = %v, want EOF after forwarding the single request", err)
			}
			if !bytes.Equal(out.Bytes(), req) {
				t.Fatal("strict mode changed a permitted client request")
			}
		})
	}
}

func TestParseCommandInfo_Find(t *testing.T) {
	req := opMsgRequest(findCommand("orders", "shop"), 42)
	info, ok := parseCommandInfo(req)
	if !ok {
		t.Fatal("expected parseCommandInfo to resolve a find command")
	}
	if info.collection != "orders" || info.db != "shop" {
		t.Fatalf("got %+v", info)
	}
}

func TestParseCommandInfo_GetMore(t *testing.T) {
	req := opMsgRequest(getMoreCommand(123, "orders", "shop"), 43)
	info, ok := parseCommandInfo(req)
	if !ok {
		t.Fatal("expected parseCommandInfo to resolve a getMore command")
	}
	if info.collection != "orders" || info.db != "shop" || info.cursorID != 123 {
		t.Fatalf("got %+v", info)
	}
}

func TestParseCommandInfo_GetMoreRejectsMissingCursorID(t *testing.T) {
	body := bdoc(eint32("getMore", 123), estring("collection", "orders"), estring("$db", "shop"))
	if _, ok := parseCommandInfo(opMsgRequest(body, 435)); ok {
		t.Fatal("getMore without an int64 cursor ID must remain unresolved")
	}
}

func TestParseCommandInfo_BulkWriteDocumentSequences(t *testing.T) {
	nsDocs := [][]byte{
		bdoc(estring("ns", "shop.orders")),
		bdoc(estring("ns", "shop.customers")),
	}
	ops := [][]byte{
		bdoc(eint32("insert", 0), enested(bsonDoc, "document", bdoc(estring("email", "a@example.com")))),
		bdoc(eint32("update", 1), enested(bsonDoc, "filter", bdoc())),
		bdoc(eint32("delete", 0), enested(bsonDoc, "filter", bdoc())),
	}
	body := bdoc(eint32("bulkWrite", 1), estring("$db", "admin"))
	req := opMsgRequestWithSequences(body, 432,
		documentSequence("ops", ops...),
		documentSequence("nsInfo", nsDocs...),
	)
	info, ok := parseCommandInfo(req)
	if !ok {
		t.Fatal("expected bulkWrite identity map to parse")
	}
	if info.command != "bulkWrite" || len(info.bulkNamespaces) != 3 {
		t.Fatalf("got command=%q namespace map=%+v", info.command, info.bulkNamespaces)
	}
	want := []collectionInfo{
		{db: "shop", collection: "orders"},
		{db: "shop", collection: "customers"},
		{db: "shop", collection: "orders"},
	}
	for i := range want {
		if info.bulkNamespaces[i].db != want[i].db || info.bulkNamespaces[i].collection != want[i].collection {
			t.Fatalf("operation %d maps to %+v, want %+v", i, info.bulkNamespaces[i], want[i])
		}
	}
}

func TestParseCommandInfo_BulkWriteEmbeddedArrays(t *testing.T) {
	nsInfo := bdoc(enested(bsonDoc, "0", bdoc(estring("ns", "shop.orders"))))
	ops := bdoc(enested(bsonDoc, "0", bdoc(eint32("insert", 0))))
	body := bdoc(eint32("bulkWrite", 1), enested(bsonArray, "ops", ops), enested(bsonArray, "nsInfo", nsInfo), estring("$db", "admin"))
	info, ok := parseCommandInfo(opMsgRequest(body, 433))
	if !ok || len(info.bulkNamespaces) != 1 || info.bulkNamespaces[0].collection != "orders" {
		t.Fatalf("embedded bulkWrite parse = %+v, %v", info, ok)
	}
}

func TestParseCommandInfo_BulkWriteRejectsInvalidNamespaceIndex(t *testing.T) {
	body := bdoc(eint32("bulkWrite", 1), estring("$db", "admin"))
	req := opMsgRequestWithSequences(body, 434,
		documentSequence("ops", bdoc(eint32("insert", 3))),
		documentSequence("nsInfo", bdoc(estring("ns", "shop.orders"))),
	)
	if _, ok := parseCommandInfo(req); ok {
		t.Fatal("bulkWrite operation with out-of-range namespace index must remain unresolved")
	}
}

func TestParseCommandInfo_CollectionScopedMetadataCommands(t *testing.T) {
	commands := []string{"listIndexes", "createIndexes", "dropIndexes", "collStats", "validate", "compact", "collMod", "convertToCapped"}
	for _, command := range commands {
		t.Run(command, func(t *testing.T) {
			body := bdoc(estring(command, "orders"), estring("$db", "shop"))
			info, ok := parseCommandInfo(opMsgRequest(body, 430))
			if !ok {
				t.Fatalf("expected %s to resolve collection identity", command)
			}
			if info.command != command || info.collection != "orders" || info.db != "shop" {
				t.Fatalf("got %+v", info)
			}
		})
	}
}

func TestParseCommandInfo_CollectionlessAggregateRemainsUnresolved(t *testing.T) {
	// MongoDB permits aggregate: 1 for collectionless pipelines such as $documents.
	body := bdoc(eint32("aggregate", 1), estring("$db", "shop"))
	if _, ok := parseCommandInfo(opMsgRequest(body, 431)); ok {
		t.Fatal("collectionless aggregate must not be assigned a fabricated collection identity")
	}
}

func TestParseCommandInfo_UnknownCommandUnresolved(t *testing.T) {
	body := bdoc(eint32("hello", 1), estring("$db", "admin"))
	req := opMsgRequest(body, 44)
	if _, ok := parseCommandInfo(req); ok {
		t.Fatal("expected an unrecognized command to be unresolved")
	}
}

func TestParseCommandInfo_MalformedUnresolved(t *testing.T) {
	if _, ok := parseCommandInfo([]byte{1, 2, 3}); ok {
		t.Fatal("expected malformed input to be unresolved")
	}
}

func TestParseCommandInfoRejectsWrongOpcodeAndLength(t *testing.T) {
	req := opMsgRequest(findCommand("orders", "shop"), 45)
	wrongOpcode := append([]byte(nil), req...)
	binary.LittleEndian.PutUint32(wrongOpcode[12:16], 1)
	if _, ok := parseCommandInfo(wrongOpcode); ok {
		t.Fatal("expected non-OP_MSG request to remain unresolved")
	}
	wrongLength := append([]byte(nil), req...)
	binary.LittleEndian.PutUint32(wrongLength[:4], uint32(len(wrongLength)-1))
	if _, ok := parseCommandInfo(wrongLength); ok {
		t.Fatal("expected inconsistent message length to remain unresolved")
	}
}

func TestParseCommandDocOnlyUsesCollectionFieldForGetMore(t *testing.T) {
	body := bdoc(eint32("customCommand", 1), estring("collection", "not-a-target"), estring("$db", "shop"))
	if _, ok := parseCommandDoc(body); ok {
		t.Fatal("unknown command collection field must not be treated as a target collection")
	}
}

func TestRequestTracker_ObserveAndResolve(t *testing.T) {
	tr := newRequestTracker()
	tr.observe(opMsgRequest(findCommand("orders", "shop"), 7))
	info, ok := tr.resolve(7)
	if !ok || info.collection != "orders" || info.db != "shop" {
		t.Fatalf("resolve(7) = %+v, %v", info, ok)
	}
	// resolve consumes the entry.
	if _, ok := tr.resolve(7); ok {
		t.Fatal("expected resolve to consume the tracked entry")
	}
}

func TestRequestTracker_UnknownResponseToUnresolved(t *testing.T) {
	tr := newRequestTracker()
	if _, ok := tr.resolve(999); ok {
		t.Fatal("expected an untracked responseTo to be unresolved")
	}
}

func TestRequestTracker_BoundedSize(t *testing.T) {
	tr := newRequestTracker()
	for i := int32(0); i < maxTrackedRequests+10; i++ {
		tr.observe(opMsgRequest(findCommand("orders", "shop"), i))
	}
	if len(tr.pending) > maxTrackedRequests {
		t.Fatalf("tracker grew unbounded: %d entries", len(tr.pending))
	}
}

func TestParseReplyNamespace(t *testing.T) {
	info, ok := parseReplyNamespace(findReply())
	if !ok || info.db != "test" || info.collection != "users" {
		t.Fatalf("parseReplyNamespace = %+v, %v; want test.users", info, ok)
	}
}

func TestParseReplyNamespaceRejectsMalformedMessage(t *testing.T) {
	msg := findReply()
	msg[20] = 0xff // invalid section kind
	if _, ok := parseReplyNamespace(msg); ok {
		t.Fatal("expected malformed reply section to remain unresolved")
	}
}

func TestParseReplyNamespaceRejectsCommandCursorNamespace(t *testing.T) {
	cursor := bdoc(estring("ns", "admin.$cmd.listCollections"))
	body := bdoc(enested(bsonDoc, "cursor", cursor))
	if _, ok := parseReplyNamespace(opMsgReply(body)); ok {
		t.Fatal("command cursor namespace must not become a collection identity")
	}
}

func TestBSONMasker_BulkWriteUsesOperationNamespaceAcrossGetMore(t *testing.T) {
	requestID := int32(700)
	body := bdoc(eint32("bulkWrite", 1), estring("$db", "admin"))
	ops := [][]byte{bdoc(eint32("insert", 0)), bdoc(eint32("update", 1))}
	nsInfo := [][]byte{bdoc(estring("ns", "shop.orders")), bdoc(estring("ns", "shop.customers"))}
	req := opMsgRequestWithSequences(body, requestID,
		documentSequence("ops", ops...),
		documentSequence("nsInfo", nsInfo...),
	)
	tr := newRequestTracker()
	tr.observe(req)
	cm := &colCapturingMasker{}
	bm := &bsonMasker{ctx: context.Background(), masker: cm, tracker: tr, orgID: "org1"}

	result0 := bdoc(eint32("idx", 0), estring("errmsg", "orders write error"))
	result1 := bdoc(eint32("idx", 1), estring("errmsg", "customers write error"))
	firstBatch := bdoc(enested(bsonDoc, "0", result0), enested(bsonDoc, "1", result1))
	cursor := bdoc(eint64("id", 555), estring("ns", "admin.$cmd.bulkWrite"), enested(bsonArray, "firstBatch", firstBatch))
	firstReply := opMsgReplyTo(bdoc(enested(bsonDoc, "cursor", cursor), eint32("ok", 1)), requestID)
	if _, err := transformMessage(bm, firstReply); err != nil {
		t.Fatalf("first bulkWrite reply: %v", err)
	}

	seen := map[string]bool{}
	for _, call := range cm.calls {
		for _, col := range call {
			if col.Name == "errmsg" {
				seen[col.ObjectID] = true
			}
		}
	}
	if !seen["org1:mongo:shop:orders"] || !seen["org1:mongo:shop:customers"] {
		t.Fatalf("firstBatch ObjectIDs = %v; want both operation namespaces", seen)
	}
	if len(tr.bulkCursors[555]) != 2 {
		t.Fatal("bulkWrite namespace map was not retained for the open result cursor")
	}

	getMore := opMsgRequest(getMoreCommand(555, "$cmd.bulkWrite", "admin"), 701)
	tr.observe(getMore)
	nextResult := bdoc(eint32("idx", 1), estring("errmsg", "later customers write error"))
	nextBatch := bdoc(enested(bsonDoc, "0", nextResult))
	nextCursor := bdoc(eint64("id", 777), estring("ns", "admin.$cmd.bulkWrite"), enested(bsonArray, "nextBatch", nextBatch))
	nextReply := opMsgReplyTo(bdoc(enested(bsonDoc, "cursor", nextCursor), eint32("ok", 1)), 701)
	before := len(cm.calls)
	if _, err := transformMessage(bm, nextReply); err != nil {
		t.Fatalf("getMore bulkWrite reply: %v", err)
	}
	foundCustomer := false
	for _, call := range cm.calls[before:] {
		for _, col := range call {
			if col.Name == "errmsg" && col.ObjectID == "org1:mongo:shop:customers" {
				foundCustomer = true
			}
		}
	}
	if !foundCustomer {
		t.Fatal("getMore result did not retain its operation-index namespace mapping")
	}
	if len(tr.bulkCursors[777]) != 2 {
		t.Fatal("bulkWrite namespace mapping was not transferred to the updated cursor ID")
	}

	tr.observe(opMsgRequest(getMoreCommand(777, "$cmd.bulkWrite", "admin"), 702))
	lastResult := bdoc(eint32("idx", 0), estring("errmsg", "final orders write error"))
	lastBatch := bdoc(enested(bsonDoc, "0", lastResult))
	lastCursor := bdoc(eint64("id", 0), estring("ns", "admin.$cmd.bulkWrite"), enested(bsonArray, "nextBatch", lastBatch))
	before = len(cm.calls)
	lastReply := opMsgReplyTo(bdoc(enested(bsonDoc, "cursor", lastCursor), eint32("ok", 1)), 702)
	if _, err := transformMessage(bm, lastReply); err != nil {
		t.Fatalf("final getMore bulkWrite reply: %v", err)
	}
	foundOrder := false
	for _, call := range cm.calls[before:] {
		for _, col := range call {
			if col.Name == "errmsg" && col.ObjectID == "org1:mongo:shop:orders" {
				foundOrder = true
			}
		}
	}
	if !foundOrder {
		t.Fatal("updated cursor ID lost its operation-index namespace mapping")
	}
	if len(tr.bulkCursors) != 0 {
		t.Fatalf("exhausted bulkWrite cursor mapping leaked: %d entries", len(tr.bulkCursors))
	}
}

func TestBSONMasker_BulkWritePreservesIdxAndMasksResultText(t *testing.T) {
	store := label.NewMemStore()
	for _, field := range []string{"idx", "errmsg"} {
		if err := store.Put(context.Background(), label.Label{
			ObjectID: "org1:mongo:shop:orders", FieldPath: field,
			Source: label.SourceManual, Profile: "full_redact",
		}); err != nil {
			t.Fatal(err)
		}
	}
	body := bdoc(eint32("bulkWrite", 1), estring("$db", "admin"))
	req := opMsgRequestWithSequences(body, 712,
		documentSequence("ops", bdoc(eint32("insert", 0))),
		documentSequence("nsInfo", bdoc(estring("ns", "shop.orders"))),
	)
	tr := newRequestTracker()
	tr.observe(req)
	bm := &bsonMasker{ctx: context.Background(), masker: mask.NewPathOverlay(store), tracker: tr, orgID: "org1"}
	result := bdoc(eint32("idx", 0), estring("errmsg", "private failure detail"))
	batch := bdoc(enested(bsonDoc, "0", result))
	cursor := bdoc(eint64("id", 0), estring("ns", "admin.$cmd.bulkWrite"), enested(bsonArray, "firstBatch", batch))
	reply := opMsgReplyTo(bdoc(enested(bsonDoc, "cursor", cursor), eint32("ok", 1)), 712)
	out, err := transformMessage(bm, reply)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(out, eint32("idx", 0)) {
		t.Fatal("bulkWrite result idx was changed by a field label")
	}
	if bytes.Contains(out, []byte("private failure detail")) {
		t.Fatal("bulkWrite error text was not masked")
	}
	if !bytes.Contains(out, []byte("[redacted]")) {
		t.Fatal("masked bulkWrite error text missing")
	}
}

func TestBSONMasker_StrictBulkWriteRejectsMissingResultIndex(t *testing.T) {
	body := bdoc(eint32("bulkWrite", 1), estring("$db", "admin"))
	req := opMsgRequestWithSequences(body, 710,
		documentSequence("ops", bdoc(eint32("insert", 0))),
		documentSequence("nsInfo", bdoc(estring("ns", "shop.orders"))),
	)
	tr := newRequestTracker()
	tr.observe(req)
	bm := &bsonMasker{ctx: context.Background(), masker: mask.Noop{}, tracker: tr, orgID: "org1", strictMasking: true}
	result := bdoc(estring("errmsg", "missing idx"))
	batch := bdoc(enested(bsonDoc, "0", result))
	cursor := bdoc(eint64("id", 0), estring("ns", "admin.$cmd.bulkWrite"), enested(bsonArray, "firstBatch", batch))
	reply := opMsgReplyTo(bdoc(enested(bsonDoc, "cursor", cursor), eint32("ok", 1)), 710)
	if _, err := transformMessage(bm, reply); err == nil {
		t.Fatal("strict mode must reject bulkWrite result documents without an operation idx")
	}
}

func TestBSONMasker_StrictBulkWriteGetMoreRequiresTrackedNamespaceMap(t *testing.T) {
	tr := newRequestTracker()
	tr.observe(opMsgRequest(getMoreCommand(991, "$cmd.bulkWrite", "admin"), 711))
	bm := &bsonMasker{ctx: context.Background(), masker: mask.Noop{}, tracker: tr, orgID: "org1", strictMasking: true}
	result := bdoc(eint32("idx", 0), estring("errmsg", "untracked cursor"))
	batch := bdoc(enested(bsonDoc, "0", result))
	cursor := bdoc(eint64("id", 0), estring("ns", "admin.$cmd.bulkWrite"), enested(bsonArray, "nextBatch", batch))
	reply := opMsgReplyTo(bdoc(enested(bsonDoc, "cursor", cursor), eint32("ok", 1)), 711)
	if _, err := transformMessage(bm, reply); err == nil {
		t.Fatal("strict mode must reject bulkWrite getMore without its retained namespace map")
	}
}

func TestBSONMasker_ObjectIDResolvedFromListIndexesRequest(t *testing.T) {
	tr := newRequestTracker()
	request := opMsgRequest(bdoc(estring("listIndexes", "orders"), estring("$db", "shop")), 72)
	tr.observe(request)

	cm := &colCapturingMasker{}
	bm := &bsonMasker{ctx: context.Background(), masker: cm, tracker: tr, orgID: "org1"}
	if _, err := transformMessage(bm, opMsgReplyTo(findReplyBody(), 72)); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(cm.calls) == 0 {
		t.Fatal("expected masker to be invoked")
	}
	for _, cols := range cm.calls {
		for _, col := range cols {
			if col.ObjectID != "org1:mongo:shop:orders" {
				t.Fatalf("got ObjectID %q, want org1:mongo:shop:orders", col.ObjectID)
			}
		}
	}
}

func TestBSONMasker_ObjectIDResolvedFromTrackedRequest(t *testing.T) {
	tr := newRequestTracker()
	tr.observe(opMsgRequest(findCommand("orders", "shop"), 7))

	cm := &colCapturingMasker{}
	bm := &bsonMasker{ctx: context.Background(), masker: cm, tracker: tr, orgID: "org1"}
	if _, err := transformMessage(bm, opMsgReplyTo(findReplyBody(), 7)); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(cm.calls) == 0 {
		t.Fatal("expected masker to be invoked")
	}
	for _, cols := range cm.calls {
		for _, c := range cols {
			if c.ObjectID != "org1:mongo:shop:orders" {
				t.Fatalf("got ObjectID %q, want org1:mongo:shop:orders", c.ObjectID)
			}
		}
	}
}

func TestBSONMaskerConsumesTrackedRequestWithoutOrgScope(t *testing.T) {
	tr := newRequestTracker()
	tr.observe(opMsgRequest(findCommand("orders", "shop"), 71))
	bm := &bsonMasker{ctx: context.Background(), masker: mask.Noop{}, tracker: tr}
	if _, err := transformMessage(bm, opMsgReplyTo(findReplyBody(), 71)); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if _, ok := tr.resolve(71); ok {
		t.Fatal("reply should consume the request even when orgID scoping is disabled")
	}
}

func TestBSONMasker_ObjectIDResolvedFromReplyNamespace(t *testing.T) {
	cm := &colCapturingMasker{}
	// No request tracker entry exists; cursor.ns supplies "test.users".
	bm := &bsonMasker{ctx: context.Background(), masker: cm, orgID: "org1"}
	if _, err := transformMessage(bm, findReply()); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(cm.calls) == 0 {
		t.Fatal("expected masker to be invoked")
	}
	for _, cols := range cm.calls {
		for _, c := range cols {
			if c.ObjectID != "org1:mongo:test:users" {
				t.Fatalf("got ObjectID %q, want org1:mongo:test:users", c.ObjectID)
			}
		}
	}
}

func TestBSONMasker_ObjectIDEmptyWhenRequestAndReplyUnresolved(t *testing.T) {
	doc0 := bdoc(estring("email", "alice@example.com"))
	batch := bdoc(enested(bsonDoc, "0", doc0))
	cursor := bdoc(enested(bsonArray, "firstBatch", batch)) // deliberately no cursor.ns
	body := bdoc(enested(bsonDoc, "cursor", cursor), eint32("ok", 1))
	cm := &colCapturingMasker{}
	bm := &bsonMasker{ctx: context.Background(), masker: cm, tracker: newRequestTracker(), orgID: "org1"}
	if _, err := transformMessage(bm, opMsgReply(body)); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, cols := range cm.calls {
		for _, c := range cols {
			if c.ObjectID != "" {
				t.Fatalf("got ObjectID %q, want empty when request and cursor namespace are unresolved", c.ObjectID)
			}
		}
	}
}

func TestBSONMasker_NestedPathResolved(t *testing.T) {
	nested := bdoc(estring("email", "jane@doe.com"))
	doc0 := bdoc(enested(bsonDoc, "profile", nested))
	batch := bdoc(enested(bsonDoc, "0", doc0))
	cursor := bdoc(enested(bsonArray, "firstBatch", batch))
	body := bdoc(enested(bsonDoc, "cursor", cursor))
	reply := opMsgReply(body)

	cm := &colCapturingMasker{}
	bm := &bsonMasker{ctx: context.Background(), masker: cm}
	if _, err := transformMessage(bm, reply); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	var gotPath string
	for _, cols := range cm.calls {
		for _, c := range cols {
			if c.Name == "email" {
				gotPath = c.Path
			}
		}
	}
	if gotPath != "profile.email" {
		t.Fatalf("got Path %q, want profile.email", gotPath)
	}
}

func TestValueLen(t *testing.T) {
	if n, err := valueLen(bsonInt32, []byte{1, 0, 0, 0}); err != nil || n != 4 {
		t.Fatalf("int32: %d %v", n, err)
	}
	if n, err := valueLen(bsonObjectID, make([]byte, 12)); err != nil || n != 12 {
		t.Fatalf("objectid: %d %v", n, err)
	}
	str := append([]byte{4, 0, 0, 0}, []byte("abc")...)
	str = append(str, 0x00)
	if n, err := valueLen(bsonString, str); err != nil || n != 8 {
		t.Fatalf("string: %d %v", n, err)
	}
	if _, err := valueLen(0x99, []byte{0}); err == nil {
		t.Fatal("expected error for unknown type")
	}
}

func TestDistinctResponseMasksScalarValuesByRequestedPath(t *testing.T) {
	request := opMsgRequest(bdoc(estring("distinct", "users"), estring("key", "email"), estring("$db", "test")), 71)
	tracker := newRequestTracker()
	tracker.observe(request)
	values := bdoc(estring("0", "alice@example.com"), estring("1", "bob@example.com"))
	reply := opMsgReplyTo(bdoc(enested(bsonArray, "values", values), eint32("ok", 1)), 71)
	bm := &bsonMasker{ctx: context.Background(), masker: mask.NewOverlay(map[string]string{"email": "[redacted]"}), tracker: tracker}
	out, err := transformMessage(bm, reply)
	if err != nil {
		t.Fatalf("transform distinct reply: %v", err)
	}
	if bytes.Contains(out, []byte("alice@example.com")) || bytes.Contains(out, []byte("bob@example.com")) {
		t.Fatal("distinct reply leaked an original email")
	}
	if bytes.Count(out, []byte("[redacted]")) != 2 {
		t.Fatalf("want 2 distinct-value redactions, got %d", bytes.Count(out, []byte("[redacted]")))
	}
}

func TestFindAndModifyResponseMasksReturnedDocument(t *testing.T) {
	request := opMsgRequest(bdoc(estring("findAndModify", "users"), enested(bsonDoc, "query", bdoc()), estring("$db", "test")), 72)
	tracker := newRequestTracker()
	tracker.observe(request)
	value := bdoc(estring("email", "alice@example.com"), estring("name", "Alice"))
	reply := opMsgReplyTo(bdoc(enested(bsonDoc, "value", value), eint32("ok", 1)), 72)
	bm := &bsonMasker{ctx: context.Background(), masker: mask.NewOverlay(map[string]string{"email": "[redacted]"}), tracker: tracker}
	out, err := transformMessage(bm, reply)
	if err != nil {
		t.Fatalf("transform findAndModify reply: %v", err)
	}
	if bytes.Contains(out, []byte("alice@example.com")) || !bytes.Contains(out, []byte("[redacted]")) {
		t.Fatal("findAndModify reply did not mask its returned document")
	}
}

func TestMapReduceInlineResponseMasksDocuments(t *testing.T) {
	request := opMsgRequest(bdoc(estring("mapReduce", "users"), estring("map", "function(){}"), estring("reduce", "function(){}"), estring("$db", "test")), 73)
	tracker := newRequestTracker()
	tracker.observe(request)
	results := bdoc(enested(bsonDoc, "0", bdoc(estring("email", "alice@example.com"))))
	reply := opMsgReplyTo(bdoc(enested(bsonArray, "results", results), eint32("ok", 1)), 73)
	bm := &bsonMasker{ctx: context.Background(), masker: mask.NewOverlay(map[string]string{"email": "[redacted]"}), tracker: tracker}
	out, err := transformMessage(bm, reply)
	if err != nil {
		t.Fatalf("transform mapReduce reply: %v", err)
	}
	if bytes.Contains(out, []byte("alice@example.com")) || !bytes.Contains(out, []byte("[redacted]")) {
		t.Fatal("mapReduce inline result did not mask its document")
	}
}

func TestMongoCommandErrorFieldsAreMasked(t *testing.T) {
	body := bdoc(
		estring("errmsg", "duplicate key alice@example.com"),
		enested(bsonArray, "writeErrors", bdoc(enested(bsonDoc, "0", bdoc(estring("errmsg", "rejected bob@example.com"))))),
		enested(bsonDoc, "writeConcernError", bdoc(estring("errmsg", "write failed for carol@example.com"))),
		eint32("ok", 0),
	)
	bm := &bsonMasker{ctx: context.Background(), masker: mask.NewOverlay(map[string]string{"errmsg": "[redacted]"})}
	out, err := transformMessage(bm, opMsgReply(body))
	if err != nil {
		t.Fatalf("transform Mongo error reply: %v", err)
	}
	for _, secret := range []string{"alice@example.com", "bob@example.com", "carol@example.com"} {
		if bytes.Contains(out, []byte(secret)) {
			t.Fatalf("Mongo error response leaked %q", secret)
		}
	}
	if bytes.Count(out, []byte("[redacted]")) != 3 {
		t.Fatalf("expected 3 error-field redactions, got %d", bytes.Count(out, []byte("[redacted]")))
	}
}

func TestMongoErrorResponseMessageFieldIsMasked(t *testing.T) {
	body := bdoc(estring("message", "operation failed for alice@example.com"), eint32("ok", 0))
	bm := &bsonMasker{ctx: context.Background(), masker: mask.NewOverlay(map[string]string{"message": "[redacted]"})}
	out, err := transformMessage(bm, opMsgReply(body))
	if err != nil {
		t.Fatalf("transform Mongo error message: %v", err)
	}
	if bytes.Contains(out, []byte("alice@example.com")) || !bytes.Contains(out, []byte("[redacted]")) {
		t.Fatal("Mongo command error message was not masked")
	}
}

func TestStrictMaskingRejectsMalformedBSONStrings(t *testing.T) {
	cases := []struct {
		name  string
		value []byte
	}{
		{"zero_length", []byte{0, 0, 0, 0}},
		{"missing_terminator", []byte{1, 0, 0, 0, 'x'}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			elem := append([]byte{bsonString}, cstr("email")...)
			elem = append(elem, tc.value...)
			reply := opMsgReply(bdoc(elem))
			bm := &bsonMasker{ctx: context.Background(), masker: mask.Noop{}, strictMasking: true}
			if _, err := transformMessage(bm, reply); err == nil {
				t.Fatal("expected strict-mode rejection of malformed BSON string")
			}
		})
	}
}

func TestBestEffortPreservesMalformedBSONString(t *testing.T) {
	elem := append([]byte{bsonString}, cstr("email")...)
	elem = append(elem, []byte{1, 0, 0, 0, 'x'}...)
	reply := opMsgReply(bdoc(elem))
	bm := &bsonMasker{ctx: context.Background(), masker: mask.Noop{}}
	out, err := transformMessage(bm, reply)
	if err != nil {
		t.Fatalf("best-effort should preserve malformed string: %v", err)
	}
	if !bytes.Equal(out, reply) {
		t.Fatal("best-effort malformed BSON was not preserved byte-identically")
	}
}
