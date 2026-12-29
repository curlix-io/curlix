package mongo

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"sort"
	"testing"
)

func TestZeroValueBSONAllMappedTypes(t *testing.T) {
	want := map[byte]int{
		bsonBool: 1, bsonInt32: 4, bsonInt64: 8, bsonDouble: 8,
		bsonDatetime: 8, bsonDecimal: 16, bsonObjectID: 12,
	}
	for typ, n := range want {
		got := zeroValueBSON(typ)
		if len(got) != n || !bytes.Equal(got, make([]byte, n)) {
			t.Errorf("zeroValueBSON(0x%02x) = % x, want %d zero bytes", typ, got, n)
		}
	}
}

func TestZeroValueBSONUnmappedTypePanics(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("expected panic for unmapped type")
		}
	}()
	_ = zeroValueBSON(bsonString)
}

func TestFieldNamesAndGenericFieldAccessors(t *testing.T) {
	doc, ok := parseDocGeneric(newDoc().
		addString("mechanism", "SCRAM-SHA-256").
		addInt32("conversationId", 7).
		addBinary("payload", []byte("abc")).
		addDouble("ok", 1).
		bytes())
	if !ok {
		t.Fatal("parseDocGeneric failed")
	}
	names := fieldNames(doc)
	sort.Strings(names)
	want := []string{"conversationId", "mechanism", "ok", "payload"}
	if len(names) != len(want) {
		t.Fatalf("fieldNames = %v", names)
	}
	for i := range want {
		if names[i] != want[i] {
			t.Fatalf("fieldNames = %v, want %v", names, want)
		}
	}
	if got := stringField(doc, "mechanism"); got != "SCRAM-SHA-256" {
		t.Fatalf("stringField = %q", got)
	}
	if got := stringField(doc, "conversationId"); got != "" {
		t.Fatalf("stringField wrong type = %q", got)
	}
	if got := stringField(doc, "absent"); got != "" {
		t.Fatalf("stringField absent = %q", got)
	}
	if got := binaryField(doc, "payload"); string(got) != "abc" {
		t.Fatalf("binaryField = %q", got)
	}
	if got := binaryField(doc, "mechanism"); got != nil {
		t.Fatalf("binaryField wrong type = %q", got)
	}
	if v, ok := int32Field(doc, "conversationId"); !ok || v != 7 {
		t.Fatalf("int32Field = %d %v", v, ok)
	}
	if _, ok := int32Field(doc, "ok"); ok {
		t.Fatal("int32Field on double must fail")
	}
	if _, ok := int32Field(doc, "absent"); ok {
		t.Fatal("int32Field absent must fail")
	}
}

func TestBinaryFieldMalformedLengths(t *testing.T) {
	cases := map[string]bsonElem{
		"short":    {typ: bsonBinary, value: []byte{1, 2}},
		"negative": {typ: bsonBinary, value: []byte{0xff, 0xff, 0xff, 0xff, 0}},
		"overrun":  {typ: bsonBinary, value: []byte{9, 0, 0, 0, 0, 'x'}},
	}
	for name, e := range cases {
		if got := binaryField(map[string]bsonElem{"p": e}, "p"); got != nil {
			t.Errorf("%s: binaryField = %q, want nil", name, got)
		}
	}
}

func TestIsNotOKShapes(t *testing.T) {
	mk := func(e bsonElem) map[string]bsonElem { return map[string]bsonElem{"ok": e} }
	double := func(v uint64) bsonElem {
		b := make([]byte, 8)
		binary.LittleEndian.PutUint64(b, v)
		return bsonElem{typ: bsonDouble, value: b}
	}
	int32v := func(v uint32) bsonElem {
		b := make([]byte, 4)
		binary.LittleEndian.PutUint32(b, v)
		return bsonElem{typ: bsonInt32, value: b}
	}
	// Note: double ok is compared as raw bits, so 1.0 (nonzero bits) is OK.
	if isNotOK(mk(double(0x3ff0000000000000))) {
		t.Error("double ok=1.0 must be OK")
	}
	if !isNotOK(mk(double(0))) {
		t.Error("double ok=0 must be not OK")
	}
	if isNotOK(mk(int32v(1))) || !isNotOK(mk(int32v(0))) {
		t.Error("int32 ok shapes wrong")
	}
	if !isNotOK(map[string]bsonElem{}) {
		t.Error("missing ok must be not OK")
	}
	if !isNotOK(mk(bsonElem{typ: bsonString, value: []byte{2, 0, 0, 0, 'x', 0}})) {
		t.Error("string ok must be not OK")
	}
	if !isNotOK(mk(bsonElem{typ: bsonDouble, value: []byte{1}})) {
		t.Error("truncated double ok must be not OK")
	}
	if !isNotOK(mk(bsonElem{typ: bsonInt32, value: []byte{1}})) {
		t.Error("truncated int32 ok must be not OK")
	}
}

func TestErrmsgFieldFallback(t *testing.T) {
	doc, _ := parseDocGeneric(newDoc().addString("errmsg", "boom").bytes())
	if got := errmsgField(doc); got != "boom" {
		t.Fatalf("errmsgField = %q", got)
	}
	if got := errmsgField(map[string]bsonElem{}); got != "unknown error" {
		t.Fatalf("errmsgField empty = %q", got)
	}
	doc, _ = parseDocGeneric(newDoc().addString("errmsg", "").bytes())
	if got := errmsgField(doc); got != "unknown error" {
		t.Fatalf("errmsgField blank = %q", got)
	}
}

func TestParseDocGenericMalformed(t *testing.T) {
	good := newDoc().addString("a", "b").bytes()
	badTerminator := append([]byte(nil), good...)
	badTerminator[len(badTerminator)-1] = 0x01
	badLength := append([]byte(nil), good...)
	binary.LittleEndian.PutUint32(badLength, uint32(len(good)+1))
	unterminatedName := bdoc([]byte{bsonString, 'a', 'b'})
	unknownType := bdoc([]byte{0x7f, 'a', 0x00, 0x01})
	for name, doc := range map[string][]byte{
		"nil": nil, "short": {5, 0, 0, 0}, "badTerminator": badTerminator,
		"badLength": badLength, "unterminatedName": unterminatedName, "unknownType": unknownType,
	} {
		if _, ok := parseDocGeneric(doc); ok {
			t.Errorf("%s: expected ok=false", name)
		}
	}
	if doc, ok := parseDocGeneric(bdoc()); !ok || len(doc) != 0 {
		t.Errorf("empty doc = %v %v", doc, ok)
	}
}

func TestParseCommandDocGenericFraming(t *testing.T) {
	body := newDoc().addString("hello", "x").bytes()
	msg := opMsgRequestMessage(body, 3)
	doc, ok := parseCommandDocGeneric(msg)
	if !ok || stringField(doc, "hello") != "x" {
		t.Fatalf("parse = %v %v", doc, ok)
	}
	// Checksum-present flag: trailing 4 bytes are trimmed before parsing.
	withChecksum := append(append([]byte(nil), msg...), 1, 2, 3, 4)
	binary.LittleEndian.PutUint32(withChecksum[0:4], uint32(len(withChecksum)))
	binary.LittleEndian.PutUint32(withChecksum[16:20], flagChecksumPresent)
	if _, ok := parseCommandDocGeneric(withChecksum); !ok {
		t.Fatal("checksum-framed message must parse")
	}
	// Non-zero first section kind is rejected.
	badKind := append([]byte(nil), msg...)
	badKind[20] = 1
	if _, ok := parseCommandDocGeneric(badKind); ok {
		t.Fatal("section kind 1 first must be rejected")
	}
	if _, ok := parseCommandDocGeneric(msg[:19]); ok {
		t.Fatal("truncated message must be rejected")
	}
	// Declared document length overrunning the message is rejected.
	overrun := append([]byte(nil), msg...)
	binary.LittleEndian.PutUint32(overrun[21:25], uint32(len(body)+10))
	if _, ok := parseCommandDocGeneric(overrun); ok {
		t.Fatal("overrunning document must be rejected")
	}
}

func TestSplitMongoNamespaceShapes(t *testing.T) {
	if db, coll, ok := splitMongoNamespace("app.orders.v2"); !ok || db != "app" || coll != "orders.v2" {
		t.Fatalf("split = %q %q %v", db, coll, ok)
	}
	for _, ns := range []string{"", "nodot", ".orders", "app.", "app.or\x00ders"} {
		if _, _, ok := splitMongoNamespace(ns); ok {
			t.Errorf("splitMongoNamespace(%q) must fail", ns)
		}
	}
}

func TestBulkWriteNamespaceIndexShapes(t *testing.T) {
	if idx, ok := bulkWriteNamespaceIndex(bdoc(eint32("insert", 2))); !ok || idx != 2 {
		t.Fatalf("int32 idx = %d %v", idx, ok)
	}
	if idx, ok := bulkWriteNamespaceIndex(bdoc(eint64("update", 5))); !ok || idx != 5 {
		t.Fatalf("int64 idx = %d %v", idx, ok)
	}
	if idx, ok := bulkWriteNamespaceIndex(bdoc(eint64("delete", 0))); !ok || idx != 0 {
		t.Fatalf("zero idx = %d %v", idx, ok)
	}
	for name, doc := range map[string][]byte{
		"negative32":  bdoc(eint32("insert", -1)),
		"negative64":  bdoc(eint64("insert", -1)),
		"huge64":      bdoc(eint64("insert", 100001)),
		"wrongName":   bdoc(eint32("find", 0)),
		"stringValue": bdoc(estring("insert", "0")),
		"emptyDoc":    bdoc(),
		"short":       {5, 0, 0},
	} {
		if _, ok := bulkWriteNamespaceIndex(doc); ok {
			t.Errorf("%s: expected ok=false", name)
		}
	}
}

func TestParseBSONDocumentArrayShapes(t *testing.T) {
	arr := bdoc(enested(bsonDoc, "0", bdoc(estring("a", "b"))), enested(bsonDoc, "1", bdoc()))
	docs, ok := parseBSONDocumentArray(arr)
	if !ok || len(docs) != 2 {
		t.Fatalf("parse = %d docs %v", len(docs), ok)
	}
	if docs, ok := parseBSONDocumentArray(bdoc()); !ok || len(docs) != 0 {
		t.Fatalf("empty array = %v %v", docs, ok)
	}
	for name, v := range map[string][]byte{
		"wrongIndex": bdoc(enested(bsonDoc, "1", bdoc())),
		"nonDoc":     bdoc(estring("0", "x")),
		"short":      {1, 2},
	} {
		if _, ok := parseBSONDocumentArray(v); ok {
			t.Errorf("%s: expected ok=false", name)
		}
	}
}

func TestParseRawBSONDocumentsShapes(t *testing.T) {
	raw := append(bdoc(estring("a", "b")), bdoc()...)
	docs, ok := parseRawBSONDocuments(raw)
	if !ok || len(docs) != 2 {
		t.Fatalf("parse = %d %v", len(docs), ok)
	}
	if docs, ok := parseRawBSONDocuments(nil); !ok || len(docs) != 0 {
		t.Fatalf("empty = %v %v", docs, ok)
	}
	for name, v := range map[string][]byte{
		"truncatedHeader": {9, 0},
		"overrun":         {50, 0, 0, 0, 0},
		"badTerminator":   {5, 0, 0, 0, 1},
		"tooSmall":        {4, 0, 0, 0},
	} {
		if _, ok := parseRawBSONDocuments(v); ok {
			t.Errorf("%s: expected ok=false", name)
		}
	}
}

func TestParseReplyCursorIDShapes(t *testing.T) {
	cursor := bdoc(eint64("id", 4242), estring("ns", "app.orders"))
	msg := opMsgReply(bdoc(enested(bsonDoc, "cursor", cursor)))
	if id, ok := parseReplyCursorID(msg); !ok || id != 4242 {
		t.Fatalf("cursor id = %d %v", id, ok)
	}
	// No cursor field.
	if _, ok := parseReplyCursorID(opMsgReply(bdoc(estring("ok", "x")))); ok {
		t.Fatal("missing cursor must fail")
	}
	// Cursor id wrong type (int32).
	bad := opMsgReply(bdoc(enested(bsonDoc, "cursor", bdoc(eint32("id", 1)))))
	if _, ok := parseReplyCursorID(bad); ok {
		t.Fatal("int32 cursor id must fail")
	}
	// Cursor not a document.
	bad = opMsgReply(bdoc(estring("cursor", "x")))
	if _, ok := parseReplyCursorID(bad); ok {
		t.Fatal("string cursor must fail")
	}
	if _, ok := parseReplyCursorID(msg[:20]); ok {
		t.Fatal("truncated message must fail")
	}
	// Checksum flag trims the tail.
	withChecksum := append(append([]byte(nil), msg...), 9, 9, 9, 9)
	binary.LittleEndian.PutUint32(withChecksum[0:4], uint32(len(withChecksum)))
	binary.LittleEndian.PutUint32(withChecksum[16:20], flagChecksumPresent)
	if id, ok := parseReplyCursorID(withChecksum); !ok || id != 4242 {
		t.Fatalf("checksum cursor id = %d %v", id, ok)
	}
}

func TestBSONFieldValueShapes(t *testing.T) {
	doc := bdoc(estring("a", "b"), eint32("n", 3))
	v, typ, ok := bsonFieldValue(doc, "n")
	if !ok || typ != bsonInt32 || len(v) != 4 {
		t.Fatalf("field = %v %d %v", v, typ, ok)
	}
	if _, _, ok := bsonFieldValue(doc, "absent"); ok {
		t.Fatal("absent field must fail")
	}
	if _, _, ok := bsonFieldValue([]byte{1, 2}, "a"); ok {
		t.Fatal("short doc must fail")
	}
	// Malformed element before the wanted field fails the whole lookup.
	bad := bdoc([]byte{0x7f, 'x', 0x00, 0x01}, estring("a", "b"))
	if _, _, ok := bsonFieldValue(bad, "a"); ok {
		t.Fatal("malformed preceding element must fail")
	}
}

func TestMechanismUnavailableErrorWraps(t *testing.T) {
	inner := errors.New("nope")
	err := &mechanismUnavailableError{err: inner}
	if err.Error() != "nope" || !errors.Is(err, inner) {
		t.Fatalf("wrapper = %v", err)
	}
	var target *mechanismUnavailableError
	if !errors.As(err, &target) || target != err {
		t.Fatal("errors.As must find mechanismUnavailableError")
	}
}

type failingWriter struct{ err error }

func (w failingWriter) Write([]byte) (int, error) { return 0, w.err }

func TestWriteAndFlushPropagatesErrors(t *testing.T) {
	boom := errors.New("boom")
	rw := bufio.NewReadWriter(bufio.NewReader(bytes.NewReader(nil)), bufio.NewWriter(failingWriter{boom}))
	if err := writeAndFlush(rw, []byte("hello")); err == nil {
		t.Fatal("expected write/flush error")
	}
	var buf bytes.Buffer
	rw = bufio.NewReadWriter(bufio.NewReader(bytes.NewReader(nil)), bufio.NewWriter(&buf))
	if err := writeAndFlush(rw, []byte("hello")); err != nil || buf.String() != "hello" {
		t.Fatalf("writeAndFlush = %v %q", err, buf.String())
	}
}
