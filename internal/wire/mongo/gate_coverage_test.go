package mongo

import (
	"context"
	"encoding/binary"
	"github.com/curlix-io/curlix/internal/statementgate"
	"strings"
	"testing"
)

func TestGateCoverageHelpers(t *testing.T) {
	engine := New().WithStatementGate(gateForTest(t, "5s"))
	if err := engine.checkGate(context.Background(), []byte{1, 2}); err == nil {
		t.Fatal("malformed message must fail closed")
	}
	// gateElements malformed variants.
	for name, doc := range map[string][]byte{
		"short":         {1, 2},
		"bad length":    {9, 0, 0, 0, 0},
		"no terminator": {5, 0, 0, 0, 1},
		"no name end":   bdoc([]byte{bsonString, 'x'}),
		"bad value":     bdoc([]byte{0x63, 'x', 0}),
	} {
		if _, ok := gateElements(doc); ok {
			t.Errorf("%s must not parse", name)
		}
	}
	elems, ok := gateElements(bdoc(eint64("limit", 3), estring("s", "v")))
	if !ok {
		t.Fatal("valid doc")
	}
	if v, found := gateInt(elems, "limit"); !found || v != 3 {
		t.Fatalf("int64 field: %d %v", v, found)
	}
	if _, found := gateInt(elems, "s"); found {
		t.Fatal("string field is not an int")
	}
	if _, found := gateInt(elems, "missing"); found {
		t.Fatal("missing field")
	}
	// gateDocEmpty: invalid nested doc counts as empty (unbounded).
	bad := []gateElem{{name: "q", typ: bsonDoc, value: []byte{5, 0, 0, 0, 1}}}
	if !gateDocEmpty(bad, "q") {
		t.Fatal("invalid filter doc must count as empty")
	}
	if sanitizeIdent("a b/c\nd") != "a?b?c?d" {
		t.Fatal("sanitizeIdent replacements")
	}
	if got := sanitizeIdent(strings.Repeat("a", 200)); len(got) != 128 {
		t.Fatalf("sanitizeIdent bound: %d", len(got))
	}
}

func TestGateCoverageSections(t *testing.T) {
	body := bdoc(estring("find", "users"), estring("$db", "app"))
	good := opMsgRequest(body, 1)
	// Checksum flag: append 4 bytes and set the flag.
	withChecksum := append(append([]byte{}, good...), 0, 0, 0, 0)
	binary.LittleEndian.PutUint32(withChecksum[16:20], flagChecksumPresent)
	binary.LittleEndian.PutUint32(withChecksum[0:4], uint32(len(withChecksum)))
	if _, _, ok := opMsgSections(withChecksum); !ok {
		t.Fatal("checksum message must parse")
	}
	cases := map[string][]byte{}
	// Truncated header/body.
	cases["short"] = good[:10]
	badLen := append([]byte{}, good...)
	binary.LittleEndian.PutUint32(badLen[0:4], 9999)
	cases["bad total length"] = badLen
	// Unknown section kind.
	unk := opMsgRequest(body, 1)
	unk[20] = 9
	cases["unknown section"] = unk
	// Duplicate body section.
	dup := append(append([]byte{}, good...), 0)
	dup = append(dup, body...)
	binary.LittleEndian.PutUint32(dup[0:4], uint32(len(dup)))
	cases["duplicate body"] = dup
	// Duplicate sequence identifier.
	seq := documentSequence("documents", bdoc(estring("x", "y")))
	cases["duplicate sequence"] = opMsgRequestWithSequences(body, 1, seq, seq)
	// Sequence with empty identifier.
	emptyID := documentSequence("", bdoc())
	cases["empty sequence id"] = opMsgRequestWithSequences(body, 1, emptyID)
	// Sequence with malformed document framing.
	badSeq := []byte{1, 9, 0, 0, 0}
	badSeq = append(badSeq, cstr("documents")...)
	badSeq = append(badSeq, 0xff)
	binary.LittleEndian.PutUint32(badSeq[1:5], uint32(len(badSeq)-1))
	cases["malformed sequence doc"] = opMsgRequestWithSequences(body, 1, badSeq)
	// No body section (sequence only).
	noBody := make([]byte, 20)
	binary.LittleEndian.PutUint32(noBody[12:16], opMsg)
	noBody = append(noBody, seq...)
	binary.LittleEndian.PutUint32(noBody[0:4], uint32(len(noBody)))
	cases["no body"] = noBody
	// Truncated section headers.
	truncBody := good[:22]
	binary.LittleEndian.PutUint32(truncBody[0:4], uint32(len(truncBody)))
	cases["truncated body section"] = truncBody
	truncSeq := append(append([]byte{}, good...), 1, 5)
	binary.LittleEndian.PutUint32(truncSeq[0:4], uint32(len(truncSeq)))
	cases["truncated sequence section"] = truncSeq
	oversizeSeq := append(append([]byte{}, good...), 1)
	oversizeSeq = append(oversizeSeq, 0xff, 0xff, 0xff, 0x7f)
	binary.LittleEndian.PutUint32(oversizeSeq[0:4], uint32(len(oversizeSeq)))
	cases["oversize sequence"] = oversizeSeq
	for name, msg := range cases {
		if _, _, ok := opMsgSections(msg); ok {
			t.Errorf("%s must not parse", name)
		}
		if _, err := mongoGateRequest(msg); err == nil {
			t.Errorf("%s must fail closed", name)
		}
	}
}

func TestGateCoverageShapes(t *testing.T) {
	// getMore collection resolution.
	req, err := mongoGateRequest(opMsgRequest(getMoreCommand(42, "users", "app"), 1))
	if err != nil || !strings.Contains(req.Summary, "app.users") {
		t.Fatalf("getMore: %+v %v", req, err)
	}
	// Insert documents as a body array (no sequence).
	docs := bdoc(enested(bsonDoc, "0", bdoc(estring("email", "alice@example.com"))))
	ins := opMsgRequest(bdoc(estring("insert", "users"),
		enested(bsonArray, "documents", docs), estring("$db", "app")), 2)
	req, err = mongoGateRequest(ins)
	if err != nil || !strings.Contains(req.Summary, "documents=1") {
		t.Fatalf("insert array form: %+v %v", req, err)
	}
	// Malformed write entries (bad element type inside entry doc).
	badEntry := bdoc([]byte{0x63, 'q', 0})
	for name, msg := range map[string][]byte{
		"update": opMsgRequestWithSequences(
			bdoc(estring("update", "users"), estring("$db", "app")), 3,
			documentSequence("updates", badEntry)),
		"delete": opMsgRequestWithSequences(
			bdoc(estring("delete", "users"), estring("$db", "app")), 4,
			documentSequence("deletes", badEntry)),
		"bulkWrite": opMsgRequestWithSequences(
			bdoc(eint32("bulkWrite", 1), estring("$db", "admin")), 5,
			documentSequence("ops", badEntry)),
	} {
		if _, err := mongoGateRequest(msg); err == nil {
			t.Errorf("malformed %s entry must fail closed", name)
		}
	}
	// bulkWrite update op with multi/upsert.
	op := bdoc(eint32("update", 0),
		enested(bsonDoc, "filter", bdoc(estring("email", "alice@example.com"))),
		ebool("multi", true), ebool("upsert", true))
	ns := bdoc(estring("ns", "app.users"))
	bulk := opMsgRequestWithSequences(bdoc(eint32("bulkWrite", 1), estring("$db", "admin")), 6,
		documentSequence("ops", op), documentSequence("nsInfo", ns))
	req, err = mongoGateRequest(bulk)
	if err != nil || !strings.Contains(req.Summary, "multi=true") {
		t.Fatalf("bulkWrite update: %+v %v", req, err)
	}
	// No target at all: summary uses "-".
	req, err = mongoGateRequest(opMsgRequest(bdoc(eint32("ping", 1)), 7))
	if err != nil || !strings.Contains(req.Summary, "mongodb ping -") {
		t.Fatalf("ping summary: %+v %v", req, err)
	}
	// Deeply nested shape is unscorable -> fail closed.
	deep := bdoc(estring("x", "y"))
	for i := 0; i < maxGateDepth+2; i++ {
		deep = bdoc(enested(bsonDoc, "a", deep))
	}
	deepMsg := opMsgRequest(bdoc(estring("find", "users"),
		enested(bsonDoc, "filter", deep), estring("$db", "app")), 8)
	if _, err := mongoGateRequest(deepMsg); err == nil {
		t.Fatal("deep shape must fail closed")
	}
	// Deep sequence document also fails closed.
	deepSeq := opMsgRequestWithSequences(bdoc(estring("insert", "users"), estring("$db", "app")), 9,
		documentSequence("documents", deep))
	if _, err := mongoGateRequest(deepSeq); err == nil {
		t.Fatal("deep sequence shape must fail closed")
	}
	// collectOperators budget / malformed direct.
	ops := map[string]bool{}
	budget := 0
	if collectOperators(body0(), 0, &budget, ops) {
		t.Fatal("budget exhaustion must fail")
	}
	budget = 100
	if collectOperators([]byte{5, 0, 0, 0, 1}, 0, &budget, ops) {
		t.Fatal("malformed doc must fail")
	}
	if collectOperators(body0(), maxGateDepth+1, &budget, ops) {
		t.Fatal("depth overflow must fail")
	}
}

func body0() []byte { return bdoc(estring("find", "users")) }

func TestGateCoverageLastBranches(t *testing.T) {
	if !gateDocEmpty(nil, "q") {
		t.Fatal("absent filter is empty")
	}
	if !gateDocEmpty([]gateElem{{name: "q", typ: bsonString}}, "q") {
		t.Fatal("non-document filter is empty")
	}
	// Header-only OP_MSG (no sections).
	hdr := make([]byte, 20)
	binary.LittleEndian.PutUint32(hdr[0:4], 20)
	binary.LittleEndian.PutUint32(hdr[12:16], opMsg)
	if _, _, ok := opMsgSections(hdr); ok {
		t.Fatal("header-only must not parse")
	}
	// Body section with implausible document length.
	bad := opMsgRequest(bdoc(estring("find", "users")), 1)
	binary.LittleEndian.PutUint32(bad[21:25], 3)
	if _, _, ok := opMsgSections(bad); ok {
		t.Fatal("bad body length must not parse")
	}
	// Insert with no documents anywhere.
	req, err := mongoGateRequest(opMsgRequest(
		bdoc(estring("insert", "users"), estring("$db", "app")), 2))
	if err != nil || !strings.Contains(req.Summary, "documents=0") {
		t.Fatalf("empty insert: %+v %v", req, err)
	}
}

// A record-only gate (recording enabled, statement gate not
// configured) forwards an unscorable message instead of refusing
// it; the governing gate above still fails closed.
func TestCheckGateRecordOnlyForwardsUnscorable(t *testing.T) {
	gate, err := statementgate.New(statementgate.Config{
		AllowForceOnly: true, ForceOnlyNoApprover: true, RecordOnly: true,
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	engine := New().WithStatementGate(gate)
	if err := engine.checkGate(context.Background(), []byte{1, 2}); err != nil {
		t.Fatalf("record-only must forward unscorable: %v", err)
	}
}
