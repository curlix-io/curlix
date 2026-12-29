package mongo

import (
	"encoding/binary"
	"testing"
)

func opQueryMessage(ns string, flags, skip, ret int32, query, selector []byte, requestID int32) []byte {
	msg := make([]byte, 16)
	binary.LittleEndian.PutUint32(msg[4:8], uint32(requestID))
	binary.LittleEndian.PutUint32(msg[12:16], opQuery)
	var f [4]byte
	binary.LittleEndian.PutUint32(f[:], uint32(flags))
	msg = append(msg, f[:]...)
	msg = append(msg, cstr(ns)...)
	binary.LittleEndian.PutUint32(f[:], uint32(skip))
	msg = append(msg, f[:]...)
	binary.LittleEndian.PutUint32(f[:], uint32(ret))
	msg = append(msg, f[:]...)
	msg = append(msg, query...)
	msg = append(msg, selector...)
	binary.LittleEndian.PutUint32(msg[0:4], uint32(len(msg)))
	return msg
}

func opReplyMessage(flags int32, cursorID int64, from, returned int32, doc []byte, responseTo int32) []byte {
	msg := make([]byte, 16)
	binary.LittleEndian.PutUint32(msg[8:12], uint32(responseTo))
	binary.LittleEndian.PutUint32(msg[12:16], opReply)
	var f [8]byte
	binary.LittleEndian.PutUint32(f[:4], uint32(flags))
	msg = append(msg, f[:4]...)
	binary.LittleEndian.PutUint64(f[:], uint64(cursorID))
	msg = append(msg, f[:]...)
	binary.LittleEndian.PutUint32(f[:4], uint32(from))
	msg = append(msg, f[:4]...)
	binary.LittleEndian.PutUint32(f[:4], uint32(returned))
	msg = append(msg, f[:4]...)
	msg = append(msg, doc...)
	binary.LittleEndian.PutUint32(msg[0:4], uint32(len(msg)))
	return msg
}

func helloQuery() []byte {
	return bdoc(eint32("hello", 1), estring("client", "x"))
}

func helloReplyDoc() []byte {
	return bdoc(ebool("isWritablePrimary", true), eint32("maxBsonObjectSize", 16777216), eint32("ok", 1))
}

func TestParseLegacyHandshake(t *testing.T) {
	valid := opQueryMessage("admin.$cmd", 0, 0, -1, helloQuery(), nil, 1)
	if name, ok := parseLegacyHandshake(valid); !ok || name != "hello" {
		t.Fatalf("valid hello: %q %v", name, ok)
	}
	for _, cmd := range []string{"isMaster", "ismaster"} {
		msg := opQueryMessage("admin.$cmd", 4, 0, 1, bdoc(eint32(cmd, 1)), bdoc(eint32("ok", 1)), 2)
		if name, ok := parseLegacyHandshake(msg); !ok || name != cmd {
			t.Fatalf("valid %s with selector: %q %v", cmd, name, ok)
		}
	}
	bad := map[string][]byte{
		"short":          {1, 2, 3},
		"wrong ns":       opQueryMessage("app.customers", 0, 0, -1, helloQuery(), nil, 1),
		"cursor flags":   opQueryMessage("admin.$cmd", 2, 0, -1, helloQuery(), nil, 1),
		"skip":           opQueryMessage("admin.$cmd", 0, 1, -1, helloQuery(), nil, 1),
		"return many":    opQueryMessage("admin.$cmd", 0, 0, 10, helloQuery(), nil, 1),
		"find command":   opQueryMessage("admin.$cmd", 0, 0, -1, bdoc(estring("find", "customers")), nil, 1),
		"non-numeric":    opQueryMessage("admin.$cmd", 0, 0, -1, bdoc(estring("hello", "1")), nil, 1),
		"empty query":    opQueryMessage("admin.$cmd", 0, 0, -1, bdoc(), nil, 1),
		"bad selector":   opQueryMessage("admin.$cmd", 0, 0, -1, helloQuery(), []byte{9, 9, 9, 9, 9}, 1),
		"trailing junk":  opQueryMessage("admin.$cmd", 0, 0, -1, helloQuery(), []byte{1, 2}, 1),
		"no terminator":  opQueryMessage("admin.$cmd", 0, 0, -1, helloQuery(), nil, 1)[:24],
		"truncated body": opQueryMessage("admin.$cmd", 0, 0, -1, helloQuery(), nil, 1)[:30],
	}
	// Fix length fields on truncated cases so framing checks are what reject them.
	for _, key := range []string{"no terminator", "truncated body"} {
		binary.LittleEndian.PutUint32(bad[key][0:4], uint32(len(bad[key])))
	}
	lengthLie := opQueryMessage("admin.$cmd", 0, 0, -1, helloQuery(), nil, 1)
	binary.LittleEndian.PutUint32(lengthLie[0:4], uint32(len(lengthLie)+4))
	bad["length lie"] = lengthLie
	for label, msg := range bad {
		if name, ok := parseLegacyHandshake(msg); ok {
			t.Fatalf("%s must be rejected, got %q", label, name)
		}
	}
}

func TestValidateLegacyHandshakeReply(t *testing.T) {
	if !validateLegacyHandshakeReply(opReplyMessage(8, 0, 0, 1, helloReplyDoc(), 1)) {
		t.Fatal("valid hello reply rejected")
	}
	legacy := bdoc(ebool("ismaster", true), eint32("ok", 1))
	if !validateLegacyHandshakeReply(opReplyMessage(0, 0, 0, 1, legacy, 1)) {
		t.Fatal("valid ismaster reply rejected")
	}
	bad := map[string][]byte{
		"short":         {1, 2, 3},
		"failure flag":  opReplyMessage(2, 0, 0, 1, helloReplyDoc(), 1),
		"cursor":        opReplyMessage(0, 42, 0, 1, helloReplyDoc(), 1),
		"starting from": opReplyMessage(0, 0, 1, 1, helloReplyDoc(), 1),
		"two docs":      opReplyMessage(0, 0, 0, 2, helloReplyDoc(), 1),
		"missing ok":    opReplyMessage(0, 0, 0, 1, bdoc(ebool("isWritablePrimary", true)), 1),
		"ok string":     opReplyMessage(0, 0, 0, 1, bdoc(ebool("isWritablePrimary", true), estring("ok", "1")), 1),
		"app document":  opReplyMessage(0, 0, 0, 1, bdoc(estring("email", "a@example.com"), eint32("ok", 1)), 1),
		"malformed doc": opReplyMessage(0, 0, 0, 1, []byte{9, 9, 9, 9, 0}, 1),
	}
	for label, msg := range bad {
		if validateLegacyHandshakeReply(msg) {
			t.Fatalf("%s must be rejected", label)
		}
	}
}

func TestLegacyHandshakeStrictGateAndTransform(t *testing.T) {
	hello := opQueryMessage("admin.$cmd", 0, 0, -1, helloQuery(), nil, 77)
	strict := &Engine{strictMasking: true}
	if err := strict.checkStrict(hello); err != nil {
		t.Fatalf("strict must accept handshake: %v", err)
	}
	find := opQueryMessage("app.$cmd", 0, 0, -1, bdoc(estring("find", "customers")), nil, 78)
	if err := strict.checkStrict(find); err == nil {
		t.Fatal("strict must reject legacy find")
	}
	req, err := mongoGateRequest(hello)
	if err != nil || req.Risk.Score != 0 || req.Force != "" {
		t.Fatalf("gate hello: %+v %v", req, err)
	}
	if _, err := mongoGateRequest(find); err == nil {
		t.Fatal("gate must reject legacy find")
	}

	tracker := newRequestTracker()
	tracker.observe(hello)
	reply := opReplyMessage(8, 0, 0, 1, helloReplyDoc(), 77)
	bm := &bsonMasker{strictMasking: true, tracker: tracker}
	out, err := transformMessage(bm, reply)
	if err != nil || string(out) != string(reply) {
		t.Fatalf("tracked hello reply must pass strict: %v", err)
	}
	// Consumed: the same reply again is untracked and rejected.
	if _, err := transformMessage(bm, reply); err == nil {
		t.Fatal("untracked OP_REPLY must be rejected in strict mode")
	}
	// Tracked but invalid reply (application document) is rejected.
	tracker.observe(hello)
	appReply := opReplyMessage(0, 0, 0, 1, bdoc(estring("email", "a@example.com"), eint32("ok", 1)), 77)
	if _, err := transformMessage(bm, appReply); err == nil {
		t.Fatal("invalid tracked OP_REPLY must be rejected in strict mode")
	}
	// Non-strict keeps legacy passthrough.
	loose := &bsonMasker{tracker: newRequestTracker()}
	if out, err := transformMessage(loose, appReply); err != nil || string(out) != string(appReply) {
		t.Fatalf("non-strict legacy passthrough: %v", err)
	}
}

func TestLegacyHandshakeTrackerBound(t *testing.T) {
	tracker := newRequestTracker()
	for i := 0; i < maxTrackedRequests+2; i++ {
		tracker.observe(opQueryMessage("admin.$cmd", 0, 0, -1, helloQuery(), nil, int32(i+1)))
	}
	if len(tracker.handshakes) > maxTrackedRequests {
		t.Fatalf("handshake map unbounded: %d", len(tracker.handshakes))
	}
}
