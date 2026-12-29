package mongo

import (
	"bytes"
	"encoding/binary"
)

// Legacy handshake support.
//
// Modern drivers (including mongosh) still open a connection with the
// legacy OP_QUERY opcode carrying a hello/isMaster command against
// admin.$cmd, and the server answers with a legacy OP_REPLY holding the
// hello document. Only that exact exchange is supported here: the
// request must be a well-formed hello/isMaster command with no cursor
// semantics, and the reply must be the single hello document answering
// a tracked handshake request. Every other legacy message keeps the
// existing behaviour (rejected in strict mode, forwarded untouched
// otherwise), so application documents can never ride the legacy path
// past masking or the statement gate.

const opReply = 1 // legacy server reply opcode, handshake responses only

// opQuery flags that carry no cursor semantics: slaveOk, noCursorTimeout
// and partial. Tailable/awaitData/exhaust/oplogReplay would turn the
// message into a streaming cursor read and are rejected.
const opQueryHandshakeFlags = 4 | 16 | 128

// parseLegacyHandshake validates one OP_QUERY message as a hello/isMaster
// handshake and returns the command name.
func parseLegacyHandshake(msg []byte) (string, bool) {
	if len(msg) < headerLen+4+1+8+5 || int(binary.LittleEndian.Uint32(msg[:4])) != len(msg) || opcodeOf(msg) != opQuery {
		return "", false
	}
	if flags := int32(binary.LittleEndian.Uint32(msg[16:20])); flags&^opQueryHandshakeFlags != 0 {
		return "", false
	}
	nsEnd := bytes.IndexByte(msg[20:], 0)
	if nsEnd < 0 || string(msg[20:20+nsEnd]) != "admin.$cmd" {
		return "", false
	}
	off := 20 + nsEnd + 1
	if off+8+5 > len(msg) {
		return "", false
	}
	skip := int32(binary.LittleEndian.Uint32(msg[off : off+4]))
	ret := int32(binary.LittleEndian.Uint32(msg[off+4 : off+8]))
	if skip != 0 || (ret != -1 && ret != 1) {
		return "", false
	}
	off += 8
	docLen := int(binary.LittleEndian.Uint32(msg[off : off+4]))
	if docLen < 5 || off+docLen > len(msg) {
		return "", false
	}
	query := msg[off : off+docLen]
	if rest := msg[off+docLen:]; len(rest) > 0 {
		// Optional returnFieldsSelector document must consume the rest.
		if len(rest) < 5 || int(binary.LittleEndian.Uint32(rest[:4])) != len(rest) {
			return "", false
		}
		if _, ok := gateElements(rest); !ok {
			return "", false
		}
	}
	elems, ok := gateElements(query)
	if !ok || len(elems) == 0 {
		return "", false
	}
	name := elems[0].name
	if name != "hello" && name != "isMaster" && name != "ismaster" {
		return "", false
	}
	switch elems[0].typ {
	case bsonInt32, bsonInt64, bsonDouble:
		return name, true
	}
	return "", false
}

// validateLegacyHandshakeReply validates one OP_REPLY as the single hello
// document answering a handshake: no cursor, exactly one document, and
// the hello fields a driver needs (ok plus a primary indicator).
func validateLegacyHandshakeReply(msg []byte) bool {
	if len(msg) < headerLen+20+5 || int(binary.LittleEndian.Uint32(msg[:4])) != len(msg) || opcodeOf(msg) != opReply {
		return false
	}
	// Only the awaitCapable response flag may be set; cursorNotFound and
	// queryFailure mean this is not a successful hello document.
	if flags := int32(binary.LittleEndian.Uint32(msg[16:20])); flags&^8 != 0 {
		return false
	}
	if binary.LittleEndian.Uint64(msg[20:28]) != 0 { // cursorID
		return false
	}
	if binary.LittleEndian.Uint32(msg[28:32]) != 0 { // startingFrom
		return false
	}
	if int32(binary.LittleEndian.Uint32(msg[32:36])) != 1 { // numberReturned
		return false
	}
	elems, ok := gateElements(msg[36:])
	if !ok {
		return false
	}
	okField, hasOK := gateField(elems, "ok")
	if !hasOK || (okField.typ != bsonInt32 && okField.typ != bsonInt64 && okField.typ != bsonDouble) {
		return false
	}
	if _, found := gateField(elems, "isWritablePrimary"); found {
		return true
	}
	_, found := gateField(elems, "ismaster")
	return found
}

// consumeHandshake reports whether msg answers a tracked handshake
// request, consuming the tracking entry so a replay is untracked.
func (bm *bsonMasker) consumeHandshake(msg []byte) bool {
	if bm.tracker == nil || len(msg) < headerLen {
		return false
	}
	responseTo := int32(binary.LittleEndian.Uint32(msg[8:12]))
	bm.tracker.mu.Lock()
	defer bm.tracker.mu.Unlock()
	if !bm.tracker.handshakes[responseTo] {
		return false
	}
	delete(bm.tracker.handshakes, responseTo)
	return true
}
