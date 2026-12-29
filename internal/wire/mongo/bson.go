package mongo

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/curlix-io/curlix/internal/mask"
	"github.com/curlix-io/curlix/internal/wire"
)

// BSON element type bytes (subset we need to know to walk values).
const (
	bsonDouble    = 0x01
	bsonString    = 0x02
	bsonDoc       = 0x03
	bsonArray     = 0x04
	bsonBinary    = 0x05
	bsonUndefined = 0x06
	bsonObjectID  = 0x07
	bsonBool      = 0x08
	bsonDatetime  = 0x09
	bsonNull      = 0x0A
	bsonRegex     = 0x0B
	bsonDBPointer = 0x0C
	bsonJS        = 0x0D
	bsonSymbol    = 0x0E
	bsonCodeScope = 0x0F
	bsonInt32     = 0x10
	bsonTimestamp = 0x11
	bsonInt64     = 0x12
	bsonDecimal   = 0x13
	bsonMinKey    = 0xFF
	bsonMaxKey    = 0x7F
)

var errBadBSON = errors.New("malformed bson")

// bsonTypeKind maps a subset of BSON scalar type bytes to mask.TypeKind, letting PathOverlay
// substitute a type-valid placeholder for a *confirmed* label's redaction request on a non-string
// field — see docs/PATH_LABEL_IDENTITY_GAPS_DESIGN.md's Gap B. Deliberately a strict subset of the
// scalar types valueLen recognizes: bsonRegex, bsonDBPointer, bsonJS/bsonCodeScope, bsonBinary,
// bsonTimestamp, bsonNull/bsonUndefined/bsonMinKey/bsonMaxKey have no entry on purpose — they're
// either never real user data (an internal replication Timestamp, a MinKey/MaxKey sentinel), have
// no meaningful "redacted" placeholder (Binary's subtype-specific payload), or their fixed-width
// zero value has no natural interpretation worth committing to. Only types present here are ever
// routed through masking at all (see result()); everything else keeps today's behavior of passing
// straight through.
var bsonTypeKind = map[byte]mask.TypeKind{
	bsonBool:     mask.TypeKindBool,
	bsonInt32:    mask.TypeKindNumeric,
	bsonInt64:    mask.TypeKindNumeric,
	bsonDouble:   mask.TypeKindNumeric,
	bsonDecimal:  mask.TypeKindNumeric,
	bsonDatetime: mask.TypeKindDate,
	bsonObjectID: mask.TypeKindObjectID,
}

// zeroValueBSON returns a fixed-width, all-zero BSON-encoded placeholder for typ — the value
// substituted in place of a redacted scalar's original bytes. Zero-filled rather than
// content-derived because, unlike Postgres/MySQL's text-protocol placeholders (a decimal digit
// string a client re-parses), a BSON scalar's bytes ARE the value in its native binary encoding:
// there is no separate "encode this placeholder" step, so the placeholder must already be a valid
// instance of the type — an all-zero int32/int64/double/datetime is 0, a zeroed ObjectID is the
// conventional "empty" sentinel client BSON libraries already special-case for a missing id, and
// false is the zero-valued bool. Panics if typ isn't a key of bsonTypeKind — callers only ever
// reach this after confirming a bsonTypeKind entry exists, so this is a programmer-error guard, not
// a runtime condition callers need to check for.
func zeroValueBSON(typ byte) []byte {
	switch typ {
	case bsonBool:
		return []byte{0x00}
	case bsonInt32:
		return make([]byte, 4)
	case bsonInt64, bsonDouble, bsonDatetime:
		return make([]byte, 8)
	case bsonDecimal:
		return make([]byte, 16)
	case bsonObjectID:
		return make([]byte, 12)
	default:
		panic(fmt.Sprintf("mongo: zeroValueBSON called for unmapped type 0x%02x", typ))
	}
}

// bsonMasker walks BSON documents and masks the string field values inside query result batches.
// Masking reuses the row masker (overlay by field name + remote masker on content), one string at a time.
// recorder, when non-nil, receives only the output byte count for each transformed result document.
// It never receives BSON document content.
type bsonMasker struct {
	strictMasking bool
	ctx           context.Context
	masker        mask.Masker
	recorder      wire.Recorder
	// tracker resolves the current reply's requestID to a database/collection learned from the
	// matching client request, for objectID below. nil (e.g. in unit tests exercising transformMessage
	// directly) behaves as "always unresolved" — same as a client request that failed to parse.
	tracker *requestTracker
	// orgID scopes curObjectID's result the same way mysql's Engine.orgID does; empty disables
	// path-scoped-label ObjectID resolution without otherwise affecting masking.
	orgID string
	// curCommand and curFieldPath describe the matching request's response shape, when known.
	curCommand   string
	curFieldPath string
	// curObjectID is resolved once per reply message (see transformMessage, which calls
	// resolveObjectID before descending into the body) so cursor/batch/result, deep in the
	// recursion, can read the shared value without threading it through every call or re-resolving
	// (and thus re-consuming) the tracker entry per document in a batch.
	curObjectID string
	// curBulkNamespaces maps bulkWrite operation indexes to their target collection identities.
	// It is populated from the matching request and retained across getMore cursor batches.
	curBulkNamespaces  []collectionInfo
	curBulkWriteCursor bool
	// collector, when non-nil, receives every free-text string field's pre-mask value keyed by
	// curObjectID/path, feeding an AI classifier's sample buffer
	// (internal/pathlabel/trafficsampler) instead of requiring a second, dedicated read-only DSN to
	// sample from (see docs/AI_PATH_LABELLING_DESIGN.md §5.2). nil leaves this a no-op, exactly as
	// before this feature existed.
	collector sampleCollector
}

// sampleCollector matches trafficsampler.Buffer's Observe method — kept as a local interface so this
// package doesn't import internal/pathlabel/trafficsampler just for a method set.
type sampleCollector interface {
	Observe(objectID, fieldPath, value string)
}

// resolveObjectID resolves and caches the tenant-scoped identifier mask.Column.ObjectID carries for
// this reply, e.g. "org1:mongo:app:orders". It prefers the tracked request identity and falls back
// to cursor.ns when the request command was not recognized. It remains empty only when orgID is
// unset or neither source yields a database/collection. Must be called exactly once per reply
// message, before nested masking, since requestTracker.resolve consumes the tracked entry.
func (m *bsonMasker) resolveObjectID(responseTo int32, reply []byte) {
	// Consume the request entry even when tenant scoping is disabled; otherwise the bounded
	// tracker would retain every request until arbitrary eviction.
	var info collectionInfo
	var ok bool
	if m.tracker != nil {
		info, ok = m.tracker.resolve(responseTo)
	}
	m.curCommand = ""
	m.curFieldPath = ""
	m.curBulkNamespaces = nil
	m.curBulkWriteCursor = false
	if ok {
		if info.command == "bulkWrite" {
			m.curBulkWriteCursor = true
			m.curBulkNamespaces = info.bulkNamespaces
			if m.tracker != nil {
				if cursorID, found := parseReplyCursorID(reply); found && cursorID != 0 {
					m.tracker.setBulkCursor(cursorID, info.bulkNamespaces)
				}
			}
		} else if info.command == "getMore" && info.cursorID != 0 {
			m.curBulkWriteCursor = strings.HasPrefix(info.collection, "$cmd.bulkWrite")
			if m.tracker != nil {
				if cursorID, found := parseReplyCursorID(reply); found {
					m.curBulkNamespaces = m.tracker.resolveBulkCursor(info.cursorID, cursorID, cursorID == 0)
				}
			}
		}
	}
	if ok {
		m.curCommand = info.command
		m.curFieldPath = info.fieldPath
	}
	if m.orgID == "" || (info.command == "getMore" && (len(m.curBulkNamespaces) > 0 || strings.HasPrefix(info.collection, "$cmd."))) {
		m.curObjectID = ""
		return
	}
	// A cursor reply carries its fully qualified namespace even when the request used a command
	// shape we do not yet recognize. Prefer the request-derived identity when available; use the
	// server-provided cursor namespace only as a fallback.
	if !ok || info.collection == "" {
		info, ok = parseReplyNamespace(reply)
	}
	if !ok || info.db == "" || info.collection == "" {
		m.curObjectID = ""
		return
	}
	m.curObjectID = m.orgID + ":mongo:" + info.db + ":" + info.collection
}

// dbCommands is the set of top-level command names whose first string value identifies the
// target collection. It includes cursor-producing commands and known non-cursor response shapes
// handled by body (findAndModify, distinct, and mapReduce). Commands not in this set (hello,
// isMaster, ping, endSessions, ...) remain unresolved because they do not identify a user collection.
var dbCommands = map[string]bool{
	"find": true, "aggregate": true, "count": true, "distinct": true,
	"insert": true, "update": true, "delete": true, "findAndModify": true, "mapReduce": true,
	// Collection-scoped metadata and maintenance commands. Their first string argument is
	// the collection name, and their replies may contain collection-specific metadata.
	"listIndexes": true, "createIndexes": true, "dropIndexes": true,
	"collStats": true, "validate": true, "compact": true, "collMod": true,
	"convertToCapped": true,
}

// parseCommandInfo best-effort extracts the target database/collection from a client OP_MSG
// command message, read-only (never mutates msg). Returns ok=false on anything it doesn't
// recognize — malformed BSON, a non-command opcode, or a command outside dbCommands/getMore/bulkWrite —
// which callers treat identically to "collection unknown," never as an error.
// parseCommandName returns the first BSON field name in an OP_MSG body document after
// validating the complete body document. Strict proxying uses it to distinguish known control
// commands from commands whose result shape has no masking identity.
func parseCommandName(msg []byte) (string, bool) {
	if len(msg) < headerLen+4+1+5 || int(binary.LittleEndian.Uint32(msg[:4])) != len(msg) || opcodeOf(msg) != opMsg {
		return "", false
	}
	flags := binary.LittleEndian.Uint32(msg[16:20])
	end := len(msg)
	if flags&flagChecksumPresent != 0 {
		end -= 4
	}
	if end < 25 || msg[20] != 0 {
		return "", false
	}
	docLen := int(binary.LittleEndian.Uint32(msg[21:25]))
	if docLen < 5 || 21+docLen > end {
		return "", false
	}
	doc := msg[21 : 21+docLen]
	if int(binary.LittleEndian.Uint32(doc[:4])) != len(doc) || doc[len(doc)-1] != 0 {
		return "", false
	}
	body := doc[4 : len(doc)-1]
	command := ""
	for off := 0; off < len(body); {
		typ := body[off]
		off++
		nameEnd := bytes.IndexByte(body[off:], 0)
		if nameEnd < 0 {
			return "", false
		}
		name := string(body[off : off+nameEnd])
		off += nameEnd + 1
		valueLenBytes, err := valueLen(typ, body[off:])
		if err != nil || valueLenBytes < 0 || off+valueLenBytes > len(body) {
			return "", false
		}
		if command == "" {
			command = name
		}
		off += valueLenBytes
	}
	return command, command != ""
}

func parseCommandInfo(msg []byte) (collectionInfo, bool) {
	if len(msg) < headerLen+4+1+5 || int(binary.LittleEndian.Uint32(msg[:4])) != len(msg) || opcodeOf(msg) != opMsg {
		return collectionInfo{}, false
	}
	flags := binary.LittleEndian.Uint32(msg[16:20])
	end := len(msg)
	if flags&flagChecksumPresent != 0 {
		end -= 4
	}
	if end < 21 || msg[20] != 0 { // first section must be kind 0 (body document)
		return collectionInfo{}, false
	}
	if end < 25 {
		return collectionInfo{}, false
	}
	dl := int(binary.LittleEndian.Uint32(msg[21:25]))
	if dl < 5 || 21+dl > end {
		return collectionInfo{}, false
	}
	body := msg[21 : 21+dl]
	if command, ok := parseCommandName(msg); ok && command == "bulkWrite" {
		return parseBulkWriteCommand(msg, body)
	}
	return parseCommandDoc(body)
}

// parseCommandDoc reads a command body document's top-level fields to find its collection — the
// first key's string value when that key names a command in dbCommands (find/aggregate/...), or the
// "collection" string field getMore carries instead (its first key, "getMore", holds a cursor id,
// not a name) — and its "$db" string field.
func parseCommandDoc(doc []byte) (collectionInfo, bool) {
	if len(doc) < 5 {
		return collectionInfo{}, false
	}
	total := int(binary.LittleEndian.Uint32(doc))
	if total != len(doc) || doc[total-1] != 0x00 {
		return collectionInfo{}, false
	}
	body := doc[4 : total-1]

	var info collectionInfo
	var commandName string
	var cursorID int64
	first := true
	off := 0
	for off < len(body) {
		typ := body[off]
		off++
		nend := bytes.IndexByte(body[off:], 0x00)
		if nend < 0 {
			return collectionInfo{}, false
		}
		name := string(body[off : off+nend])
		off += nend + 1

		vlen, err := valueLen(typ, body[off:])
		if err != nil || off+vlen > len(body) {
			return collectionInfo{}, false
		}
		value := body[off : off+vlen]
		off += vlen

		if first {
			commandName = name
			info.command = name
			if typ == bsonString && dbCommands[name] {
				info.collection = readBSONString(value)
			} else if name == "getMore" && typ == bsonInt64 && len(value) == 8 {
				cursorID = int64(binary.LittleEndian.Uint64(value))
			}
		} else if commandName == "getMore" && typ == bsonString && name == "collection" {
			info.collection = readBSONString(value)
		} else if commandName == "distinct" && typ == bsonString && name == "key" {
			info.fieldPath = readBSONString(value)
		}
		if typ == bsonString && name == "$db" {
			info.db = readBSONString(value)
		}
		first = false
	}
	if commandName == "getMore" {
		if cursorID == 0 {
			return collectionInfo{}, false
		}
		info.cursorID = cursorID
	}
	if info.collection == "" || info.db == "" {
		return collectionInfo{}, false
	}
	return info, true
}

// parseBulkWriteCommand resolves the operation-index -> namespace mapping used by MongoDB 8.0
// bulkWrite result cursors. The command may carry ops/nsInfo as OP_MSG document sequences (normal
// driver path) or as BSON arrays (e.g. auto-encrypted path). Any missing, malformed, or out-of-range
// mapping leaves the whole request unresolved; callers never guess a collection.
func parseBulkWriteCommand(msg, body []byte) (collectionInfo, bool) {
	if len(body) < 5 || int(binary.LittleEndian.Uint32(body)) != len(body) {
		return collectionInfo{}, false
	}
	info := collectionInfo{command: "bulkWrite"}
	if dbValue, typ, ok := bsonFieldValue(body, "$db"); ok && typ == bsonString {
		info.db = readBSONString(dbValue)
	}
	var nsDocs, opDocs [][]byte
	bodyNS, nsType, hasBodyNS := bsonFieldValue(body, "nsInfo")
	bodyOps, opsType, hasBodyOps := bsonFieldValue(body, "ops")
	if hasBodyNS != hasBodyOps || (hasBodyNS && (nsType != bsonArray || opsType != bsonArray)) {
		return collectionInfo{}, false
	}
	if hasBodyNS {
		var valid bool
		nsDocs, valid = parseBSONDocumentArray(bodyNS)
		if !valid {
			return collectionInfo{}, false
		}
		opDocs, valid = parseBSONDocumentArray(bodyOps)
		if !valid {
			return collectionInfo{}, false
		}
	}
	seqNS, seqOps, ok := parseBulkWriteSequences(msg)
	if !ok {
		return collectionInfo{}, false
	}
	if hasBodyNS {
		if len(seqNS) != 0 || len(seqOps) != 0 {
			return collectionInfo{}, false
		}
	} else {
		nsDocs, opDocs = seqNS, seqOps
	}
	if info.db == "" || len(nsDocs) == 0 || len(nsDocs) > 100000 || len(opDocs) == 0 || len(opDocs) > 100000 {
		return collectionInfo{}, false
	}
	namespaces := make([]collectionInfo, len(nsDocs))
	for i, doc := range nsDocs {
		v, typ, found := bsonFieldValue(doc, "ns")
		if !found || typ != bsonString {
			return collectionInfo{}, false
		}
		ns := readBSONString(v)
		db, coll, found := splitMongoNamespace(ns)
		if !found {
			return collectionInfo{}, false
		}
		namespaces[i] = collectionInfo{db: db, collection: coll}
	}
	info.bulkNamespaces = make([]collectionInfo, len(opDocs))
	for i, doc := range opDocs {
		idx, found := bulkWriteNamespaceIndex(doc)
		if !found || idx < 0 || idx >= len(namespaces) {
			return collectionInfo{}, false
		}
		info.bulkNamespaces[i] = namespaces[idx]
	}
	return info, true
}

func splitMongoNamespace(ns string) (db, collection string, ok bool) {
	dot := strings.IndexByte(ns, '.')
	if dot <= 0 || dot == len(ns)-1 || strings.ContainsRune(ns, '\x00') {
		return "", "", false
	}
	return ns[:dot], ns[dot+1:], true
}

func bulkWriteNamespaceIndex(doc []byte) (int, bool) {
	if len(doc) < 5 || int(binary.LittleEndian.Uint32(doc)) != len(doc) || doc[len(doc)-1] != 0 {
		return 0, false
	}
	body := doc[4 : len(doc)-1]
	if len(body) < 1 {
		return 0, false
	}
	typ := body[0]
	nameEnd := bytes.IndexByte(body[1:], 0)
	if nameEnd < 0 {
		return 0, false
	}
	name := string(body[1 : 1+nameEnd])
	if name != "insert" && name != "update" && name != "delete" {
		return 0, false
	}
	value := body[2+nameEnd:]
	if typ == bsonInt32 && len(value) >= 4 {
		idx := int(int32(binary.LittleEndian.Uint32(value[:4])))
		return idx, idx >= 0
	}
	if typ == bsonInt64 && len(value) >= 8 {
		idx64 := int64(binary.LittleEndian.Uint64(value[:8]))
		if idx64 >= 0 && idx64 <= 100000 {
			return int(idx64), true
		}
	}
	return 0, false
}

// parseBSONDocumentArray validates and extracts every document in a BSON array value.
func parseBSONDocumentArray(value []byte) ([][]byte, bool) {
	if len(value) < 5 || int(binary.LittleEndian.Uint32(value)) != len(value) || value[len(value)-1] != 0 {
		return nil, false
	}
	body := value[4 : len(value)-1]
	var docs [][]byte
	for off, expected := 0, 0; off < len(body); expected++ {
		typ := body[off]
		off++
		end := bytes.IndexByte(body[off:], 0)
		if end < 0 || string(body[off:off+end]) != strconv.Itoa(expected) {
			return nil, false
		}
		off += end + 1
		n, err := valueLen(typ, body[off:])
		if err != nil || off+n > len(body) || typ != bsonDoc {
			return nil, false
		}
		docs = append(docs, body[off:off+n])
		off += n
	}
	return docs, true
}

// parseBulkWriteSequences extracts the nsInfo and ops document sequences from an OP_MSG.
func parseBulkWriteSequences(msg []byte) (nsDocs, opDocs [][]byte, ok bool) {
	if len(msg) < headerLen+4 || opcodeOf(msg) != opMsg || int(binary.LittleEndian.Uint32(msg[:4])) != len(msg) {
		return nil, nil, false
	}
	end := len(msg)
	if binary.LittleEndian.Uint32(msg[16:20])&flagChecksumPresent != 0 {
		if end < 24 {
			return nil, nil, false
		}
		end -= 4
	}
	seenNS, seenOps := false, false
	for off := 20; off < end; {
		kind := msg[off]
		off++
		switch kind {
		case 0:
			if off+4 > end {
				return nil, nil, false
			}
			dl := int(binary.LittleEndian.Uint32(msg[off : off+4]))
			if dl < 5 || off+dl > end {
				return nil, nil, false
			}
			off += dl
		case 1:
			if off+4 > end {
				return nil, nil, false
			}
			ss := int(binary.LittleEndian.Uint32(msg[off : off+4]))
			if ss < 5 || off+ss > end {
				return nil, nil, false
			}
			seq := msg[off+4 : off+ss]
			idEnd := bytes.IndexByte(seq, 0)
			if idEnd < 0 {
				return nil, nil, false
			}
			id := string(seq[:idEnd])
			docs, valid := parseRawBSONDocuments(seq[idEnd+1:])
			if !valid {
				return nil, nil, false
			}
			switch id {
			case "nsInfo":
				if seenNS {
					return nil, nil, false
				}
				seenNS, nsDocs = true, docs
			case "ops":
				if seenOps {
					return nil, nil, false
				}
				seenOps, opDocs = true, docs
			}
			off += ss
		default:
			return nil, nil, false
		}
	}
	return nsDocs, opDocs, true
}

func parseRawBSONDocuments(raw []byte) ([][]byte, bool) {
	var docs [][]byte
	for off := 0; off < len(raw); {
		if off+4 > len(raw) {
			return nil, false
		}
		dl := int(binary.LittleEndian.Uint32(raw[off : off+4]))
		if dl < 5 || off+dl > len(raw) || raw[off+dl-1] != 0 {
			return nil, false
		}
		docs = append(docs, raw[off:off+dl])
		off += dl
	}
	return docs, true
}

// parseReplyCursorID returns cursor.id from the first OP_MSG body document, when present.
func parseReplyCursorID(msg []byte) (int64, bool) {
	if len(msg) < headerLen+5 || opcodeOf(msg) != opMsg || int(binary.LittleEndian.Uint32(msg[:4])) != len(msg) || msg[20] != 0 {
		return 0, false
	}
	end := len(msg)
	if binary.LittleEndian.Uint32(msg[16:20])&flagChecksumPresent != 0 {
		end -= 4
	}
	if end < 25 {
		return 0, false
	}
	dl := int(binary.LittleEndian.Uint32(msg[21:25]))
	if dl < 5 || 21+dl > end {
		return 0, false
	}
	cursor, typ, ok := bsonFieldValue(msg[21:21+dl], "cursor")
	if !ok || typ != bsonDoc {
		return 0, false
	}
	id, typ, ok := bsonFieldValue(cursor, "id")
	if !ok || typ != bsonInt64 || len(id) != 8 {
		return 0, false
	}
	return int64(binary.LittleEndian.Uint64(id)), true
}

// readBSONString reads a BSON string value (int32 length + bytes + NUL), returning "" on any
// malformed input rather than an error — callers already treat "" as "unresolved."
func readBSONString(value []byte) string {
	if len(value) < 5 {
		return ""
	}
	l := int(binary.LittleEndian.Uint32(value))
	if l < 1 || 4+l > len(value) || value[4+l-1] != 0 {
		return ""
	}
	return string(value[4 : 4+l-1])
}

// parseReplyNamespace extracts cursor.ns from an OP_MSG reply. Unlike request parsing, this is a
// server-provided fallback: MongoDB cursor replies identify their namespace as "database.collection",
// allowing path labels to resolve even when the corresponding command shape was not recognized.
// The namespace is trusted only as identity metadata; the original request and reply bytes are
// never modified by this parser.
func parseReplyNamespace(msg []byte) (collectionInfo, bool) {
	if len(msg) < headerLen+4+1+5 || int(binary.LittleEndian.Uint32(msg[:4])) != len(msg) || opcodeOf(msg) != opMsg {
		return collectionInfo{}, false
	}
	flags := binary.LittleEndian.Uint32(msg[16:20])
	end := len(msg)
	if flags&flagChecksumPresent != 0 {
		end -= 4
	}

	for off := 20; off < end; {
		kind := msg[off]
		off++
		switch kind {
		case 0: // body document
			if off+4 > end {
				return collectionInfo{}, false
			}
			dl := int(binary.LittleEndian.Uint32(msg[off : off+4]))
			if dl < 5 || off+dl > end {
				return collectionInfo{}, false
			}
			body := msg[off : off+dl]
			cursor, typ, ok := bsonFieldValue(body, "cursor")
			if ok && typ == bsonDoc {
				nsValue, nsType, found := bsonFieldValue(cursor, "ns")
				if found && nsType == bsonString {
					ns := readBSONString(nsValue)
					if dot := strings.IndexByte(ns, '.'); dot > 0 && dot < len(ns)-1 {
						collection := ns[dot+1:]
						// Command cursors such as listCollections and collectionless aggregate use
						// db.$cmd.<command>; this is not a user collection identity.
						if collection == "$cmd" || strings.HasPrefix(collection, "$cmd.") {
							return collectionInfo{}, false
						}
						return collectionInfo{db: ns[:dot], collection: collection}, true
					}
				}
			}
			off += dl
		case 1: // document sequence: [int32 size][identifier cstring][documents...]
			if off+4 > end {
				return collectionInfo{}, false
			}
			ss := int(binary.LittleEndian.Uint32(msg[off : off+4]))
			if ss < 4 || off+ss > end {
				return collectionInfo{}, false
			}
			off += ss
		default:
			return collectionInfo{}, false
		}
	}
	return collectionInfo{}, false
}

// bsonFieldValue returns the raw encoded value and BSON type for a named field in a document.
// It validates the document and each traversed element before returning a slice into doc.
func bsonFieldValue(doc []byte, wanted string) ([]byte, byte, bool) {
	if len(doc) < 5 || int(binary.LittleEndian.Uint32(doc[:4])) != len(doc) || doc[len(doc)-1] != 0 {
		return nil, 0, false
	}
	body := doc[4 : len(doc)-1]
	for off := 0; off < len(body); {
		typ := body[off]
		off++
		nameEnd := bytes.IndexByte(body[off:], 0)
		if nameEnd < 0 {
			return nil, 0, false
		}
		name := string(body[off : off+nameEnd])
		off += nameEnd + 1
		n, err := valueLen(typ, body[off:])
		if err != nil || n < 0 || off+n > len(body) {
			return nil, 0, false
		}
		value := body[off : off+n]
		if name == wanted {
			return value, typ, true
		}
		off += n
	}
	return nil, 0, false
}

type elemFn func(typ byte, name string, value []byte) ([]byte, error)

// rewriteDoc walks a complete BSON document (4-byte length prefix .. trailing 0x00) and rebuilds it,
// passing each element's value through fn. Lengths are recomputed so callers may grow/shrink values.
func rewriteDoc(doc []byte, fn elemFn) ([]byte, error) {
	if len(doc) < 5 {
		return nil, errBadBSON
	}
	total := int(binary.LittleEndian.Uint32(doc))
	if total != len(doc) || doc[total-1] != 0x00 {
		return nil, errBadBSON
	}
	body := doc[4 : total-1]

	out := make([]byte, 4, len(doc))
	off := 0
	for off < len(body) {
		typ := body[off]
		off++
		nend := bytes.IndexByte(body[off:], 0x00)
		if nend < 0 {
			return nil, errBadBSON
		}
		name := string(body[off : off+nend])
		nameBytes := body[off : off+nend+1] // includes the null terminator
		off += nend + 1

		vlen, err := valueLen(typ, body[off:])
		if err != nil {
			return nil, err
		}
		if off+vlen > len(body) {
			return nil, errBadBSON
		}
		value := body[off : off+vlen]
		off += vlen

		nv, err := fn(typ, name, value)
		if err != nil {
			return nil, err
		}
		out = append(out, typ)
		out = append(out, nameBytes...)
		out = append(out, nv...)
	}
	out = append(out, 0x00)
	binary.LittleEndian.PutUint32(out[0:4], uint32(len(out)))
	return out, nil
}

// valueLen returns the byte length of a BSON value of the given type at the start of b.
func valueLen(typ byte, b []byte) (int, error) {
	le32 := func() (int, bool) {
		if len(b) < 4 {
			return 0, false
		}
		return int(binary.LittleEndian.Uint32(b)), true
	}
	switch typ {
	case bsonDouble, bsonDatetime, bsonTimestamp, bsonInt64:
		return 8, nil
	case bsonInt32:
		return 4, nil
	case bsonObjectID:
		return 12, nil
	case bsonBool:
		return 1, nil
	case bsonNull, bsonUndefined, bsonMinKey, bsonMaxKey:
		return 0, nil
	case bsonDecimal:
		return 16, nil
	case bsonString, bsonJS, bsonSymbol:
		l, ok := le32()
		if !ok || l < 1 || 4+l > len(b) || b[4+l-1] != 0 {
			return 0, errBadBSON
		}
		return 4 + l, nil
	case bsonBinary:
		l, ok := le32()
		if !ok || l < 0 {
			return 0, errBadBSON
		}
		return 4 + 1 + l, nil // length + subtype + bytes
	case bsonDoc, bsonArray, bsonCodeScope:
		l, ok := le32()
		if !ok || l < 5 {
			return 0, errBadBSON
		}
		return l, nil
	case bsonDBPointer:
		l, ok := le32()
		if !ok || l < 1 || 4+l+12 > len(b) || b[4+l-1] != 0 {
			return 0, errBadBSON
		}
		return 4 + l + 12, nil
	case bsonRegex:
		a := bytes.IndexByte(b, 0x00)
		if a < 0 {
			return 0, errBadBSON
		}
		c := bytes.IndexByte(b[a+1:], 0x00)
		if c < 0 {
			return 0, errBadBSON
		}
		return a + 1 + c + 1, nil
	default:
		return 0, errBadBSON
	}
}

// body masks only known result-bearing fields in a reply body: cursor batches, findAndModify's
// returned document, distinct scalar values, and mapReduce inline results. Protocol/auth fields
// and unrelated status metadata are left untouched.
func (m *bsonMasker) body(doc []byte) ([]byte, error) {
	return rewriteDoc(doc, func(typ byte, name string, value []byte) ([]byte, error) {
		switch {
		case typ == bsonDoc && name == "cursor":
			return m.cursor(value)
		case m.curCommand == "findAndModify" && typ == bsonDoc && name == "value":
			return m.result(value, "")
		case m.curCommand == "distinct" && typ == bsonArray && name == "values":
			return m.distinctValues(value, m.curFieldPath)
		case m.curCommand == "mapReduce" && typ == bsonArray && name == "results":
			return m.batch(value)
		case typ == bsonString && (name == "errmsg" || name == "message"):
			return m.maskString(name, name, value)
		case typ == bsonArray && name == "writeErrors":
			return m.batch(value)
		case typ == bsonDoc && (name == "writeConcernError" || name == "errInfo"):
			return m.result(value, name)
		default:
			return value, nil
		}
	})
}

// distinctValues masks scalar values returned by MongoDB's distinct command using the requested
// dotted key as their resolved path. Document/array values are recursively masked too.
func (m *bsonMasker) distinctValues(arr []byte, fieldPath string) ([]byte, error) {
	return rewriteDoc(arr, func(typ byte, name string, value []byte) ([]byte, error) {
		path := fieldPath
		if path == "" {
			path = name
		}
		fieldName := path
		if dot := strings.LastIndexByte(fieldName, '.'); dot >= 0 {
			fieldName = fieldName[dot+1:]
		}
		switch {
		case typ == bsonString:
			return m.maskString(fieldName, path, value)
		case typ == bsonDoc || typ == bsonArray:
			return m.resultDepth(value, path, 0)
		default:
			if _, ok := bsonTypeKind[typ]; ok {
				return m.maskScalar(fieldName, path, typ, value)
			}
			if m.strictMasking && strictUnsupportedBSONValueType(typ) {
				return nil, fmt.Errorf("mongo: strict masking cannot inspect BSON value type 0x%02x at path %q", typ, path)
			}
			return value, nil
		}
	})
}

func (m *bsonMasker) cursor(doc []byte) ([]byte, error) {
	return rewriteDoc(doc, func(typ byte, name string, value []byte) ([]byte, error) {
		if typ == bsonArray && (name == "firstBatch" || name == "nextBatch") {
			if len(m.curBulkNamespaces) > 0 {
				return m.batchWithBulkNamespaces(value)
			}
			return m.batch(value)
		}
		return value, nil
	})
}

// batchWithBulkNamespaces masks each bulkWrite result using the namespace selected by its
// response idx field. MongoDB's result cursor preserves operation indexes across firstBatch and
// nextBatch, so the same mapping applies to every getMore until cursor exhaustion.
func (m *bsonMasker) batchWithBulkNamespaces(arr []byte) ([]byte, error) {
	return rewriteDoc(arr, func(typ byte, _ string, value []byte) ([]byte, error) {
		if typ != bsonDoc {
			if m.strictMasking {
				return nil, errors.New("mongo: strict masking rejects non-document bulkWrite result")
			}
			return value, nil
		}
		idxValue, idxType, found := bsonFieldValue(value, "idx")
		if !found || idxType != bsonInt32 || len(idxValue) != 4 {
			if m.strictMasking {
				return nil, errors.New("mongo: strict masking rejects bulkWrite result without a valid idx")
			}
		}
		previous := m.curObjectID
		m.curObjectID = ""
		if found && idxType == bsonInt32 && len(idxValue) == 4 {
			idx := int(int32(binary.LittleEndian.Uint32(idxValue)))
			if idx < 0 || idx >= len(m.curBulkNamespaces) {
				if m.strictMasking {
					return nil, errors.New("mongo: strict masking rejects bulkWrite result with an unknown idx")
				}
			} else {
				ns := m.curBulkNamespaces[idx]
				if m.orgID != "" && ns.db != "" && ns.collection != "" {
					m.curObjectID = m.orgID + ":mongo:" + ns.db + ":" + ns.collection
				}
			}
		}
		masked, err := m.bulkWriteResult(value)
		m.curObjectID = previous
		if err != nil {
			return value, err
		}
		if m.recorder != nil {
			m.recorder.RecordOutput(len(masked))
		}
		return masked, nil
	})
}

// bulkWriteResult masks data-bearing result fields while preserving the command's structural
// fields. In particular idx is required by drivers to associate each result with its operation;
// changing it would corrupt result semantics even if a field label happened to use that name.
func (m *bsonMasker) bulkWriteResult(doc []byte) ([]byte, error) {
	return rewriteDoc(doc, func(typ byte, name string, value []byte) ([]byte, error) {
		switch name {
		case "ok", "idx", "code", "n", "nModified", "keyPattern":
			return value, nil
		case "errmsg", "message":
			if typ == bsonString {
				return m.maskString(name, name, value)
			}
		case "errInfo", "keyValue", "upserted":
			if typ == bsonDoc || typ == bsonArray {
				return m.resultDepth(value, name, 1)
			}
		}
		switch typ {
		case bsonString:
			return m.maskString(name, name, value)
		case bsonDoc, bsonArray:
			return m.resultDepth(value, name, 1)
		default:
			if _, ok := bsonTypeKind[typ]; ok {
				return m.maskScalar(name, name, typ, value)
			}
			return value, nil
		}
	})
}

// batch masks each result document inside a firstBatch/nextBatch array (array keys are "0","1",...),
// and — when a recorder is attached — records only the resulting byte count, never document content.
func (m *bsonMasker) batch(arr []byte) ([]byte, error) {
	return rewriteDoc(arr, func(typ byte, _ string, value []byte) ([]byte, error) {
		if typ != bsonDoc {
			return value, nil
		}
		masked, err := m.result(value, "")
		if err != nil {
			return value, err
		}
		if m.recorder != nil {
			m.recorder.RecordOutput(len(masked))
		}
		return masked, nil
	})
}

func renderTopLevelDoc(doc []byte) string {
	// Tolerant diagnostic rendering: malformed values render as placeholders instead of
	// aborting the whole document (rewriteDoc/valueLen now reject malformed strings).
	if len(doc) < 5 || int(binary.LittleEndian.Uint32(doc)) != len(doc) || doc[len(doc)-1] != 0 {
		return "<malformed>"
	}
	body := doc[4 : len(doc)-1]
	var b strings.Builder
	first := true
	for off := 0; off < len(body); {
		typ := body[off]
		off++
		nend := bytes.IndexByte(body[off:], 0)
		if nend < 0 {
			break
		}
		name := string(body[off : off+nend])
		off += nend + 1
		vlen, err := valueLen(typ, body[off:])
		if err != nil || off+vlen > len(body) {
			if !first {
				b.WriteString(", ")
			}
			b.WriteString(name + "=")
			if typ == bsonString || typ == bsonJS || typ == bsonSymbol {
				b.WriteString("<string>")
			} else {
				b.WriteString("<malformed>")
			}
			break
		}
		value := body[off : off+vlen]
		off += vlen
		if !first {
			b.WriteString(", ")
		}
		first = false
		b.WriteString(name)
		b.WriteByte('=')
		switch typ {
		case bsonString, bsonJS, bsonSymbol:
			l := int(binary.LittleEndian.Uint32(value))
			b.Write(value[4 : 4+l-1])
		case bsonDoc, bsonArray:
			b.WriteString("<nested>")
		case bsonNull, bsonUndefined:
			b.WriteString("NULL")
		default:
			fmt.Fprintf(&b, "<%d bytes>", len(value))
		}
	}
	return b.String()
}

// maxBSONNestingDepth caps how many levels deep result recurses into nested docs/arrays, matching
// MongoDB's own server-side BSON depth limit. Without this, a document nesting a near-empty
// sub-document (~8 bytes) recursively fits millions of levels inside the wire message's own
// maxMessageBytes cap — each level costs Go stack frames in rewriteDoc/result, so an unbounded depth
// drives a stack-overflow *fatal error* well before that byte budget is exhausted. Unlike a panic,
// Go's runtime cannot recover from a stack overflow (see wire.SafeGo's doc comment), so this has to
// be prevented by construction rather than caught after the fact.
const maxBSONNestingDepth = 100

// strictUnsupportedBSONValueType identifies valid BSON value types that can carry opaque or
// string-like application data but do not yet have a safe masking/re-encoding path. Best-effort
// mode preserves them byte-for-byte; strict mode must reject them rather than silently claiming
// that every value in a result document was inspected. Fixed metadata/sentinel types (null,
// undefined, timestamp, MinKey, MaxKey) are intentionally not included.
func strictUnsupportedBSONValueType(typ byte) bool {
	switch typ {
	case bsonBinary, bsonRegex, bsonDBPointer, bsonJS, bsonSymbol, bsonCodeScope:
		return true
	default:
		return false
	}
}

// errBSONTooDeep is returned when a document nests more than maxBSONNestingDepth levels deep.
var errBSONTooDeep = errors.New("mongo: bson document nesting exceeds limit")

// result masks every string field in a result document, recursing into nested docs/arrays. path is
// the dotted, index-erased resolved path to doc itself ("" at the top level, then e.g. "profile" for
// a nested doc under it), matching internal/pathlabel/docpath's path convention so PathOverlay's
// (ObjectID, Path) lookups behave the same for the wire proxy as for the dbquery exec path.
func (m *bsonMasker) result(doc []byte, path string) ([]byte, error) {
	return m.resultDepth(doc, path, 0)
}

func (m *bsonMasker) resultDepth(doc []byte, path string, depth int) ([]byte, error) {
	if depth > maxBSONNestingDepth {
		return nil, errBSONTooDeep
	}
	return rewriteDoc(doc, func(typ byte, name string, value []byte) ([]byte, error) {
		switch typ {
		case bsonString:
			return m.maskString(name, joinPath(path, name), value)
		case bsonDoc, bsonArray:
			return m.resultDepth(value, joinPath(path, name), depth+1)
		default:
			fieldPath := joinPath(path, name)
			if _, ok := bsonTypeKind[typ]; ok {
				return m.maskScalar(name, fieldPath, typ, value)
			}
			if m.strictMasking && strictUnsupportedBSONValueType(typ) {
				return nil, fmt.Errorf("mongo: strict masking cannot inspect BSON value type 0x%02x at path %q", typ, fieldPath)
			}
			return value, nil
		}
	})
}

func joinPath(path, key string) string {
	if path == "" {
		return key
	}
	return path + "." + key
}

// maskScalar runs a single non-string BSON scalar value (bool/int32/int64/double/decimal128/
// datetime/objectId — see bsonTypeKind) through the masker with Text:true, FreeText:false, and the
// mapped TypeKind, so mask.Remote and Overlay both skip it (FreeText gates them off, same as every
// typed column in every engine) while PathOverlay's confirmed-label path still runs — see
// docs/PATH_LABEL_IDENTITY_GAPS_DESIGN.md's Gap B.
//
// PathOverlay returns a plain-string placeholder token (its typeValidPlaceholder table is written
// for SQL's text-protocol wire format), which is never a valid direct substitute for value's
// fixed-width BSON binary encoding — so this method only uses PathOverlay's response as a redact/
// don't-redact signal (did the bytes change at all?) and, on redact, substitutes zeroValueBSON(typ)
// — a real, fixed-width, zero-valued instance of the field's own BSON type — rather than the
// literal token bytes PathOverlay returned.
func (m *bsonMasker) maskScalar(name, path string, typ byte, value []byte) ([]byte, error) {
	cols := []mask.Column{{Name: name, Path: path, ObjectID: m.curObjectID, Text: true, FreeText: false, TypeKind: bsonTypeKind[typ]}}
	out, err := m.masker.MaskRow(m.ctx, cols, [][]byte{append([]byte(nil), value...)})
	if err != nil {
		return value, err
	}
	if len(out) != 1 || out[0] == nil || bytes.Equal(out[0], value) {
		return value, nil
	}
	return zeroValueBSON(typ), nil
}

// maskString runs a single BSON string value (int32 length + bytes + NUL) through the masker. A
// masker failure (e.g. mask.ErrMaskerUnavailable in strict mode) propagates as an error so the
// caller aborts the connection instead of forwarding the raw value; a malformed BSON length or a
// clean "nothing to mask" result is not an error.
func (m *bsonMasker) maskString(name, path string, value []byte) ([]byte, error) {
	if len(value) < 5 {
		if m.strictMasking {
			return nil, errBadBSON
		}
		return value, nil
	}
	l := int(binary.LittleEndian.Uint32(value))
	if l < 1 || 4+l > len(value) || value[4+l-1] != 0 {
		if m.strictMasking {
			return nil, errBadBSON
		}
		return value, nil
	}
	s := value[4 : 4+l-1] // exclude trailing NUL
	if m.collector != nil && m.curObjectID != "" {
		m.collector.Observe(m.curObjectID, path, string(s))
	}
	cols := []mask.Column{{Name: name, Path: path, ObjectID: m.curObjectID, Text: true, FreeText: true}}
	out, err := m.masker.MaskRow(m.ctx, cols, [][]byte{append([]byte(nil), s...)})
	if err != nil {
		return value, err
	}
	if len(out) != 1 || out[0] == nil || bytes.Equal(out[0], s) {
		return value, nil
	}
	nv := make([]byte, 4, 4+len(out[0])+1)
	binary.LittleEndian.PutUint32(nv, uint32(len(out[0])+1))
	nv = append(nv, out[0]...)
	nv = append(nv, 0x00)
	return nv, nil
}
