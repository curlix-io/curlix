package mongo

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/curlix-io/curlix/internal/analyzer"
	"github.com/curlix-io/curlix/internal/safetyrules"
	"github.com/curlix-io/curlix/internal/statementgate"
)

// WithStatementGate returns a copy that scores every OP_MSG command
// and holds write/delete (and unrecognized) commands for local
// approval before forwarding them upstream. Reads are scored and
// audited; a score at/above blockAt refuses any command. Rejection,
// expiry, an unparseable command, or a non-OP_MSG opcode fails
// closed: the message is never forwarded and the session ends.
// Audit records carry hash/score/rules only — never document values.
// nil disables the gate (verbatim forwarding).
func (e *Engine) WithStatementGate(gate *statementgate.Gate) *Engine {
	c := *e
	c.gate = gate
	return &c
}

// checkGate scores one client message and blocks while it is held.
func (e *Engine) checkGate(ctx context.Context, msg []byte) error {
	if e.gate == nil {
		return nil
	}
	req, err := mongoGateRequest(msg)
	if err != nil {
		if e.gate.RecordOnly() {
			return e.gate.RecordUnscorable("mongodb", msg)
		}
		return err
	}
	return e.gate.CheckRequest(ctx, req)
}

type gateElem struct {
	name  string
	typ   byte
	value []byte
}

// gateElements walks one BSON document in order, validating framing.
func gateElements(doc []byte) ([]gateElem, bool) {
	if len(doc) < 5 || int(binary.LittleEndian.Uint32(doc)) != len(doc) || doc[len(doc)-1] != 0 {
		return nil, false
	}
	body := doc[4 : len(doc)-1]
	var out []gateElem
	for off := 0; off < len(body); {
		typ := body[off]
		off++
		end := bytes.IndexByte(body[off:], 0)
		if end < 0 {
			return nil, false
		}
		name := string(body[off : off+end])
		off += end + 1
		n, err := valueLen(typ, body[off:])
		if err != nil || n < 0 || off+n > len(body) {
			return nil, false
		}
		out = append(out, gateElem{name: name, typ: typ, value: body[off : off+n]})
		off += n
	}
	return out, true
}

func gateField(elems []gateElem, name string) (gateElem, bool) {
	for _, e := range elems {
		if e.name == name {
			return e, true
		}
	}
	return gateElem{}, false
}

func gateBool(elems []gateElem, name string) bool {
	e, ok := gateField(elems, name)
	return ok && e.typ == bsonBool && len(e.value) == 1 && e.value[0] != 0
}

func gateInt(elems []gateElem, name string) (int64, bool) {
	e, ok := gateField(elems, name)
	if !ok {
		return 0, false
	}
	switch e.typ {
	case bsonInt32:
		if len(e.value) == 4 {
			return int64(int32(binary.LittleEndian.Uint32(e.value))), true
		}
	case bsonInt64:
		if len(e.value) == 8 {
			return int64(binary.LittleEndian.Uint64(e.value)), true
		}
	}
	return 0, false
}

// gateDocEmpty reports whether a document field is absent or {}.
func gateDocEmpty(elems []gateElem, name string) bool {
	e, ok := gateField(elems, name)
	if !ok || e.typ != bsonDoc {
		return true
	}
	inner, valid := gateElements(e.value)
	return !valid || len(inner) == 0
}

// opMsgSections validates an OP_MSG and returns its body document
// plus document sequences keyed by identifier.
func opMsgSections(msg []byte) ([]byte, map[string][][]byte, bool) {
	if len(msg) < headerLen+4 || int(binary.LittleEndian.Uint32(msg[:4])) != len(msg) || opcodeOf(msg) != opMsg {
		return nil, nil, false
	}
	end := len(msg)
	if binary.LittleEndian.Uint32(msg[16:20])&flagChecksumPresent != 0 {
		end -= 4
	}
	if end < 21 {
		return nil, nil, false
	}
	var body []byte
	seqs := map[string][][]byte{}
	for off := 20; off < end; {
		kind := msg[off]
		off++
		switch kind {
		case 0:
			if body != nil || off+4 > end {
				return nil, nil, false
			}
			dl := int(binary.LittleEndian.Uint32(msg[off : off+4]))
			if dl < 5 || off+dl > end {
				return nil, nil, false
			}
			body = msg[off : off+dl]
			off += dl
		case 1:
			if off+4 > end {
				return nil, nil, false
			}
			ss := int(binary.LittleEndian.Uint32(msg[off : off+4]))
			if ss < 5 || off+ss > end {
				return nil, nil, false
			}
			sec := msg[off+4 : off+ss]
			idEnd := bytes.IndexByte(sec, 0)
			if idEnd <= 0 {
				return nil, nil, false
			}
			id := string(sec[:idEnd])
			if _, dup := seqs[id]; dup {
				return nil, nil, false
			}
			docs, valid := parseRawBSONDocuments(sec[idEnd+1:])
			if !valid {
				return nil, nil, false
			}
			seqs[id] = docs
			off += ss
		default:
			return nil, nil, false
		}
	}
	if body == nil {
		return nil, nil, false
	}
	return body, seqs, true
}

// gateDocs returns write-operation documents from a document sequence
// or, failing that, a BSON array field of the same name.
func gateDocs(elems []gateElem, seqs map[string][][]byte, name string) [][]byte {
	if docs, ok := seqs[name]; ok {
		return docs
	}
	if e, ok := gateField(elems, name); ok && e.typ == bsonArray {
		docs, valid := parseBSONDocumentArray(e.value)
		if valid {
			return docs
		}
	}
	return nil
}

const (
	maxGateElements = 100000
	maxGateDepth    = 64
)

// collectOperators walks documents/arrays collecting $-key names
// only. It fails when the shape exceeds the walk bounds, so an
// unscorable command fails closed instead of slipping past.
func collectOperators(doc []byte, depth int, budget *int, ops map[string]bool) bool {
	if depth > maxGateDepth {
		return false
	}
	elems, ok := gateElements(doc)
	if !ok {
		return false
	}
	for _, e := range elems {
		*budget--
		if *budget < 0 {
			return false
		}
		if strings.HasPrefix(e.name, "$") {
			ops[e.name] = true
		}
		if e.typ == bsonDoc || e.typ == bsonArray {
			if !collectOperators(e.value, depth+1, budget, ops) {
				return false
			}
		}
	}
	return true
}

// sanitizeIdent keeps an identifier safe for an approver summary /
// audit-adjacent display: bounded length, no control characters.
func sanitizeIdent(s string) string {
	var b strings.Builder
	for _, r := range s {
		if b.Len() >= 128 {
			break
		}
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
			r == '.', r == '_', r == '-', r == '$':
			b.WriteRune(r)
		default:
			b.WriteByte('?')
		}
	}
	return b.String()
}

// mongoGateRequest builds the scored, value-free gate request for one
// client OP_MSG. Any shape it cannot parse is an error (fail closed).
func mongoGateRequest(msg []byte) (statementgate.Request, error) {
	if name, ok := parseLegacyHandshake(msg); ok {
		return statementgate.Request{Protocol: "mongodb", Summary: "mongodb " + name}, nil
	}
	if opcodeOf(msg) != opMsg {
		return statementgate.Request{}, fmt.Errorf("mongo: statement gate rejects unsupported client opcode %d", opcodeOf(msg))
	}
	body, seqs, ok := opMsgSections(msg)
	if !ok {
		return statementgate.Request{}, errors.New("mongo: statement gate rejects malformed OP_MSG command")
	}
	elems, ok := gateElements(body)
	if !ok || len(elems) == 0 {
		return statementgate.Request{}, errors.New("mongo: statement gate rejects malformed command document")
	}
	name := elems[0].name
	shape := analyzer.MongoShape{Name: name}
	db := ""
	if e, found := gateField(elems, "$db"); found && e.typ == bsonString {
		db = readBSONString(e.value)
	}
	if elems[0].typ == bsonString {
		shape.Collection = readBSONString(elems[0].value)
	}
	if name == "getMore" {
		if e, found := gateField(elems, "collection"); found && e.typ == bsonString {
			shape.Collection = readBSONString(e.value)
		}
	}

	switch name {
	case "insert":
		shape.Documents = len(gateDocs(elems, seqs, "documents"))
	case "update":
		docs := gateDocs(elems, seqs, "updates")
		shape.Documents = len(docs)
		for _, doc := range docs {
			entry, valid := gateElements(doc)
			if !valid {
				return statementgate.Request{}, errors.New("mongo: statement gate rejects malformed update entry")
			}
			if gateDocEmpty(entry, "q") {
				shape.Unbounded = true
			}
			if gateBool(entry, "multi") {
				shape.Multi = true
			}
			if gateBool(entry, "upsert") {
				shape.Upsert = true
			}
		}
	case "delete":
		docs := gateDocs(elems, seqs, "deletes")
		shape.Documents = len(docs)
		for _, doc := range docs {
			entry, valid := gateElements(doc)
			if !valid {
				return statementgate.Request{}, errors.New("mongo: statement gate rejects malformed delete entry")
			}
			if gateDocEmpty(entry, "q") {
				shape.Unbounded = true
			}
			if limit, found := gateInt(entry, "limit"); !found || limit == 0 {
				shape.Multi = true
			}
		}
	case "find":
		if gateDocEmpty(elems, "filter") {
			if limit, found := gateInt(elems, "limit"); !found || limit == 0 {
				shape.Unbounded = true
			}
		}
	case "findAndModify":
		shape.Remove = gateBool(elems, "remove")
		shape.Upsert = gateBool(elems, "upsert")
		shape.Unbounded = gateDocEmpty(elems, "query")
	case "bulkWrite":
		docs := gateDocs(elems, seqs, "ops")
		shape.Documents = len(docs)
		for _, doc := range docs {
			entry, valid := gateElements(doc)
			if !valid || len(entry) == 0 {
				return statementgate.Request{}, errors.New("mongo: statement gate rejects malformed bulkWrite operation")
			}
			switch entry[0].name {
			case "delete":
				shape.BulkDeletes++
			case "update":
				shape.BulkUpdates++
			}
			if gateDocEmpty(entry, "filter") && entry[0].name != "insert" {
				// Only count an explicitly present empty filter as
				// unbounded; a missing filter field is malformed for
				// update/delete and the upstream would reject it, but
				// holding it is the safe side either way.
				shape.Unbounded = true
			}
			if gateBool(entry, "multi") {
				shape.Multi = true
			}
			if gateBool(entry, "upsert") {
				shape.Upsert = true
			}
		}
		if nsDocs := gateDocs(elems, seqs, "nsInfo"); len(nsDocs) > 0 {
			if entry, valid := gateElements(nsDocs[0]); valid {
				if e, found := gateField(entry, "ns"); found && e.typ == bsonString {
					if nsDB, coll, found := splitMongoNamespace(readBSONString(e.value)); found {
						db, shape.Collection = nsDB, coll
					}
				}
			}
		}
	}

	ops := map[string]bool{}
	budget := maxGateElements
	if !collectOperators(body, 0, &budget, ops) {
		return statementgate.Request{}, errors.New("mongo: statement gate rejects unscorable command shape")
	}
	for _, docs := range seqs {
		for _, doc := range docs {
			if !collectOperators(doc, 0, &budget, ops) {
				return statementgate.Request{}, errors.New("mongo: statement gate rejects unscorable command shape")
			}
		}
	}
	for op := range ops {
		shape.Operators = append(shape.Operators, op)
	}
	sort.Strings(shape.Operators)

	force := analyzer.Action("")
	if analyzer.MongoWriteCommand(name) {
		force = analyzer.ActionHold
	}
	for _, op := range shape.Operators {
		if op == "$out" || op == "$merge" {
			force = analyzer.ActionHold
		}
	}
	target := sanitizeIdent(db)
	if shape.Collection != "" {
		if target != "" {
			target += "."
		}
		target += sanitizeIdent(shape.Collection)
	}
	if target == "" {
		target = "-"
	}
	summary := fmt.Sprintf("mongodb %s %s documents=%d multi=%t unbounded=%t operators=%s",
		sanitizeIdent(name), target, shape.Documents, shape.Multi, shape.Unbounded,
		strings.Join(shape.Operators, ","))
	// Typed Safety Rules judge the collection as a table (read for
	// read commands, write otherwise, matching the force-hold
	// classification). Document values stay out of the rule engine:
	// pii rules do not scan MongoDB payloads.
	access := safetyrules.AccessRead
	if analyzer.MongoWriteCommand(name) {
		access = safetyrules.AccessWrite
	}
	var tables []safetyrules.TableRef
	if shape.Collection != "" {
		tables = []safetyrules.TableRef{{Name: target, Access: access}}
	}
	return statementgate.Request{
		Protocol: "mongodb",
		Summary:  summary,
		Hash:     statementgate.HashBytes(msg),
		Risk:     analyzer.AnalyzeMongo(shape),
		Force:    force,
		Tables:   tables,
		Metadata: map[string]string{"command": name, "collection": shape.Collection},
	}, nil
}
