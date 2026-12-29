package mongo

import (
	"context"
	"encoding/binary"
	"testing"
)

func unsupportedBSONElementBeforeAfter(name string, typ byte) []byte {
	e := []byte{typ}
	e = append(e, cstr(name)...)
	switch typ {
	case bsonBinary:
		e = append(e, 3, 0, 0, 0, 0x00, 0x41, 0x42, 0x43)
	case bsonRegex:
		e = append(e, cstr("synthetic-pattern")...)
		e = append(e, cstr("i")...)
	case bsonDBPointer:
		ns := []byte("app.users")
		var n [4]byte
		binary.LittleEndian.PutUint32(n[:], uint32(len(ns)+1))
		e = append(e, n[:]...)
		e = append(e, ns...)
		e = append(e, 0)
		e = append(e, make([]byte, 12)...)
	case bsonJS, bsonSymbol:
		value := []byte("synthetic-value")
		var n [4]byte
		binary.LittleEndian.PutUint32(n[:], uint32(len(value)+1))
		e = append(e, n[:]...)
		e = append(e, value...)
		e = append(e, 0)
	case bsonCodeScope:
		code := []byte("synthetic-code")
		scope := bdoc()
		codeLen := 4 + len(code) + 1
		totalLen := 4 + codeLen + len(scope)
		var n [4]byte
		binary.LittleEndian.PutUint32(n[:], uint32(totalLen))
		e = append(e, n[:]...)
		binary.LittleEndian.PutUint32(n[:], uint32(len(code)+1))
		e = append(e, n[:]...)
		e = append(e, code...)
		e = append(e, 0)
		e = append(e, scope...)
	}
	return e
}

func TestMongoStrictRejectsUnmaskableBSONBeforeAfter(t *testing.T) {
	types := []struct {
		name string
		typ  byte
	}{
		{name: "binary", typ: bsonBinary},
		{name: "regex", typ: bsonRegex},
		{name: "dbpointer", typ: bsonDBPointer},
		{name: "javascript", typ: bsonJS},
		{name: "symbol", typ: bsonSymbol},
		{name: "code-with-scope", typ: bsonCodeScope},
	}
	for _, tc := range types {
		t.Run(tc.name, func(t *testing.T) {
			doc := bdoc(unsupportedBSONElementBeforeAfter("field", tc.typ))
			bm := &bsonMasker{ctx: context.Background(), strictMasking: true}
			if _, err := bm.result(doc, ""); err == nil {
				t.Logf("PASSTHROUGH strict-unmaskable-bson type=%s", tc.name)
				t.Fatalf("strict mode did not reject BSON type %s", tc.name)
			}
			t.Logf("STRICT_REJECTED strict-unmaskable-bson type=%s", tc.name)
		})
	}
}

func TestMongoBestEffortPreservesUnmaskableBSONBeforeAfter(t *testing.T) {
	types := []struct {
		name string
		typ  byte
	}{
		{name: "binary", typ: bsonBinary},
		{name: "regex", typ: bsonRegex},
		{name: "dbpointer", typ: bsonDBPointer},
		{name: "javascript", typ: bsonJS},
		{name: "symbol", typ: bsonSymbol},
		{name: "code-with-scope", typ: bsonCodeScope},
	}
	for _, tc := range types {
		t.Run(tc.name, func(t *testing.T) {
			doc := bdoc(unsupportedBSONElementBeforeAfter("field", tc.typ))
			bm := &bsonMasker{ctx: context.Background()}
			got, err := bm.result(doc, "")
			if err != nil {
				t.Fatalf("best-effort must preserve valid BSON type %s: %v", tc.name, err)
			}
			if string(got) != string(doc) {
				t.Fatalf("best-effort must preserve BSON type %s byte-for-byte", tc.name)
			}
			t.Logf("PASSTHROUGH best-effort-unmaskable-bson type=%s", tc.name)
		})
	}
}
