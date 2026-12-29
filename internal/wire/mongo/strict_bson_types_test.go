package mongo

import (
	"context"
	"encoding/binary"
	"testing"
)

func unsupportedBSONElement(name string, typ byte) []byte {
	e := []byte{typ}
	e = append(e, cstr(name)...)
	switch typ {
	case bsonBinary:
		e = append(e, 3, 0, 0, 0, 0x00, 0x41, 0x42, 0x43)
	case bsonRegex:
		e = append(e, cstr("secret@example.com")...)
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
		value := []byte("secret@example.com")
		var n [4]byte
		binary.LittleEndian.PutUint32(n[:], uint32(len(value)+1))
		e = append(e, n[:]...)
		e = append(e, value...)
		e = append(e, 0)
	case bsonCodeScope:
		code := []byte("secret@example.com")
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

func TestResult_StrictRejectsUnmaskableBSONValueTypes(t *testing.T) {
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
			doc := bdoc(unsupportedBSONElement("sensitive", tc.typ))
			bm := &bsonMasker{ctx: context.Background(), strictMasking: true}
			if _, err := bm.result(doc, ""); err == nil {
				t.Fatalf("strict mode must reject unmaskable BSON type 0x%02x", tc.typ)
			}
		})
	}
	t.Log("STRICT_REJECTED unmaskable-bson-types")
}

func TestResult_BestEffortPreservesUnmaskableBSONValueTypes(t *testing.T) {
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
			doc := bdoc(unsupportedBSONElement("sensitive", tc.typ))
			bm := &bsonMasker{ctx: context.Background()}
			got, err := bm.result(doc, "")
			if err != nil {
				t.Fatalf("best-effort must preserve valid BSON type 0x%02x: %v", tc.typ, err)
			}
			if string(got) != string(doc) {
				t.Fatalf("best-effort must preserve BSON type 0x%02x byte-for-byte", tc.typ)
			}
		})
	}
	t.Log("PRESERVED best-effort-unmaskable-bson-byte-identical")
}

func TestDistinctValues_StrictRejectsUnmaskableBSONValueType(t *testing.T) {
	arr := bdoc(unsupportedBSONElement("0", bsonBinary))
	bm := &bsonMasker{ctx: context.Background(), strictMasking: true}
	if _, err := bm.distinctValues(arr, "account"); err == nil {
		t.Fatal("strict mode must reject unmaskable BSON value types in distinct results")
	}
	t.Log("STRICT_REJECTED distinct-unmaskable-bson-value")
}
