package mysql

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/curlix-io/curlix/internal/mask"
)

type recordingCollector struct{ seen [][3]string }

func (c *recordingCollector) Observe(objectID, fieldPath, value string) {
	c.seen = append(c.seen, [3]string{objectID, fieldPath, value})
}

func TestWithSampleCollectorCopiesEngine(t *testing.T) {
	base := New().WithOrgID("org1")
	coll := &recordingCollector{}
	scoped := base.WithSampleCollector(coll)
	if scoped == base || scoped.collector != sampleCollector(coll) {
		t.Fatal("WithSampleCollector must set collector on a copy")
	}
	if base.collector != nil {
		t.Fatal("original engine must stay collector-free")
	}
	if scoped.orgID != "org1" {
		t.Fatal("copy must preserve other fields")
	}
	if cleared := scoped.WithSampleCollector(nil); cleared.collector != nil {
		t.Fatal("nil collector must clear on the copy")
	}
}

func TestStorePreparedResultGuardsAndCopyIsolation(t *testing.T) {
	s := &state{}
	cols := []mask.Column{{Name: "email"}}
	types := []byte{0xfd}
	s.storePreparedResult(0, cols, types) // stmtID 0 rejected
	if _, ok := s.preparedResult(0); ok {
		t.Fatal("stmtID 0 must not be stored")
	}
	s.storePreparedResult(1, cols, []byte{0xfd, 0xfd}) // length mismatch
	if _, ok := s.preparedResult(1); ok {
		t.Fatal("mismatched cols/types must not be stored")
	}
	s.storePreparedResult(2, cols, types)
	cols[0].Name = "mutated"
	types[0] = 0x03
	got, ok := s.preparedResult(2)
	if !ok || got.cols[0].Name != "email" || got.types[0] != 0xfd {
		t.Fatalf("stored metadata must be copy-isolated: %+v %v", got, ok)
	}
	s.deletePreparedResult(2)
	if _, ok := s.preparedResult(2); ok {
		t.Fatal("deleted prepared result must be gone")
	}
	s.deletePreparedResult(999) // absent delete is a no-op
}

func TestStorePreparedResultCapacityBound(t *testing.T) {
	s := &state{prepared: make(map[uint32]preparedResult, maxPreparedStatements)}
	for i := uint32(1); i <= maxPreparedStatements; i++ {
		s.prepared[i] = preparedResult{}
	}
	s.storePreparedResult(maxPreparedStatements+1, []mask.Column{{Name: "x"}}, []byte{0xfd})
	if _, ok := s.preparedResult(maxPreparedStatements + 1); ok {
		t.Fatal("new statement beyond capacity must not be stored")
	}
	// Replacing an existing statement at capacity is allowed.
	s.storePreparedResult(1, []mask.Column{{Name: "y"}}, []byte{0xfd})
	if got, ok := s.preparedResult(1); !ok || got.cols[0].Name != "y" {
		t.Fatalf("replace at capacity = %+v %v", got, ok)
	}
}

func TestBinaryValueSpanFixedAndLenEncTypes(t *testing.T) {
	buf := make([]byte, 16)
	for typ, want := range map[byte]int{
		0x01: 1, 0x02: 2, 0x0d: 2, 0x03: 4, 0x04: 4, 0x09: 4, 0x05: 8, 0x08: 8, 0x06: 0,
	} {
		if span, ok := binaryValueSpan(buf, 0, typ); !ok || span != want {
			t.Errorf("type 0x%02x span = %d %v, want %d", typ, span, ok, want)
		}
		if want > 0 {
			if _, ok := binaryValueSpan(buf[:want-1], 0, typ); ok {
				t.Errorf("type 0x%02x truncated buffer must fail", typ)
			}
		}
	}
	// Length-encoded string types.
	for _, typ := range []byte{0x00, 0x0f, 0x10, 0xf5, 0xf6, 0xfd, 0xfe, 0xff} {
		if span, ok := binaryValueSpan([]byte{3, 'a', 'b', 'c'}, 0, typ); !ok || span != 4 {
			t.Errorf("lenenc type 0x%02x span = %d %v", typ, span, ok)
		}
	}
	if _, ok := binaryValueSpan([]byte{0x14}, 0, 0x14); ok {
		t.Fatal("unknown type must fail")
	}
}

func TestBinaryValueSpanTemporalLengths(t *testing.T) {
	cases := []struct {
		typ   byte
		valid []byte
		bad   []byte
	}{
		{0x0a, []byte{0, 4}, []byte{1, 7, 11}},     // DATE
		{0x0e, []byte{0, 4}, []byte{8}},            // NEWDATE
		{0x0b, []byte{0, 8, 12}, []byte{4, 7, 11}}, // TIME
		{0x13, []byte{0, 8, 12}, []byte{1}},        // TIME2
		{0x07, []byte{0, 4, 7, 11}, []byte{8, 12}}, // TIMESTAMP
		{0x0c, []byte{0, 4, 7, 11}, []byte{1}},     // DATETIME
		{0x11, []byte{0, 4, 7, 11}, []byte{12}},    // TIMESTAMP2
		{0x12, []byte{0, 4, 7, 11}, []byte{8}},     // DATETIME2
	}
	for _, c := range cases {
		for _, n := range c.valid {
			buf := append([]byte{n}, make([]byte, n)...)
			if span, ok := binaryValueSpan(buf, 0, c.typ); !ok || span != 1+int(n) {
				t.Errorf("type 0x%02x len %d span = %d %v", c.typ, n, span, ok)
			}
			if n > 0 {
				if _, ok := binaryValueSpan(buf[:len(buf)-1], 0, c.typ); ok {
					t.Errorf("type 0x%02x len %d truncated must fail", c.typ, n)
				}
			}
		}
		for _, n := range c.bad {
			buf := append([]byte{n}, make([]byte, n)...)
			if _, ok := binaryValueSpan(buf, 0, c.typ); ok {
				t.Errorf("type 0x%02x invalid len %d must fail", c.typ, n)
			}
		}
		if _, ok := binaryValueSpan(nil, 0, c.typ); ok {
			t.Errorf("type 0x%02x empty buffer must fail", c.typ)
		}
	}
}

func TestEncodeBinaryTypedPlaceholderAllKinds(t *testing.T) {
	numeric := map[byte]int{0x01: 1, 0x02: 2, 0x0d: 2, 0x03: 4, 0x04: 4, 0x09: 4, 0x05: 8, 0x08: 8}
	for typ, n := range numeric {
		got, ok := encodeBinaryTypedPlaceholder(typ, mask.TypeKindNumeric, []byte("0"))
		if !ok || len(got) != n || !bytes.Equal(got, make([]byte, n)) {
			t.Errorf("numeric 0x%02x = % x %v", typ, got, ok)
		}
	}
	for _, typ := range []byte{0x00, 0xf6} { // DECIMAL lenenc "0"
		got, ok := encodeBinaryTypedPlaceholder(typ, mask.TypeKindNumeric, []byte("0"))
		if !ok || !bytes.Equal(got, []byte{1, '0'}) {
			t.Errorf("decimal 0x%02x = % x %v", typ, got, ok)
		}
	}
	if got, ok := encodeBinaryTypedPlaceholder(0x0a, mask.TypeKindSQLDate, []byte("2000-01-01")); !ok ||
		!bytes.Equal(got, []byte{4, 0xd0, 0x07, 1, 1}) {
		t.Errorf("date = % x %v", got, ok)
	}
	for _, typ := range []byte{0x07, 0x0c, 0x11, 0x12} {
		got, ok := encodeBinaryTypedPlaceholder(typ, mask.TypeKindSQLDateTime, []byte("2000-01-01 00:00:00"))
		if !ok || !bytes.Equal(got, []byte{7, 0xd0, 0x07, 1, 1, 0, 0, 0}) {
			t.Errorf("datetime 0x%02x = % x %v", typ, got, ok)
		}
	}
	for _, typ := range []byte{0x0b, 0x13} {
		got, ok := encodeBinaryTypedPlaceholder(typ, mask.TypeKindSQLTime, []byte("00:00:00"))
		if !ok || len(got) != 9 || got[0] != 8 {
			t.Errorf("time 0x%02x = % x %v", typ, got, ok)
		}
	}
}

func TestEncodeBinaryTypedPlaceholderRejectsNonCanonical(t *testing.T) {
	cases := []struct {
		typ   byte
		kind  mask.TypeKind
		value string
	}{
		{0x03, mask.TypeKindNumeric, "00"},
		{0x03, mask.TypeKindNumeric, ""},
		{0xfd, mask.TypeKindNumeric, "0"}, // VAR_STRING not numeric
		{0x0a, mask.TypeKindSQLDate, "2000-1-1"},
		{0x0c, mask.TypeKindSQLDate, "2000-01-01"},
		{0x0a, mask.TypeKindSQLDateTime, "2000-01-01 00:00:00"},
		{0x0b, mask.TypeKindSQLTime, "0:00:00"},
		{0x0c, mask.TypeKindSQLTime, "00:00:00"},
		{0x03, mask.TypeKindUnspecified, "0"},
		{0x03, mask.TypeKindBool, "false"},
	}
	for _, c := range cases {
		if got, ok := encodeBinaryTypedPlaceholder(c.typ, c.kind, []byte(c.value)); ok || got != nil {
			t.Errorf("encode(0x%02x, %v, %q) = % x %v, want reject", c.typ, c.kind, c.value, got, ok)
		}
	}
}

func TestColumnWireTypeShapes(t *testing.T) {
	if typ, ok := columnWireType(colDefTyped("email", 0xfd)); !ok || typ != 0xfd {
		t.Fatalf("columnWireType = 0x%02x %v", typ, ok)
	}
	if typ, ok := columnWireType(colDefTyped("created", 0x0c)); !ok || typ != 0x0c {
		t.Fatalf("columnWireType datetime = 0x%02x %v", typ, ok)
	}
	full := colDefTyped("email", 0xfd)
	for _, cut := range []int{0, 1, len(full) / 2, len(full) - 13} {
		if _, ok := columnWireType(full[:cut]); ok {
			t.Errorf("truncated coldef (%d bytes) must fail", cut)
		}
	}
	// Corrupt length_of_fixed_fields (must be 0x0c).
	bad := append([]byte(nil), full...)
	// Fixed-fields length byte sits 12 bytes before the end of the trailer
	// (charset2+collen4+type1+flags2+decimals1+filler2 = 12 after it).
	bad[len(bad)-13] = 0x0b
	if _, ok := columnWireType(bad); ok {
		t.Fatal("bad fixed-fields length must fail")
	}
}

func TestIsTerminatorShapes(t *testing.T) {
	if isTerminator(nil, false) || isTerminator([]byte{0x00}, true) {
		t.Fatal("empty/non-EOF packets are not terminators")
	}
	if !isTerminator([]byte{pktEOF, 0, 0, 0, 0}, false) {
		t.Fatal("classic EOF must terminate")
	}
	long := append([]byte{pktEOF}, make([]byte, 12)...)
	if isTerminator(long, false) {
		t.Fatal("long 0xFE packet is a text row without DEPRECATE_EOF")
	}
	if !isTerminator(long, true) {
		t.Fatal("long OK packet terminates with DEPRECATE_EOF")
	}
}

func TestLenEncStrSpanAndStrOffsets(t *testing.T) {
	p := []byte{9, 9, 3, 'a', 'b', 'c', 0}
	if span, ok := lenEncStrSpan(p, 2); !ok || span != 4 {
		t.Fatalf("span = %d %v", span, ok)
	}
	if got := lenEncStr(p, 2); got != "abc" {
		t.Fatalf("lenEncStr = %q", got)
	}
	if _, ok := lenEncStrSpan(p, len(p)); ok {
		t.Fatal("offset at end must fail")
	}
	if got := lenEncStr(p, len(p)); got != "" {
		t.Fatalf("lenEncStr at end = %q", got)
	}
	if _, ok := lenEncStrSpan([]byte{5, 'a'}, 0); ok {
		t.Fatal("overrunning string must fail")
	}
	if got := lenEncStr([]byte{0}, 0); got != "" {
		t.Fatalf("empty lenenc string = %q", got)
	}
}

type stubMasker struct {
	out [][]byte
	err error
}

func (m stubMasker) MaskRow(context.Context, []mask.Column, [][]byte) ([][]byte, error) {
	return m.out, m.err
}

func TestMaskMySQLErrorPacketEdgeShapes(t *testing.T) {
	// Header + code only, empty message: passthrough copy.
	payload := []byte{pktERR, 0x15, 0x04}
	out, err := maskMySQLErrorPacket(context.Background(), payload, mask.Noop{})
	if err != nil || !bytes.Equal(out, payload) {
		t.Fatalf("empty-message ERR = % x %v", out, err)
	}
	// SQLSTATE marker with no message after it.
	payload = []byte{pktERR, 0x15, 0x04, '#', '2', '3', '0', '0', '0'}
	out, err = maskMySQLErrorPacket(context.Background(), payload, mask.Noop{})
	if err != nil || !bytes.Equal(out, payload) {
		t.Fatalf("sqlstate-only ERR = % x %v", out, err)
	}
	// Masker returning wrong field count / nil field is an error, not a leak.
	msg := append([]byte{pktERR, 0x15, 0x04}, []byte("secret value")...)
	if _, err := maskMySQLErrorPacket(context.Background(), msg, stubMasker{out: nil}); err == nil {
		t.Fatal("wrong field count must error")
	}
	if _, err := maskMySQLErrorPacket(context.Background(), msg, stubMasker{out: [][]byte{nil}}); err == nil {
		t.Fatal("nil masked field must error")
	}
	boom := errors.New("boom")
	if _, err := maskMySQLErrorPacket(context.Background(), msg, stubMasker{err: boom}); !errors.Is(err, boom) {
		t.Fatalf("masker error = %v", err)
	}
	if _, err := maskMySQLErrorPacket(context.Background(), []byte{0x00, 1}, mask.Noop{}); err == nil {
		t.Fatal("non-ERR packet must error")
	}
}

type failingWriter struct{ err error }

func (w failingWriter) Write([]byte) (int, error) { return 0, w.err }

func TestForwardRestFlushAndCopyErrors(t *testing.T) {
	boom := errors.New("boom")
	bw := bufio.NewWriter(failingWriter{boom})
	_, _ = bw.WriteString("pending")
	if err := forwardRest(bufio.NewReader(bytes.NewReader([]byte("x"))), bw); err == nil {
		t.Fatal("initial flush failure must propagate")
	}
	var buf bytes.Buffer
	bw = bufio.NewWriter(&buf)
	if err := forwardRest(bufio.NewReader(bytes.NewReader([]byte("rest"))), bw); err != nil || buf.String() != "rest" {
		t.Fatalf("forwardRest = %v %q", err, buf.String())
	}
}
