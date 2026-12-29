package postgres

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/curlix-io/curlix/internal/mask"
)

type recordingCollector struct{ seen [][3]string }

func (c *recordingCollector) Observe(objectID, fieldPath, value string) {
	c.seen = append(c.seen, [3]string{objectID, fieldPath, value})
}

func TestWithStrictMaskingAndCollectorCopyEngine(t *testing.T) {
	base := New().WithOrgID("org1")
	strict := base.WithStrictMasking(true)
	if strict == base || !strict.strictMasking || base.strictMasking {
		t.Fatal("WithStrictMasking must set the flag on a copy only")
	}
	if relaxed := strict.WithStrictMasking(false); relaxed.strictMasking {
		t.Fatal("WithStrictMasking(false) must clear on the copy")
	}
	coll := &recordingCollector{}
	scoped := strict.WithSampleCollector(coll)
	if scoped.collector != sampleCollector(coll) || strict.collector != nil {
		t.Fatal("WithSampleCollector must set collector on a copy only")
	}
	if scoped.orgID != "org1" || !scoped.strictMasking {
		t.Fatal("copy must preserve orgID/strictMasking")
	}
	if cleared := scoped.WithSampleCollector(nil); cleared.collector != nil {
		t.Fatal("nil collector must clear on the copy")
	}
}

func TestDiagnosticFieldNameMapping(t *testing.T) {
	want := map[byte]string{
		'M': "message", 'D': "detail", 'H': "hint", 'q': "internal_query", 'W': "where",
		'S': "", 'V': "", 'C': "", 'P': "", 'F': "", 'L': "", 'R': "", 0: "",
	}
	for code, name := range want {
		if got := diagnosticFieldName(code); got != name {
			t.Errorf("diagnosticFieldName(%q) = %q, want %q", code, got, name)
		}
	}
}

type stubMasker struct {
	out [][]byte
	err error
	// seen records column names the masker was asked to mask.
	seen []string
}

func (m *stubMasker) MaskRow(_ context.Context, cols []mask.Column, _ [][]byte) ([][]byte, error) {
	for _, c := range cols {
		m.seen = append(m.seen, c.Name)
	}
	return m.out, m.err
}

func diagnosticPayload(fields ...[2]string) []byte {
	var p []byte
	for _, f := range fields {
		p = append(p, f[0][0])
		p = append(p, f[1]...)
		p = append(p, 0)
	}
	return append(p, 0)
}

func TestMaskDiagnosticFieldsMasksOnlyFreeText(t *testing.T) {
	payload := diagnosticPayload(
		[2]string{"S", "ERROR"},
		[2]string{"C", "23505"},
		[2]string{"M", "duplicate key value"},
		[2]string{"D", "Key (email)=(a@example.com) exists"},
		[2]string{"H", ""}, // empty free-text field: masker not consulted
	)
	m := &stubMasker{out: [][]byte{[]byte("MASKED")}}
	out, err := maskDiagnosticFields(context.Background(), payload, m)
	if err != nil {
		t.Fatalf("maskDiagnosticFields: %v", err)
	}
	if !bytes.Contains(out, []byte("SERROR\x00")) || !bytes.Contains(out, []byte("C23505\x00")) {
		t.Fatalf("structural fields changed: %q", out)
	}
	if bytes.Contains(out, []byte("a@example.com")) || bytes.Contains(out, []byte("duplicate")) {
		t.Fatalf("free-text fields leaked: %q", out)
	}
	if len(m.seen) != 2 || m.seen[0] != "message" || m.seen[1] != "detail" {
		t.Fatalf("masker consulted for %v, want [message detail]", m.seen)
	}
	if out[len(out)-1] != 0 {
		t.Fatal("terminator missing")
	}
}

func TestMaskDiagnosticFieldsMalformed(t *testing.T) {
	for name, payload := range map[string][]byte{
		"empty":          {},
		"noTerminator":   {'M', 'x', 0},
		"unterminated":   {'M', 'x'},
		"trailingBytes":  {'M', 'x', 0, 0, 'y'},
		"onlyTerminator": {0},
	} {
		out, err := maskDiagnosticFields(context.Background(), payload, mask.Noop{})
		if name == "onlyTerminator" {
			if err != nil || !bytes.Equal(out, []byte{0}) {
				t.Errorf("%s: out=%q err=%v", name, out, err)
			}
			continue
		}
		if err == nil {
			t.Errorf("%s: expected protocol error, got %q", name, out)
		}
	}
	boom := errors.New("boom")
	payload := diagnosticPayload([2]string{"M", "x"})
	if _, err := maskDiagnosticFields(context.Background(), payload, &stubMasker{err: boom}); !errors.Is(err, boom) {
		t.Fatalf("masker error = %v", err)
	}
	if _, err := maskDiagnosticFields(context.Background(), payload, &stubMasker{out: nil}); err == nil {
		t.Fatal("wrong field count must error")
	}
	if _, err := maskDiagnosticFields(context.Background(), payload, &stubMasker{out: [][]byte{nil}}); err == nil {
		t.Fatal("nil masked field must error")
	}
}

func TestMaskNotificationPayloadShapes(t *testing.T) {
	mk := func(pid uint32, channel, value string) []byte {
		p := make([]byte, 4)
		binary.BigEndian.PutUint32(p, pid)
		p = append(p, channel...)
		p = append(p, 0)
		p = append(p, value...)
		return append(p, 0)
	}
	out, err := maskNotificationPayload(context.Background(), mk(42, "chan", "hello"), mask.Noop{})
	if err != nil || !bytes.Equal(out, mk(42, "chan", "hello")) {
		t.Fatalf("noop notification = %q %v", out, err)
	}
	m := &stubMasker{out: [][]byte{[]byte("MASKED")}}
	out, err = maskNotificationPayload(context.Background(), mk(42, "chan", "secret"), m)
	if err != nil || !bytes.Equal(out, mk(42, "chan", "MASKED")) {
		t.Fatalf("masked notification = %q %v", out, err)
	}
	for name, payload := range map[string][]byte{
		"short":         {0, 0, 0},
		"noChannelNul":  {0, 0, 0, 1, 'c', 'h'},
		"noValueNul":    append(mk(1, "c", "v")[:len(mk(1, "c", "v"))-1], 'x'),
		"trailingBytes": append(mk(1, "c", "v"), 'x'),
	} {
		if _, err := maskNotificationPayload(context.Background(), payload, mask.Noop{}); err == nil {
			t.Errorf("%s: expected protocol error", name)
		}
	}
	boom := errors.New("boom")
	if _, err := maskNotificationPayload(context.Background(), mk(1, "c", "v"), &stubMasker{err: boom}); !errors.Is(err, boom) {
		t.Fatalf("masker error = %v", err)
	}
	if _, err := maskNotificationPayload(context.Background(), mk(1, "c", "v"), &stubMasker{out: nil}); err == nil {
		t.Fatal("wrong field count must error")
	}
}

func dataRowBytes(values ...*string) []byte {
	p := make([]byte, 2)
	binary.BigEndian.PutUint16(p, uint16(len(values)))
	for _, v := range values {
		l := make([]byte, 4)
		if v == nil {
			binary.BigEndian.PutUint32(l, 0xffffffff)
			p = append(p, l...)
			continue
		}
		binary.BigEndian.PutUint32(l, uint32(len(*v)))
		p = append(p, l...)
		p = append(p, *v...)
	}
	return p
}

func strptr(s string) *string { return &s }

func TestScalarFromDataRowShapes(t *testing.T) {
	row := dataRowBytes(strptr("orders"), nil, strptr("email"))
	cols := []string{"relname", "relnamespace", "attname"}
	if got := scalarFromDataRow(row, cols, "attname"); got != "email" {
		t.Fatalf("scalar = %q", got)
	}
	if got := scalarFromDataRow(row, cols, "relnamespace"); got != "" {
		t.Fatalf("NULL scalar = %q", got)
	}
	if got := scalarFromDataRow(row, cols, "absent"); got != "" {
		t.Fatalf("absent scalar = %q", got)
	}
	if got := scalarFromDataRow(row, nil, "attname"); got != "" {
		t.Fatalf("no cols scalar = %q", got)
	}
	if got := scalarFromDataRow([]byte{0}, cols, "attname"); got != "" {
		t.Fatalf("short row scalar = %q", got)
	}
	// Truncated length header and truncated value.
	if got := scalarFromDataRow([]byte{0, 1, 0, 0}, cols, "relname"); got != "" {
		t.Fatalf("truncated header scalar = %q", got)
	}
	trunc := dataRowBytes(strptr("orders"))
	if got := scalarFromDataRow(trunc[:len(trunc)-3], cols, "relname"); got != "" {
		t.Fatalf("truncated value scalar = %q", got)
	}
	// Empty-string value is returned as "" (indistinguishable from absent,
	// which callers treat as unresolved).
	if got := scalarFromDataRow(dataRowBytes(strptr("")), []string{"x"}, "x"); got != "" {
		t.Fatalf("empty scalar = %q", got)
	}
}

func TestParseErrorResponseShapes(t *testing.T) {
	if got := parseErrorResponse([]byte("SERROR\x00Mboom happened\x00C23505\x00\x00")); got != "boom happened" {
		t.Fatalf("parseErrorResponse = %q", got)
	}
	for _, payload := range [][]byte{nil, {}, []byte("SERROR\x00\x00"), []byte("M\x00")} {
		if got := parseErrorResponse(payload); got != "unknown error" {
			t.Errorf("parseErrorResponse(%q) = %q", payload, got)
		}
	}
}

func TestHexNibbleAndUUIDRoundTrip(t *testing.T) {
	for b, want := range map[byte]byte{'0': 0, '9': 9, 'a': 10, 'f': 15, 'A': 10, 'F': 15} {
		if got := hexNibble(b); got != want {
			t.Errorf("hexNibble(%q) = %d, want %d", b, got, want)
		}
	}
	out, ok := encodePostgresBinaryUUID([]byte("00112233-4455-6677-8899-aabbccddeeff"))
	if !ok || !bytes.Equal(out, []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}) {
		t.Fatalf("uuid encode = % x %v", out, ok)
	}
	out, ok = encodePostgresBinaryUUID([]byte("AABBCCDD-EEFF-0011-2233-445566778899"))
	if !ok || out[0] != 0xaa || out[15] != 0x99 {
		t.Fatalf("uppercase uuid encode = % x %v", out, ok)
	}
}

func TestEncodePostgresBinaryJSONShapes(t *testing.T) {
	if got, ok := encodePostgresBinaryJSON(114, []byte(`{"a":1}`)); !ok || string(got) != `{"a":1}` {
		t.Fatalf("json encode = %q %v", got, ok)
	}
	if got, ok := encodePostgresBinaryJSON(3802, []byte(`{"a":1}`)); !ok || got[0] != 1 || string(got[1:]) != `{"a":1}` {
		t.Fatalf("jsonb encode = %q %v", got, ok)
	}
	for _, tc := range []struct {
		oid   uint32
		value string
	}{{114, "{bad"}, {3802, ""}, {25, `{"a":1}`}, {0, `null`}} {
		if _, ok := encodePostgresBinaryJSON(tc.oid, []byte(tc.value)); ok {
			t.Errorf("encode(%d, %q) must fail", tc.oid, tc.value)
		}
	}
	// Decode side round-trips and rejects bad version bytes.
	if got, ok := decodePostgresBinaryJSON(3802, []byte("\x01{\"a\":1}")); !ok || string(got) != `{"a":1}` {
		t.Fatalf("jsonb decode = %q %v", got, ok)
	}
	if _, ok := decodePostgresBinaryJSON(3802, []byte("\x02{\"a\":1}")); ok {
		t.Fatal("jsonb version 2 must fail")
	}
	if _, ok := decodePostgresBinaryJSON(114, []byte("{bad")); ok {
		t.Fatal("invalid json must fail decode")
	}
	if _, ok := decodePostgresBinaryJSON(25, []byte("{}")); ok {
		t.Fatal("non-JSON OID must fail decode")
	}
}

func TestValidateDataRowPayloadShapes(t *testing.T) {
	row := dataRowBytes(strptr("a"), nil)
	if err := validateDataRowPayload(row, 2); err != nil {
		t.Fatalf("valid row: %v", err)
	}
	if err := validateDataRowPayload(row, 3); err == nil {
		t.Fatal("column count mismatch must fail")
	}
	if err := validateDataRowPayload([]byte{0}, 0); err == nil {
		t.Fatal("short payload must fail")
	}
	if err := validateDataRowPayload(append(append([]byte(nil), row...), 0), 2); err == nil {
		t.Fatal("trailing bytes must fail")
	}
	neg := []byte{0, 1, 0xff, 0xff, 0xff, 0xfe} // fieldLen -2
	if err := validateDataRowPayload(neg, 1); err == nil {
		t.Fatal("fieldLen < -1 must fail")
	}
	over := []byte{0, 1, 0, 0, 0, 9, 'x'}
	if err := validateDataRowPayload(over, 1); err == nil {
		t.Fatal("overrunning field must fail")
	}
	if err := validateDataRowPayload([]byte{0, 0}, 0); err != nil {
		t.Fatalf("zero-column row: %v", err)
	}
}
