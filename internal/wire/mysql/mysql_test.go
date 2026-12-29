package mysql

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"testing"

	"github.com/curlix-io/curlix/internal/mask"
	"github.com/curlix-io/curlix/internal/pathlabel/label"
	"github.com/curlix-io/curlix/internal/wire"
)

// errMasker always fails, simulating a masking-service outage under strict mode.
type errMasker struct{}

func (errMasker) MaskRow(context.Context, []mask.Column, [][]byte) ([][]byte, error) {
	return nil, mask.ErrMaskerUnavailable
}

func TestReadLenEncInt(t *testing.T) {
	cases := []struct {
		in   []byte
		val  uint64
		n    int
		ok   bool
		name string
	}{
		{[]byte{0x05}, 5, 1, true, "1-byte"},
		{[]byte{0xFC, 0x10, 0x01}, 0x0110, 3, true, "2-byte"},
		{[]byte{0xFD, 0x01, 0x00, 0x01}, 0x010001, 4, true, "3-byte"},
		{[]byte{0xFE, 1, 0, 0, 0, 0, 0, 0, 0}, 1, 9, true, "8-byte"},
		{[]byte{0xFC, 0x01}, 0, 0, false, "truncated"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			v, n, ok := readLenEncInt(c.in, 0)
			if v != c.val || n != c.n || ok != c.ok {
				t.Fatalf("got (%d,%d,%v) want (%d,%d,%v)", v, n, ok, c.val, c.n, c.ok)
			}
		})
	}
}

func TestAppendLenEncIntRoundTrip(t *testing.T) {
	for _, v := range []uint64{0, 1, 250, 251, 0xFFFF, 0x10000, 0xFFFFFF, 0x1000000} {
		got := appendLenEncInt(nil, v)
		back, _, ok := readLenEncInt(got, 0)
		if !ok || back != v {
			t.Fatalf("roundtrip v=%d: back=%d ok=%v", v, back, ok)
		}
	}
}

// colDef builds a minimal PROTOCOL_41 column-definition payload with the given column name and
// wire type (default VAR_STRING when 0x00 is passed — use colDefTyped for other types).
func colDef(name string) []byte {
	return colDefTyped(name, 0xFD) // VAR_STRING
}

// colDefTyped is colDef plus an explicit MySQL column wire type (see nonFreeTextColumnTypes).
func colDefTyped(name string, colType byte) []byte {
	return colDefAliased(name, name, colType)
}

// colDefAliased is colDefTyped but with name (the aliased display name) and orgName (the real,
// unaliased column name) set independently — see TestColumnIdentityResolvesRealNameForAliasedColumn.
func colDefAliased(name, orgName string, colType byte) []byte {
	var p []byte
	lenStr := func(s string) {
		p = appendLenEncInt(p, uint64(len(s)))
		p = append(p, s...)
	}
	lenStr("def")                         // catalog
	lenStr("test")                        // schema
	lenStr("t")                           // table
	lenStr("t")                           // org_table
	lenStr(name)                          // name (aliased display name)
	lenStr(orgName)                       // org_name (real, unaliased column name)
	p = append(p, 0x0c)                   // length of fixed-length fields
	p = append(p, 0x21, 0x00)             // charset
	p = append(p, 0x00, 0x01, 0x00, 0x00) // column length
	p = append(p, colType)                // type
	p = append(p, 0x00, 0x00)             // flags
	p = append(p, 0x00)                   // decimals
	p = append(p, 0x00, 0x00)             // filler
	return p
}

func TestMySQLTypeKindAndConfirmedTypedColumnRedaction(t *testing.T) {
	cases := []struct {
		name     string
		wireType byte
		kind     mask.TypeKind
		input    string
		want     string
	}{
		{"decimal", 0xf6, mask.TypeKindNumeric, "123.45", "0"},
		{"integer", 0x03, mask.TypeKindNumeric, "123", "0"},
		{"year", 0x0d, mask.TypeKindNumeric, "2024", "0"},
		{"date", 0x0a, mask.TypeKindSQLDate, "2024-05-14", "2000-01-01"},
		{"datetime", 0x0c, mask.TypeKindSQLDateTime, "2024-05-14 12:34:56", "2000-01-01 00:00:00"},
		{"timestamp2", 0x11, mask.TypeKindSQLDateTime, "2024-05-14 12:34:56", "2000-01-01 00:00:00"},
		{"time", 0x0b, mask.TypeKindSQLTime, "12:34:56", "00:00:00"},
		{"time2", 0x13, mask.TypeKindSQLTime, "12:34:56", "00:00:00"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			packet := colDefTyped("sensitive_value", tc.wireType)
			parsedType, ok := columnWireType(packet)
			if !ok {
				t.Fatal("columnWireType failed to parse a valid COLUMN_DEFINITION41 packet")
			}
			_, _, _, _, freeText := columnIdentity(packet)
			if freeText {
				t.Fatal("typed MySQL column should not be eligible for content detection")
			}
			if got := mysqlTypeKind(parsedType); got != tc.kind {
				t.Fatalf("mysqlTypeKind(0x%02x) = %v, want %v", parsedType, got, tc.kind)
			}
			store := label.NewMemStore()
			if err := store.Put(context.Background(), label.Label{
				ObjectID: "org1:mysql:test:t", FieldPath: "sensitive_value",
				Source: label.SourceManual, Profile: "full_redact",
			}); err != nil {
				t.Fatal(err)
			}
			overlay := mask.NewPathOverlay(store)
			cols := []mask.Column{{
				Name: "sensitive_value", Path: "sensitive_value",
				ObjectID: "org1:mysql:test:t", Text: true, FreeText: false,
				TypeKind: mysqlTypeKind(parsedType),
			}}
			out, err := overlay.MaskRow(context.Background(), cols, [][]byte{[]byte(tc.input)})
			if err != nil {
				t.Fatal(err)
			}
			if got := string(out[0]); got != tc.want {
				t.Fatalf("confirmed label produced %q, want type-valid placeholder %q", got, tc.want)
			}
		})
	}
}

func TestMySQLTypeKindLeavesAmbiguousTypesUnspecified(t *testing.T) {
	for _, typ := range []byte{0x06, 0x10, 0xfc, 0xfd, 0xfe, 0xff, 0x99} {
		if got := mysqlTypeKind(typ); got != mask.TypeKindUnspecified {
			t.Errorf("mysqlTypeKind(0x%02x) = %v, want TypeKindUnspecified", typ, got)
		}
	}
}

func TestColumnName(t *testing.T) {
	if got := columnName(colDef("email")); got != "email" {
		t.Fatalf("columnName = %q want email", got)
	}
}

func TestColumnIdentity(t *testing.T) {
	name, schema, orgTable, orgName, freeText := columnIdentity(colDef("email"))
	if name != "email" || schema != "test" || orgTable != "t" || orgName != "email" {
		t.Fatalf("columnIdentity = (%q,%q,%q,%q) want (email,test,t,email)", name, schema, orgTable, orgName)
	}
	if !freeText {
		t.Fatal("VAR_STRING column should be free-text eligible")
	}
}

// TestLenEncStrSpanRejectsOverflowingLength is the regression test for a fuzz-found panic: a lenenc
// length field near uint64's max (from a truncated/corrupted 8-byte length marker, 0xFE) converts to
// a negative int on overflow, which must not slip past the off+total>len(p) bounds check (a negative
// total always satisfies "not greater than") and let the caller advance its offset out of bounds,
// panicking on the next slice read. lenEncStrSpan must reject any length claim above len(p) instead.
func TestLenEncStrSpanRejectsOverflowingLength(t *testing.T) {
	p := []byte{0xFE, '0', '0', '0', '0', '0', '0', '0', 0xF3}
	if _, ok := lenEncStrSpan(p, 0); ok {
		t.Fatal("expected lenEncStrSpan to reject a length far exceeding the buffer size")
	}
}

// TestColumnIdentityRejectsOverflowingLength is columnIdentity's end-to-end counterpart to
// TestLenEncStrSpanRejectsOverflowingLength — the same crafted input, driven through the full
// column-definition parser rather than the helper directly, must degrade to unresolved, not panic.
func TestColumnIdentityRejectsOverflowingLength(t *testing.T) {
	p := []byte{0xFE, '0', '0', '0', '0', '0', '0', '0', 0xF3}
	name, schema, orgTable, orgName, freeText := columnIdentity(p)
	if name != "" || schema != "" || orgTable != "" || orgName != "" || !freeText {
		t.Fatalf("columnIdentity = (%q,%q,%q,%q,%v), want all-empty and freeText=true (unresolved)", name, schema, orgTable, orgName, freeText)
	}
}

// TestColumnIdentityResolvesRealNameForAliasedColumn is the regression test for
// docs/PATH_LABEL_IDENTITY_GAPS_DESIGN.md's Gap A: a query aliasing a column (e.g. "SELECT email AS
// contact_info") must still let a path-scoped label confirmed on "email" match — orgName, not name,
// is what a caller should key a PathOverlay lookup on.
func TestColumnIdentityResolvesRealNameForAliasedColumn(t *testing.T) {
	name, _, _, orgName, _ := columnIdentity(colDefAliased("contact_info", "email", 0xFD))
	if name != "contact_info" {
		t.Fatalf("name = %q, want the aliased display name %q", name, "contact_info")
	}
	if orgName != "email" {
		t.Fatalf("orgName = %q, want the real column name %q", orgName, "email")
	}
}

// TestColumnIdentityExcludesTypedColumnsFromFreeText is the regression test for the same class of
// bug fixed in the Postgres engine (see postgres_test.go's
// TestParseRowDescriptionExcludesTypedColumnsFromFreeText): Presidio's DATE_TIME/numeric
// recognizers can confidently misclassify an ordinary DATETIME/DECIMAL/etc. value as PII and
// redact it, producing a value the client's type decoder cannot parse. MySQL's
// column-definition packet carries the real wire type (unlike Postgres's separate mechanism, it's
// a single trailing byte) — columnIdentity must report freeText=false for it.
func TestColumnIdentityExcludesTypedColumnsFromFreeText(t *testing.T) {
	cases := []struct {
		name     string
		colType  byte
		freeText bool
	}{
		{"created_at", 0x0c, false}, // DATETIME
		{"amount", 0xf6, false},     // NEWDECIMAL
		{"is_active", 0x01, false},  // TINY (MySQL's bool)
		{"note", 0xfd, true},        // VAR_STRING
		{"description", 0xfc, true}, // BLOB (opaque, but treated as scannable text)
	}
	for _, c := range cases {
		_, _, _, _, freeText := columnIdentity(colDefTyped(c.name, c.colType))
		if freeText != c.freeText {
			t.Errorf("col %q type=0x%02x: freeText=%v, want %v", c.name, c.colType, freeText, c.freeText)
		}
	}
}

func TestState_ObjectID(t *testing.T) {
	s := &state{orgID: "org1"}
	if got := s.objectID("test", "t"); got != "org1:mysql:test:t" {
		t.Fatalf("objectID = %q", got)
	}
	if got := s.objectID("test", "t"); got == "" {
		t.Fatal("expected non-empty ObjectID when orgID and orgTable are set")
	}
	if (&state{}).objectID("test", "t") != "" {
		t.Fatal("expected empty ObjectID when orgID is unset")
	}
	if s.objectID("test", "") != "" {
		t.Fatal("expected empty ObjectID when orgTable is unset (e.g. a derived/computed column)")
	}
}

// TestLenEncStrRejectsOverflowingLength is lenEncStr's counterpart to
// TestLenEncStrSpanRejectsOverflowingLength: the same class of int-overflow-on-conversion bug, in
// the sibling helper that decodes a lenenc string's value rather than just its span.
func TestLenEncStrRejectsOverflowingLength(t *testing.T) {
	p := []byte{0xFE, '0', '0', '0', '0', '0', '0', '0', 0xF3}
	if got := lenEncStr(p, 0); got != "" {
		t.Fatalf("lenEncStr = %q, want empty for a length far exceeding the buffer size", got)
	}
}

// TestMaskTextRowRejectsOverflowingLength is the regression test for a fuzz-found panic in the
// text-protocol row decoder: a lenenc field length near uint64's max must not pass the
// off+int(l)>len(payload) bounds check after overflowing int on conversion (wrapping negative),
// then panic in make([]byte, l) with l still the original huge uint64. maskTextRow must instead
// signal ok=false (protocol-parse drift, safe by construction) so the caller forwards the packet
// unchanged rather than attempting to decode it.
func TestMaskTextRowRejectsOverflowingLength(t *testing.T) {
	row := []byte{0xFE, '0', '0', '0', '0', '0', '0', '0', 0xF3}
	_, _, ok, err := maskTextRow(context.Background(), row, nil, mask.Noop{}, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ok {
		t.Fatal("expected ok=false for a length far exceeding the buffer size")
	}
}

func TestMaskBinaryRowRedactsConfirmedTypedColumns(t *testing.T) {
	cases := []struct {
		name     string
		wireType byte
		kind     mask.TypeKind
		input    []byte
		want     []byte
	}{
		{"tinyint", 0x01, mask.TypeKindNumeric, []byte{42}, []byte{0}},
		{"smallint", 0x02, mask.TypeKindNumeric, []byte{42, 0}, []byte{0, 0}},
		{"integer", 0x03, mask.TypeKindNumeric, []byte{42, 0, 0, 0}, []byte{0, 0, 0, 0}},
		{"float", 0x04, mask.TypeKindNumeric, []byte{0, 0, 0x48, 0x42}, []byte{0, 0, 0, 0}},
		{"double", 0x05, mask.TypeKindNumeric, []byte{1, 2, 3, 4, 5, 6, 7, 8}, []byte{0, 0, 0, 0, 0, 0, 0, 0}},
		{"year", 0x0d, mask.TypeKindNumeric, []byte{0xe8, 0x07}, []byte{0, 0}},
		{"decimal", 0xf6, mask.TypeKindNumeric, append(appendLenEncInt(nil, 6), []byte("123.45")...), []byte{1, '0'}},
		{"date", 0x0a, mask.TypeKindSQLDate, []byte{4, 0xe8, 0x07, 5, 14}, []byte{4, 0xd0, 0x07, 1, 1}},
		{"datetime", 0x0c, mask.TypeKindSQLDateTime, []byte{7, 0xe8, 0x07, 5, 14, 12, 34, 56}, []byte{7, 0xd0, 0x07, 1, 1, 0, 0, 0}},
		{"time", 0x0b, mask.TypeKindSQLTime, []byte{8, 0, 0, 0, 0, 0, 12, 34, 56}, []byte{8, 0, 0, 0, 0, 0, 0, 0, 0}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := label.NewMemStore()
			if err := store.Put(context.Background(), label.Label{
				ObjectID: "org1:mysql:test:t", FieldPath: "sensitive_value",
				Source: label.SourceManual, Profile: "full_redact",
			}); err != nil {
				t.Fatal(err)
			}
			cols := []mask.Column{{
				Name: "sensitive_value", Path: "sensitive_value",
				ObjectID: "org1:mysql:test:t", Text: true, FreeText: false, TypeKind: tc.kind,
			}}
			row := append([]byte{0x00, 0x00}, tc.input...)
			got, _, ok, err := maskBinaryRow(context.Background(), row, cols, []byte{tc.wireType}, mask.NewPathOverlay(store), nil)
			if err != nil {
				t.Fatal(err)
			}
			if !ok {
				t.Fatal("maskBinaryRow rejected a supported typed placeholder")
			}
			want := append([]byte{0x00, 0x00}, tc.want...)
			if !bytes.Equal(got, want) {
				t.Fatalf("binary row = %v, want %v", got, want)
			}
		})
	}
}

func TestEncodeBinaryTypedPlaceholderRejectsMismatchedKind(t *testing.T) {
	if _, ok := encodeBinaryTypedPlaceholder(0x03, mask.TypeKindSQLDate, []byte("2000-01-01")); ok {
		t.Fatal("date placeholder must not be encoded as an integer")
	}
	if _, ok := encodeBinaryTypedPlaceholder(0xfc, mask.TypeKindNumeric, []byte("0")); ok {
		t.Fatal("unsupported binary type must not receive a guessed numeric encoding")
	}
}

func TestMaskTextRow(t *testing.T) {
	cols := []mask.Column{{Name: "id", Text: true, FreeText: true}, {Name: "email", Text: true, FreeText: true}}
	overlay := mask.NewOverlay(map[string]string{"email": "[redacted]"})

	// row: id="7", email="alice@example.com"
	var row []byte
	row = appendLenEncInt(row, 1)
	row = append(row, '7')
	row = appendLenEncInt(row, uint64(len("alice@example.com")))
	row = append(row, "alice@example.com"...)

	out, _, ok, err := maskTextRow(context.Background(), row, cols, overlay, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !ok {
		t.Fatal("maskTextRow returned ok=false")
	}
	if bytes.Contains(out, []byte("alice@example.com")) {
		t.Fatal("masked row still contains the email")
	}
	if !bytes.Contains(out, []byte("[redacted]")) {
		t.Fatal("masked row missing redaction token")
	}
	// id field must survive untouched.
	if !bytes.Contains(out, []byte{0x01, '7'}) {
		t.Fatal("id field corrupted")
	}
}

// fakeCollector records every Observe call, standing in for trafficsampler.Buffer.
type fakeCollector struct {
	observed map[string]string
}

func (c *fakeCollector) Observe(objectID, fieldPath, value string) {
	if c.observed == nil {
		c.observed = make(map[string]string)
	}
	c.observed[objectID+"|"+fieldPath] = value
}

// TestMaskTextRow_CollectsSamplesForFreeTextColumnsWithObjectID mirrors the equivalent postgres/
// dbquery tests: a free-text column carrying a resolved ObjectID observes its pre-mask value; a
// typed column and a column with no resolved ObjectID do not.
func TestMaskTextRow_CollectsSamplesForFreeTextColumnsWithObjectID(t *testing.T) {
	cols := []mask.Column{
		{Name: "note", Path: "note", ObjectID: "org1:mysql:app:users", Text: true, FreeText: true},
		{Name: "id", Path: "id", ObjectID: "org1:mysql:app:users", Text: true, FreeText: false},
		{Name: "other", Path: "other", ObjectID: "", Text: true, FreeText: true},
	}
	var row []byte
	row = appendLenEncInt(row, uint64(len("hello")))
	row = append(row, "hello"...)
	row = appendLenEncInt(row, 1)
	row = append(row, '7')
	row = appendLenEncInt(row, uint64(len("unscoped")))
	row = append(row, "unscoped"...)

	col := &fakeCollector{}
	_, _, ok, err := maskTextRow(context.Background(), row, cols, mask.Noop{}, col)
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("maskTextRow returned ok=false")
	}
	if col.observed["org1:mysql:app:users|note"] != "hello" {
		t.Fatalf("expected a sample observed for the free-text column with a resolved ObjectID, got %v", col.observed)
	}
	if _, ok := col.observed["org1:mysql:app:users|id"]; ok {
		t.Fatal("expected no sample observed for a typed (non-free-text) column")
	}
	if _, ok := col.observed["|other"]; ok {
		t.Fatal("expected no sample observed for a column with no resolved ObjectID")
	}
}

func TestMaskTextRowPreservesNull(t *testing.T) {
	cols := []mask.Column{{Name: "email", Text: true, FreeText: true}}
	overlay := mask.NewOverlay(map[string]string{"email": "[redacted]"})
	row := []byte{0xFB} // single NULL
	out, _, ok, err := maskTextRow(context.Background(), row, cols, overlay, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !ok || len(out) != 1 || out[0] != 0xFB {
		t.Fatalf("NULL not preserved: out=%v ok=%v", out, ok)
	}
}

func TestMaskTextRowPropagatesMaskerError(t *testing.T) {
	cols := []mask.Column{{Name: "email", Text: true, FreeText: true}}
	row := []byte{}
	row = appendLenEncInt(row, uint64(len("alice@example.com")))
	row = append(row, "alice@example.com"...)

	_, _, ok, err := maskTextRow(context.Background(), row, cols, errMasker{}, nil)
	if !errors.Is(err, mask.ErrMaskerUnavailable) {
		t.Fatalf("expected ErrMaskerUnavailable, got %v", err)
	}
	if ok {
		t.Fatal("ok must be false on masker error")
	}
}

func pkt(seq byte, payload []byte) []byte {
	n := len(payload)
	return append([]byte{byte(n), byte(n >> 8), byte(n >> 16), seq}, payload...)
}

func textRow(vals ...string) []byte {
	var p []byte
	for _, v := range vals {
		p = appendLenEncInt(p, uint64(len(v)))
		p = append(p, v...)
	}
	return p
}

func eofPacket() []byte {
	return []byte{pktEOF, 0x00, 0x00, 0x00, 0x00} // header, warnings=0, status=0
}

// TestServerToClientMasksResultSet drives a full text result set through the response side and
// asserts rows are masked while structure is preserved.
func TestServerToClientMasksResultSet(t *testing.T) {
	s := &state{caps: 0, responses: make(chan responseRequest, 1)}
	s.responses <- responseRequest{kind: responseText}

	var stream bytes.Buffer
	stream.Write(pkt(1, []byte{0x02}))    // column count = 2
	stream.Write(pkt(2, colDef("id")))    // col 1
	stream.Write(pkt(3, colDef("email"))) // col 2
	stream.Write(pkt(4, eofPacket()))     // end of columns (non-deprecate)
	stream.Write(pkt(5, textRow("1", "alice@example.com")))
	stream.Write(pkt(6, textRow("2", "bob@example.com")))
	stream.Write(pkt(7, eofPacket())) // terminator

	overlay := mask.NewOverlay(map[string]string{"email": "[redacted]"})
	var out bytes.Buffer
	sb := bufio.NewReader(&stream)
	_ = s.serverToClient(context.Background(), sb, &out, overlay, wire.NoopRecorder{})

	got := out.Bytes()
	if bytes.Contains(got, []byte("alice@example.com")) || bytes.Contains(got, []byte("bob@example.com")) {
		t.Fatal("output still contains plaintext emails")
	}
	if bytes.Count(got, []byte("[redacted]")) != 2 {
		t.Fatalf("expected 2 redactions, got %d", bytes.Count(got, []byte("[redacted]")))
	}
	// Column metadata must be preserved verbatim.
	if !bytes.Contains(got, []byte("email")) {
		t.Fatal("column metadata lost")
	}
}

// TestServerToClientAbortsOnMaskerFailure asserts a masker error stops the result set mid-stream
// instead of forwarding the unmasked row to the client (strict-mode masking failure).
func TestServerToClientAbortsOnMaskerFailure(t *testing.T) {
	s := &state{caps: 0, responses: make(chan responseRequest, 1)}
	s.responses <- responseRequest{kind: responseText}

	var stream bytes.Buffer
	stream.Write(pkt(1, []byte{0x01}))
	stream.Write(pkt(2, colDef("email")))
	stream.Write(pkt(3, eofPacket()))
	stream.Write(pkt(4, textRow("alice@example.com")))
	stream.Write(pkt(5, eofPacket()))

	var out bytes.Buffer
	sb := bufio.NewReader(&stream)
	err := s.serverToClient(context.Background(), sb, &out, errMasker{}, wire.NoopRecorder{})
	if !errors.Is(err, mask.ErrMaskerUnavailable) {
		t.Fatalf("expected ErrMaskerUnavailable, got %v", err)
	}
	if bytes.Contains(out.Bytes(), []byte("alice@example.com")) {
		t.Fatal("unmasked email must never reach the client when the masker fails in strict mode")
	}
}

// TestServerToClientForwardsNonQuery verifies that without a pending query, packets pass through
// untouched (e.g. handshake/auth/OK traffic).
func TestServerToClientForwardsNonQuery(t *testing.T) {
	s := &state{caps: 0, responses: make(chan responseRequest, 1)}
	okPayload := []byte{pktOK, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00}
	in := pkt(1, okPayload)

	var out bytes.Buffer
	sb := bufio.NewReader(bytes.NewReader(in))
	_ = s.serverToClient(context.Background(), sb, &out, mask.Noop{}, wire.NoopRecorder{})

	if !bytes.Equal(out.Bytes(), in) {
		t.Fatalf("non-query traffic altered: got %v want %v", out.Bytes(), in)
	}
}

// TestStrictMaskingAllowsPreparedCursorFetchWithMetadata verifies a cursor fetch is tracked when
// the matching execute response has already supplied its column metadata.
func TestStrictMaskingAllowsPreparedCursorFetchWithMetadata(t *testing.T) {
	s := &state{strictMasking: true, responses: make(chan responseRequest, 1)}
	s.storePreparedResult(1, []mask.Column{{Name: "email", Text: true, FreeText: true}}, []byte{0xfd})
	payload := []byte{comStmtFetch, 1, 0, 0, 0, 10, 0, 0, 0}
	input := bufio.NewReader(bytes.NewReader(pkt(0, payload)))
	var upstream bytes.Buffer
	err := s.clientToServer(input, &upstream, wire.NoopRecorder{})
	if err == nil {
		t.Fatal("expected EOF after the single cursor fetch command")
	}
	if !bytes.Equal(upstream.Bytes(), pkt(0, payload)) {
		t.Fatal("COM_STMT_FETCH was not forwarded byte-identically")
	}
	got := <-s.responses
	if got.kind != responseFetch || got.stmtID != 1 {
		t.Fatalf("queued response request = %+v, want cursor fetch for statement 1", got)
	}
}

func TestStrictMaskingRejectsCursorFetchWithoutMetadata(t *testing.T) {
	s := &state{strictMasking: true, responses: make(chan responseRequest, 1)}
	payload := []byte{comStmtFetch, 1, 0, 0, 0, 10, 0, 0, 0}
	input := bufio.NewReader(bytes.NewReader(pkt(0, payload)))
	var upstream bytes.Buffer
	if err := s.clientToServer(input, &upstream, wire.NoopRecorder{}); err == nil {
		t.Fatal("expected strict-mode rejection without prepared-statement metadata")
	}
	if upstream.Len() != 0 {
		t.Fatal("cursor fetch without metadata was forwarded in strict mode")
	}
}

// TestBestEffortStillForwardsPreparedStatements preserves the existing compatibility behavior.
func TestBestEffortStillForwardsPreparedStatements(t *testing.T) {
	s := &state{responses: make(chan responseRequest, 1)}
	payload := []byte{comStmtExecute, 1, 0, 0, 0}
	input := bufio.NewReader(bytes.NewReader(pkt(0, payload)))
	var upstream bytes.Buffer
	// clientToServer loops until EOF; it forwards the packet before returning the read error.
	err := s.clientToServer(input, &upstream, wire.NoopRecorder{})
	if err == nil {
		t.Fatal("expected EOF after the single packet")
	}
	if !bytes.Equal(upstream.Bytes(), pkt(0, payload)) {
		t.Fatalf("best-effort packet mismatch: %v", upstream.Bytes())
	}
}

func TestStrictMaskingRejectsFragmentedTextQuery(t *testing.T) {
	s := &state{strictMasking: true, responses: make(chan responseRequest, 1)}
	payload := append([]byte{comQuery}, bytes.Repeat([]byte{'x'}, maxPacket-1)...)
	input := bufio.NewReader(bytes.NewReader(pkt(0, payload)))
	var upstream bytes.Buffer
	if err := s.clientToServer(input, &upstream, wire.NoopRecorder{}); err == nil {
		t.Fatal("expected strict-mode rejection of fragmented COM_QUERY")
	}
	if upstream.Len() != 0 {
		t.Fatal("fragmented COM_QUERY was forwarded in strict mode")
	}
}

func TestStrictMaskingRejectsUnparseableTextResult(t *testing.T) {
	cases := []struct {
		name   string
		stream []byte
	}{
		{"metadata", pkt(1, []byte{0xFC, 0x01})},
		{"row", func() []byte {
			var b bytes.Buffer
			b.Write(pkt(1, []byte{0x01}))
			b.Write(pkt(2, colDef("email")))
			b.Write(pkt(3, eofPacket()))
			b.Write(pkt(4, []byte{0xFC, 0x01}))
			return b.Bytes()
		}()},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := &state{strictMasking: true, responses: make(chan responseRequest, 1)}
			s.responses <- responseRequest{kind: responseText}
			var out bytes.Buffer
			err := s.serverToClient(context.Background(), bufio.NewReader(bytes.NewReader(tc.stream)), &out, mask.Noop{}, wire.NoopRecorder{})
			if err == nil {
				t.Fatal("expected strict-mode rejection")
			}
			if bytes.Contains(out.Bytes(), []byte{0xFC, 0x01}) {
				t.Fatal("malformed row was forwarded")
			}
		})
	}
}

func TestDisableUnsupportedCapabilities(t *testing.T) {
	greeting := make([]byte, 1+len("8.0.36")+1+4+8+1+2+1+2+2+1)
	greeting[0] = 0x0a
	copy(greeting[1:], "8.0.36")
	off := 1 + len("8.0.36") + 1 + 4 + 8 + 1 + 2 + 1 + 2
	lowerOffset := off - 5
	binary.LittleEndian.PutUint16(greeting[lowerOffset:lowerOffset+2], uint16(capClientCompress|capClientProtocol41))
	binary.LittleEndian.PutUint16(greeting[off:off+2], uint16((capClientOptionalResultsetMetadata|capClientZstd|capClientDeprecateEOF)>>16))
	got := disableUnsupportedCapabilities(greeting)
	if binary.LittleEndian.Uint16(got[off-5:off-3])&uint16(capClientCompress) != 0 {
		t.Fatal("CLIENT_COMPRESS remains advertised")
	}
	upper := binary.LittleEndian.Uint16(got[off : off+2])
	if upper&uint16((capClientOptionalResultsetMetadata|capClientZstd)>>16) != 0 {
		t.Fatal("unsupported upper capability remains advertised")
	}
	if upper&uint16(capClientDeprecateEOF>>16) == 0 {
		t.Fatal("CLIENT_DEPRECATE_EOF should remain advertised")
	}
	if binary.LittleEndian.Uint16(greeting[off-5:off-3])&uint16(capClientCompress) == 0 {
		t.Fatal("input greeting was mutated")
	}
}

func TestDisableUnsupportedClientCapabilities(t *testing.T) {
	response := make([]byte, 32)
	want := uint32(capClientCompress | capClientZstd | capClientOptionalResultsetMetadata | capClientDeprecateEOF | capClientProtocol41)
	binary.LittleEndian.PutUint32(response[:4], want)
	got := disableUnsupportedClientCapabilities(response)
	if got&(capClientCompress|capClientZstd|capClientOptionalResultsetMetadata) != 0 {
		t.Fatalf("unsupported client capabilities remain: %#x", got)
	}
	if got&(capClientDeprecateEOF|capClientProtocol41) != capClientDeprecateEOF|capClientProtocol41 {
		t.Fatalf("supported capabilities were removed: %#x", got)
	}
	if binary.LittleEndian.Uint32(response[:4]) != got {
		t.Fatal("client handshake response was not updated")
	}
}

func TestStrictMaskingRejectsUnmaskedDataBearingCommands(t *testing.T) {
	commands := []byte{comFieldList, comBinlogDump, comTableDump, comBinlogDumpGTID, comClone, comSubscribeGroupReplicationStream}
	for _, command := range commands {
		t.Run(fmt.Sprintf("command_%02x", command), func(t *testing.T) {
			s := &state{strictMasking: true, responses: make(chan responseRequest, 1)}
			payload := []byte{command, 0x01, 0x02}
			input := bufio.NewReader(bytes.NewReader(pkt(0, payload)))
			var upstream bytes.Buffer
			if err := s.clientToServer(input, &upstream, wire.NoopRecorder{}); err == nil {
				t.Fatal("expected strict-mode rejection")
			}
			if upstream.Len() != 0 {
				t.Fatal("unsupported command was forwarded in strict mode")
			}
		})
	}
}

func TestBestEffortForwardsUnsupportedDataBearingCommands(t *testing.T) {
	s := &state{responses: make(chan responseRequest, 1)}
	payload := []byte{comBinlogDump, 0x01, 0x02}
	input := bufio.NewReader(bytes.NewReader(pkt(0, payload)))
	var upstream bytes.Buffer
	err := s.clientToServer(input, &upstream, wire.NoopRecorder{})
	if err == nil {
		t.Fatal("expected EOF after forwarding one command")
	}
	if !bytes.Equal(upstream.Bytes(), pkt(0, payload)) {
		t.Fatal("best-effort command was not forwarded byte-identically")
	}
}

func TestMaskMySQLErrorPacketPreservesCodeAndSQLState(t *testing.T) {
	payload := append([]byte{pktERR, 0x15, 0x04, '#', '2', '3', '5', '0', '5'}, []byte("duplicate email alice@example.com")...)
	got, err := maskMySQLErrorPacket(context.Background(), payload, mask.NewOverlay(map[string]string{"message": "[redacted]"}))
	if err != nil {
		t.Fatalf("mask ERR packet: %v", err)
	}
	if bytes.Contains(got, []byte("alice@example.com")) {
		t.Fatal("ERR packet leaked original email")
	}
	if !bytes.Contains(got, []byte("[redacted]")) || !bytes.Contains(got, []byte("23505")) {
		t.Fatal("message was not masked or SQLSTATE was not preserved")
	}
	if !bytes.Equal(got[:9], payload[:9]) {
		t.Fatal("error code / SQLSTATE prefix changed")
	}
}

func TestMaskMySQLErrorPacketWithoutSQLState(t *testing.T) {
	payload := append([]byte{pktERR, 0x15, 0x04}, []byte("alice@example.com")...)
	got, err := maskMySQLErrorPacket(context.Background(), payload, mask.NewOverlay(map[string]string{"message": "[redacted]"}))
	if err != nil {
		t.Fatalf("mask ERR packet: %v", err)
	}
	if bytes.Contains(got, []byte("alice@example.com")) || !bytes.Contains(got, []byte("[redacted]")) {
		t.Fatal("ERR message was not masked")
	}
}

func TestMaskMySQLErrorPacketRejectsMalformedSQLState(t *testing.T) {
	_, err := maskMySQLErrorPacket(context.Background(), []byte{pktERR, 0x15, 0x04, '#', '2'}, mask.Noop{})
	if err == nil {
		t.Fatal("expected truncated SQLSTATE rejection")
	}
}

func TestServerToClientMasksUntrackedERRPacket(t *testing.T) {
	payload := append([]byte{pktERR, 0x15, 0x04, '#', '2', '3', '5', '0', '5'}, []byte("duplicate email alice@example.com")...)
	input := bufio.NewReader(bytes.NewReader(pkt(1, payload)))
	var out bytes.Buffer
	s := &state{}
	err := s.serverToClient(context.Background(), input, &out, mask.NewOverlay(map[string]string{"message": "[redacted]"}), wire.NoopRecorder{})
	if err == nil {
		t.Fatal("expected EOF after ERR packet")
	}
	if bytes.Contains(out.Bytes(), []byte("alice@example.com")) || !bytes.Contains(out.Bytes(), []byte("[redacted]")) {
		t.Fatal("untracked ERR packet was not masked")
	}
	if !bytes.Contains(out.Bytes(), []byte("23505")) {
		t.Fatal("SQLSTATE was not preserved")
	}
}
