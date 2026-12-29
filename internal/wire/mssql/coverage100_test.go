package mssql

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/curlix-io/curlix/internal/mask"
	"github.com/curlix-io/curlix/internal/statementgate"
)

// --- test doubles and builders ----------------------------------------------

type covErrWriter struct {
	failAt int
	calls  int
	err    error
	buf    bytes.Buffer
}

func (w *covErrWriter) Write(p []byte) (int, error) {
	w.calls++
	if w.calls == w.failAt {
		return 0, w.err
	}
	return w.buf.Write(p)
}

type covRecorder struct {
	inputs  []int
	outputs []int
	denied  []string
}

func (r *covRecorder) RecordInput(n int)  { r.inputs = append(r.inputs, n) }
func (r *covRecorder) RecordOutput(n int) { r.outputs = append(r.outputs, n) }
func (r *covRecorder) RecordDenied(reason string) {
	r.denied = append(r.denied, reason)
}

type covMasker struct {
	err         error
	replacement *string
	gotCols     []mask.Column
	gotRow      [][]byte
}

func (m *covMasker) MaskRow(_ context.Context, cols []mask.Column, row [][]byte) ([][]byte, error) {
	m.gotCols = cols
	m.gotRow = row
	if m.err != nil {
		return nil, m.err
	}
	if m.replacement != nil {
		out := make([][]byte, len(row))
		for i, v := range row {
			if v != nil {
				out[i] = []byte(*m.replacement)
			}
		}
		return out, nil
	}
	return row, nil
}

func covReader(b []byte) *bufio.Reader {
	return bufio.NewReader(bytes.NewReader(b))
}

func covPacket(typ, status byte, payload []byte) []byte {
	hdr := make([]byte, headerBytes)
	hdr[0] = typ
	hdr[1] = status
	binary.BigEndian.PutUint16(hdr[2:4], uint16(headerBytes+len(payload)))
	return append(hdr, payload...)
}

func covMessage(t *testing.T, typ byte, payload []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := writeMessage(&buf, typ, 7, payload); err != nil {
		t.Fatalf("writeMessage: %v", err)
	}
	return buf.Bytes()
}

type covCol struct {
	typ    byte
	maxLen uint16
	name   string
}

// covColMeta builds a COLMETADATA token for the given columns.
func covColMeta(cols ...covCol) []byte {
	var b bytes.Buffer
	b.WriteByte(0x81)
	_ = binary.Write(&b, binary.LittleEndian, uint16(len(cols)))
	for _, col := range cols {
		_ = binary.Write(&b, binary.LittleEndian, uint32(0)) // user type
		_ = binary.Write(&b, binary.LittleEndian, uint16(0)) // flags
		b.WriteByte(col.typ)
		switch {
		case charTypes[col.typ]:
			_ = binary.Write(&b, binary.LittleEndian, col.maxLen)
			b.Write([]byte{0, 0, 0, 0, 0}) // collation
		case nullableTypes[col.typ]:
			b.WriteByte(byte(col.maxLen))
		}
		b.WriteByte(byte(len(col.name)))
		b.Write(encodeUCS2(col.name))
	}
	return b.Bytes()
}

func covCharValue(s string, unicode bool) []byte {
	var v []byte
	if unicode {
		v = encodeUCS2(s)
	} else {
		v = []byte(s)
	}
	out := make([]byte, 2)
	binary.LittleEndian.PutUint16(out, uint16(len(v)))
	return append(out, v...)
}

// covMetaPrefix is COLMETADATA declaring one column, cut off right
// after the type byte plus any extra type-info bytes supplied.
func covMetaPrefix(typ byte, extra ...byte) []byte {
	var b bytes.Buffer
	b.WriteByte(0x81)
	_ = binary.Write(&b, binary.LittleEndian, uint16(1))
	_ = binary.Write(&b, binary.LittleEndian, uint32(0))
	_ = binary.Write(&b, binary.LittleEndian, uint16(0))
	b.WriteByte(typ)
	b.Write(extra)
	return b.Bytes()
}

// --- engine / Proxy ----------------------------------------------------------

func TestCovNameAndProxyNilDefaults(t *testing.T) {
	if got := New().Name(); got != "mssql" {
		t.Fatalf("Name = %q", got)
	}
	client, proxyClient := net.Pipe()
	proxyUpstream, upstream := net.Pipe()
	errc := make(chan error, 1)
	go func() {
		errc <- New().Proxy(context.Background(), proxyClient, proxyUpstream, nil, nil)
	}()
	_ = client.Close()
	_ = upstream.Close()
	select {
	case err := <-errc:
		if err != nil {
			t.Fatalf("Proxy with closed peers = %v, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Proxy did not return after both peers closed")
	}
}

func TestCovProxyReturnsProtocolError(t *testing.T) {
	client, proxyClient := net.Pipe()
	proxyUpstream, upstream := net.Pipe()
	defer func() { _ = upstream.Close() }()
	errc := make(chan error, 1)
	go func() {
		errc <- New().Proxy(context.Background(), proxyClient, proxyUpstream, mask.Noop{}, &covRecorder{})
	}()
	// Header declaring a length smaller than the header itself.
	bad := make([]byte, headerBytes)
	bad[0] = pktSQLBatch
	bad[1] = statusEOM
	binary.BigEndian.PutUint16(bad[2:4], headerBytes-1)
	if _, err := client.Write(bad); err != nil {
		t.Fatalf("write bad header: %v", err)
	}
	select {
	case err := <-errc:
		if err == nil || !strings.Contains(err.Error(), "bad packet length") {
			t.Fatalf("Proxy error = %v, want bad packet length", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Proxy did not return on protocol error")
	}
	_ = client.Close()
}

// --- readMessage / writeMessage ----------------------------------------------

func TestCovReadMessageErrors(t *testing.T) {
	// Bad length.
	bad := make([]byte, headerBytes)
	binary.BigEndian.PutUint16(bad[2:4], 3)
	if _, err := readMessage(covReader(bad)); err == nil ||
		!strings.Contains(err.Error(), "bad packet length 3") {
		t.Fatalf("bad length error = %v", err)
	}
	// Truncated body: header promises 20 bytes, only 3 follow.
	hdr := make([]byte, headerBytes)
	hdr[0] = pktResponse
	hdr[1] = statusEOM
	binary.BigEndian.PutUint16(hdr[2:4], 20)
	if _, err := readMessage(covReader(append(hdr, 1, 2, 3))); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("truncated body error = %v, want UnexpectedEOF", err)
	}
	// Truncated header.
	if _, err := readMessage(covReader([]byte{1, 2})); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("truncated header error = %v, want UnexpectedEOF", err)
	}
}

// covRepeatReader streams the same packet repeatedly without
// materialising the whole stream.
type covRepeatReader struct {
	packet    []byte
	off       int
	remaining int
}

func (r *covRepeatReader) Read(p []byte) (int, error) {
	if r.remaining <= 0 {
		return 0, io.EOF
	}
	n := 0
	for n < len(p) && r.remaining > 0 {
		c := copy(p[n:], r.packet[r.off:])
		if c > r.remaining {
			c = r.remaining
		}
		n += c
		r.remaining -= c
		r.off = (r.off + c) % len(r.packet)
	}
	return n, nil
}

func TestCovReadMessageTooLarge(t *testing.T) {
	// One maximum-size non-EOM packet, repeated past the message cap.
	packet := make([]byte, 0xFFFF)
	packet[0] = pktResponse
	binary.BigEndian.PutUint16(packet[2:4], 0xFFFF)
	body := 0xFFFF - headerBytes
	packets := maxMessage/body + 1
	src := &covRepeatReader{packet: packet, remaining: packets * len(packet)}
	_, err := readMessage(bufio.NewReaderSize(src, 1<<16))
	if err == nil || !strings.Contains(err.Error(), "message too large") {
		t.Fatalf("oversize message error = %v", err)
	}
}

func TestCovWriteMessageChunkingAndEmpty(t *testing.T) {
	payload := bytes.Repeat([]byte("abcd"), 2250) // 9000 bytes, 3 packets
	var buf bytes.Buffer
	if err := writeMessage(&buf, pktResponse, 9, payload); err != nil {
		t.Fatal(err)
	}
	if buf.Len() != len(payload)+3*headerBytes {
		t.Fatalf("framed length = %d, want %d", buf.Len(), len(payload)+3*headerBytes)
	}
	raw := buf.Bytes()
	if raw[1]&statusEOM != 0 {
		t.Fatal("first packet of a multi-packet message must not carry EOM")
	}
	if got := int(binary.BigEndian.Uint16(raw[2:4])); got != 4096 {
		t.Fatalf("first packet length = %d, want 4096", got)
	}
	msg, err := readMessage(covReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if msg.typ != pktResponse || msg.spid != 9 || !bytes.Equal(msg.payload, payload) {
		t.Fatalf("round trip mismatch: typ=%d spid=%d payloadEqual=%v",
			msg.typ, msg.spid, bytes.Equal(msg.payload, payload))
	}
	if len(msg.raw) != 3 {
		t.Fatalf("raw packets = %d, want 3", len(msg.raw))
	}

	// Empty payload is a single header-only EOM packet.
	buf.Reset()
	if err := writeMessage(&buf, pktAttention, 0, nil); err != nil {
		t.Fatal(err)
	}
	if buf.Len() != headerBytes {
		t.Fatalf("empty message framed length = %d", buf.Len())
	}
	msg, err = readMessage(covReader(buf.Bytes()))
	if err != nil || msg.typ != pktAttention || len(msg.payload) != 0 {
		t.Fatalf("empty round trip: msg=%+v err=%v", msg, err)
	}
}

func TestCovWriteMessageErrors(t *testing.T) {
	sentinel := errors.New("write failed")
	if err := writeMessage(&covErrWriter{failAt: 1, err: sentinel}, pktResponse, 0, []byte("x")); !errors.Is(err, sentinel) {
		t.Fatalf("header write error = %v", err)
	}
	if err := writeMessage(&covErrWriter{failAt: 2, err: sentinel}, pktResponse, 0, []byte("x")); !errors.Is(err, sentinel) {
		t.Fatalf("payload write error = %v", err)
	}
}

// --- clientToServer ------------------------------------------------------------

func TestCovClientToServerGateBlocks(t *testing.T) {
	gate, err := statementgate.New(statementgate.Config{BlockAt: 1}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	engine := New().WithStatementGate(gate)
	in := covMessage(t, pktSQLBatch, sqlBatch("DELETE FROM orders WHERE id = 1"))
	var upstream bytes.Buffer
	rec := &covRecorder{}
	err = engine.clientToServer(context.Background(), covReader(in), &upstream, rec)
	if !errors.Is(err, statementgate.ErrBlocked) {
		t.Fatalf("blocked statement error = %v", err)
	}
	if upstream.Len() != 0 {
		t.Fatal("blocked statement reached upstream")
	}
	if len(rec.denied) != 1 || rec.denied[0] != "statement_gate" {
		t.Fatalf("denied records = %v", rec.denied)
	}
	if len(rec.inputs) != 1 {
		t.Fatalf("input records = %v", rec.inputs)
	}
}

func TestCovClientToServerForwardsAndWriteError(t *testing.T) {
	payload := sqlBatch("SELECT 1")
	in := append(covMessage(t, pktPreLogin, []byte{0x01, 0x02}),
		covMessage(t, pktSQLBatch, payload)...)
	var upstream bytes.Buffer
	rec := &covRecorder{}
	err := New().clientToServer(context.Background(), covReader(in), &upstream, rec)
	if !errors.Is(err, io.EOF) {
		t.Fatalf("forward then EOF error = %v", err)
	}
	if !bytes.Equal(upstream.Bytes(), in) {
		t.Fatal("client messages must be forwarded verbatim")
	}
	if len(rec.inputs) != 2 || rec.inputs[1] != len(payload) {
		t.Fatalf("input records = %v", rec.inputs)
	}

	sentinel := errors.New("upstream gone")
	w := &covErrWriter{failAt: 1, err: sentinel}
	err = New().clientToServer(context.Background(),
		covReader(covMessage(t, pktSQLBatch, payload)), w, &covRecorder{})
	if !errors.Is(err, sentinel) {
		t.Fatalf("upstream write error = %v", err)
	}
}

// --- serverToClient ------------------------------------------------------------

func TestCovServerToClientNonResponseVerbatim(t *testing.T) {
	in := covMessage(t, pktPreLogin, []byte{0x00, 0x01, 0x02})
	var client bytes.Buffer
	rec := &covRecorder{}
	err := New().serverToClient(context.Background(), covReader(in), &client, mask.Noop{}, rec)
	if !errors.Is(err, io.EOF) {
		t.Fatalf("verbatim then EOF error = %v", err)
	}
	if !bytes.Equal(client.Bytes(), in) {
		t.Fatal("non-response message must be forwarded verbatim")
	}
	if len(rec.outputs) != 1 || rec.outputs[0] != 3 {
		t.Fatalf("output records = %v", rec.outputs)
	}

	sentinel := errors.New("client gone")
	w := &covErrWriter{failAt: 1, err: sentinel}
	err = New().serverToClient(context.Background(), covReader(in), w, mask.Noop{}, &covRecorder{})
	if !errors.Is(err, sentinel) {
		t.Fatalf("non-response write error = %v", err)
	}
}

func TestCovServerToClientStrictRejectsUnparseable(t *testing.T) {
	in := covMessage(t, pktResponse, []byte{0xD1, 0x01}) // ROW, no metadata
	var client bytes.Buffer
	rec := &covRecorder{}
	engine := New().WithStrictMasking(true)
	err := engine.serverToClient(context.Background(), covReader(in), &client, mask.Noop{}, rec)
	if err == nil || !strings.Contains(err.Error(), "strict masking rejects") {
		t.Fatalf("strict error = %v", err)
	}
	if client.Len() != 0 {
		t.Fatal("strict mode must not forward an unparseable response")
	}
	if len(rec.denied) != 1 || rec.denied[0] != "strict_masking" {
		t.Fatalf("denied records = %v", rec.denied)
	}
}

func TestCovServerToClientBestEffortFallback(t *testing.T) {
	in := covMessage(t, pktResponse, []byte{0xD1, 0x01})
	var client bytes.Buffer
	err := New().serverToClient(context.Background(), covReader(in), &client, mask.Noop{}, &covRecorder{})
	if !errors.Is(err, io.EOF) {
		t.Fatalf("fallback then EOF error = %v", err)
	}
	if !bytes.Equal(client.Bytes(), in) {
		t.Fatal("best-effort mode must forward the original packets")
	}

	sentinel := errors.New("client gone")
	w := &covErrWriter{failAt: 1, err: sentinel}
	err = New().serverToClient(context.Background(), covReader(in), w, mask.Noop{}, &covRecorder{})
	if !errors.Is(err, sentinel) {
		t.Fatalf("fallback write error = %v", err)
	}
}

func TestCovServerToClientMaskedAndWriteError(t *testing.T) {
	payload := append(append(colMetadata(), row("jane@example.com", 7)...), done()...)
	in := covMessage(t, pktResponse, payload)
	var client bytes.Buffer
	rec := &covRecorder{}
	err := New().serverToClient(context.Background(), covReader(in), &client,
		mask.NewLocal(mask.LocalConfig{}), rec)
	if !errors.Is(err, io.EOF) {
		t.Fatalf("masked then EOF error = %v", err)
	}
	msg, err := readMessage(covReader(client.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(decodeUCS2(msg.payload), "jane@example.com") {
		t.Fatal("masked response still contains the email")
	}
	if len(rec.outputs) != 1 || rec.outputs[0] != len(payload) {
		t.Fatalf("output records = %v", rec.outputs)
	}

	sentinel := errors.New("client gone")
	w := &covErrWriter{failAt: 1, err: sentinel}
	err = New().serverToClient(context.Background(), covReader(in), w, mask.Noop{}, &covRecorder{})
	if !errors.Is(err, sentinel) {
		t.Fatalf("masked write error = %v", err)
	}
}

// --- Statements / skipAllHeaders -----------------------------------------------

func TestCovStatementsCases(t *testing.T) {
	// Blank SQLBatch and non-gateable message types yield nothing.
	if got := Statements(pktSQLBatch, sqlBatch("   ")); len(got) != 0 {
		t.Fatalf("blank batch = %v", got)
	}
	if got := Statements(pktLogin7, sqlBatch("DELETE FROM orders")); got != nil {
		t.Fatalf("login statements = %v, want nil", got)
	}
	if got := Statements(pktAttention, nil); got != nil {
		t.Fatalf("attention statements = %v, want nil", got)
	}
	// Short payload with no ALL_HEADERS block.
	if got := Statements(pktSQLBatch, []byte{'A', 0}); len(got) != 1 || got[0] != "A" {
		t.Fatalf("short batch = %v", got)
	}
	// Payload whose first word is not a plausible ALL_HEADERS length.
	if got := Statements(pktSQLBatch, encodeUCS2("SELECT 1")); len(got) != 1 || got[0] != "SELECT 1" {
		t.Fatalf("headerless batch = %v", got)
	}

	// RPC ProcID form: no name, embedded statement text still gated.
	procID := append([]byte{0xFF, 0xFF}, encodeUCS2("DELETE FROM orders WHERE id = 1")...)
	got := Statements(pktRPC, append([]byte{4, 0, 0, 0}, procID...))
	if len(got) != 1 || !strings.Contains(got[0], "DELETE FROM orders") {
		t.Fatalf("procid rpc = %v", got)
	}
	// RPC body too short to hold a name length.
	if got := Statements(pktRPC, []byte{0x41}); len(got) != 0 {
		t.Fatalf("tiny rpc = %v", got)
	}
	// RPC name length overruns the body.
	overrun := []byte{100, 0}
	overrun = append(overrun, encodeUCS2("usp_x")...)
	if got := Statements(pktRPC, overrun); len(got) != 0 {
		t.Fatalf("overrun rpc = %v", got)
	}
	// RPC whitespace-only name.
	blank := []byte{2, 0}
	blank = append(blank, encodeUCS2("  ")...)
	if got := Statements(pktRPC, blank); len(got) != 0 {
		t.Fatalf("blank-name rpc = %v", got)
	}
	// Embedded runs that are too short, or already an EXEC, are skipped.
	short := append([]byte{0xFF, 0xFF}, encodeUCS2("short text")...)
	if got := Statements(pktRPC, short); len(got) != 0 {
		t.Fatalf("short-run rpc = %v", got)
	}
	execRun := append([]byte{0xFF, 0xFF}, encodeUCS2("EXEC usp_delete_orders")...)
	if got := Statements(pktRPC, execRun); len(got) != 0 {
		t.Fatalf("exec-run rpc = %v", got)
	}
}

func TestCovSkipAllHeaders(t *testing.T) {
	if got := skipAllHeaders([]byte{1, 2}); !bytes.Equal(got, []byte{1, 2}) {
		t.Fatalf("short payload = %v", got)
	}
	// Declared total smaller than the header word itself.
	if got := skipAllHeaders([]byte{2, 0, 0, 0, 9}); len(got) != 5 {
		t.Fatalf("undersized total = %v", got)
	}
	// Declared total beyond the payload.
	if got := skipAllHeaders([]byte{100, 0, 0, 0, 9}); len(got) != 5 {
		t.Fatalf("oversized total = %v", got)
	}
	// Valid block is stripped.
	if got := skipAllHeaders([]byte{6, 0, 0, 0, 0xAA, 0xBB, 0xCC}); !bytes.Equal(got, []byte{0xCC}) {
		t.Fatalf("valid headers = %v", got)
	}
}

// --- MaskResponse token handling -----------------------------------------------

func TestCovMaskResponseTokens(t *testing.T) {
	ctx := context.Background()
	// DONEPROC / DONEINPROC / RETURNSTATUS / length-prefixed tokens
	// pass through verbatim.
	var payload []byte
	payload = append(payload, 0xFE)
	payload = append(payload, make([]byte, 12)...)
	payload = append(payload, 0xFF)
	payload = append(payload, make([]byte, 12)...)
	payload = append(payload, 0x79, 1, 2, 3, 4)
	payload = append(payload, 0xAA, 3, 0, 'a', 'b', 'c')
	out, err := MaskResponse(ctx, payload, mask.Noop{})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out, payload) {
		t.Fatalf("verbatim tokens changed: %v vs %v", out, payload)
	}
	// Empty payload masks to empty.
	out, err = MaskResponse(ctx, nil, mask.Noop{})
	if err != nil || len(out) != 0 {
		t.Fatalf("empty payload: out=%v err=%v", out, err)
	}
}

func TestCovMaskResponseTokenErrors(t *testing.T) {
	ctx := context.Background()
	cases := map[string][]byte{
		"colmetadata truncated":  {0x81, 0x01},
		"nbcrow without meta":    {0xD2, 0x00},
		"done truncated":         {0xFD, 1, 2},
		"returnstatus truncated": {0x79, 1, 2},
		"default length cut":     {0xAA, 0x05},
		"default body cut":       {0xAA, 5, 0, 'a'},
	}
	for name, payload := range cases {
		if _, err := MaskResponse(ctx, payload, mask.Noop{}); err == nil {
			t.Fatalf("%s: expected error", name)
		}
	}
	// Unsupported-token wording for the length-prefixed fallback.
	if _, err := MaskResponse(ctx, []byte{0xAA, 5, 0, 'a'}, mask.Noop{}); err == nil ||
		!strings.Contains(err.Error(), "unsupported token 0xaa") {
		t.Fatalf("unsupported token error = %v", err)
	}
	// NBCROW bitmap / row truncation after valid metadata.
	meta := colMetadata()
	if _, err := MaskResponse(ctx, append(append([]byte{}, meta...), 0xD2), mask.Noop{}); err == nil {
		t.Fatal("nbcrow bitmap truncated: expected error")
	}
	truncRow := append(append([]byte{}, meta...), 0xD2, 0x00, 0x05)
	if _, err := MaskResponse(ctx, truncRow, mask.Noop{}); err == nil {
		t.Fatal("nbcrow row truncated: expected error")
	}
}

func TestCovMaskResponseNoColumnsMetadata(t *testing.T) {
	// Count 0xFFFF means no metadata follows.
	payload := append([]byte{0x81, 0xFF, 0xFF}, done()...)
	out, err := MaskResponse(context.Background(), payload, mask.Noop{})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out, payload) {
		t.Fatalf("no-columns payload changed: %v", out)
	}
	// A ROW after it has no columns to parse against.
	bad := append([]byte{0x81, 0xFF, 0xFF}, 0xD1)
	if _, err := MaskResponse(context.Background(), bad, mask.Noop{}); err == nil {
		t.Fatal("row after no-columns metadata must error")
	}
}

func TestCovParseColMetadataTruncations(t *testing.T) {
	ctx := context.Background()
	countOnly := []byte{0x81, 1, 0}
	userCut := append(append([]byte{}, countOnly...), 0, 0)
	flagsCut := append(append([]byte{}, countOnly...), 0, 0, 0, 0, 0)
	typCut := append(append([]byte{}, countOnly...), 0, 0, 0, 0, 0, 0)
	cases := map[string][]byte{
		"user type":    userCut,
		"flags":        flagsCut,
		"type":         typCut,
		"char maxlen":  covMetaPrefix(0xE7, 100),
		"collation":    covMetaPrefix(0xE7, 200, 0, 0, 0),
		"nullable len": covMetaPrefix(0x26),
		"name length":  covMetaPrefix(0x38),
		"name bytes":   append(covMetaPrefix(0x38, 5), encodeUCS2("ab")...),
	}
	for name, payload := range cases {
		if _, err := MaskResponse(ctx, payload, mask.Noop{}); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("%s truncation error = %v, want UnexpectedEOF", name, err)
		}
	}
	unsupported := covMetaPrefix(0x99, 1, 'x', 0)
	if _, err := MaskResponse(ctx, unsupported, mask.Noop{}); err == nil ||
		!strings.Contains(err.Error(), "unsupported column type 0x99") {
		t.Fatalf("unsupported type error = %v", err)
	}
}

// --- maskRow behaviour -----------------------------------------------------------

func TestCovMaskRowNBCRowNulls(t *testing.T) {
	ctx := context.Background()
	meta := colMetadata() // email BIGNVARCHAR, id INTN

	// Email NULL via bitmap; only the id value is on the wire.
	payload := append(append([]byte{}, meta...), 0xD2, 0x01, 4, 7, 0, 0, 0)
	out, err := MaskResponse(ctx, payload, mask.Noop{})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out, payload) {
		t.Fatalf("nbcrow null-email changed: %v vs %v", out, payload)
	}

	// Id NULL via bitmap; only the email value is on the wire.
	payload = append(append([]byte{}, meta...), 0xD2, 0x02)
	payload = append(payload, covCharValue("jane@example.com", true)...)
	out, err = MaskResponse(ctx, payload, mask.Noop{})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out, payload) {
		t.Fatalf("nbcrow null-id changed: %v vs %v", out, payload)
	}

	// Neither NULL.
	payload = append(append([]byte{}, meta...), 0xD2, 0x00)
	payload = append(payload, covCharValue("jane@example.com", true)...)
	payload = append(payload, 4, 7, 0, 0, 0)
	out, err = MaskResponse(ctx, payload, mask.Noop{})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out, payload) {
		t.Fatalf("nbcrow full row changed: %v vs %v", out, payload)
	}
}

func TestCovMaskRowNullAndFixedValues(t *testing.T) {
	meta := covColMeta(
		covCol{typ: 0x38, name: "n"},                  // INT4 fixed
		covCol{typ: 0x1F, name: "z"},                  // NULLTYPE fixed, 0 bytes
		covCol{typ: 0x26, maxLen: 4, name: "id"},      // INTN nullable
		covCol{typ: 0xA7, maxLen: 100, name: "note"},  // BIGVARCHAR
		covCol{typ: 0xAF, maxLen: 100, name: "code"},  // BIGCHAR
		covCol{typ: 0xEF, maxLen: 100, name: "label"}, // BIGNCHAR
	)
	var payload []byte
	payload = append(payload, meta...)
	payload = append(payload, 0xD1)
	payload = append(payload, 1, 2, 3, 4) // INT4
	// NULLTYPE carries no bytes.
	payload = append(payload, 0)          // INTN NULL
	payload = append(payload, 0xFF, 0xFF) // BIGVARCHAR NULL
	payload = append(payload, covCharValue("plain-code", false)...)
	payload = append(payload, covCharValue("unicode-label", true)...)

	m := &covMasker{}
	out, err := MaskResponse(context.Background(), payload, m)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out, payload) {
		t.Fatalf("noop row changed:\n got %v\nwant %v", out, payload)
	}
	// The masker sees text flags only on character columns, and NULL /
	// non-text values as nil.
	if len(m.gotCols) != 6 {
		t.Fatalf("masker cols = %v", m.gotCols)
	}
	wantText := []bool{false, false, false, true, true, true}
	for i, want := range wantText {
		if m.gotCols[i].Text != want || m.gotCols[i].FreeText != want {
			t.Fatalf("col %d text flags = %+v, want text=%v", i, m.gotCols[i], want)
		}
	}
	if m.gotRow[3] != nil {
		t.Fatalf("null char value passed to masker as %q", m.gotRow[3])
	}
	if string(m.gotRow[4]) != "plain-code" || string(m.gotRow[5]) != "unicode-label" {
		t.Fatalf("masker row = %q", m.gotRow)
	}
}

func TestCovMaskRowValueTruncations(t *testing.T) {
	ctx := context.Background()
	meta := colMetadata()
	fixedMeta := covColMeta(covCol{typ: 0x38, name: "n"})
	cases := map[string][]byte{
		"char length":     append(append([]byte{}, meta...), 0xD1, 0x05),
		"char bytes":      append(append(append([]byte{}, meta...), 0xD1, 20, 0), encodeUCS2("ab")...),
		"nullable length": append(append([]byte{}, meta...), 0xD1, 0xFF, 0xFF),
		"nullable bytes":  append(append([]byte{}, meta...), 0xD1, 0xFF, 0xFF, 4, 1, 2),
		"fixed bytes":     append(append([]byte{}, fixedMeta...), 0xD1, 1, 2),
	}
	for name, payload := range cases {
		if _, err := MaskResponse(ctx, payload, mask.Noop{}); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("%s truncation error = %v, want UnexpectedEOF", name, err)
		}
	}
}

func TestCovMaskRowMaskerError(t *testing.T) {
	sentinel := errors.New("masker unavailable")
	payload := append(colMetadata(), row("jane@example.com", 7)...)
	if _, err := MaskResponse(context.Background(), payload, &covMasker{err: sentinel}); !errors.Is(err, sentinel) {
		t.Fatalf("masker error = %v", err)
	}
}

func TestCovMaskRowTruncatesToMaxLen(t *testing.T) {
	ctx := context.Background()
	repl := "0123456789"
	cases := []struct {
		name    string
		col     covCol
		value   []byte
		wantVal []byte // expected length-prefixed value in the output row
	}{
		{
			name:    "unicode odd maxlen drops half a code unit",
			col:     covCol{typ: 0xE7, maxLen: 5, name: "v"},
			value:   covCharValue("abcdefghij", true),
			wantVal: covCharValue("01", true),
		},
		{
			name:    "unicode even maxlen",
			col:     covCol{typ: 0xE7, maxLen: 6, name: "v"},
			value:   covCharValue("abcdefghij", true),
			wantVal: covCharValue("012", true),
		},
		{
			name:    "plain maxlen",
			col:     covCol{typ: 0xA7, maxLen: 4, name: "v"},
			value:   covCharValue("abcdefghij", false),
			wantVal: covCharValue("0123", false),
		},
		{
			name:    "maxlen marker means unbounded",
			col:     covCol{typ: 0xA7, maxLen: 0xFFFF, name: "v"},
			value:   covCharValue("abc", false),
			wantVal: covCharValue(repl, false),
		},
		{
			name:    "zero maxlen means unbounded",
			col:     covCol{typ: 0xE7, maxLen: 0, name: "v"},
			value:   covCharValue("abc", true),
			wantVal: covCharValue(repl, true),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			meta := covColMeta(tc.col)
			payload := append(append(append([]byte{}, meta...), 0xD1), tc.value...)
			out, err := MaskResponse(ctx, payload, &covMasker{replacement: &repl})
			if err != nil {
				t.Fatal(err)
			}
			want := append(append(append([]byte{}, meta...), 0xD1), tc.wantVal...)
			if !bytes.Equal(out, want) {
				t.Fatalf("output = %v, want %v", out, want)
			}
		})
	}
}

// --- reader primitives -----------------------------------------------------------

func TestCovReaderPrimitives(t *testing.T) {
	r := &reader{b: []byte{1, 2, 3}}
	if _, err := r.bytes(-1); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("negative bytes error = %v", err)
	}
	if _, err := r.bytes(4); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("overrun bytes error = %v", err)
	}
	if b, err := r.byte_(); err != nil || b != 1 {
		t.Fatalf("byte_ = %d, %v", b, err)
	}
	if v, err := r.le16(); err != nil || v != 0x0302 {
		t.Fatalf("le16 = %#x, %v", v, err)
	}
	if _, err := r.byte_(); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("byte_ at EOF error = %v", err)
	}
	if _, err := r.le16(); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("le16 at EOF error = %v", err)
	}

	r = &reader{b: []byte{3, 0, 'a', 'b', 'c', 9}}
	raw, err := r.lengthPrefixed()
	if err != nil || !bytes.Equal(raw, []byte{3, 0, 'a', 'b', 'c'}) {
		t.Fatalf("lengthPrefixed = %v, %v", raw, err)
	}
	if _, err := r.lengthPrefixed(); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("lengthPrefixed short length error = %v", err)
	}
	r = &reader{b: []byte{5, 0, 'a'}}
	if _, err := r.lengthPrefixed(); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("lengthPrefixed short body error = %v", err)
	}
}
