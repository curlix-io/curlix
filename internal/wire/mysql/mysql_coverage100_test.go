package mysql

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/curlix-io/curlix/internal/mask"
	"github.com/curlix-io/curlix/internal/wire"
)

var boom100 = errors.New("boom100")

type errReader100 struct{ err error }

func (r errReader100) Read([]byte) (int, error) { return 0, r.err }

// bw100 is a small-buffer writer so packet writes reach the underlying writer
// deterministically (payloads of 16+ bytes bypass the buffer).
func bw100(w io.Writer) *bufio.Writer { return bufio.NewWriterSize(w, 16) }

// primedFailBW100 returns a writer whose next packet write fails: 15 bytes sit
// in the 16-byte buffer and the underlying writer accepts only 14 of them.
func primedFailBW100() *bufio.Writer {
	bw := bw100(&limitWriter{n: 14})
	_, _ = bw.Write(make([]byte, 15))
	return bw
}

// budgetBW100 fails once n underlying bytes have been accepted.
func budgetBW100(n int) *bufio.Writer { return bw100(&limitWriter{n: n}) }

func stream100(pkts ...[]byte) *bufio.Reader {
	var buf bytes.Buffer
	for _, p := range pkts {
		buf.Write(p)
	}
	return bufio.NewReader(&buf)
}

func state100(strict bool) *state {
	return &state{
		responses:     make(chan responseRequest, 4),
		prepared:      make(map[uint32]preparedResult),
		strictMasking: strict,
	}
}

func errPayload100(msg string) []byte {
	return append([]byte{pktERR, 0x15, 0x04, '#', '2', '3', '0', '0', '0'}, msg...)
}

// fullPkt100 builds a maximum-size (fragmented) packet whose payload starts
// with first.
func fullPkt100(seq, first byte) []byte {
	payload := make([]byte, maxPacket)
	payload[0] = first
	return pkt(seq, payload)
}

// binaryRow100 builds a one-column binary row holding a lenenc string value.
func binaryRow100(val string) []byte {
	row := []byte{0x00, 0x00} // header + null bitmap (no nulls)
	row = appendLenEncInt(row, uint64(len(val)))
	return append(row, val...)
}

func hugeMasker100() stubMasker {
	return stubMasker{out: [][]byte{make([]byte, maxPacket)}}
}

func deadline100(t *testing.T, conns ...net.Conn) {
	t.Helper()
	dl := time.Now().Add(8 * time.Second)
	for _, c := range conns {
		_ = c.SetDeadline(dl)
	}
}

// ---- protocol helper cases ----

func TestHelpers100(t *testing.T) {
	if _, _, ok := readLenEncInt([]byte{0xFD, 0x01}, 0); ok {
		t.Fatal("truncated 0xFD lenenc must fail")
	}
	// Length fits the buffer but not the remaining bytes at the offset.
	if _, ok := lenEncStrSpan([]byte{0x00, 0x03, 'a'}, 1); ok {
		t.Fatal("lenenc span past end must fail")
	}
	if got := lenEncStr([]byte{0x00, 0x03, 'a'}, 1); got != "" {
		t.Fatalf("lenEncStr past end = %q", got)
	}
	// Column definition whose fixed-fields tail runs past the packet.
	trunc := []byte{0, 0, 0, 0, 0, 0, 0x0c}
	if _, ok := columnWireType(trunc); ok {
		t.Fatal("columnWireType past end must fail")
	}
	// Name length fits the packet but not the bytes remaining for it.
	var p []byte
	for _, s := range []string{"def", "test", "t", "t"} {
		p = appendLenEncInt(p, uint64(len(s)))
		p = append(p, s...)
	}
	p = append(p, 18)
	p = append(p, []byte("short")...)
	if name, _, _, _, _ := columnIdentity(p); name != "" {
		t.Fatalf("columnIdentity truncated name = %q", name)
	}
	// Text row whose second field overruns the payload.
	if _, _, ok, err := maskTextRow(context.Background(), []byte{1, 'a', 3, 'b'},
		[]mask.Column{{Name: "a"}, {Name: "b"}}, mask.Noop{}, nil); ok || err != nil {
		t.Fatalf("maskTextRow overrun = ok=%v err=%v", ok, err)
	}
	if _, ok := encodeBinaryTypedPlaceholder(0x0c, mask.TypeKindSQLDateTime, []byte("not-a-date")); ok {
		t.Fatal("non-canonical datetime placeholder must be rejected")
	}
	if got := renderTextRow([]mask.Column{{Name: "email"}}, [][]byte{[]byte("a@b.c")}); got != "email=a@b.c" {
		t.Fatalf("renderTextRow = %q", got)
	}
	// Greeting capability parsing on truncated / malformed greetings.
	if serverSupportsSSL([]byte{0x0a, '8', 0x00, 0x01, 0x02}) {
		t.Fatal("truncated greeting must not advertise SSL")
	}
	for _, g := range [][]byte{nil, {0x09, 0x00}, {0x0a, '8', 'x'}, {0x0a, '8', 0x00, 0x01}} {
		if out := disableUnsupportedCapabilities(g); !bytes.Equal(out, g) {
			t.Fatalf("disableUnsupportedCapabilities(% x) = % x", g, out)
		}
	}
	if caps := disableUnsupportedClientCapabilities([]byte{0x01, 0x02}); caps != 0 {
		t.Fatalf("short client caps = %d", caps)
	}
	// Handshake response with an invalid lenenc auth-response length.
	resp := make([]byte, 32)
	resp = append(resp, []byte("user")...)
	resp = append(resp, 0x00, 0xFB)
	info := parseHandshakeResponse(resp, capPluginAuthLenEncData)
	if info.username != "user" || info.database != "" {
		t.Fatalf("parseHandshakeResponse = %+v", info)
	}
	// Greeting advertising a longer auth-plugin-data part 2.
	greet := makeServerGreeting(make([]byte, 20), pluginNativePassword, false)
	greet[32] = 30 // auth-plugin-data length
	nonce, _, _ := parseServerGreeting(greet)
	if len(nonce) != 20 {
		t.Fatalf("nonce len = %d", len(nonce))
	}
}

func TestForwardRestCopyError100(t *testing.T) {
	bw := bw100(&bytes.Buffer{})
	if err := forwardRest(bufio.NewReader(errReader100{boom100}), bw); !errors.Is(err, boom100) {
		t.Fatalf("forwardRest copy err = %v", err)
	}
	// Final flush failure after a successful copy.
	lw := &limitWriter{n: 15}
	bw = bw100(lw)
	_, _ = bw.Write(make([]byte, 15))
	if err := forwardRest(bufio.NewReader(strings.NewReader("x")), bw); err == nil {
		t.Fatal("forwardRest final flush failure must propagate")
	}
}

func TestPassthroughWrappedEOF100(t *testing.T) {
	client, clientPeer := net.Pipe()
	upstream, upstreamPeer := net.Pipe()
	defer clientPeer.Close()
	defer upstreamPeer.Close()
	deadline100(t, client, upstream)
	cb := bufio.NewReader(errReader100{fmt.Errorf("read: %w", io.EOF)})
	sb := bufio.NewReader(upstream)
	if err := passthrough(cb, sb, client, upstream); err != nil {
		t.Fatalf("passthrough wrapped EOF = %v", err)
	}
}

// ---- maskBinaryRow cases ----

func TestMaskBinaryRowCases100(t *testing.T) {
	ctx := context.Background()
	cols := []mask.Column{{Name: "email", FreeText: true}}
	types := []byte{0xFD}
	row := binaryRow100("alice@example.com")

	for name, tc := range map[string]struct {
		payload []byte
		cols    []mask.Column
		types   []byte
	}{
		"empty":         {nil, cols, types},
		"bad header":    {[]byte{0x01, 0x00}, cols, types},
		"cols mismatch": {row, cols, nil},
		"bitmap trunc":  {[]byte{0x00}, cols, types},
		"trailing":      {append(append([]byte(nil), row...), 0x00), cols, types},
	} {
		if _, _, ok, err := maskBinaryRow(ctx, tc.payload, tc.cols, tc.types, mask.Noop{}, nil); ok || err != nil {
			t.Fatalf("%s: ok=%v err=%v", name, ok, err)
		}
	}
	// Collector observes free-text values with an object id.
	collector := &recordingCollector{}
	obsCols := []mask.Column{{Name: "email", Path: "email", ObjectID: "org:mysql:db:t", FreeText: true}}
	if _, _, ok, err := maskBinaryRow(ctx, row, obsCols, types, mask.Noop{}, collector); !ok || err != nil {
		t.Fatalf("collector row ok=%v err=%v", ok, err)
	}
	if len(collector.seen) != 1 || collector.seen[0][2] != "alice@example.com" {
		t.Fatalf("collector seen = %v", collector.seen)
	}
	// Masker failure and wrong field count.
	if _, _, ok, err := maskBinaryRow(ctx, row, cols, types, errMasker{}, nil); ok || err == nil {
		t.Fatalf("masker err ok=%v err=%v", ok, err)
	}
	if _, _, ok, err := maskBinaryRow(ctx, row, cols, types, stubMasker{out: nil}, nil); ok || err != nil {
		t.Fatalf("wrong count ok=%v err=%v", ok, err)
	}
	// NULL value the masker tries to fill in.
	nullRow := []byte{0x00, 0x04} // bitmap bit for column 0 set
	if _, _, ok, _ := maskBinaryRow(ctx, nullRow, cols, types,
		stubMasker{out: [][]byte{[]byte("x")}}, nil); ok {
		t.Fatal("masker filling a NULL must be rejected")
	}
	// Masker nulling a non-free-text column is rejected; nulling a free-text
	// column sets the bitmap bit.
	typedCols := []mask.Column{{Name: "n", TypeKind: mask.TypeKindNumeric}}
	if _, _, ok, _ := maskBinaryRow(ctx, []byte{0x00, 0x00, 0x07}, typedCols, []byte{0x01},
		stubMasker{out: [][]byte{nil}}, nil); ok {
		t.Fatal("nulling a typed column must be rejected")
	}
	out, _, ok, err := maskBinaryRow(ctx, row, cols, types, stubMasker{out: [][]byte{nil}}, nil)
	if !ok || err != nil || len(out) != 2 || out[1]&0x04 == 0 {
		t.Fatalf("free-text null out=% x ok=%v err=%v", out, ok, err)
	}
	// Non-canonical typed placeholder is rejected.
	if _, _, ok, _ := maskBinaryRow(ctx, []byte{0x00, 0x00, 0x07}, typedCols, []byte{0x01},
		stubMasker{out: [][]byte{[]byte("x")}}, nil); ok {
		t.Fatal("non-canonical placeholder must be rejected")
	}
	// Free-text column on a fixed-width type: same-length replacement keeps
	// the original bytes; a different length is rejected.
	fixedCols := []mask.Column{{Name: "n", FreeText: true}}
	out, _, ok, err = maskBinaryRow(ctx, []byte{0x00, 0x00, 0x09}, fixedCols, []byte{0x01},
		stubMasker{out: [][]byte{{0x07}}}, nil)
	if !ok || err != nil || !bytes.Equal(out, []byte{0x00, 0x00, 0x09}) {
		t.Fatalf("fixed free-text out=% x ok=%v err=%v", out, ok, err)
	}
	if _, _, ok, _ := maskBinaryRow(ctx, []byte{0x00, 0x00, 0x09}, fixedCols, []byte{0x01},
		stubMasker{out: [][]byte{{0x07, 0x08}}}, nil); ok {
		t.Fatal("fixed-width length change must be rejected")
	}
}

// ---- clientToServer strict malformed commands ----

func TestClientToServerMalformed100(t *testing.T) {
	for _, strict := range []bool{true, false} {
		for _, payload := range [][]byte{
			{comStmtExecute, 0x01, 0x02}, // too short for a statement id + flags
			{comStmtFetch, 0x01, 0x02},   // too short for a statement id + count
		} {
			s := state100(strict)
			var upstream bytes.Buffer
			err := s.clientToServer(stream100(pkt(0, payload)), &upstream, wire.NoopRecorder{})
			if strict && err == nil {
				t.Fatalf("strict malformed % x must error", payload)
			}
			if !strict && upstream.Len() == 0 {
				t.Fatalf("best-effort malformed % x must forward", payload)
			}
		}
	}
}

// ---- serverToClient connection-phase (offset) ERR relay ----

func TestServerToClientOffsetErr100(t *testing.T) {
	ctx := context.Background()
	run := func(strict bool, payload []byte, masker mask.Masker) error {
		s := state100(strict)
		s.offset.Store(1)
		var client bytes.Buffer
		// After the ERR the offset drops and the loop reads again; EOF ends it.
		return s.serverToClient(ctx, stream100(pkt(2, payload)), &client, masker, wire.NoopRecorder{})
	}
	malformed := []byte{pktERR, 0x01}
	if err := run(true, malformed, mask.Noop{}); err == nil || !strings.Contains(err.Error(), "authentication ERR") {
		t.Fatalf("strict malformed auth ERR = %v", err)
	}
	if err := run(false, malformed, mask.Noop{}); err == nil {
		t.Fatal("best-effort malformed auth ERR should still end on EOF")
	}
	if err := run(false, errPayload100("denied for alice@example.com"), mask.Noop{}); err == nil {
		t.Fatal("masked auth ERR should still end on EOF")
	}
	// Write failure while relaying a large auth packet.
	s := state100(false)
	s.offset.Store(1)
	big := make([]byte, 70000)
	big[0] = authSwitchRequest
	err := s.serverToClient(ctx, stream100(pkt(2, big)), failingWriter{boom100}, mask.Noop{}, wire.NoopRecorder{})
	if !errors.Is(err, boom100) {
		t.Fatalf("offset write err = %v", err)
	}
}

// ---- serverToClient untracked / pending branches ----

func TestServerToClientUntrackedErr100(t *testing.T) {
	ctx := context.Background()
	run := func(strict bool, first []byte, masker mask.Masker) error {
		s := state100(strict)
		var client bytes.Buffer
		return s.serverToClient(ctx, stream100(first), &client, masker, wire.NoopRecorder{})
	}
	malformed := pkt(1, []byte{pktERR, 0x01})
	if err := run(true, malformed, mask.Noop{}); err == nil || !strings.Contains(err.Error(), "untracked ERR") {
		t.Fatalf("strict malformed untracked ERR = %v", err)
	}
	if err := run(false, malformed, mask.Noop{}); err == nil {
		t.Fatal("best-effort malformed untracked ERR should end on EOF")
	}
	// Masked message too large to frame.
	small := pkt(1, errPayload100("denied"))
	if err := run(true, small, hugeMasker100()); err == nil || !strings.Contains(err.Error(), "frame untracked") {
		t.Fatalf("strict oversized masked ERR = %v", err)
	}
	if err := run(false, small, hugeMasker100()); err == nil {
		t.Fatal("best-effort oversized masked ERR should end on EOF")
	}
	// Fragmented untracked ERR in strict mode.
	if err := run(true, fullPkt100(1, pktERR), mask.Noop{}); err == nil || !strings.Contains(err.Error(), "fragmented untracked") {
		t.Fatalf("strict fragmented untracked ERR = %v", err)
	}
}

func TestServerToClientPendingAndFlush100(t *testing.T) {
	ctx := context.Background()
	// Strict mode rejects a fragmented first result packet.
	s := state100(true)
	s.responses <- responseRequest{kind: responseText}
	var client bytes.Buffer
	err := s.serverToClient(ctx, stream100(fullPkt100(1, 0x01)), &client, mask.Noop{}, wire.NoopRecorder{})
	if err == nil || !strings.Contains(err.Error(), "oversized result") {
		t.Fatalf("strict fragmented result = %v", err)
	}
	// Flush failure after a handled response.
	s = state100(false)
	s.responses <- responseRequest{kind: responseText}
	err = s.serverToClient(ctx, stream100(pkt(1, okPayload())), failingWriter{boom100}, mask.Noop{}, wire.NoopRecorder{})
	if !errors.Is(err, boom100) {
		t.Fatalf("post-handle flush err = %v", err)
	}
	// Write failure forwarding a large untracked packet.
	s = state100(false)
	big := make([]byte, 70000)
	big[0] = 0x01
	err = s.serverToClient(ctx, stream100(pkt(1, big)), failingWriter{boom100}, mask.Noop{}, wire.NoopRecorder{})
	if !errors.Is(err, boom100) {
		t.Fatalf("untracked write err = %v", err)
	}
	// Flush failure forwarding a small untracked packet.
	s = state100(false)
	err = s.serverToClient(ctx, stream100(pkt(1, []byte{0x01, 0x02})), failingWriter{boom100}, mask.Noop{}, wire.NoopRecorder{})
	if !errors.Is(err, boom100) {
		t.Fatalf("untracked flush err = %v", err)
	}
}

func TestHandleResultResponseMoreThenEOF100(t *testing.T) {
	s := state100(false)
	// Terminator with SERVER_MORE_RESULTS, then the stream ends.
	term := []byte{pktEOF, 0x00, 0x00, statusMoreResults, 0x00}
	stream := stream100(
		pkt(2, colDef("email")),
		pkt(3, eofPacket()),
		pkt(4, textRow("alice@example.com")),
		pkt(5, term),
	)
	var client bytes.Buffer
	bw := bw100(&client)
	err := s.handleResultResponse(context.Background(), stream, bw, mask.Noop{}, wire.NoopRecorder{},
		responseRequest{kind: responseText}, 1, []byte{0x01})
	if err == nil {
		t.Fatal("more-results then EOF must error")
	}
}

// ---- handleFetchResponse branches ----

func TestHandleFetchBranches100(t *testing.T) {
	ctx := context.Background()
	req := responseRequest{kind: responseFetch, stmtID: 7}
	withMeta := func(strict bool) *state {
		s := state100(strict)
		s.storePreparedResult(7, []mask.Column{{Name: "email", FreeText: true}}, []byte{0xFD})
		return s
	}
	run := func(s *state, sb *bufio.Reader, bw *bufio.Writer, first []byte, masker mask.Masker) error {
		return s.handleFetchResponse(ctx, sb, bw, masker, wire.NoopRecorder{}, req, 1, first)
	}
	var client bytes.Buffer

	// Strict fetch without metadata.
	if err := run(state100(true), stream100(), bw100(&client), binaryRow100("x"), mask.Noop{}); err == nil {
		t.Fatal("strict fetch without metadata must error")
	}
	// Empty packet: strict rejects, best-effort forwards, write failure surfaces.
	if err := run(withMeta(true), stream100(), bw100(&client), nil, mask.Noop{}); err == nil {
		t.Fatal("strict empty fetch packet must error")
	}
	if err := run(withMeta(false), stream100(), bw100(&client), nil, mask.Noop{}); err != nil {
		t.Fatalf("best-effort empty fetch packet = %v", err)
	}
	if err := run(withMeta(false), stream100(), primedFailBW100(), nil, mask.Noop{}); err == nil {
		t.Fatal("empty fetch write failure must surface")
	}
	// ERR packet variants.
	malformed := []byte{pktERR, 0x01}
	if err := run(withMeta(true), stream100(), bw100(&client), malformed, mask.Noop{}); err == nil {
		t.Fatal("strict malformed fetch ERR must error")
	}
	if err := run(withMeta(false), stream100(), bw100(&client), malformed, mask.Noop{}); err != nil {
		t.Fatalf("best-effort malformed fetch ERR = %v", err)
	}
	if err := run(withMeta(true), stream100(), bw100(&client), errPayload100("denied"), hugeMasker100()); err == nil {
		t.Fatal("strict oversized masked fetch ERR must error")
	}
	if err := run(withMeta(false), stream100(), bw100(&client), errPayload100("denied"), hugeMasker100()); err != nil {
		t.Fatalf("best-effort oversized masked fetch ERR = %v", err)
	}
	if err := run(withMeta(false), stream100(), bw100(&client), errPayload100("denied"), mask.Noop{}); err != nil {
		t.Fatalf("masked fetch ERR = %v", err)
	}
	// Masker failure on a row.
	if err := run(withMeta(false), stream100(), bw100(&client), binaryRow100("alice@example.com"), errMasker{}); err == nil {
		t.Fatal("fetch masker failure must surface")
	}
	// Masked row too large to frame: strict rejects, best-effort forwards raw.
	row := binaryRow100("alice@example.com")
	if err := run(withMeta(true), stream100(pkt(2, eofPacket())), bw100(&client), row, hugeMasker100()); err == nil {
		t.Fatal("strict oversized masked fetch row must error")
	}
	if err := run(withMeta(false), stream100(pkt(2, eofPacket())), bw100(&client), row, hugeMasker100()); err != nil {
		t.Fatalf("best-effort oversized masked fetch row = %v", err)
	}
	// Row write failure (long row bypasses the small buffer).
	longRow := binaryRow100(strings.Repeat("a", 64))
	if err := run(withMeta(false), stream100(), budgetBW100(2), longRow, mask.Noop{}); err == nil {
		t.Fatal("fetch row write failure must surface")
	}
	// Stream ends after a row.
	if err := run(withMeta(false), stream100(), bw100(&client), row, mask.Noop{}); err == nil {
		t.Fatal("fetch row then EOF must error")
	}
	// Fragmented next packet: strict rejects; best-effort forwards and drains;
	// a write failure on that packet surfaces.
	if err := run(withMeta(true), stream100(fullPkt100(2, 0x00)), bw100(&client), row, mask.Noop{}); err == nil {
		t.Fatal("strict fragmented fetch row must error")
	}
	if err := run(withMeta(false), stream100(fullPkt100(2, 0x00)), bw100(&client), row, mask.Noop{}); err != nil {
		t.Fatalf("best-effort fragmented fetch row = %v", err)
	}
	// First row write consumes 4+len(row) underlying bytes; fail the next.
	if err := run(withMeta(false), stream100(fullPkt100(2, 0x00)), budgetBW100(4+len(row)+2), row, mask.Noop{}); err == nil {
		t.Fatal("fragmented fetch write failure must surface")
	}
}

// ---- handleOneResultSet branches ----

func TestHandleOneErrAndSimple100(t *testing.T) {
	ctx := context.Background()
	run := func(strict bool, payload []byte, masker mask.Masker) error {
		s := state100(strict)
		var client bytes.Buffer
		_, _, err := s.handleOneResultSet(ctx, stream100(), bw100(&client), masker,
			wire.NoopRecorder{}, responseRequest{kind: responseText}, 1, payload)
		return err
	}
	malformed := []byte{pktERR, 0x01}
	if err := run(true, malformed, mask.Noop{}); err == nil {
		t.Fatal("strict malformed result ERR must error")
	}
	if err := run(false, malformed, mask.Noop{}); err != nil {
		t.Fatalf("best-effort malformed result ERR = %v", err)
	}
	if err := run(true, errPayload100("denied"), hugeMasker100()); err == nil {
		t.Fatal("strict oversized masked result ERR must error")
	}
	if err := run(false, errPayload100("denied"), hugeMasker100()); err != nil {
		t.Fatalf("best-effort oversized masked result ERR = %v", err)
	}
	if err := run(false, errPayload100("denied"), mask.Noop{}); err != nil {
		t.Fatalf("masked result ERR = %v", err)
	}
	// Empty and OK first packets forward as-is.
	if err := run(false, nil, mask.Noop{}); err != nil {
		t.Fatalf("empty first packet = %v", err)
	}
	if err := run(false, okPayload(), mask.Noop{}); err != nil {
		t.Fatalf("OK first packet = %v", err)
	}
	// Unparseable column count forwards raw in best-effort mode.
	if err := run(false, []byte{0xFC, 0x01}, mask.Noop{}); err != nil {
		t.Fatalf("unparseable column count = %v", err)
	}
	// Column-count write failure.
	s := state100(false)
	_, _, err := s.handleOneResultSet(ctx, stream100(), primedFailBW100(), mask.Noop{},
		wire.NoopRecorder{}, responseRequest{kind: responseText}, 1, []byte{0x01})
	if err == nil {
		t.Fatal("column-count write failure must surface")
	}
}

func TestHandleOneColumnPhase100(t *testing.T) {
	ctx := context.Background()
	req := responseRequest{kind: responseText}
	run := func(s *state, sb *bufio.Reader, bw *bufio.Writer, r responseRequest) error {
		_, _, err := s.handleOneResultSet(ctx, sb, bw, mask.Noop{}, wire.NoopRecorder{}, r, 1, []byte{0x01})
		return err
	}
	var client bytes.Buffer
	// Column definition read failure.
	if err := run(state100(false), stream100(), bw100(&client), req); err == nil {
		t.Fatal("column definition EOF must error")
	}
	// Fragmented column definition: strict rejects, best-effort forwards and
	// drains, write failure surfaces. The column-count packet (5 underlying
	// bytes) is flushed ahead of the fragmented payload.
	if err := run(state100(true), stream100(fullPkt100(2, 0x03)), bw100(&client), req); err == nil {
		t.Fatal("strict fragmented column definition must error")
	}
	if err := run(state100(false), stream100(fullPkt100(2, 0x03)), bw100(&client), req); err != nil {
		t.Fatalf("best-effort fragmented column definition = %v", err)
	}
	if err := run(state100(false), stream100(fullPkt100(2, 0x03)), budgetBW100(7), req); err == nil {
		t.Fatal("fragmented column definition write failure must surface")
	}
	// Column definition with no decodable wire type.
	truncCol := []byte{3, 'd', 'e', 'f', 0, 0, 0, 1, 'x', 0, 0x0c}
	binReq := responseRequest{kind: responseBinary, stmtID: 3}
	if err := run(state100(true), stream100(pkt(2, truncCol)), bw100(&client), binReq); err == nil {
		t.Fatal("strict binary undecodable column type must error")
	}
	// Best-effort text result continues past the unknown type to the terminator.
	stream := stream100(pkt(2, truncCol), pkt(3, eofPacket()), pkt(4, eofPacket()))
	if err := run(state100(false), stream, bw100(&client), req); err != nil {
		t.Fatalf("unknown column type best-effort = %v", err)
	}
	// Column definition write failure (long definition bypasses the buffer;
	// the 5-byte column-count packet flushes first).
	longCol := colDef(strings.Repeat("c", 64))
	if err := run(state100(false), stream100(pkt(2, longCol)), budgetBW100(7), req); err == nil {
		t.Fatal("column definition write failure must surface")
	}
	// EOF-after-columns read and write failures.
	if err := run(state100(false), stream100(pkt(2, colDef("email"))), bw100(&client), req); err == nil {
		t.Fatal("EOF-after-columns read failure must surface")
	}
	longEOF := append(eofPacket(), make([]byte, 64)...)
	stream = stream100(pkt(2, longCol), pkt(3, longEOF))
	// Underlying bytes before the EOF packet: count packet 5 + definition
	// packet 4+len(longCol); fail inside the EOF packet header flush.
	if err := run(state100(false), stream, budgetBW100(5+4+len(longCol)+2), req); err == nil {
		t.Fatal("EOF-after-columns write failure must surface")
	}
}

func TestHandleOneRowPhase100(t *testing.T) {
	ctx := context.Background()
	req := responseRequest{kind: responseText}
	prefix := func(extra ...[]byte) *bufio.Reader {
		pkts := [][]byte{pkt(2, colDef("email")), pkt(3, eofPacket())}
		return stream100(append(pkts, extra...)...)
	}
	run := func(s *state, sb *bufio.Reader, bw *bufio.Writer, masker mask.Masker) error {
		_, _, err := s.handleOneResultSet(ctx, sb, bw, masker, wire.NoopRecorder{}, req, 1, []byte{0x01})
		return err
	}
	var client bytes.Buffer
	// Row read failure.
	if err := run(state100(false), prefix(), bw100(&client), mask.Noop{}); err == nil {
		t.Fatal("row EOF must error")
	}
	// Fragmented row: strict rejects, best-effort forwards and drains, write
	// failure surfaces.
	if err := run(state100(true), prefix(fullPkt100(4, 0x03)), bw100(&client), mask.Noop{}); err == nil {
		t.Fatal("strict fragmented row must error")
	}
	if err := run(state100(false), prefix(fullPkt100(4, 0x03)), bw100(&client), mask.Noop{}); err != nil {
		t.Fatalf("best-effort fragmented row = %v", err)
	}
	before := 5 + 4 + len(colDef("email")) + 4 + len(eofPacket())
	if err := run(state100(false), prefix(fullPkt100(4, 0x03)), budgetBW100(before+2), mask.Noop{}); err == nil {
		t.Fatal("fragmented row write failure must surface")
	}
	// Masked row too large to frame: strict rejects, best-effort forwards raw.
	row := pkt(4, textRow("alice@example.com"))
	term := pkt(5, eofPacket())
	if err := run(state100(true), prefix(row, term), bw100(&client), hugeMasker100()); err == nil {
		t.Fatal("strict oversized masked row must error")
	}
	if err := run(state100(false), prefix(row, term), bw100(&client), hugeMasker100()); err != nil {
		t.Fatalf("best-effort oversized masked row = %v", err)
	}
	// Row write failure (long row bypasses the buffer).
	longRow := pkt(4, textRow(strings.Repeat("a", 64)))
	if err := run(state100(false), prefix(longRow), budgetBW100(before+2), mask.Noop{}); err == nil {
		t.Fatal("row write failure must surface")
	}
}

// ---- Proxy handshake branches ----

func sslRequest100() []byte {
	caps := uint32(capClientProtocol41 | capSecureConnection | capClientSSL)
	ssl := make([]byte, sslRequestLen)
	binary.LittleEndian.PutUint32(ssl[0:4], caps)
	ssl[8] = 0x21
	return ssl
}

func TestProxyGreetingFailures100(t *testing.T) {
	ctx := context.Background()
	// Upstream closes before sending its greeting.
	client, clientPeer := net.Pipe()
	upstream, upstreamPeer := net.Pipe()
	deadline100(t, client, clientPeer, upstream, upstreamPeer)
	defer clientPeer.Close()
	upstreamPeer.Close()
	if err := New().Proxy(ctx, client, upstream, mask.Noop{}, wire.NoopRecorder{}); err == nil {
		t.Fatal("greeting read failure must surface")
	}
	// Client is gone before the greeting can be forwarded.
	client, clientPeer = net.Pipe()
	upstream, upstreamPeer = net.Pipe()
	deadline100(t, client, upstream, upstreamPeer)
	defer upstreamPeer.Close()
	clientPeer.Close()
	go func() {
		_, _ = upstreamPeer.Write(pkt(0, makeServerGreeting(make([]byte, 20), pluginNativePassword, false)))
	}()
	if err := New().Proxy(ctx, client, upstream, mask.Noop{}, wire.NoopRecorder{}); err == nil {
		t.Fatal("greeting write failure must surface")
	}
}

// proxyHandshake100 drives Proxy through the greeting exchange, then runs
// act with the client peer after the upstream peer has been closed, so the
// proxy's next upstream write fails.
func proxyUpstreamGone100(t *testing.T, clientPayload []byte) error {
	t.Helper()
	client, clientPeer := net.Pipe()
	upstream, upstreamPeer := net.Pipe()
	deadline100(t, client, clientPeer, upstream, upstreamPeer)
	defer clientPeer.Close()
	errc := make(chan error, 1)
	go func() {
		errc <- New().Proxy(context.Background(), client, upstream, mask.Noop{}, wire.NoopRecorder{})
	}()
	if _, err := upstreamPeer.Write(pkt(0, makeServerGreeting(make([]byte, 20), pluginNativePassword, true))); err != nil {
		t.Fatalf("upstream greeting: %v", err)
	}
	cr := bufio.NewReader(clientPeer)
	if _, _, _, err := readPacket(cr); err != nil {
		t.Fatalf("client greeting: %v", err)
	}
	upstreamPeer.Close()
	if _, err := clientPeer.Write(pkt(1, clientPayload)); err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	return <-errc
}

func TestProxyUpstreamWriteFailures100(t *testing.T) {
	// Plaintext handshake response cannot be forwarded upstream.
	if err := proxyUpstreamGone100(t, clientHandshakeResp(false)); err == nil {
		t.Fatal("plaintext upstream write failure must surface")
	}
	// TLS passthrough handshake response cannot be forwarded upstream.
	if err := proxyUpstreamGone100(t, sslRequest100()); err == nil {
		t.Fatal("passthrough upstream write failure must surface")
	}
}

func TestProxyClientTLSBranches100(t *testing.T) {
	// act runs on the client peer after its TLS handshake (or, when
	// handshake is false, right after the SSL request).
	run := func(t *testing.T, greetingSSL, handshake bool, act func(net.Conn, *bufio.Reader)) error {
		t.Helper()
		engine := NewWithClientTLS(testServerTLS(t)).WithStrictMasking(true).
			WithUpstreamTLS(&tls.Config{InsecureSkipVerify: true}, true) //nolint:gosec // test
		client, clientPeer := net.Pipe()
		upstream, upstreamPeer := net.Pipe()
		deadline100(t, client, clientPeer, upstream, upstreamPeer)
		defer clientPeer.Close()
		defer upstreamPeer.Close()
		errc := make(chan error, 1)
		go func() {
			errc <- engine.Proxy(context.Background(), client, upstream, mask.Noop{}, wire.NoopRecorder{})
		}()
		go func() {
			_, _ = upstreamPeer.Write(pkt(0, makeServerGreeting(make([]byte, 20), pluginNativePassword, greetingSSL)))
			_, _ = io.Copy(io.Discard, upstreamPeer)
		}()
		cr := bufio.NewReader(clientPeer)
		if _, _, _, err := readPacket(cr); err != nil {
			t.Fatalf("client greeting: %v", err)
		}
		if _, err := clientPeer.Write(pkt(1, sslRequest100())); err != nil {
			t.Fatalf("client SSL request: %v", err)
		}
		if !handshake {
			act(clientPeer, cr)
			return <-errc
		}
		tc := tls.Client(clientPeer, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // test
		if err := tc.Handshake(); err != nil {
			t.Fatalf("client TLS handshake: %v", err)
		}
		act(tc, bufio.NewReader(tc))
		return <-errc
	}
	// Client abandons the TLS handshake.
	if err := run(t, true, false, func(c net.Conn, _ *bufio.Reader) { c.Close() }); err == nil {
		t.Fatal("client TLS handshake failure must surface")
	}
	// Client completes TLS then disconnects before the handshake response.
	if err := run(t, true, true, func(c net.Conn, _ *bufio.Reader) { c.Close() }); err == nil {
		t.Fatal("post-TLS read failure must surface")
	}
	// Handshake response with the wrong sequence id.
	if err := run(t, true, true, func(c net.Conn, _ *bufio.Reader) {
		_, _ = c.Write(pkt(3, clientHandshakeResp(true)))
	}); err == nil {
		t.Fatal("sequence mismatch must surface")
	}
	// Upstream does not advertise SSL while upstream TLS is required.
	if err := run(t, false, true, func(c net.Conn, _ *bufio.Reader) {
		_, _ = c.Write(pkt(2, clientHandshakeResp(true)))
	}); err == nil {
		t.Fatal("required upstream TLS failure must surface")
	}
}

// ---- startUpstreamTLS branches ----

func TestStartUpstreamTLSFailures100(t *testing.T) {
	greetingSSL := makeServerGreeting(make([]byte, 20), pluginNativePassword, true)
	greetingPlain := makeServerGreeting(make([]byte, 20), pluginNativePassword, false)
	cpayload := clientHandshakeResp(false)
	caps := uint32(capClientProtocol41 | capSecureConnection)

	closedUpstream := func() net.Conn {
		upstream, peer := net.Pipe()
		deadline100(t, upstream)
		peer.Close()
		return upstream
	}
	// Prefer mode falls back to plaintext but the forward fails.
	prefer := New().WithUpstreamTLS(&tls.Config{InsecureSkipVerify: true}, false) //nolint:gosec // test
	if _, _, _, err := prefer.startUpstreamTLS(closedUpstream(), greetingPlain, 1, cpayload, caps); err == nil {
		t.Fatal("prefer fallback write failure must surface")
	}
	// SSL-request write failure.
	required := New().WithUpstreamTLS(&tls.Config{InsecureSkipVerify: true}, true) //nolint:gosec // test
	if _, _, _, err := required.startUpstreamTLS(closedUpstream(), greetingSSL, 1, cpayload, caps); err == nil {
		t.Fatal("SSL request write failure must surface")
	}
	// Upstream TLS handshake failure: peer reads the SSL request then closes.
	upstream, peer := net.Pipe()
	deadline100(t, upstream, peer)
	go func() {
		br := bufio.NewReader(peer)
		_, _, _, _ = readPacket(br)
		peer.Close()
	}()
	if _, _, _, err := required.startUpstreamTLS(upstream, greetingSSL, 1, cpayload, caps); err == nil {
		t.Fatal("upstream TLS handshake failure must surface")
	}
	// Full handshake response write failure after a successful TLS handshake.
	upstream, peer = net.Pipe()
	deadline100(t, upstream, peer)
	go func() {
		br := bufio.NewReader(peer)
		_, _, _, _ = readPacket(br)
		tc := tls.Server(peer, testServerTLS(t))
		_ = tc.Handshake()
		tc.Close()
		peer.Close()
	}()
	if _, _, _, err := required.startUpstreamTLS(upstream, greetingSSL, 1, cpayload, caps); err == nil {
		t.Fatal("full response write failure must surface")
	}
}

// ---- terminateClient branches ----

func TestTerminateClientFailures100(t *testing.T) {
	// Entropy failure.
	orig := randRead
	randRead = func([]byte) (int, error) { return 0, boom100 }
	client, peer := net.Pipe()
	deadline100(t, client, peer)
	_, _, _, _, err := New().terminateClient(client)
	randRead = orig
	peer.Close()
	if !errors.Is(err, boom100) {
		t.Fatalf("rand failure = %v", err)
	}
	// Greeting write failure.
	client, peer = net.Pipe()
	deadline100(t, client)
	peer.Close()
	if _, _, _, _, err := New().terminateClient(client); err == nil {
		t.Fatal("greeting write failure must surface")
	}
	// Client disconnects before its handshake response.
	client, peer = net.Pipe()
	deadline100(t, client, peer)
	errc := make(chan error, 1)
	go func() {
		_, _, _, _, err := New().terminateClient(client)
		errc <- err
	}()
	pr := bufio.NewReader(peer)
	if _, _, _, err := readPacket(pr); err != nil {
		t.Fatalf("peer greeting: %v", err)
	}
	peer.Close()
	if err := <-errc; err == nil {
		t.Fatal("handshake read failure must surface")
	}
	// Client disconnects instead of answering the auth switch.
	client, peer = net.Pipe()
	deadline100(t, client, peer)
	go func() {
		_, _, _, _, err := New().terminateClient(client)
		errc <- err
	}()
	pr = bufio.NewReader(peer)
	if _, _, _, err := readPacket(pr); err != nil {
		t.Fatalf("peer greeting: %v", err)
	}
	if _, err := peer.Write(pkt(1, clientHandshakeResp(false))); err != nil {
		t.Fatalf("peer handshake: %v", err)
	}
	peer.Close()
	if err := <-errc; err == nil {
		t.Fatal("auth switch write failure must surface")
	}
	// Client completes TLS then disconnects before its handshake response.
	engine := NewWithClientTLS(testServerTLS(t))
	client, peer = net.Pipe()
	deadline100(t, client, peer)
	go func() {
		_, _, _, _, err := engine.terminateClient(client)
		errc <- err
	}()
	pr = bufio.NewReader(peer)
	if _, _, _, err := readPacket(pr); err != nil {
		t.Fatalf("peer greeting: %v", err)
	}
	if _, err := peer.Write(pkt(1, sslRequest100())); err != nil {
		t.Fatalf("peer SSL request: %v", err)
	}
	tc := tls.Client(peer, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // test
	if err := tc.Handshake(); err != nil {
		t.Fatalf("peer TLS handshake: %v", err)
	}
	tc.Close()
	peer.Close()
	if err := <-errc; err == nil {
		t.Fatal("post-TLS handshake read failure must surface")
	}
}

// ---- completeUpstreamAuth branches ----

func TestCompleteUpstreamAuthBranches100(t *testing.T) {
	nonce := make([]byte, 20)
	// Read failure.
	if err := completeUpstreamAuth(&bytes.Buffer{}, stream100(), "pw", nonce, false); err == nil {
		t.Fatal("auth read failure must surface")
	}
	switchPkt := func(plugin string, data []byte) []byte {
		p := []byte{authSwitchRequest}
		p = append(p, plugin...)
		p = append(p, 0x00)
		p = append(p, data...)
		return pkt(2, p)
	}
	// Auth switch carrying a fresh nonce, then OK.
	var out bytes.Buffer
	stream := stream100(switchPkt(pluginNativePassword, append(bytes.Repeat([]byte{0x2a}, 20), 0x00)), pkt(4, okPayload()))
	if err := completeUpstreamAuth(&out, stream, "pw", nonce, false); err != nil {
		t.Fatalf("auth switch with nonce = %v", err)
	}
	if out.Len() == 0 {
		t.Fatal("auth switch response was not written")
	}
	// Auth switch to an unsupported plugin.
	stream = stream100(switchPkt("auth_gssapi_client", make([]byte, 20)))
	if err := completeUpstreamAuth(&bytes.Buffer{}, stream, "pw", nonce, false); err == nil {
		t.Fatal("unsupported switch plugin must error")
	}
	// Auth switch response write failure.
	stream = stream100(switchPkt(pluginNativePassword, make([]byte, 20)))
	if err := completeUpstreamAuth(failingWriter{boom100}, stream, "pw", nonce, false); !errors.Is(err, boom100) {
		t.Fatalf("switch write err = %v", err)
	}
	// Caching SHA2 full auth over a secure channel sends the cleartext
	// password, then OK completes the login.
	out.Reset()
	stream = stream100(pkt(2, []byte{authMoreData, cachingSha2FullAuth}), pkt(4, okPayload()))
	if err := completeUpstreamAuth(&out, stream, "pw", nonce, true); err != nil {
		t.Fatalf("secure full auth = %v", err)
	}
	if !bytes.Contains(out.Bytes(), []byte("pw\x00")) {
		t.Fatalf("full auth cleartext not sent: % x", out.Bytes())
	}
	// Full-auth cleartext write failure.
	stream = stream100(pkt(2, []byte{authMoreData, cachingSha2FullAuth}))
	if err := completeUpstreamAuth(failingWriter{boom100}, stream, "pw", nonce, true); !errors.Is(err, boom100) {
		t.Fatalf("full auth write err = %v", err)
	}
}

// ---- authenticateUpstream branches ----

func TestAuthenticateUpstreamBranches100(t *testing.T) {
	cred := wire.UpstreamCredential{Username: "appuser", Password: "pw"}
	tlsCfg := &tls.Config{InsecureSkipVerify: true} //nolint:gosec // test
	greetingSSL := makeServerGreeting(make([]byte, 20), pluginNativePassword, true)

	// SSL-request write failure: peer sends the greeting then goes away.
	upstream, peer := net.Pipe()
	deadline100(t, upstream, peer)
	go func() {
		_, _ = peer.Write(pkt(0, greetingSSL))
		peer.Close()
	}()
	if _, _, err := authenticateUpstream(upstream, cred, "", tlsCfg, true); err == nil {
		t.Fatal("SSL request write failure must surface")
	}
	// Upstream TLS handshake failure: peer reads the SSL request then closes.
	upstream, peer = net.Pipe()
	deadline100(t, upstream, peer)
	go func() {
		_, _ = peer.Write(pkt(0, greetingSSL))
		br := bufio.NewReader(peer)
		_, _, _, _ = readPacket(br)
		peer.Close()
	}()
	if _, _, err := authenticateUpstream(upstream, cred, "", tlsCfg, true); err == nil {
		t.Fatal("upstream TLS handshake failure must surface")
	}
	// Greeting with no plugin name defaults to native password.
	upstream, peer = net.Pipe()
	deadline100(t, upstream, peer)
	errc := make(chan error, 1)
	go func() {
		_, _, err := authenticateUpstream(upstream, cred, "", nil, false)
		errc <- err
	}()
	if _, err := peer.Write(pkt(0, makeServerGreeting(make([]byte, 20), "", false))); err != nil {
		t.Fatalf("peer greeting: %v", err)
	}
	br := bufio.NewReader(peer)
	seq, _, _, err := readPacket(br)
	if err != nil {
		t.Fatalf("peer handshake: %v", err)
	}
	if _, err := peer.Write(pkt(seq+1, okPayload())); err != nil {
		t.Fatalf("peer OK: %v", err)
	}
	if err := <-errc; err != nil {
		t.Fatalf("empty plugin authenticate = %v", err)
	}
	peer.Close()
}

// ---- ProxyInject branches ----

// injectUpstream100 plays a native-password upstream that accepts the
// injected login and then drains the command phase.
func injectUpstream100(conn net.Conn) {
	br := bufio.NewReader(conn)
	_, _ = conn.Write(pkt(0, makeServerGreeting(make([]byte, 20), pluginNativePassword, false)))
	seq, _, _, err := readPacket(br)
	if err != nil {
		return
	}
	_, _ = conn.Write(pkt(seq+1, okPayload()))
	_, _ = io.Copy(io.Discard, br)
}

// injectClient100 drives the client side of an injected login up to the OK.
func injectClient100(t *testing.T, conn net.Conn) *bufio.Reader {
	t.Helper()
	cr := bufio.NewReader(conn)
	if _, _, _, err := readPacket(cr); err != nil {
		t.Fatalf("client greeting: %v", err)
	}
	if _, err := conn.Write(pkt(1, clientHandshakeResp(false))); err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	swSeq, _, _, err := readPacket(cr)
	if err != nil {
		t.Fatalf("client auth switch: %v", err)
	}
	if _, err := conn.Write(pkt(swSeq+1, []byte("tok-123\x00"))); err != nil {
		t.Fatalf("client token: %v", err)
	}
	return cr
}

func TestProxyInjectBranches100(t *testing.T) {
	ctx := context.Background()
	resolve := func(context.Context, map[string]string, string) (wire.UpstreamCredential, error) {
		return wire.UpstreamCredential{Username: "appuser", Password: "pw"}, nil
	}
	// Missing resolver.
	client, clientPeer := net.Pipe()
	upstream, upstreamPeer := net.Pipe()
	deadline100(t, client, upstream)
	defer clientPeer.Close()
	defer upstreamPeer.Close()
	if err := New().ProxyInject(ctx, client, upstream, mask.Noop{}, nil, wire.NoopRecorder{}); err == nil {
		t.Fatal("nil resolver must error")
	}
	// Client login termination failure.
	client, clientPeer = net.Pipe()
	upstream, upstreamPeer = net.Pipe()
	deadline100(t, client, upstream)
	defer upstreamPeer.Close()
	clientPeer.Close()
	if err := New().ProxyInject(ctx, client, upstream, mask.Noop{}, resolve, wire.NoopRecorder{}); err == nil {
		t.Fatal("terminate failure must surface")
	}
	// Clean client disconnect after login returns nil; nil masker and
	// recorder default safely.
	client, clientPeer = net.Pipe()
	upstream, upstreamPeer = net.Pipe()
	deadline100(t, client, clientPeer, upstream, upstreamPeer)
	defer upstreamPeer.Close()
	go injectUpstream100(upstreamPeer)
	errc := make(chan error, 1)
	go func() { errc <- New().ProxyInject(ctx, client, upstream, nil, resolve, nil) }()
	cr := injectClient100(t, clientPeer)
	if _, payload, _, err := readPacket(cr); err != nil || len(payload) == 0 || payload[0] != pktOK {
		t.Fatalf("client OK = % x %v", payload, err)
	}
	clientPeer.Close()
	if err := <-errc; err != nil {
		t.Fatalf("clean disconnect = %v", err)
	}
	// Final OK write failure: the client goes away while the resolver runs.
	client, clientPeer = net.Pipe()
	upstream, upstreamPeer = net.Pipe()
	deadline100(t, client, clientPeer, upstream, upstreamPeer)
	defer upstreamPeer.Close()
	go injectUpstream100(upstreamPeer)
	entered := make(chan struct{})
	release := make(chan struct{})
	blockingResolve := func(context.Context, map[string]string, string) (wire.UpstreamCredential, error) {
		close(entered)
		<-release
		return wire.UpstreamCredential{Username: "appuser", Password: "pw"}, nil
	}
	go func() {
		errc <- New().ProxyInject(ctx, client, upstream, mask.Noop{}, blockingResolve, wire.NoopRecorder{})
	}()
	_ = injectClient100(t, clientPeer)
	<-entered
	clientPeer.Close()
	close(release)
	if err := <-errc; err == nil {
		t.Fatal("final OK write failure must surface")
	}
}

// TestProxyPumpErrorSurfaces100 covers Proxy returning a non-EOF pump
// error deterministically: after a plain handshake the strict engine
// rejects an empty command packet while the server pump is still
// blocked reading upstream, so the protocol error is always first
// (previously this return depended on which pump errored first).
func TestProxyPumpErrorSurfaces100(t *testing.T) {
	client, clientPeer := net.Pipe()
	upstream, upstreamPeer := net.Pipe()
	deadline100(t, client, clientPeer, upstream, upstreamPeer)
	defer clientPeer.Close()
	defer upstreamPeer.Close()
	errc := make(chan error, 1)
	go func() {
		errc <- New().WithStrictMasking(true).Proxy(context.Background(), client, upstream, mask.Noop{}, wire.NoopRecorder{})
	}()
	if _, err := upstreamPeer.Write(pkt(0, makeServerGreeting(make([]byte, 20), pluginNativePassword, false))); err != nil {
		t.Fatalf("upstream greeting: %v", err)
	}
	cr := bufio.NewReader(clientPeer)
	if _, _, _, err := readPacket(cr); err != nil {
		t.Fatalf("client greeting: %v", err)
	}
	if _, err := clientPeer.Write(pkt(1, clientHandshakeResp(false))); err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	ur := bufio.NewReader(upstreamPeer)
	if _, _, _, err := readPacket(ur); err != nil {
		t.Fatalf("upstream handshake response: %v", err)
	}
	// Empty command packet: strict masking rejects it in the client pump.
	if _, err := clientPeer.Write(pkt(0, nil)); err != nil {
		t.Fatalf("client empty command: %v", err)
	}
	select {
	case err := <-errc:
		if err == nil || !strings.Contains(err.Error(), "empty command") {
			t.Fatalf("Proxy error = %v, want empty command rejection", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Proxy did not return on pump error")
	}
}
