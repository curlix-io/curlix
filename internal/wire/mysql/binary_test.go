package mysql

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"testing"

	"github.com/curlix-io/curlix/internal/mask"
	"github.com/curlix-io/curlix/internal/wire"
)

func TestMaskBinaryRowMasksStringAndPreservesNumeric(t *testing.T) {
	cols := []mask.Column{
		{Name: "id", Text: true, FreeText: false},
		{Name: "email", Text: true, FreeText: true},
	}
	types := []byte{0x03, 0xfd} // LONG, VAR_STRING
	row := []byte{0x00, 0x00}   // binary-row header and one-byte NULL bitmap
	row = append(row, 7, 0, 0, 0)
	row = appendLenEncInt(row, uint64(len("alice@example.com")))
	row = append(row, "alice@example.com"...)

	overlay := mask.NewOverlay(map[string]string{"email": "[redacted]"})
	out, values, ok, err := maskBinaryRow(context.Background(), row, cols, types, overlay, nil)
	if err != nil {
		t.Fatalf("maskBinaryRow: %v", err)
	}
	if !ok {
		t.Fatal("maskBinaryRow returned ok=false")
	}
	if bytes.Contains(out, []byte("alice@example.com")) || !bytes.Contains(out, []byte("[redacted]")) {
		t.Fatalf("email was not masked: %v", out)
	}
	if len(values) != 2 || string(values[1]) != "[redacted]" {
		t.Fatalf("masked values = %q, want redacted email", values)
	}
	if !bytes.Equal(out[2:6], []byte{7, 0, 0, 0}) {
		t.Fatalf("numeric LONG value changed: %v", out[2:6])
	}
}

func TestMaskBinaryRowPreservesNullBitmap(t *testing.T) {
	cols := []mask.Column{{Name: "email", Text: true, FreeText: true}}
	// Column zero is NULL: bit index 2 in the binary-row NULL bitmap.
	row := []byte{0x00, 0x04}
	out, values, ok, err := maskBinaryRow(context.Background(), row, cols, []byte{0xfd}, mask.Noop{}, nil)
	if err != nil || !ok {
		t.Fatalf("maskBinaryRow: ok=%v err=%v", ok, err)
	}
	if len(values) != 1 || values[0] != nil || !bytes.Equal(out, row) {
		t.Fatalf("NULL row changed: out=%v values=%v", out, values)
	}
}

func TestMaskBinaryRowRejectsMalformedAndUnknownValues(t *testing.T) {
	cols := []mask.Column{{Name: "email", Text: true, FreeText: true}}
	for _, tc := range []struct {
		name string
		row  []byte
		typ  byte
	}{
		{"truncated length", []byte{0x00, 0x00, 0xfc, 0x10}, 0xfd},
		{"unknown type", []byte{0x00, 0x00, 0x01}, 0x99},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, ok, err := maskBinaryRow(context.Background(), tc.row, cols, []byte{tc.typ}, mask.Noop{}, nil)
			if err != nil || ok {
				t.Fatalf("expected safe parse fallback, ok=%v err=%v", ok, err)
			}
		})
	}
}

func TestServerToClientMasksPreparedStatementBinaryResult(t *testing.T) {
	s := &state{caps: 0, responses: make(chan responseRequest, 1)}
	s.responses <- responseRequest{kind: responseBinary}

	var stream bytes.Buffer
	stream.Write(pkt(1, []byte{0x02})) // two columns
	stream.Write(pkt(2, colDefTyped("id", 0x03)))
	stream.Write(pkt(3, colDefTyped("email", 0xfd)))
	stream.Write(pkt(4, eofPacket()))
	row := []byte{0x00, 0x00, 7, 0, 0, 0}
	row = appendLenEncInt(row, uint64(len("alice@example.com")))
	row = append(row, "alice@example.com"...)
	stream.Write(pkt(5, row))
	stream.Write(pkt(6, eofPacket()))

	overlay := mask.NewOverlay(map[string]string{"email": "[redacted]"})
	var out bytes.Buffer
	err := s.serverToClient(context.Background(), bufio.NewReader(&stream), &out, overlay, wire.NoopRecorder{})
	if err == nil {
		t.Fatal("expected EOF after the synthetic result stream")
	}
	if bytes.Contains(out.Bytes(), []byte("alice@example.com")) || !bytes.Contains(out.Bytes(), []byte("[redacted]")) {
		t.Fatalf("prepared-statement result not masked: %v", out.Bytes())
	}
}

func TestStrictMaskingRejectsMalformedPreparedBinaryRow(t *testing.T) {
	s := &state{caps: 0, strictMasking: true, responses: make(chan responseRequest, 1)}
	s.responses <- responseRequest{kind: responseBinary}

	var stream bytes.Buffer
	stream.Write(pkt(1, []byte{0x01}))
	stream.Write(pkt(2, colDefTyped("email", 0xfd)))
	stream.Write(pkt(3, eofPacket()))
	stream.Write(pkt(4, []byte{0x00, 0x00, 0xfc, 0x20})) // truncated lenenc field
	var out bytes.Buffer
	err := s.serverToClient(context.Background(), bufio.NewReader(&stream), &out, mask.Noop{}, wire.NoopRecorder{})
	if err == nil {
		t.Fatal("strict mode must reject a malformed binary row")
	}
	if bytes.Contains(out.Bytes(), []byte{0xfc, 0x20}) {
		t.Fatal("malformed binary row must not be forwarded in strict mode")
	}
}

func TestClientToServerTracksExecuteAsBinaryResponse(t *testing.T) {
	s := &state{responses: make(chan responseRequest, 1)}
	payload := []byte{comStmtExecute, 1, 0, 0, 0, 0, 1, 0, 0, 0}
	input := bufio.NewReader(bytes.NewReader(pkt(0, payload)))
	var upstream bytes.Buffer
	err := s.clientToServer(input, &upstream, wire.NoopRecorder{})
	if err == nil {
		t.Fatal("expected EOF after the single command")
	}
	if got := <-s.responses; got.kind != responseBinary {
		t.Fatalf("response kind = %v, want responseBinary", got.kind)
	}
	if !bytes.Equal(upstream.Bytes(), pkt(0, payload)) {
		t.Fatal("COM_STMT_EXECUTE was not forwarded byte-identically")
	}
}

func TestDisableOptionalResultsetMetadata(t *testing.T) {
	greeting := buildGreeting(0)
	// The high capability word follows version, connection id, nonce, filler, lower caps,
	// charset and status flags in a protocol-v10 greeting.
	highCapsOffset := 0
	off := 1
	for off < len(greeting) && greeting[off] != 0 {
		off++
	}
	off += 1 + 4 + 8 + 1 + 2 + 1 + 2
	highCapsOffset = off
	binary.LittleEndian.PutUint16(greeting[highCapsOffset:highCapsOffset+2], uint16(capClientOptionalResultsetMetadata>>16))
	out := disableUnsupportedCapabilities(greeting)
	if binary.LittleEndian.Uint16(out[highCapsOffset:highCapsOffset+2])&uint16(capClientOptionalResultsetMetadata>>16) != 0 {
		t.Fatal("optional resultset metadata capability was not cleared")
	}
	if binary.LittleEndian.Uint16(greeting[highCapsOffset:highCapsOffset+2]) == 0 {
		t.Fatal("input greeting should not be mutated")
	}
}

func TestServerToClientMasksPreparedCursorFetchRows(t *testing.T) {
	s := &state{caps: 0, strictMasking: true, responses: make(chan responseRequest, 2), prepared: make(map[uint32]preparedResult)}
	s.responses <- responseRequest{kind: responseBinary, stmtID: 7}
	s.responses <- responseRequest{kind: responseFetch, stmtID: 7}

	eofWithStatus := func(status uint16) []byte {
		return []byte{pktEOF, 0, 0, byte(status), byte(status >> 8)}
	}
	var stream bytes.Buffer
	stream.Write(pkt(1, []byte{0x01})) // execute response: one result column
	stream.Write(pkt(2, colDefTyped("email", 0xfd)))
	stream.Write(pkt(3, eofWithStatus(statusCursorExists))) // cursor metadata complete; rows arrive on fetch

	row := []byte{0x00, 0x00}
	row = appendLenEncInt(row, uint64(len("alice@example.com")))
	row = append(row, "alice@example.com"...)
	stream.Write(pkt(1, row)) // fetch response: first binary row
	row2 := []byte{0x00, 0x00}
	row2 = appendLenEncInt(row2, uint64(len("bob@example.com")))
	row2 = append(row2, "bob@example.com"...)
	stream.Write(pkt(2, row2))                  // second binary row
	stream.Write(pkt(3, eofWithStatus(0x0080))) // LAST_ROW_SENT

	overlay := mask.NewOverlay(map[string]string{"email": "[redacted]"})
	var out bytes.Buffer
	err := s.serverToClient(context.Background(), bufio.NewReader(&stream), &out, overlay, wire.NoopRecorder{})
	if err == nil {
		t.Fatal("expected EOF after the synthetic cursor-fetch stream")
	}
	if bytes.Contains(out.Bytes(), []byte("alice@example.com")) || bytes.Contains(out.Bytes(), []byte("bob@example.com")) {
		t.Fatalf("cursor-fetch result contains plaintext: %v", out.Bytes())
	}
	if got := bytes.Count(out.Bytes(), []byte("[redacted]")); got != 2 {
		t.Fatalf("got %d redacted cursor rows, want 2", got)
	}
	if _, ok := s.preparedResult(7); !ok {
		t.Fatal("execute response metadata was not retained for the cursor fetch")
	}
}

func TestStrictMaskingRejectsMalformedCursorFetchRow(t *testing.T) {
	s := &state{caps: 0, strictMasking: true, responses: make(chan responseRequest, 1)}
	s.storePreparedResult(7, []mask.Column{{Name: "email", Text: true, FreeText: true}}, []byte{0xfd})
	s.responses <- responseRequest{kind: responseFetch, stmtID: 7}

	var stream bytes.Buffer
	stream.Write(pkt(1, []byte{0x00, 0x00, 0xfc, 0x20})) // truncated lenenc field
	var out bytes.Buffer
	err := s.serverToClient(context.Background(), bufio.NewReader(&stream), &out, mask.Noop{}, wire.NoopRecorder{})
	if err == nil {
		t.Fatal("strict mode must reject a malformed cursor-fetch row")
	}
	if bytes.Contains(out.Bytes(), []byte{0xfc, 0x20}) {
		t.Fatal("malformed cursor-fetch row must not be forwarded in strict mode")
	}
}

func TestStatementCloseClearsPreparedMetadata(t *testing.T) {
	s := &state{responses: make(chan responseRequest, 1)}
	s.storePreparedResult(7, []mask.Column{{Name: "email", Text: true, FreeText: true}}, []byte{0xfd})
	payload := []byte{comStmtClose, 7, 0, 0, 0}
	input := bufio.NewReader(bytes.NewReader(pkt(0, payload)))
	var upstream bytes.Buffer
	if err := s.clientToServer(input, &upstream, wire.NoopRecorder{}); err == nil {
		t.Fatal("expected EOF after the statement close command")
	}
	if _, ok := s.preparedResult(7); ok {
		t.Fatal("COM_STMT_CLOSE should clear cached result metadata")
	}
}
