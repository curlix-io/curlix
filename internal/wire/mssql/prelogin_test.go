package mssql

import (
	"bufio"
	"bytes"
	"context"
	"testing"

	"github.com/curlix-io/curlix/internal/mask"
	"github.com/curlix-io/curlix/internal/wire"
)

func preloginPayload(enc byte) []byte {
	// VERSION(0) off=11 len=6, ENCRYPTION(1) off=17 len=1, terminator.
	return []byte{
		0x00, 0x00, 0x0B, 0x00, 0x06,
		0x01, 0x00, 0x11, 0x00, 0x01,
		0xFF,
		16, 0, 0, 0, 0, 0, // version
		enc,
	}
}

func TestRewritePreloginEncryption(t *testing.T) {
	for _, enc := range []byte{encryptOn, encryptReq, encryptOff} {
		out := rewritePreloginEncryption(preloginPayload(enc), encryptNotSup)
		if out[17] != encryptNotSup {
			t.Fatalf("enc %d: got %d", enc, out[17])
		}
		if !bytes.Equal(out[:17], preloginPayload(enc)[:17]) {
			t.Fatal("header mutated")
		}
	}
	// Malformed payloads pass through unchanged.
	for _, bad := range [][]byte{nil, {0x01}, {0xFF}, {0x01, 0xFF, 0xFF, 0x00, 0x01, 0xFF},
		{0x00, 0x00, 0x0B, 0x00, 0x06, 0xFF, 1, 2, 3, 4, 5, 6},
		{0x01, 0x00, 0x06, 0x00, 0x00, 0xFF}} {
		if got := rewritePreloginEncryption(bad, encryptOff); !bytes.Equal(got, bad) {
			t.Fatalf("malformed %v mutated to %v", bad, got)
		}
	}
}

func TestStrictPreloginDowngradeBothDirections(t *testing.T) {
	e := New().WithStrictMasking(true)
	var in bytes.Buffer
	if err := writeMessage(&in, pktPreLogin, 0, preloginPayload(encryptReq)); err != nil {
		t.Fatal(err)
	}
	var upstream bytes.Buffer
	_ = e.clientToServer(context.Background(), bufio.NewReader(&in), &upstream, wire.NoopRecorder{})
	msg, err := readMessage(bufio.NewReader(&upstream))
	if err != nil || msg.payload[17] != encryptNotSup {
		t.Fatalf("client prelogin: %v %v", msg, err)
	}
	var srv bytes.Buffer
	if err := writeMessage(&srv, pktPreLogin, 0, preloginPayload(encryptOn)); err != nil {
		t.Fatal(err)
	}
	var client bytes.Buffer
	_ = e.serverToClient(context.Background(), bufio.NewReader(&srv), &client, mask.Noop{}, wire.NoopRecorder{})
	msg, err = readMessage(bufio.NewReader(&client))
	if err != nil || msg.payload[17] != encryptOff {
		t.Fatalf("server prelogin: %v %v", msg, err)
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, bytes.ErrTooLarge }

func TestStrictPreloginWriteFailure(t *testing.T) {
	e := New().WithStrictMasking(true)
	var in bytes.Buffer
	_ = writeMessage(&in, pktPreLogin, 0, preloginPayload(encryptReq))
	if err := e.clientToServer(context.Background(), bufio.NewReader(&in), failWriter{}, wire.NoopRecorder{}); err == nil {
		t.Fatal("expected client write error")
	}
	var srv bytes.Buffer
	_ = writeMessage(&srv, pktPreLogin, 0, preloginPayload(encryptOn))
	if err := e.serverToClient(context.Background(), bufio.NewReader(&srv), failWriter{}, mask.Noop{}, wire.NoopRecorder{}); err == nil {
		t.Fatal("expected server write error")
	}
}

func TestIsPreloginPayload(t *testing.T) {
	if !isPreloginPayload(preloginPayload(encryptNotSup)) {
		t.Fatal("well-formed prelogin payload must be recognized")
	}
	bad := [][]byte{
		nil,
		{0x00, 0x00, 0x0B, 0x00, 0x06}, // no terminator
		{0x09, 0x00, 0x06, 0x00, 0x01, 0xFF, 0x00},                         // unknown token
		{0x00, 0x00, 0x0B, 0x00, 0x06, 0x00, 0x00, 0x0B, 0x00, 0x06, 0xFF}, // duplicate token
		{0x00, 0x00, 0x0B}, // truncated option
		{0x00, 0x00, 0x0B, 0x00, 0x06, 0x01, 0x00, 0x11, 0x00, 0x01, 0xFF, 1}, // data past end
		{0x00, 0x00, 0x0B, 0x00, 0x05, 0x01, 0x00, 0x10, 0x00, 0x01, 0xFF,
			16, 0, 0, 0, 0, encryptOff}, // version length not 6
		{0x00, 0x00, 0x0B, 0x00, 0x06, 0x01, 0x00, 0x11, 0x00, 0x02, 0xFF,
			16, 0, 0, 0, 0, 0, encryptOff, 0}, // encryption length not 1
		{0x00, 0x00, 0x0B, 0x00, 0x06, 0x01, 0x00, 0x11, 0x00, 0x01, 0xFF,
			16, 0, 0, 0, 0, 0, 0x09}, // encryption value out of range
		{0x01, 0x00, 0x06, 0x00, 0x01, 0xFF, encryptOff}, // no version option
		append(preloginPayload(encryptOff), 0x00),        // trailing byte
	}
	for i, payload := range bad {
		if isPreloginPayload(payload) {
			t.Fatalf("bad payload %d recognized as prelogin: %v", i, payload)
		}
	}
}

// The server's prelogin reply is a response packet (type 4); strict
// mode must rewrite its encryption option to OFF and preserve the
// packet type instead of rejecting it as an unparseable result.
func TestStrictServerPreloginResponsePacket(t *testing.T) {
	e := New().WithStrictMasking(true)
	var srv bytes.Buffer
	if err := writeMessage(&srv, pktResponse, 0, preloginPayload(encryptNotSup)); err != nil {
		t.Fatal(err)
	}
	var client bytes.Buffer
	_ = e.serverToClient(context.Background(), bufio.NewReader(&srv), &client, mask.Noop{}, wire.NoopRecorder{})
	msg, err := readMessage(bufio.NewReader(&client))
	if err != nil || msg.typ != pktResponse || msg.payload[17] != encryptOff {
		t.Fatalf("server prelogin response: msg=%v err=%v", msg, err)
	}

	// Write failure on the rewritten reply surfaces as an error.
	var srv2 bytes.Buffer
	_ = writeMessage(&srv2, pktResponse, 0, preloginPayload(encryptNotSup))
	if err := e.serverToClient(context.Background(), bufio.NewReader(&srv2), failWriter{}, mask.Noop{}, wire.NoopRecorder{}); err == nil {
		t.Fatal("expected client write error")
	}

	// A prelogin-shaped response after the first message is not a
	// prelogin reply: strict masking rejects it as a result stream.
	var srv3 bytes.Buffer
	_ = writeMessage(&srv3, pktResponse, 0, preloginPayload(encryptNotSup))
	_ = writeMessage(&srv3, pktResponse, 0, preloginPayload(encryptNotSup))
	var client3 bytes.Buffer
	if err := e.serverToClient(context.Background(), bufio.NewReader(&srv3), &client3, mask.Noop{}, wire.NoopRecorder{}); err == nil {
		t.Fatal("second prelogin-shaped response must be rejected in strict mode")
	}
}

// Encapsulated TLS handshake records ride in prelogin packets; strict
// mode refuses them in both directions instead of forwarding an
// encrypted session it cannot mask.
func TestStrictRejectsEncapsulatedTLS(t *testing.T) {
	e := New().WithStrictMasking(true)
	hello := []byte{0x16, 0x03, 0x01, 0x01, 0x49, 0x01, 0x00, 0x01, 0x45, 0x03, 0x03}
	var in bytes.Buffer
	_ = writeMessage(&in, pktPreLogin, 0, hello)
	var upstream bytes.Buffer
	if err := e.clientToServer(context.Background(), bufio.NewReader(&in), &upstream, wire.NoopRecorder{}); err == nil {
		t.Fatal("client TLS handshake must be rejected in strict mode")
	}
	if upstream.Len() != 0 {
		t.Fatal("rejected handshake reached upstream")
	}
	var srv bytes.Buffer
	_ = writeMessage(&srv, pktPreLogin, 0, hello)
	var client bytes.Buffer
	if err := e.serverToClient(context.Background(), bufio.NewReader(&srv), &client, mask.Noop{}, wire.NoopRecorder{}); err == nil {
		t.Fatal("server TLS handshake must be rejected in strict mode")
	}
	if client.Len() != 0 {
		t.Fatal("rejected handshake reached client")
	}
}

// FEATUREEXTACK (0xAE) in the login response is a sequence of
// (feature id, LE32 length, data) entries ended by 0xFF, not a
// generic length-prefixed token.
func TestMaskResponseFeatureExtAck(t *testing.T) {
	payload := []byte{0xAE, 0x0A, 1, 0, 0, 0, 0x01, 0xFF}
	payload = append(payload, done()...)
	out, err := MaskResponse(context.Background(), payload, mask.Noop{})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out, payload) {
		t.Fatalf("feature ext ack mutated: %x", out)
	}
	for _, bad := range [][]byte{
		{0xAE},                         // missing terminator
		{0xAE, 0x0A, 1, 0},             // truncated length
		{0xAE, 0x0A, 5, 0, 0, 0, 0x01}, // truncated data
	} {
		if _, err := MaskResponse(context.Background(), bad, mask.Noop{}); err == nil {
			t.Fatalf("malformed feature ext ack %x must error", bad)
		}
	}
}

// SESSIONSTATE (0xE4) carries an LE32 length, unlike the generic
// LE16 length-prefixed tokens.
func TestMaskResponseSessionState(t *testing.T) {
	payload := []byte{0xE4, 3, 0, 0, 0, 1, 2, 3}
	payload = append(payload, done()...)
	out, err := MaskResponse(context.Background(), payload, mask.Noop{})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out, payload) {
		t.Fatalf("session state mutated: %x", out)
	}
	for _, bad := range [][]byte{
		{0xE4, 3, 0},          // truncated length
		{0xE4, 5, 0, 0, 0, 1}, // truncated data
	} {
		if _, err := MaskResponse(context.Background(), bad, mask.Noop{}); err == nil {
			t.Fatalf("malformed session state %x must error", bad)
		}
	}
}
