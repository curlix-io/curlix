package mssql

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/curlix-io/curlix/internal/mask"
	"github.com/curlix-io/curlix/internal/wire"
)

func tcpPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	type res struct {
		conn net.Conn
		err  error
	}
	ch := make(chan res, 1)
	go func() {
		conn, err := ln.Accept()
		ch <- res{conn, err}
	}()
	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	accepted := <-ch
	if accepted.err != nil {
		t.Fatal(accepted.err)
	}
	for _, conn := range []net.Conn{client, accepted.conn} {
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	}
	return client, accepted.conn
}

// runStrictProxy wires a fake client and fake upstream through the
// strict engine and returns both ends plus the proxy result channel.
func runStrictProxy(t *testing.T, engine *Engine) (net.Conn, net.Conn, chan error) {
	t.Helper()
	client, proxyClient := tcpPair(t)
	proxyUpstream, server := tcpPair(t)
	done := make(chan error, 1)
	go func() {
		done <- engine.Proxy(context.Background(), proxyClient, proxyUpstream,
			mask.NewLocal(mask.LocalConfig{}), wire.NoopRecorder{})
	}()
	return client, server, done
}

// fakeUpstream answers prelogin with serverEnc, optionally completes
// the encapsulated TLS handshake, then answers one SQLBatch with a
// result row carrying a raw email the proxy must mask.
func fakeUpstream(t *testing.T, server net.Conn, serverEnc byte, useTLS bool) {
	t.Helper()
	sr := bufio.NewReader(server)
	msg, err := readMessage(sr)
	if err != nil {
		t.Errorf("upstream read prelogin: %v", err)
		return
	}
	if enc, ok := preloginEncryption(msg.payload); !ok || enc == encryptReq {
		t.Errorf("upstream prelogin encryption = %d ok=%v", enc, ok)
	}
	if err := writeMessage(server, pktResponse, 0, preloginPayload(serverEnc)); err != nil {
		t.Errorf("upstream write prelogin response: %v", err)
		return
	}
	var conn net.Conn = server
	reader := sr
	if useTLS {
		cert, err := generateEphemeralCert()
		if err != nil {
			t.Errorf("upstream cert: %v", err)
			return
		}
		adapter := &handshakeConn{Conn: server, r: sr}
		tlsConn := tls.Server(adapter, &tls.Config{
			Certificates:           []tls.Certificate{cert},
			MinVersion:             tls.VersionTLS12,
			SessionTicketsDisabled: true,
		})
		if err := tlsConn.Handshake(); err != nil {
			t.Logf("upstream TLS handshake: %v", err)
			return
		}
		adapter.raw = true
		conn = tlsConn
		reader = bufio.NewReader(tlsConn)
	}
	msg, err = readMessage(reader)
	if err != nil {
		t.Logf("upstream read batch: %v", err)
		return
	}
	if msg.typ != pktSQLBatch {
		t.Errorf("upstream batch type = %d", msg.typ)
	}
	payload := append(append(colMetadata(), row("jane@example.com", 7)...), done()...)
	if err := writeMessage(conn, pktResponse, 0, payload); err != nil {
		t.Errorf("upstream write result: %v", err)
		return
	}
	_, _ = io.Copy(io.Discard, reader)
}

func startFakeUpstream(t *testing.T, server net.Conn, serverEnc byte, useTLS bool) chan struct{} {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		fakeUpstream(t, server, serverEnc, useTLS)
	}()
	return done
}

// fakeClient sends prelogin with clientEnc, optionally completes the
// encapsulated TLS handshake, sends one SELECT, and returns the
// response payload.
func fakeClient(t *testing.T, client net.Conn, clientEnc byte, useTLS bool) []byte {
	t.Helper()
	cr := bufio.NewReader(client)
	if err := writeMessage(client, pktPreLogin, 0, preloginPayload(clientEnc)); err != nil {
		t.Fatal(err)
	}
	msg, err := readMessage(cr)
	if err != nil {
		t.Fatal(err)
	}
	if msg.typ != pktResponse {
		t.Fatalf("prelogin response type = %d", msg.typ)
	}
	var conn net.Conn = client
	reader := cr
	if useTLS {
		adapter := &handshakeConn{Conn: client, r: cr}
		tlsConn := tls.Client(adapter, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}) //nolint:gosec // test client trusts the ephemeral cert
		if err := tlsConn.Handshake(); err != nil {
			t.Fatal(err)
		}
		adapter.raw = true
		conn = tlsConn
		reader = bufio.NewReader(tlsConn)
	}
	if err := writeMessage(conn, pktSQLBatch, 0, sqlBatch("SELECT email FROM customers")); err != nil {
		t.Fatal(err)
	}
	msg, err = readMessage(reader)
	if err != nil {
		t.Fatal(err)
	}
	return msg.payload
}

func TestStrictProxyTLSBothHops(t *testing.T) {
	cert, err := generateEphemeralCert()
	if err != nil {
		t.Fatal(err)
	}
	engine := New().WithStrictMasking(true).
		WithClientTLS(&tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}).
		WithUpstreamTLS(&tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}) //nolint:gosec // test upstream cert is ephemeral
	client, server, done := runStrictProxy(t, engine)
	upstreamDone := startFakeUpstream(t, server, encryptOn, true)
	payload := fakeClient(t, client, encryptOn, true)
	if strings.Contains(decodeUCS2(payload), "jane@example.com") {
		t.Fatal("masked response still contains the email")
	}
	_ = client.Close()
	_ = server.Close()
	if err := <-done; err != nil {
		t.Fatalf("proxy: %v", err)
	}
	<-upstreamDone
}

func TestStrictProxyTLSEphemeralCert(t *testing.T) {
	engine := New().WithStrictMasking(true)
	client, server, done := runStrictProxy(t, engine)
	upstreamDone := startFakeUpstream(t, server, encryptReq, true)
	payload := fakeClient(t, client, encryptReq, true)
	if strings.Contains(decodeUCS2(payload), "jane@example.com") {
		t.Fatal("masked response still contains the email")
	}
	_ = client.Close()
	_ = server.Close()
	if err := <-done; err != nil {
		t.Fatalf("proxy: %v", err)
	}
	<-upstreamDone
}

func TestStrictProxyPlaintext(t *testing.T) {
	for _, tc := range []struct {
		name      string
		clientEnc byte
		serverEnc byte
	}{
		{"client off", encryptOff, encryptOff},
		{"server unsupported", encryptOn, encryptNotSup},
	} {
		t.Run(tc.name, func(t *testing.T) {
			engine := New().WithStrictMasking(true)
			client, server, done := runStrictProxy(t, engine)
			upstreamDone := startFakeUpstream(t, server, tc.serverEnc, false)
			payload := fakeClient(t, client, tc.clientEnc, false)
			if strings.Contains(decodeUCS2(payload), "jane@example.com") {
				t.Fatal("masked response still contains the email")
			}
			_ = client.Close()
			_ = server.Close()
			if err := <-done; err != nil {
				t.Fatalf("proxy: %v", err)
			}
			<-upstreamDone
		})
	}
}

func TestStrictProxyNegotiateErrors(t *testing.T) {
	engine := New().WithStrictMasking(true)

	// Client does not start with prelogin.
	client, server, done := runStrictProxy(t, engine)
	_ = writeMessage(client, pktSQLBatch, 0, sqlBatch("SELECT 1"))
	if err := <-done; err == nil {
		t.Fatal("expected prelogin error")
	}
	_ = client.Close()
	_ = server.Close()

	// Client disconnects immediately.
	client, server, done = runStrictProxy(t, engine)
	_ = client.Close()
	if err := <-done; err == nil {
		t.Fatal("expected read error")
	}
	_ = server.Close()

	// Upstream answers with a non-prelogin response.
	client, server, done = runStrictProxy(t, engine)
	go func(server net.Conn) {
		sr := bufio.NewReader(server)
		_, _ = readMessage(sr)
		_ = writeMessage(server, pktResponse, 0, []byte{0xFD, 0, 0})
	}(server)
	_ = writeMessage(client, pktPreLogin, 0, preloginPayload(encryptOff))
	if err := <-done; err == nil {
		t.Fatal("expected upstream prelogin error")
	}
	_ = client.Close()
	_ = server.Close()

	// Upstream disconnects instead of answering.
	client, server, done = runStrictProxy(t, engine)
	_ = server.Close()
	_ = writeMessage(client, pktPreLogin, 0, preloginPayload(encryptOff))
	if err := <-done; err == nil {
		t.Fatal("expected upstream read error")
	}
	_ = client.Close()
}

func TestStrictProxyHandshakeErrors(t *testing.T) {
	engine := New().WithStrictMasking(true)

	// Upstream closes after agreeing to encryption.
	client, server, done := runStrictProxy(t, engine)
	go func(server net.Conn) {
		sr := bufio.NewReader(server)
		_, _ = readMessage(sr)
		_ = writeMessage(server, pktResponse, 0, preloginPayload(encryptOn))
		_ = server.Close()
	}(server)
	cr := bufio.NewReader(client)
	_ = writeMessage(client, pktPreLogin, 0, preloginPayload(encryptOn))
	_, _ = readMessage(cr)
	if err := <-done; err == nil || !strings.Contains(err.Error(), "upstream TLS") {
		t.Fatalf("expected upstream TLS error, got %v", err)
	}
	_ = client.Close()

	// Client closes after the upstream handshake succeeds.
	client, server, done = runStrictProxy(t, engine)
	upstreamDone := startFakeUpstream(t, server, encryptOn, true)
	cr = bufio.NewReader(client)
	_ = writeMessage(client, pktPreLogin, 0, preloginPayload(encryptOn))
	_, _ = readMessage(cr)
	_ = client.Close()
	if err := <-done; err == nil || !strings.Contains(err.Error(), "client TLS") {
		t.Fatalf("expected client TLS error, got %v", err)
	}
	_ = server.Close()
	<-upstreamDone
}

func TestGenerateEphemeralCertErrors(t *testing.T) {
	sentinel := errors.New("boom")
	origKey, origInt, origCreate := generateECKey, randInt, createCertificate
	defer func() { generateECKey, randInt, createCertificate = origKey, origInt, origCreate }()

	generateECKey = func(elliptic.Curve, io.Reader) (*ecdsa.PrivateKey, error) { return nil, sentinel }
	if _, err := generateEphemeralCert(); !errors.Is(err, sentinel) {
		t.Fatalf("key error = %v", err)
	}
	generateECKey = origKey
	randInt = func(io.Reader, *big.Int) (*big.Int, error) { return nil, sentinel }
	if _, err := generateEphemeralCert(); !errors.Is(err, sentinel) {
		t.Fatalf("serial error = %v", err)
	}
	randInt = origInt
	createCertificate = func(io.Reader, *x509.Certificate, *x509.Certificate, any, any) ([]byte, error) {
		return nil, sentinel
	}
	if _, err := generateEphemeralCert(); !errors.Is(err, sentinel) {
		t.Fatalf("create error = %v", err)
	}
	createCertificate = origCreate
	if _, err := generateEphemeralCert(); err != nil {
		t.Fatal(err)
	}
}

func TestHandshakeConn(t *testing.T) {
	a, b := tcpPair(t)
	defer func() { _ = a.Close(); _ = b.Close() }()
	adapter := &handshakeConn{Conn: a, r: bufio.NewReader(a)}

	// Framed write arrives as a prelogin packet.
	if _, err := adapter.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	msg, err := readMessage(bufio.NewReader(b))
	if err != nil || msg.typ != pktPreLogin || string(msg.payload) != "hello" {
		t.Fatalf("framed write: %+v %v", msg, err)
	}

	// Framed read strips the packet header, draining across reads.
	_ = writeMessage(b, pktPreLogin, 0, []byte("world!"))
	buf := make([]byte, 3)
	if n, err := adapter.Read(buf); err != nil || string(buf[:n]) != "wor" {
		t.Fatalf("framed read 1: %q %v", buf[:n], err)
	}
	if n, err := adapter.Read(buf); err != nil || string(buf[:n]) != "ld!" {
		t.Fatalf("framed read 2: %q %v", buf[:n], err)
	}

	// Bad handshake packet is rejected.
	_ = writeMessage(b, pktResponse, 0, []byte("nope"))
	if _, err := adapter.Read(buf); err == nil {
		t.Fatal("expected bad handshake packet error")
	}

	// Raw mode passes bytes through unframed (fresh pair: the bad
	// packet payload above is still buffered on the first pair).
	a2, b2 := tcpPair(t)
	defer func() { _ = a2.Close(); _ = b2.Close() }()
	adapter = &handshakeConn{Conn: a2, r: bufio.NewReader(a2)}
	a, b = a2, b2
	adapter.raw = true
	if _, err := adapter.Write([]byte("raw")); err != nil {
		t.Fatal(err)
	}
	raw := make([]byte, 3)
	if _, err := io.ReadFull(b, raw); err != nil || string(raw) != "raw" {
		t.Fatalf("raw write: %q %v", raw, err)
	}
	_, _ = b.Write([]byte("back"))
	if n, err := adapter.Read(buf); err != nil || string(buf[:n]) != "back"[:n] {
		t.Fatalf("raw read: %q %v", buf[:n], err)
	}
}

func TestPreloginEncryption(t *testing.T) {
	if enc, ok := preloginEncryption(preloginPayload(encryptOn)); !ok || enc != encryptOn {
		t.Fatalf("enc = %d ok=%v", enc, ok)
	}
	if _, ok := preloginEncryption([]byte{0x01, 0x02}); ok {
		t.Fatal("malformed payload must not report encryption")
	}
	if _, ok := preloginEncryption([]byte{0xFF}); ok {
		t.Fatal("empty option list must not report encryption")
	}
}

type stubConn struct {
	net.Conn
	r         *bytes.Reader
	writes    int
	failWrite int
}

func (c *stubConn) Read(p []byte) (int, error) { return c.r.Read(p) }
func (c *stubConn) Write(p []byte) (int, error) {
	c.writes++
	if c.writes == c.failWrite {
		return 0, errors.New("write boom")
	}
	return len(p), nil
}
func (c *stubConn) Close() error { return nil }

func stubMessage(t *testing.T, typ byte, payload []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := writeMessage(&buf, typ, 0, payload); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestNegotiateWriteErrors(t *testing.T) {
	engine := New().WithStrictMasking(true)
	cases := []struct {
		name       string
		clientEnc  byte
		serverEnc  byte
		failClient int
		failUp     int
	}{
		{"upstream prelogin write", encryptOff, encryptOff, 0, 1},
		{"client plaintext response write", encryptOff, encryptOff, 1, 0},
		{"client encryption response write", encryptOn, encryptOn, 1, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client := &stubConn{r: bytes.NewReader(stubMessage(t, pktPreLogin, preloginPayload(tc.clientEnc))), failWrite: tc.failClient}
			upstream := &stubConn{r: bytes.NewReader(stubMessage(t, pktResponse, preloginPayload(tc.serverEnc))), failWrite: tc.failUp}
			_, _, _, _, err := engine.negotiateStrictPrelogin(context.Background(), client, upstream)
			if err == nil {
				t.Fatal("expected write error")
			}
		})
	}
}

func TestStartClientTLSCertError(t *testing.T) {
	sentinel := errors.New("boom")
	orig := generateECKey
	defer func() { generateECKey = orig }()
	generateECKey = func(elliptic.Curve, io.Reader) (*ecdsa.PrivateKey, error) { return nil, sentinel }
	a, b := tcpPair(t)
	defer func() { _ = a.Close(); _ = b.Close() }()
	engine := New().WithStrictMasking(true)
	if _, err := engine.startClientTLS(context.Background(), a, bufio.NewReader(a)); !errors.Is(err, sentinel) {
		t.Fatalf("cert error = %v", err)
	}
}

func TestHandshakeConnErrors(t *testing.T) {
	a, b := tcpPair(t)
	adapter := &handshakeConn{Conn: a, r: bufio.NewReader(a)}
	_ = b.Close()
	if _, err := adapter.Read(make([]byte, 4)); err == nil {
		t.Fatal("expected header read error")
	}
	_ = a.Close()
	if _, err := adapter.Write([]byte("hello")); err == nil {
		t.Fatal("expected framed write error")
	}

	a, b = tcpPair(t)
	defer func() { _ = a.Close() }()
	adapter = &handshakeConn{Conn: a, r: bufio.NewReader(a)}
	// Header promises 12 payload bytes, body truncates.
	_, _ = b.Write([]byte{pktPreLogin, statusEOM, 0, 20, 0, 0, 1, 0, 1, 2})
	_ = b.Close()
	if _, err := adapter.Read(make([]byte, 4)); err == nil {
		t.Fatal("expected body read error")
	}
}

func TestHandshakeConnRawDetectAndEOF(t *testing.T) {
	a, b := tcpPair(t)
	defer func() { _ = a.Close() }()
	adapter := &handshakeConn{Conn: a, r: bufio.NewReader(a)}
	// Raw TLS record bytes are passed through unframed.
	_, _ = b.Write([]byte{0x17, 0x03, 0x03, 0x00, 0x01, 0x42})
	buf := make([]byte, 6)
	if _, err := io.ReadFull(adapter, buf); err != nil {
		t.Fatal(err)
	}
	if buf[0] != 0x17 || buf[5] != 0x42 {
		t.Fatalf("raw record mutated: %x", buf)
	}
	_ = b.Close()

	a2, b2 := tcpPair(t)
	defer func() { _ = a2.Close() }()
	adapter = &handshakeConn{Conn: a2, r: bufio.NewReader(a2)}
	_ = b2.Close()
	if _, err := adapter.Read(buf); err == nil {
		t.Fatal("expected EOF error")
	}
}

func TestHandshakeConnTruncated(t *testing.T) {
	// Truncated framed header.
	a, b := tcpPair(t)
	adapter := &handshakeConn{Conn: a, r: bufio.NewReader(a)}
	_, _ = b.Write([]byte{pktPreLogin, statusEOM, 0})
	_ = b.Close()
	if _, err := adapter.Read(make([]byte, 8)); err == nil {
		t.Fatal("expected truncated header error")
	}
	_ = a.Close()

	// Truncated framed body.
	a, b = tcpPair(t)
	adapter = &handshakeConn{Conn: a, r: bufio.NewReader(a)}
	hdr := []byte{pktPreLogin, statusEOM, 0, 20, 0, 0, 1, 0}
	_, _ = b.Write(append(hdr, 1, 2))
	_ = b.Close()
	if _, err := adapter.Read(make([]byte, 8)); err == nil {
		t.Fatal("expected truncated body error")
	}
	_ = a.Close()
}

// TestNegotiatePreloginUpstreamWriteFailureDeterministic covers the
// upstream prelogin write error without TCP timing: over net.Pipe a
// write to a closed peer always fails, whereas a first write to a
// closed TCP socket may succeed into the kernel buffer and only the
// following read errors (the CI coverage flake at tls.go write).
func TestNegotiatePreloginUpstreamWriteFailureDeterministic(t *testing.T) {
	engine := New().WithStrictMasking(true)
	client, proxyClient := net.Pipe()
	proxyUpstream, upstream := net.Pipe()
	defer func() { _ = client.Close(); _ = proxyClient.Close(); _ = proxyUpstream.Close() }()
	_ = upstream.Close()
	errc := make(chan error, 1)
	go func() {
		_, _, _, _, err := engine.negotiateStrictPrelogin(context.Background(), proxyClient, proxyUpstream)
		errc <- err
	}()
	if err := writeMessage(client, pktPreLogin, 0, preloginPayload(encryptOff)); err != nil {
		t.Fatalf("client prelogin write: %v", err)
	}
	select {
	case err := <-errc:
		if err == nil {
			t.Fatal("upstream write failure must surface")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("negotiateStrictPrelogin did not return")
	}
}

// TestNegotiatePreloginUpstreamReadFailureDeterministic covers the
// upstream prelogin read error: the peer consumes the forwarded
// prelogin over net.Pipe, then closes instead of answering, so the
// read always fails (over TCP the earlier write may fail first).
func TestNegotiatePreloginUpstreamReadFailureDeterministic(t *testing.T) {
	engine := New().WithStrictMasking(true)
	client, proxyClient := net.Pipe()
	proxyUpstream, upstream := net.Pipe()
	defer func() { _ = client.Close(); _ = proxyClient.Close(); _ = proxyUpstream.Close() }()
	go func() {
		_, _ = readMessage(bufio.NewReader(upstream))
		_ = upstream.Close()
	}()
	errc := make(chan error, 1)
	go func() {
		_, _, _, _, err := engine.negotiateStrictPrelogin(context.Background(), proxyClient, proxyUpstream)
		errc <- err
	}()
	if err := writeMessage(client, pktPreLogin, 0, preloginPayload(encryptOff)); err != nil {
		t.Fatalf("client prelogin write: %v", err)
	}
	select {
	case err := <-errc:
		if err == nil {
			t.Fatal("upstream read failure must surface")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("negotiateStrictPrelogin did not return")
	}
}
