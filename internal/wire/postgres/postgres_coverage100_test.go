package postgres

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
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
	"github.com/curlix-io/curlix/internal/wire/scram"
)

// --- auth.go error branches ---

func TestAuthReadFailures100(t *testing.T) {
	if _, err := readStartupParams(bufio.NewReader(bytes.NewReader(nil))); err == nil {
		t.Fatal("empty startup should fail")
	}
	var out bytes.Buffer
	if _, err := requestClientPassword(&out, bufio.NewReader(bytes.NewReader(nil))); err == nil {
		t.Fatal("client disconnect before password should fail")
	}
	if err := authenticateUpstream(&bytes.Buffer{}, bufio.NewReader(bytes.NewReader(nil)),
		wire.UpstreamCredential{Username: "u", Password: "p"}, "db"); err == nil {
		t.Fatal("upstream disconnect during auth should fail")
	}
	// Empty-payload frontend message is just its header.
	out.Reset()
	if err := writeFrontend(&out, 'X', nil); err != nil || out.Len() != 5 {
		t.Fatalf("writeFrontend empty = %d bytes, err %v", out.Len(), err)
	}
}

func TestAuthenticateUpstreamPasswordWriteFailures100(t *testing.T) {
	for _, tc := range []struct {
		name  string
		code  uint32
		extra []byte
	}{
		{"cleartext", authCleartextPassword, nil},
		{"md5", authMD5Password, []byte{1, 2, 3, 4}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var startup bytes.Buffer
			if err := writeStartupMessage(&startup, "u", "db"); err != nil {
				t.Fatal(err)
			}
			var in bytes.Buffer
			writeAuth(t, &in, tc.code, tc.extra)
			// Writer accepts exactly the startup message, then fails on the password.
			err := authenticateUpstream(&limitWriter{n: startup.Len()}, bufio.NewReader(&in),
				wire.UpstreamCredential{Username: "u", Password: "p"}, "db")
			if err == nil {
				t.Fatal("password write failure should propagate")
			}
		})
	}
}

func TestScramConversationSetupFailure100(t *testing.T) {
	orig := newScramConversation
	newScramConversation = func(string, string, string) (*scram.ClientConversation, error) {
		return nil, errors.New("entropy unavailable")
	}
	t.Cleanup(func() { newScramConversation = orig })
	err := scramClientExchange(&bytes.Buffer{}, bufio.NewReader(bytes.NewReader(nil)), []byte(scramSHA256+"\x00"), "pw")
	if err == nil || !strings.Contains(err.Error(), "entropy unavailable") {
		t.Fatalf("err = %v, want setup failure", err)
	}
}

// scramPipe100 drives scramClientExchange over a pipe and hands the test the
// server end after a valid server-first has been sent.
func scramPipe100(t *testing.T) (server net.Conn, srv *bufio.Reader, errc chan error) {
	t.Helper()
	client, server := net.Pipe()
	deadline(t, client, server)
	t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
	errc = make(chan error, 1)
	go func() {
		errc <- scramClientExchange(client, bufio.NewReader(client), []byte(scramSHA256+"\x00"), "pw")
	}()
	srv = bufio.NewReader(server)
	nonce := scramClientNonce(t, srv)
	serverFirst := "r=" + nonce + "serverpart,s=" + base64.StdEncoding.EncodeToString([]byte("0123456789abcdef")) + ",i=4096"
	writeAuthRaw(server, authSASLContinue, []byte(serverFirst))
	return server, srv, errc
}

func TestScramClientFinalWriteFailure100(t *testing.T) {
	server, _, errc := scramPipe100(t)
	_ = server.Close() // client-final write now has nowhere to go
	if err := <-errc; err == nil {
		t.Fatal("expected client-final write failure")
	}
}

func TestScramFinalReadFailure100(t *testing.T) {
	server, srv, errc := scramPipe100(t)
	if _, _, err := readBackendMessage(srv); err != nil { // client-final
		t.Fatalf("read client-final: %v", err)
	}
	_ = server.Close() // no AuthenticationSASLFinal ever arrives
	if err := <-errc; err == nil {
		t.Fatal("expected final-message read failure")
	}
}

// --- catalog.go branches ---

func TestParseCatalogDSNUnparseable100(t *testing.T) {
	if _, err := ParseCatalogDSN("postgres://user:%zz@host/db"); err == nil {
		t.Fatal("invalid URL escape should fail parsing")
	}
}

func TestResolveColumnDatabaseCap100(t *testing.T) {
	r := NewCatalogResolver(CatalogCredential{Host: "127.0.0.1", Port: "1"})
	for i := 0; i < maxCatalogDatabases; i++ {
		r.conns[fmt.Sprintf("db%d", i)] = &catalogConn{}
	}
	if _, ok := r.ResolveColumn(context.Background(), "brand-new-db", 99, 1); ok {
		t.Fatal("column resolution should degrade to unresolved at the database cap")
	}
}

func TestResolveColumnCacheOverflow100(t *testing.T) {
	addr, closeFn := fakeCatalogServer(t, "orders", "shop", "email")
	defer closeFn()
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	r := NewCatalogResolver(CatalogCredential{Host: host, Port: port, User: "u", Password: "p"})
	r.colCache["shop"] = make(map[columnKey]string, maxCatalogCacheEntriesPerDB)
	for i := 0; i < maxCatalogCacheEntriesPerDB; i++ {
		r.colCache["shop"][columnKey{tableOID: uint32(i), attnum: 1}] = "c"
	}
	name, ok := r.ResolveColumn(context.Background(), "shop", maxCatalogCacheEntriesPerDB+1, 2)
	if !ok || name != "email" {
		t.Fatalf("ResolveColumn = %q %v, want email true", name, ok)
	}
	if got := len(r.colCache["shop"]); got != 1 {
		t.Fatalf("overflowing column cache should clear to 1 entry, got %d", got)
	}
}

func TestQueryColumnErrorDropsConnection100(t *testing.T) {
	agentEnd, peerEnd := net.Pipe()
	_ = peerEnd.Close() // writes now fail
	r := NewCatalogResolver(CatalogCredential{Host: "127.0.0.1", Port: "1"})
	cc := &catalogConn{conn: agentEnd, br: bufio.NewReader(agentEnd)}
	if _, err := r.queryColumn(context.Background(), cc, "db", 42, 1); err == nil {
		t.Fatal("query over a dead connection should fail")
	}
	if cc.conn != nil || cc.br != nil {
		t.Fatal("failed query should drop the connection for redial")
	}
}

// catalogServer100 accepts one catalog connection and runs handler on it.
func catalogServer100(t *testing.T, handler func(net.Conn, *bufio.Reader)) CatalogCredential {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		br := bufio.NewReader(conn)
		// Consume the StartupMessage.
		var hdr [8]byte
		if _, err := io.ReadFull(br, hdr[:]); err != nil {
			return
		}
		body := make([]byte, int(binary.BigEndian.Uint32(hdr[0:4]))-8)
		if _, err := io.ReadFull(br, body); err != nil {
			return
		}
		handler(conn, br)
	}()
	host, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return CatalogCredential{Host: host, Port: port, User: "u", Password: "p"}
}

func TestDialCatalogConnAuthFailure100(t *testing.T) {
	cred := catalogServer100(t, func(conn net.Conn, _ *bufio.Reader) {
		payload := append([]byte{'M'}, []byte("password authentication failed")...)
		payload = append(payload, 0, 0)
		_ = writeMsgRaw(conn, msgErrorResponse, payload)
	})
	_, _, err := dialCatalogConn(context.Background(), cred, "db")
	if err == nil || !strings.Contains(err.Error(), "authenticate catalog connection") {
		t.Fatalf("err = %v, want catalog auth failure", err)
	}
}

func TestDialCatalogConnDrainFailure100(t *testing.T) {
	cred := catalogServer100(t, func(conn net.Conn, _ *bufio.Reader) {
		_ = writeAuthOK(conn)
		// Close without ReadyForQuery: draining to ready must fail.
	})
	_, _, err := dialCatalogConn(context.Background(), cred, "db")
	if err == nil {
		t.Fatal("missing ReadyForQuery should fail catalog connection setup")
	}
}

func TestCatalogQueryReadAndScalarBranches100(t *testing.T) {
	big := func() *failConn { return &failConn{limitWriter: limitWriter{n: 1 << 20}} }
	if _, err := runSimpleQuery(big(), bufio.NewReader(bytes.NewReader(nil)), "SELECT 1"); err == nil {
		t.Fatal("runSimpleQuery should fail when the reply never arrives")
	}
	if _, err := runSimpleQueryScalar(&failConn{limitWriter: limitWriter{n: 0}},
		bufio.NewReader(bytes.NewReader(nil)), "SELECT 1", "attname"); err == nil {
		t.Fatal("scalar query write failure should propagate")
	}
	if _, err := runSimpleQueryScalar(big(), bufio.NewReader(bytes.NewReader(nil)), "SELECT 1", "attname"); err == nil {
		t.Fatal("scalar query should fail when the reply never arrives")
	}
	var in bytes.Buffer
	payload := append([]byte{'M'}, []byte("column lookup failed")...)
	payload = append(payload, 0, 0)
	writeMsg(t, &in, msgErrorResponse, payload)
	if _, err := runSimpleQueryScalar(big(), bufio.NewReader(&in), "SELECT 1", "attname"); err == nil ||
		!strings.Contains(err.Error(), "column lookup failed") {
		t.Fatalf("err = %v, want catalog query failure", err)
	}
	// More column names than row values: extra names are ignored.
	row := dataRowBytes(strptr("orders"))
	info := parseCatalogDataRow(row, []string{"relname", "relnamespace", "extra"})
	if info.table != "orders" || info.schema != "" {
		t.Fatalf("info = %+v, want table only", info)
	}
}

// --- postgres.go: Proxy / ProxyInject / negotiateStartup ---

func TestProxyNegotiateFailure100(t *testing.T) {
	clientEnd, agentClient := net.Pipe()
	agentUpstream, upstreamEnd := net.Pipe()
	defer upstreamEnd.Close()
	defer agentUpstream.Close()
	deadline(t, agentClient, agentUpstream)
	_ = clientEnd.Close() // disconnect before any startup frame
	if err := New().Proxy(context.Background(), agentClient, agentUpstream, nil, nil); err == nil {
		t.Fatal("Proxy should fail when the client disconnects during negotiation")
	}
}

func TestProxyReturnsBackendProtocolError100(t *testing.T) {
	clientEnd, agentClient := net.Pipe()
	agentUpstream, upstreamEnd := net.Pipe()
	defer clientEnd.Close()
	defer upstreamEnd.Close()
	deadline(t, clientEnd, agentClient, agentUpstream, upstreamEnd)
	errc := make(chan error, 1)
	go func() { errc <- New().Proxy(context.Background(), agentClient, agentUpstream, nil, nil) }()
	if _, err := clientEnd.Write(startupMessage(map[string]string{"user": "alice"})); err != nil {
		t.Fatal(err)
	}
	// Malformed backend frame: declared length below the 4-byte minimum.
	bad := []byte{'Z', 0, 0, 0, 3}
	if _, err := upstreamEnd.Write(bad); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-errc:
		if !errors.Is(err, errProtocol) {
			t.Fatalf("err = %v, want protocol error", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Proxy did not return")
	}
}

func TestPeekStartupDatabaseBadFrames100(t *testing.T) {
	mk := func(length, version uint32, extra int) *bufio.Reader {
		hdr := make([]byte, 8+extra)
		binary.BigEndian.PutUint32(hdr[0:4], length)
		binary.BigEndian.PutUint32(hdr[4:8], version)
		return bufio.NewReader(bytes.NewReader(hdr))
	}
	if got := peekStartupDatabase(mk(8, 12345, 0)); got != "" {
		t.Fatalf("wrong version peek = %q, want empty", got)
	}
	if got := peekStartupDatabase(mk(4, startupProtocolV3, 0)); got != "" {
		t.Fatalf("short length peek = %q, want empty", got)
	}
	if got := peekStartupDatabase(mk(100, startupProtocolV3, 0)); got != "" {
		t.Fatalf("truncated frame peek = %q, want empty", got)
	}
}

func TestProxyInjectBadStartupVersion100(t *testing.T) {
	clientEnd, agentClient := net.Pipe()
	agentUpstream, upstreamEnd := net.Pipe()
	defer clientEnd.Close()
	defer upstreamEnd.Close()
	defer agentUpstream.Close()
	deadline(t, clientEnd, agentClient, agentUpstream, upstreamEnd)
	resolve := func(context.Context, map[string]string, string) (wire.UpstreamCredential, error) {
		return wire.UpstreamCredential{}, nil
	}
	errc := make(chan error, 1)
	go func() {
		errc <- (&Engine{}).ProxyInject(context.Background(), agentClient, agentUpstream, nil, resolve, nil)
	}()
	hdr := make([]byte, 8)
	binary.BigEndian.PutUint32(hdr[0:4], 8)
	binary.BigEndian.PutUint32(hdr[4:8], 12345) // not protocol v3
	if _, err := clientEnd.Write(hdr); err != nil {
		t.Fatal(err)
	}
	if err := <-errc; err == nil || !strings.Contains(err.Error(), "unsupported startup protocol") {
		t.Fatalf("err = %v, want unsupported protocol", err)
	}
}

// injectHarness100 starts ProxyInject and drives the client through startup
// and the cleartext token request. It returns both pipe ends and the result
// channel; the caller drives the upstream side.
func injectHarness100(t *testing.T) (clientEnd, upstreamEnd net.Conn, cr *bufio.Reader, errc chan error) {
	t.Helper()
	var agentClient, agentUpstream net.Conn
	clientEnd, agentClient = net.Pipe()
	agentUpstream, upstreamEnd = net.Pipe()
	deadline(t, clientEnd, agentClient, agentUpstream, upstreamEnd)
	resolve := func(context.Context, map[string]string, string) (wire.UpstreamCredential, error) {
		return wire.UpstreamCredential{Username: "svc", Password: "pw"}, nil
	}
	errc = make(chan error, 1)
	go func() {
		errc <- (&Engine{}).ProxyInject(context.Background(), agentClient, agentUpstream, nil, resolve, nil)
	}()
	if err := writeStartupMessage(clientEnd, "alice", "appdb"); err != nil {
		t.Fatal(err)
	}
	cr = bufio.NewReader(clientEnd)
	typ, payload, err := readBackendMessage(cr)
	if err != nil || typ != msgAuthentication || binary.BigEndian.Uint32(payload[0:4]) != authCleartextPassword {
		t.Fatalf("expected cleartext request, typ=%q err=%v", string(rune(typ)), err)
	}
	return clientEnd, upstreamEnd, cr, errc
}

// trustUpstream100 completes a trust-auth upstream handshake in a goroutine,
// then drains whatever the client forwards until the connection closes.
func trustUpstream100(t *testing.T, upstreamEnd net.Conn) {
	t.Helper()
	go func() {
		br := bufio.NewReader(upstreamEnd)
		var hdr [8]byte
		if _, err := io.ReadFull(br, hdr[:]); err != nil {
			return
		}
		body := make([]byte, int(binary.BigEndian.Uint32(hdr[0:4]))-8)
		if _, err := io.ReadFull(br, body); err != nil {
			return
		}
		writeAuthRaw(upstreamEnd, authOK, nil)
		_ = writeMsgRaw(upstreamEnd, 'Z', []byte{'I'})
		_, _ = io.Copy(io.Discard, br)
	}()
}

func TestProxyInjectClientPasswordFailure100(t *testing.T) {
	clientEnd, upstreamEnd, _, errc := injectHarness100(t)
	defer upstreamEnd.Close()
	_ = clientEnd.Close() // never answer the password request
	if err := <-errc; err == nil {
		t.Fatal("expected failure when the client never sends its token")
	}
}

func TestProxyInjectAuthOKWriteFailure100(t *testing.T) {
	clientEnd, upstreamEnd, _, errc := injectHarness100(t)
	defer upstreamEnd.Close()
	if err := writePasswordMessage(clientEnd, "token"); err != nil {
		t.Fatal(err)
	}
	_ = clientEnd.Close() // AuthenticationOk now has nowhere to go
	trustUpstream100(t, upstreamEnd)
	if err := <-errc; err == nil {
		t.Fatal("expected AuthenticationOk write failure")
	}
}

func TestProxyInjectCleanClientClose100(t *testing.T) {
	clientEnd, upstreamEnd, cr, errc := injectHarness100(t)
	defer upstreamEnd.Close()
	trustUpstream100(t, upstreamEnd)
	if err := writePasswordMessage(clientEnd, "token"); err != nil {
		t.Fatal(err)
	}
	// Read AuthenticationOk, then ReadyForQuery forwarded from upstream.
	for {
		typ, _, err := readBackendMessage(cr)
		if err != nil {
			t.Fatalf("client read: %v", err)
		}
		if typ == 'Z' {
			break
		}
	}
	// Upstream closes cleanly: the backend pipe reports EOF, which the
	// proxy treats as a normal end of session.
	_ = upstreamEnd.Close()
	defer clientEnd.Close()
	select {
	case err := <-errc:
		if err != nil {
			t.Fatalf("clean upstream close should return nil, got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ProxyInject did not return")
	}
}

func TestNegotiateStartupTLSAcceptWriteFailure100(t *testing.T) {
	clientEnd, serverEnd := net.Pipe()
	deadline(t, clientEnd, serverEnd)
	go func() {
		hdr := make([]byte, 8)
		binary.BigEndian.PutUint32(hdr[0:4], 8)
		binary.BigEndian.PutUint32(hdr[4:8], sslRequestCode)
		_, _ = clientEnd.Write(hdr)
		_ = clientEnd.Close() // gone before the 'S' reply
	}()
	if _, _, err := negotiateStartup(serverEnd, testTLSConfig(t)); err == nil {
		t.Fatal("expected the TLS-accept write to fail")
	}
	_ = serverEnd.Close()
}

func TestNegotiateStartupTLSHandshakeFailure100(t *testing.T) {
	clientEnd, serverEnd := net.Pipe()
	deadline(t, clientEnd, serverEnd)
	go func() {
		hdr := make([]byte, 8)
		binary.BigEndian.PutUint32(hdr[0:4], 8)
		binary.BigEndian.PutUint32(hdr[4:8], sslRequestCode)
		_, _ = clientEnd.Write(hdr)
		buf := make([]byte, 1)
		_, _ = io.ReadFull(clientEnd, buf) // 'S'
		_, _ = clientEnd.Write([]byte("not a TLS ClientHello, plain garbage bytes"))
		_ = clientEnd.Close()
	}()
	_, _, err := negotiateStartup(serverEnd, testTLSConfig(t))
	if err == nil || !strings.Contains(err.Error(), "client TLS handshake") {
		t.Fatalf("err = %v, want TLS handshake failure", err)
	}
	_ = serverEnd.Close()
}

// --- postgres.go: pipeBackendReader branches ---

func pipe100(t *testing.T, strict bool, masker mask.Masker, client io.Writer, msgs ...[]byte) error {
	t.Helper()
	var in bytes.Buffer
	for _, m := range msgs {
		in.Write(m)
	}
	return pipeBackendReaderWithStrict(context.Background(), bufio.NewReader(&in), client,
		masker, wire.NoopRecorder{}, nil, nil, strict)
}

func msgBytes100(t *testing.T, typ byte, payload []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	writeMsg(t, &buf, typ, payload)
	return buf.Bytes()
}

func TestPipeTruncatedPayload100(t *testing.T) {
	hdr := []byte{'C', 0, 0, 0, 100} // declares 96 payload bytes
	err := pipe100(t, false, mask.Noop{}, &bytes.Buffer{}, append(hdr, []byte("abc")...))
	if err == nil {
		t.Fatal("truncated payload should fail")
	}
}

func TestPipeStrictCopyFlushAndErrorWriteFailures100(t *testing.T) {
	// A buffered normal message makes the strict-COPY flush hit the client writer.
	err := pipe100(t, true, mask.Noop{}, &limitWriter{n: 0},
		msgBytes100(t, 'C', []byte("SELECT 1\x00")),
		msgBytes100(t, 'H', []byte{0}))
	if err == nil {
		t.Fatal("strict COPY flush failure should propagate")
	}
	// With nothing buffered, the flush is a no-op and the error response write fails.
	err = pipe100(t, true, mask.Noop{}, &limitWriter{n: 0},
		msgBytes100(t, 'H', []byte{0}))
	if err == nil {
		t.Fatal("strict COPY error-response write failure should propagate")
	}
}

func TestPipeDiagnosticAndNotificationBranches100(t *testing.T) {
	unavailable := &stubMasker{err: mask.ErrMaskerUnavailable}
	diag := diagnosticPayload([2]string{"M", "secret detail"})
	if err := pipe100(t, false, unavailable, &bytes.Buffer{}, msgBytes100(t, 'E', diag)); !errors.Is(err, mask.ErrMaskerUnavailable) {
		t.Fatalf("diagnostic unavailable err = %v", err)
	}
	// Malformed diagnostic in best-effort mode forwards the original bytes.
	var out bytes.Buffer
	err := pipe100(t, false, mask.Noop{}, &out, msgBytes100(t, 'N', []byte{'M', 'x'}))
	if !errors.Is(err, io.EOF) || !bytes.Contains(out.Bytes(), []byte{'M', 'x'}) {
		t.Fatalf("best-effort diagnostic: err=%v out=%q", err, out.Bytes())
	}
	notif := make([]byte, 4)
	notif = append(notif, []byte("chan\x00hello\x00")...)
	if err := pipe100(t, false, unavailable, &bytes.Buffer{}, msgBytes100(t, 'A', notif)); !errors.Is(err, mask.ErrMaskerUnavailable) {
		t.Fatalf("notification unavailable err = %v", err)
	}
	out.Reset()
	err = pipe100(t, false, mask.Noop{}, &out, msgBytes100(t, 'A', []byte{0, 0, 0}))
	if !errors.Is(err, io.EOF) || out.Len() == 0 {
		t.Fatalf("best-effort notification: err=%v out=%q", err, out.Bytes())
	}
}

func TestPipeDataRowBranches100(t *testing.T) {
	// Strict mode rejects a DataRow whose shape does not match the columns.
	err := pipe100(t, true, mask.Noop{}, &bytes.Buffer{},
		msgBytes100(t, 'D', dataRowBytes(strptr("x"))))
	if err == nil || !strings.Contains(err.Error(), "strict masking rejects") {
		t.Fatalf("strict DataRow err = %v", err)
	}
	// Best-effort mode forwards a malformed DataRow unmasked.
	var out bytes.Buffer
	bad := []byte{0, 1, 0, 0} // one field, truncated length header
	err = pipe100(t, false, mask.Noop{}, &out, msgBytes100(t, 'D', bad))
	if !errors.Is(err, io.EOF) || !bytes.Contains(out.Bytes(), bad) {
		t.Fatalf("best-effort DataRow: err=%v out=%q", err, out.Bytes())
	}
	// A payload larger than the write buffer surfaces write failures directly.
	big := bytes.Repeat([]byte("x"), 200<<10)
	err = pipe100(t, false, mask.Noop{}, &limitWriter{n: 0}, msgBytes100(t, 'C', big))
	if err == nil {
		t.Fatal("large message write failure should propagate")
	}
}

// --- postgres.go: validation / masking encoders ---

func TestValidateTextRowDescriptionShapes100(t *testing.T) {
	if err := validateTextRowDescription([]byte{0}); err == nil {
		t.Fatal("short payload should fail")
	}
	noTrailer := []byte{0, 1}
	noTrailer = append(noTrailer, []byte("col\x00")...)
	if err := validateTextRowDescription(noTrailer); err == nil {
		t.Fatal("missing column trailer should fail")
	}
	good := rowDescriptionPayload("col")
	badFormat := append([]byte(nil), good...)
	badFormat[len(badFormat)-1] = 7 // format code 7
	if err := validateTextRowDescription(badFormat); err == nil ||
		!strings.Contains(err.Error(), "format code") {
		t.Fatalf("bad format err = %v", err)
	}
	trailing := append(append([]byte(nil), good...), 0)
	if err := validateTextRowDescription(trailing); err == nil {
		t.Fatal("trailing bytes should fail")
	}
}

func TestMaskDataRowEncoderBranches100(t *testing.T) {
	ctx := context.Background()
	row := dataRowBytes(strptr("value"))
	// More fields than known columns: unknown columns mask as free text.
	out, _, err := maskDataRow(ctx, row, nil, &stubMasker{out: [][]byte{[]byte("masked")}}, nil)
	if err != nil || !bytes.Contains(out, []byte("masked")) {
		t.Fatalf("unknown-column row: out=%q err=%v", out, err)
	}
	// Invalid JSON in a JSON column is a protocol error before masking.
	jsonCol := []mask.Column{{Name: "doc", TypeKind: mask.TypeKindJSON}}
	if _, _, err := maskDataRow(ctx, dataRowBytes(strptr("not json")), jsonCol, mask.Noop{}, nil); err == nil {
		t.Fatal("invalid JSON value should fail")
	}
	garbage := &stubMasker{out: [][]byte{[]byte("garbage")}}
	cases := []struct {
		name string
		col  mask.Column
		row  []byte
		m    mask.Masker
	}{
		{"binary json unknown oid", mask.Column{TypeKind: mask.TypeKindJSON, BinaryFormat: true, TypeOID: 9999},
			dataRowBytes(strptr(`{"a":1}`)), &stubMasker{out: [][]byte{[]byte(`{"a":2}`)}}},
		{"binary datetime bad placeholder", mask.Column{BinaryFormat: true, TypeOID: 1114}, row, garbage},
		{"binary bool bad placeholder", mask.Column{BinaryFormat: true, TypeOID: 16}, row, garbage},
		{"binary uuid bad placeholder", mask.Column{TypeKind: mask.TypeKindUUID, BinaryFormat: true, TypeOID: 2950}, row, garbage},
		{"binary unknown type", mask.Column{BinaryFormat: true, TypeOID: 9999}, row, garbage},
		{"binary numeric bad placeholder", mask.Column{BinaryFormat: true, TypeOID: 1700}, row, garbage},
	}
	for _, tc := range cases {
		if _, _, err := maskDataRow(ctx, tc.row, []mask.Column{tc.col}, tc.m, nil); err == nil {
			t.Errorf("%s: expected re-encode failure", tc.name)
		}
	}
	if _, ok := encodePostgresBinaryDateTime(9999, []byte("2000-01-01")); ok {
		t.Fatal("unknown datetime OID should not encode")
	}
	if _, ok := encodePostgresBinaryNumeric(9999, []byte("0")); ok {
		t.Fatal("unknown numeric OID should not encode")
	}
	if got := renderRow([]mask.Column{{Name: "email"}}, [][]byte{[]byte("a@example.com")}); got != "email=a@example.com" {
		t.Fatalf("renderRow = %q", got)
	}
}

// --- upstream_tls.go branches ---

func TestStartUpstreamTLSFailures100(t *testing.T) {
	// Write failure: peer already gone.
	agentEnd, peerEnd := net.Pipe()
	_ = peerEnd.Close()
	if _, err := StartUpstreamTLS(agentEnd, nil, true); err == nil {
		t.Fatal("SSLRequest write failure should propagate")
	}
	_ = agentEnd.Close()

	// Read failure: peer reads the request then closes without replying.
	agentEnd, peerEnd = net.Pipe()
	deadline(t, agentEnd, peerEnd)
	go func() {
		buf := make([]byte, 8)
		_, _ = io.ReadFull(peerEnd, buf)
		_ = peerEnd.Close()
	}()
	if _, err := StartUpstreamTLS(agentEnd, nil, true); err == nil ||
		!strings.Contains(err.Error(), "reading upstream SSLRequest reply") {
		t.Fatalf("err = %v, want reply read failure", err)
	}
	_ = agentEnd.Close()

	// Unexpected reply byte.
	agentEnd, peerEnd = net.Pipe()
	deadline(t, agentEnd, peerEnd)
	go func() {
		buf := make([]byte, 8)
		_, _ = io.ReadFull(peerEnd, buf)
		_, _ = peerEnd.Write([]byte{'X'})
	}()
	if _, err := StartUpstreamTLS(agentEnd, nil, false); err == nil ||
		!strings.Contains(err.Error(), "unexpected reply") {
		t.Fatalf("err = %v, want unexpected reply", err)
	}
	_ = agentEnd.Close()
	_ = peerEnd.Close()

	// 'S' with a nil config and a peer that does not speak TLS: handshake fails.
	agentEnd, peerEnd = net.Pipe()
	deadline(t, agentEnd, peerEnd)
	go func() {
		buf := make([]byte, 8)
		_, _ = io.ReadFull(peerEnd, buf)
		_, _ = peerEnd.Write([]byte{'S'})
		_, _ = peerEnd.Write([]byte("plain garbage, not a ServerHello........"))
		_ = peerEnd.Close()
	}()
	if _, err := StartUpstreamTLS(agentEnd, nil, true); err == nil ||
		!strings.Contains(err.Error(), "upstream TLS handshake") {
		t.Fatalf("err = %v, want handshake failure", err)
	}
	_ = agentEnd.Close()
}
