package mongo

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/curlix-io/curlix/internal/mask"
	"github.com/curlix-io/curlix/internal/wire"
	"github.com/curlix-io/curlix/internal/wire/scram"
)

// msg100 builds a raw OP_MSG with caller-controlled sections and flags.
func msg100(sections []byte, flags uint32) []byte {
	msg := make([]byte, 20)
	binary.LittleEndian.PutUint32(msg[12:16], opMsg)
	binary.LittleEndian.PutUint32(msg[16:20], flags)
	msg = append(msg, sections...)
	binary.LittleEndian.PutUint32(msg[0:4], uint32(len(msg)))
	return msg
}

// rawDoc100 wraps raw element bytes in a BSON document frame.
func rawDoc100(body []byte) []byte {
	out := make([]byte, 4, 5+len(body))
	out = append(out, body...)
	out = append(out, 0)
	binary.LittleEndian.PutUint32(out, uint32(len(out)))
	return out
}

func rw100(in []byte, w io.Writer, bufSize int) *bufio.ReadWriter {
	return bufio.NewReadWriter(bufio.NewReader(bytes.NewReader(in)), bufio.NewWriterSize(w, bufSize))
}

func bm100(strict bool) *bsonMasker {
	return &bsonMasker{ctx: context.Background(), masker: mask.Noop{}, strictMasking: strict}
}

// --- Engine options and pump ---

func TestEngineOptionCopies100(t *testing.T) {
	base := New()
	strict := base.WithStrictMasking(true)
	if strict == base || !strict.strictMasking || base.strictMasking {
		t.Fatal("WithStrictMasking must set the flag on a copy only")
	}
	coll := &fakeCollector{}
	scoped := strict.WithSampleCollector(coll)
	if scoped.collector == nil || strict.collector != nil || !scoped.strictMasking {
		t.Fatal("WithSampleCollector must set the collector on a copy only")
	}
	if cleared := scoped.WithSampleCollector(nil); cleared.collector != nil {
		t.Fatal("nil collector must clear on the copy")
	}
}

func TestProxyNilMaskerRecorderAndBackendError100(t *testing.T) {
	client, engineClient := pipePair(t)
	engineUpstream, upstream := pipePair(t)
	defer client.Close()
	defer upstream.Close()
	errc := make(chan error, 1)
	go func() {
		errc <- New().Proxy(context.Background(), engineClient, engineUpstream, nil, nil)
	}()
	go func() { _, _ = io.Copy(io.Discard, upstream) }()
	if _, err := client.Write(opMsgRequest(findCommand("users", "test"), 1)); err != nil {
		t.Fatal(err)
	}
	// Implausible upstream message length: the masking direction fails.
	if _, err := upstream.Write([]byte{3, 0, 0, 0}); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-errc:
		if err == nil || !strings.Contains(err.Error(), "implausible") {
			t.Fatalf("err = %v, want implausible length", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Proxy did not return")
	}
}

func resolveOK100(context.Context, map[string]string, string) (wire.UpstreamCredential, error) {
	return wire.UpstreamCredential{Username: "svc", Password: "pw", Database: "admin"}, nil
}

func TestProxyInjectTLSAndClientAuthFailures100(t *testing.T) {
	client, engineClient := pipePair(t)
	_, engineUpstream := pipePair(t)
	_ = client.Close() // TLS handshake has no peer
	err := NewWithClientTLS(testTLSConfig(t)).ProxyInject(context.Background(), engineClient, engineUpstream, nil, resolveOK100, nil)
	if err == nil || !strings.Contains(err.Error(), "client TLS handshake") {
		t.Fatalf("err = %v, want TLS handshake failure", err)
	}

	client, engineClient = pipePair(t)
	_, engineUpstream = pipePair(t)
	_ = client.Close() // disconnect before hello
	if err := New().ProxyInject(context.Background(), engineClient, engineUpstream, nil, resolveOK100, nil); err == nil {
		t.Fatal("expected failure when the client disconnects before hello")
	}
}

// injectClient100 drives the client side of ProxyInject through hello and
// saslStart; the caller drives the upstream side.
func injectClient100(t *testing.T) (client, upstream net.Conn, clientR *bufio.Reader, errc chan error) {
	t.Helper()
	var engineClient, engineUpstream net.Conn
	client, engineClient = pipePair(t)
	engineUpstream, upstream = pipePair(t)
	errc = make(chan error, 1)
	go func() {
		errc <- New().ProxyInject(context.Background(), engineClient, engineUpstream, nil, resolveOK100, nil)
	}()
	clientR = bufio.NewReader(client)
	if _, err := client.Write(clientHelloCommand("admin", 1)); err != nil {
		t.Fatal(err)
	}
	if _, err := readMessage(clientR); err != nil {
		t.Fatalf("read hello reply: %v", err)
	}
	if _, err := client.Write(clientSaslStartPlain("admin", "actor@example.com", "token", 2)); err != nil {
		t.Fatal(err)
	}
	return client, upstream, clientR, errc
}

func TestProxyInjectUpstreamAuthFailure100(t *testing.T) {
	client, upstream, clientR, errc := injectClient100(t)
	defer client.Close()
	defer upstream.Close()
	// Upstream rejects saslStart outright.
	upR := bufio.NewReader(upstream)
	startMsg, err := readMessage(upR)
	if err != nil {
		t.Fatal(err)
	}
	reply := newDoc().addDouble("ok", 0).addInt32("code", 18).addString("errmsg", "Authentication failed.").bytes()
	if _, err := upstream.Write(opMsgReplyMessage(reply, int32(binary.LittleEndian.Uint32(startMsg[4:8])))); err != nil {
		t.Fatal(err)
	}
	if _, err := readMessage(clientR); err != nil {
		t.Fatalf("client should receive a clean auth failure: %v", err)
	}
	if err := <-errc; err == nil || !strings.Contains(err.Error(), "rejected saslStart") {
		t.Fatalf("err = %v, want saslStart rejection", err)
	}
}

func TestProxyInjectAuthOKWriteFailure100(t *testing.T) {
	client, upstream, _, errc := injectClient100(t)
	defer upstream.Close()
	_ = client.Close() // the deferred auth-OK reply now has nowhere to go
	fake := newFakeMongoSCRAMServer(t, upstream, "svc", "pw", "SCRAM-SHA-256")
	go func() { _ = fake.serve() }()
	select {
	case err := <-errc:
		if err == nil {
			t.Fatal("expected auth-OK write failure")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ProxyInject did not return")
	}
}

// --- auth.go: scramExchange branches ---

func TestAuthenticateUpstreamDefaultDatabase100(t *testing.T) {
	agentConn, serverConn := pipePair(t)
	defer agentConn.Close()
	defer serverConn.Close()
	fake := newFakeMongoSCRAMServer(t, serverConn, "alice", "pw", "SCRAM-SHA-256")
	serveErr := make(chan error, 1)
	go func() { serveErr <- fake.serve() }()
	upstream := bufio.NewReadWriter(bufio.NewReader(agentConn), bufio.NewWriter(agentConn))
	// No Database: authSource defaults to admin.
	if err := authenticateUpstream(upstream, wire.UpstreamCredential{Username: "alice", Password: "pw"}); err != nil {
		t.Fatalf("authenticateUpstream: %v", err)
	}
	if err := <-serveErr; err != nil {
		t.Fatal(err)
	}
}

func TestScramExchangeSetupAndEarlyFailures100(t *testing.T) {
	orig := newScramConversation
	newScramConversation = func(string, string, string) (*scram.ClientConversation, error) {
		return nil, errors.New("entropy unavailable")
	}
	err := scramExchange(rw100(nil, &bytes.Buffer{}, 4096), scram.SHA256, "u", "p", "admin")
	newScramConversation = orig
	if err == nil || !strings.Contains(err.Error(), "entropy unavailable") {
		t.Fatalf("err = %v, want setup failure", err)
	}

	boom := errors.New("write broke")
	if err := scramExchange(rw100(nil, failingWriter{boom}, 16), scram.SHA256, "u", "p", "admin"); !errors.Is(err, boom) {
		t.Fatalf("saslStart write err = %v", err)
	}
	if err := scramExchange(rw100(nil, &bytes.Buffer{}, 4096), scram.SHA256, "u", "p", "admin"); err == nil {
		t.Fatal("missing saslStart reply should fail")
	}
	badDoc := msg100(append([]byte{0}, []byte{5, 0, 0, 0, 1}...), 0)
	if err := scramExchange(rw100(badDoc, &bytes.Buffer{}, 4096), scram.SHA256, "u", "p", "admin"); err == nil ||
		!strings.Contains(err.Error(), "could not parse upstream saslStart reply") {
		t.Fatalf("err = %v, want saslStart parse failure", err)
	}
	rejected := opMsgReply(newDoc().addDouble("ok", 0).addString("errmsg", "nope").bytes())
	if err := scramExchange(rw100(rejected, &bytes.Buffer{}, 4096), scram.SHA256, "u", "p", "admin"); err == nil ||
		!strings.Contains(err.Error(), "rejected saslStart: nope") {
		t.Fatalf("err = %v, want saslStart rejection", err)
	}
	badFirst := opMsgReply(newDoc().addInt32("conversationId", 1).addBinary("payload", []byte("garbage")).addDouble("ok", 1).bytes())
	if err := scramExchange(rw100(badFirst, &bytes.Buffer{}, 4096), scram.SHA256, "u", "p", "admin"); err == nil {
		t.Fatal("malformed server-first should fail")
	}
	if err := writeAndFlush(rw100(nil, failingWriter{boom}, 16), []byte("0123456789abcdef0123456789")); !errors.Is(err, boom) {
		t.Fatalf("writeAndFlush err = %v", err)
	}
}

// scramPipe100 runs scramExchange over a pipe, answers saslStart with a valid
// server-first, then hands the server end to afterStart.
func scramPipe100(t *testing.T, afterStart func(server net.Conn, srv *bufio.Reader)) chan error {
	t.Helper()
	agentConn, serverConn := pipePair(t)
	t.Cleanup(func() { _ = agentConn.Close(); _ = serverConn.Close() })
	errc := make(chan error, 1)
	go func() {
		rw := bufio.NewReadWriter(bufio.NewReader(agentConn), bufio.NewWriter(agentConn))
		errc <- scramExchange(rw, scram.SHA256, "u", "p", "admin")
	}()
	srv := bufio.NewReader(serverConn)
	startMsg, err := readMessage(srv)
	if err != nil {
		t.Fatal(err)
	}
	doc, ok := parseCommandDocGeneric(startMsg)
	if !ok {
		t.Fatal("bad saslStart")
	}
	clientFirst := strings.TrimPrefix(string(binaryField(doc, "payload")), "n,,")
	nonce := ""
	for _, kv := range strings.Split(clientFirst, ",") {
		if strings.HasPrefix(kv, "r=") {
			nonce = kv[2:]
		}
	}
	serverFirst := "r=" + nonce + "serverpart,s=" + base64.StdEncoding.EncodeToString([]byte("0123456789abcdef")) + ",i=4096"
	reply := newDoc().addInt32("conversationId", 7).addBool("done", false).
		addBinary("payload", []byte(serverFirst)).addDouble("ok", 1).bytes()
	if _, err := serverConn.Write(opMsgReplyMessage(reply, 1)); err != nil {
		t.Fatal(err)
	}
	afterStart(serverConn, srv)
	return errc
}

func TestScramExchangeContinueBranches100(t *testing.T) {
	// saslContinue write failure: server vanishes after server-first.
	errc := scramPipe100(t, func(server net.Conn, _ *bufio.Reader) { _ = server.Close() })
	if err := <-errc; err == nil {
		t.Fatal("expected saslContinue write failure")
	}
	// saslContinue reply never arrives.
	errc = scramPipe100(t, func(server net.Conn, srv *bufio.Reader) {
		_, _ = readMessage(srv)
		_ = server.Close()
	})
	if err := <-errc; err == nil {
		t.Fatal("expected saslContinue read failure")
	}
	// saslContinue reply is unparseable.
	errc = scramPipe100(t, func(server net.Conn, srv *bufio.Reader) {
		_, _ = readMessage(srv)
		_, _ = server.Write(msg100(append([]byte{0}, []byte{5, 0, 0, 0, 1}...), 0))
	})
	if err := <-errc; err == nil || !strings.Contains(err.Error(), "could not parse upstream saslContinue reply") {
		t.Fatalf("err = %v, want saslContinue parse failure", err)
	}
	// Server signature does not verify.
	errc = scramPipe100(t, func(server net.Conn, srv *bufio.Reader) {
		_, _ = readMessage(srv)
		reply := newDoc().addInt32("conversationId", 7).addBool("done", true).
			addBinary("payload", []byte("v="+base64.StdEncoding.EncodeToString([]byte("wrong-signature-value-012345")))).
			addDouble("ok", 1).bytes()
		_, _ = server.Write(opMsgReplyMessage(reply, 2))
	})
	if err := <-errc; err == nil || !strings.Contains(err.Error(), "signature mismatch") {
		t.Fatalf("err = %v, want signature mismatch", err)
	}
}

// --- clientauth.go branches ---

func TestTerminateClientAuthBranches100(t *testing.T) {
	helloNoDB := opMsgRequest(newDoc().addInt32("hello", 1).bytes(), 1)
	hello := clientHelloCommand("admin", 1)
	saslNoDB := func() []byte {
		payload := []byte("\x00actor@example.com\x00token")
		body := newDoc().addInt32("saslStart", 1).addString("mechanism", saslMechanismPlain).
			addBinary("payload", payload).bytes()
		return opMsgRequest(body, 2)
	}()
	badDocMsg := msg100(append([]byte{0}, []byte{5, 0, 0, 0, 1}...), 0)
	nonOpMsg := make([]byte, 16)
	binary.LittleEndian.PutUint32(nonOpMsg[0:4], 16)
	binary.LittleEndian.PutUint32(nonOpMsg[12:16], 999)

	// Hello and saslStart both omit $db: defaults apply.
	var out bytes.Buffer
	secret, startup, _, err := terminateClientAuth(rw100(append(helloNoDB, saslNoDB...), &out, 4096))
	if err != nil || secret != "token" || startup["database"] != "admin" {
		t.Fatalf("secret=%q startup=%v err=%v", secret, startup, err)
	}

	boom := errors.New("write broke")
	cases := []struct {
		name string
		in   []byte
		w    io.Writer
		size int
		want string
	}{
		{"empty", nil, &bytes.Buffer{}, 4096, ""},
		{"hello parse", badDocMsg, &bytes.Buffer{}, 4096, "could not parse client hello"},
		{"hello write", hello, failingWriter{boom}, 16, "write broke"},
		{"hello flush", hello, failingWriter{boom}, 4096, "write broke"},
		{"sasl missing", hello, &bytes.Buffer{}, 4096, ""},
		{"sasl opcode", append(append([]byte{}, hello...), nonOpMsg...), &bytes.Buffer{}, 4096, "expected OP_MSG"},
		{"sasl parse", append(append([]byte{}, hello...), badDocMsg...), &bytes.Buffer{}, 4096, "could not parse client saslStart"},
		{"not saslStart", append(append([]byte{}, hello...),
			opMsgRequest(newDoc().addInt32("ping", 1).addString("$db", "admin").bytes(), 2)...),
			&bytes.Buffer{}, 4096, "expected saslStart"},
		{"bad plain payload", append(append([]byte{}, hello...),
			opMsgRequest(newDoc().addInt32("saslStart", 1).addString("mechanism", saslMechanismPlain).
				addBinary("payload", []byte("no-nul-fields")).addString("$db", "admin").bytes(), 2)...),
			&bytes.Buffer{}, 4096, "bad PLAIN payload"},
	}
	for _, tc := range cases {
		if _, _, _, err := terminateClientAuth(rw100(tc.in, tc.w, tc.size)); err == nil ||
			(tc.want != "" && !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("%s: err = %v, want containing %q", tc.name, err, tc.want)
		}
	}

	if err := sendClientAuthOK(rw100(nil, failingWriter{boom}, 16), 1); !errors.Is(err, boom) {
		t.Fatalf("sendClientAuthOK err = %v", err)
	}
	if err := sendClientAuthFailed(rw100(nil, failingWriter{boom}, 16), 1); !errors.Is(err, boom) {
		t.Fatalf("sendClientAuthFailed err = %v", err)
	}
	if err := requireOpMsg([]byte{1, 2}); err == nil || !strings.Contains(err.Error(), "too short") {
		t.Fatalf("requireOpMsg short err = %v", err)
	}
	if err := requireOpMsg(nonOpMsg); err == nil || !strings.Contains(err.Error(), "expected OP_MSG") {
		t.Fatalf("requireOpMsg opcode err = %v", err)
	}
}

// --- bson_build.go branches ---

func TestParseCommandDocGenericShortAndBadValue100(t *testing.T) {
	// Section kind present but no room for the document length.
	msg := msg100([]byte{0}, 0)
	if _, ok := parseCommandDocGeneric(msg); ok {
		t.Fatal("truncated body section should not parse")
	}
	// Element value runs past the document body.
	doc := rawDoc100([]byte{bsonString, 'x', 0, 1, 0})
	if _, ok := parseDocGeneric(doc); ok {
		t.Fatal("truncated element value should not parse")
	}
}

// --- mongo.go: forwarding, tracker, transform framing ---

func TestForwardingWriteFailuresAndStrictOpcode100(t *testing.T) {
	find := opMsgRequest(findCommand("users", "test"), 1)
	boom := errors.New("write broke")
	// Strict mode rejects a non-OP_MSG client opcode before forwarding.
	oldOpcode := make([]byte, 16)
	binary.LittleEndian.PutUint32(oldOpcode[0:4], 16)
	binary.LittleEndian.PutUint32(oldOpcode[12:16], 2004)
	err := proxyClientRequestsWithStrict(bufio.NewReader(bytes.NewReader(oldOpcode)), &bytes.Buffer{},
		wire.NoopRecorder{}, newRequestTracker(), true)
	if err == nil || !strings.Contains(err.Error(), "unsupported client opcode") {
		t.Fatalf("err = %v, want strict opcode rejection", err)
	}
	if err := proxyClientRequests(bufio.NewReader(bytes.NewReader(find)), failingWriter{boom},
		wire.NoopRecorder{}, newRequestTracker()); !errors.Is(err, boom) {
		t.Fatalf("client forward err = %v", err)
	}
	err = maskServer(context.Background(), bufio.NewReader(bytes.NewReader(findReply())),
		failingWriter{boom}, mask.Noop{}, wire.NoopRecorder{}, newRequestTracker(), "", nil)
	if !errors.Is(err, boom) {
		t.Fatalf("server forward err = %v", err)
	}
	if opcodeOf([]byte{1}) != -1 {
		t.Fatal("short message opcode should be -1")
	}
}

func TestBulkCursorTrackerBounds100(t *testing.T) {
	tr := newRequestTracker()
	tr.setBulkCursor(0, []collectionInfo{{db: "d", collection: "c"}})
	tr.setBulkCursor(1, nil)
	if len(tr.bulkCursors) != 0 {
		t.Fatal("empty bulk cursor entries must not be retained")
	}
	for i := int64(0); i < maxTrackedRequests; i++ {
		tr.bulkCursors[i] = []collectionInfo{{db: "d", collection: "c"}}
	}
	tr.setBulkCursor(maxTrackedRequests+1, []collectionInfo{{db: "d", collection: "c"}})
	if len(tr.bulkCursors) != maxTrackedRequests {
		t.Fatalf("bulk cursor map should stay bounded, got %d", len(tr.bulkCursors))
	}
}

func TestTransformMessageFramingBranches100(t *testing.T) {
	short := []byte{1, 2, 3}
	if out, err := transformMessage(bm100(false), short); err != nil || !bytes.Equal(out, short) {
		t.Fatalf("short best-effort = %q %v", out, err)
	}
	if _, err := transformMessage(bm100(true), short); err == nil {
		t.Fatal("short strict message should be rejected")
	}
	cases := map[string][]byte{
		"truncated checksum":    msg100(nil, flagChecksumPresent),
		"body length truncated": msg100([]byte{0, 1, 2}, 0),
		"body length invalid":   msg100([]byte{0, 4, 0, 0, 0}, 0),
		"sequence truncated":    msg100([]byte{1, 1}, 0),
		"sequence size invalid": msg100([]byte{1, 3, 0, 0, 0}, 0),
		// Document sequence whose identifier has no terminator.
		"sequence unparseable": msg100([]byte{1, 7, 0, 0, 0, 'a', 'b', 'c'}, 0),
	}
	for name, msg := range cases {
		if out, err := transformMessage(bm100(false), msg); err != nil || !bytes.Equal(out, msg) {
			t.Errorf("%s: best-effort out=%q err=%v, want passthrough", name, out, err)
		}
		if _, err := transformMessage(bm100(true), msg); err == nil {
			t.Errorf("%s: strict mode should reject", name)
		}
	}
}

// --- bson.go: command/reply parsing branches ---

func TestParseCommandNameAndInfoBranches100(t *testing.T) {
	if _, ok := parseCommandName([]byte{1}); ok {
		t.Fatal("short message should not parse")
	}
	kindOne := msg100(append([]byte{1}, make([]byte, 10)...), 0)
	if _, ok := parseCommandName(kindOne); ok {
		t.Fatal("non-body first section should not parse as a command")
	}
	if _, ok := parseCommandInfo(kindOne); ok {
		t.Fatal("non-body first section should not resolve")
	}
	badDocLen := msg100([]byte{0, 4, 0, 0, 0, 0, 0}, 0)
	if _, ok := parseCommandName(badDocLen); ok {
		t.Fatal("invalid document length should not parse")
	}
	if _, ok := parseCommandInfo(badDocLen); ok {
		t.Fatal("invalid document length should not resolve")
	}
	unterminated := opMsgRequest(rawDoc100([]byte{bsonString, 'a', 'b', 'c'}), 1)
	if _, ok := parseCommandName(unterminated); ok {
		t.Fatal("unterminated element name should not parse")
	}
	badValue := opMsgRequest(rawDoc100([]byte{bsonString, 'x', 0, 1, 0}), 1)
	if _, ok := parseCommandName(badValue); ok {
		t.Fatal("truncated element value should not parse")
	}
	// Checksum flag on a minimal message leaves no room for the body length.
	checksumShort := msg100([]byte{0, 5, 0, 0, 0, 0}, flagChecksumPresent)
	if _, ok := parseCommandInfo(checksumShort); ok {
		t.Fatal("checksum-truncated message should not resolve")
	}
}

func bulkBody100(nsDocs, opDocs [][]byte, withDB bool) []byte {
	arr := func(docs [][]byte) []byte {
		var elems [][]byte
		for i, d := range docs {
			elems = append(elems, enested(bsonDoc, string(rune('0'+i)), d))
		}
		return bdoc(elems...)
	}
	elems := [][]byte{eint32("bulkWrite", 1)}
	if nsDocs != nil {
		elems = append(elems, enested(bsonArray, "nsInfo", arr(nsDocs)))
	}
	if opDocs != nil {
		elems = append(elems, enested(bsonArray, "ops", arr(opDocs)))
	}
	if withDB {
		elems = append(elems, estring("$db", "admin"))
	}
	return bdoc(elems...)
}

func TestParseBulkWriteCommandBranches100(t *testing.T) {
	nsOK := bdoc(estring("ns", "app.users"))
	opOK := bdoc(eint32("insert", 0))
	bodyOnly := func(body []byte) []byte { return opMsgRequest(body, 1) }

	if _, ok := parseBulkWriteCommand(nil, []byte{1}); ok {
		t.Fatal("short body should not parse")
	}
	cases := map[string][]byte{
		"nsInfo without ops": bulkBody100([][]byte{nsOK}, nil, true),
		"invalid nsInfo":     bulkBody100([][]byte{}, [][]byte{opOK}, true),
		"invalid ops":        bulkBody100([][]byte{nsOK}, [][]byte{}, true),
		"missing db":         bulkBody100([][]byte{nsOK}, [][]byte{opOK}, false),
		"ns field missing":   bulkBody100([][]byte{bdoc()}, [][]byte{opOK}, true),
		"ns malformed":       bulkBody100([][]byte{bdoc(estring("ns", "nodot"))}, [][]byte{opOK}, true),
	}
	// Empty arrays parse as valid-but-empty, so make the invalid cases carry
	// a non-document element instead.
	invalidArr := bdoc(eint32("0", 1))
	cases["invalid nsInfo"] = bdoc(eint32("bulkWrite", 1),
		enested(bsonArray, "nsInfo", invalidArr),
		enested(bsonArray, "ops", bdoc(enested(bsonDoc, "0", opOK))),
		estring("$db", "admin"))
	cases["invalid ops"] = bdoc(eint32("bulkWrite", 1),
		enested(bsonArray, "nsInfo", bdoc(enested(bsonDoc, "0", nsOK))),
		enested(bsonArray, "ops", invalidArr),
		estring("$db", "admin"))
	for name, body := range cases {
		if _, ok := parseBulkWriteCommand(bodyOnly(body), body); ok {
			t.Errorf("%s: should not resolve", name)
		}
	}
	// Malformed trailing section breaks sequence parsing.
	body := bulkBody100(nil, nil, true)
	msg := opMsgRequestWithSequences(body, 1, []byte{9})
	if _, ok := parseBulkWriteCommand(msg, body); ok {
		t.Fatal("unknown section kind should not resolve")
	}
	// Embedded arrays plus document sequences is ambiguous: reject.
	body = bulkBody100([][]byte{nsOK}, [][]byte{opOK}, true)
	msg = opMsgRequestWithSequences(body, 1, documentSequence("nsInfo", nsOK))
	if _, ok := parseBulkWriteCommand(msg, body); ok {
		t.Fatal("arrays plus sequences should not resolve")
	}
	if _, ok := bulkWriteNamespaceIndex(rawDoc100([]byte{bsonInt32, 'a', 'b'})); ok {
		t.Fatal("unterminated operation name should not parse")
	}
}

func TestParseBulkWriteSequencesBranches100(t *testing.T) {
	if _, _, ok := parseBulkWriteSequences([]byte{1}); ok {
		t.Fatal("short message should not parse")
	}
	// Checksum flag with no room for the checksum itself.
	if _, _, ok := parseBulkWriteSequences(msg100(nil, flagChecksumPresent)); ok {
		t.Fatal("checksum-truncated message should not parse")
	}
	// Valid message with a trailing checksum is accepted.
	nsDoc := bdoc(estring("ns", "app.users"))
	msg := opMsgRequestWithSequences(bulkBody100(nil, nil, true), 1, documentSequence("nsInfo", nsDoc))
	msg = append(msg, 0, 0, 0, 0)
	binary.LittleEndian.PutUint32(msg[0:4], uint32(len(msg)))
	binary.LittleEndian.PutUint32(msg[16:20], flagChecksumPresent)
	if ns, _, ok := parseBulkWriteSequences(msg); !ok || len(ns) != 1 {
		t.Fatalf("checksummed sequences = %v %v", ns, ok)
	}
	bad := map[string][]byte{
		"body truncated":     msg100([]byte{0, 1, 2}, 0),
		"body invalid":       msg100([]byte{0, 4, 0, 0, 0}, 0),
		"sequence truncated": msg100([]byte{1, 1}, 0),
		"sequence invalid":   msg100([]byte{1, 4, 0, 0, 0}, 0),
		"identifier open":    msg100([]byte{1, 7, 0, 0, 0, 'a', 'b', 'c'}, 0),
		"documents invalid":  msg100(append([]byte{1, 13, 0, 0, 0}, append(cstr("nsInfo"), 5, 0)...), 0),
		"unknown kind":       msg100([]byte{9}, 0),
	}
	for name, m := range bad {
		if _, _, ok := parseBulkWriteSequences(m); ok {
			t.Errorf("%s: should not parse", name)
		}
	}
	body := bulkBody100(nil, nil, true)
	dupNS := opMsgRequestWithSequences(body, 1, documentSequence("nsInfo", nsDoc), documentSequence("nsInfo", nsDoc))
	if _, _, ok := parseBulkWriteSequences(dupNS); ok {
		t.Fatal("duplicate nsInfo sequence should not parse")
	}
	opDoc := bdoc(eint32("insert", 0))
	dupOps := opMsgRequestWithSequences(body, 1, documentSequence("ops", opDoc), documentSequence("ops", opDoc))
	if _, _, ok := parseBulkWriteSequences(dupOps); ok {
		t.Fatal("duplicate ops sequence should not parse")
	}
}

func TestParseReplyCursorAndNamespaceBranches100(t *testing.T) {
	// Checksum flag leaves no room for the body document length.
	if _, ok := parseReplyCursorID(msg100([]byte{0, 5, 0, 0, 0, 0}, flagChecksumPresent)); ok {
		t.Fatal("checksum-truncated reply should not parse")
	}
	if _, ok := parseReplyCursorID(msg100([]byte{0, 4, 0, 0, 0, 0}, 0)); ok {
		t.Fatal("invalid body length should not parse")
	}
	if _, ok := parseReplyNamespace([]byte{1}); ok {
		t.Fatal("short reply should not parse")
	}
	// Checksummed cursor reply still resolves its namespace.
	reply := findReply()
	reply = append(reply, 0, 0, 0, 0)
	binary.LittleEndian.PutUint32(reply[0:4], uint32(len(reply)))
	binary.LittleEndian.PutUint32(reply[16:20], flagChecksumPresent)
	if info, ok := parseReplyNamespace(reply); !ok || info.db != "test" || info.collection != "users" {
		t.Fatalf("checksummed namespace = %+v %v", info, ok)
	}
	// The truncated cases use the checksum flag so the message meets the
	// minimum length while the section area itself ends mid-length-field.
	bad := map[string][]byte{
		"body truncated":     msg100([]byte{0, 1, 0, 0, 0, 0}, flagChecksumPresent),
		"body invalid":       msg100([]byte{0, 4, 0, 0, 0, 0}, 0),
		"sequence truncated": msg100([]byte{1, 1, 0, 0, 0, 0}, flagChecksumPresent),
		"sequence invalid":   msg100([]byte{1, 3, 0, 0, 0, 0}, 0),
	}
	for name, m := range bad {
		if _, ok := parseReplyNamespace(m); ok {
			t.Errorf("%s: should not parse", name)
		}
	}
	// A document-sequence-only reply carries no cursor namespace.
	seqOnly := msg100(documentSequence("docs", bdoc(estring("email", "a@example.com"))), 0)
	if _, ok := parseReplyNamespace(seqOnly); ok {
		t.Fatal("sequence-only reply should not resolve a namespace")
	}
	if _, _, ok := bsonFieldValue(rawDoc100([]byte{bsonString, 'a', 'b'}), "x"); ok {
		t.Fatal("unterminated field name should not parse")
	}
	if _, err := rewriteDoc(rawDoc100([]byte{bsonInt64, 'x', 0, 1, 2}),
		func(byte, string, []byte) ([]byte, error) { return nil, nil }); err == nil {
		t.Fatal("value overflowing the document should fail")
	}
}

// --- bson.go: masking branches ---

func TestDistinctValuesBranches100(t *testing.T) {
	m := bm100(false)
	arr := bdoc(estring("0", "alice@example.com"))
	if _, err := m.distinctValues(arr, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := m.distinctValues(arr, "profile.email"); err != nil {
		t.Fatal(err)
	}
	nested := bdoc(enested(bsonDoc, "0", bdoc(estring("email", "a@example.com"))))
	if _, err := m.distinctValues(nested, "profile"); err != nil {
		t.Fatal(err)
	}
	scalar := bdoc(eint32("0", 42))
	if _, err := m.distinctValues(scalar, "age"); err != nil {
		t.Fatal(err)
	}
	nullArr := rawDoc100([]byte{bsonNull, '0', 0})
	if _, err := m.distinctValues(nullArr, "x"); err != nil {
		t.Fatal(err)
	}
}

func TestBulkBatchBranches100(t *testing.T) {
	ns := []collectionInfo{{db: "app", collection: "users"}}
	nonDoc := bdoc(estring("0", "not-a-document"))
	strict := bm100(true)
	strict.curBulkNamespaces = ns
	if _, err := strict.batchWithBulkNamespaces(nonDoc); err == nil {
		t.Fatal("strict bulk batch should reject non-document results")
	}
	relaxed := bm100(false)
	relaxed.curBulkNamespaces = ns
	if _, err := relaxed.batchWithBulkNamespaces(nonDoc); err != nil {
		t.Fatal(err)
	}
	badIdx := bdoc(enested(bsonDoc, "0", bdoc(eint32("idx", 5))))
	if _, err := strict.batchWithBulkNamespaces(badIdx); err == nil {
		t.Fatal("strict bulk batch should reject an unknown idx")
	}
	// Masker failure inside a bulk result propagates.
	failing := &bsonMasker{ctx: context.Background(), masker: errMasker{}, curBulkNamespaces: ns}
	withEmail := bdoc(enested(bsonDoc, "0", bdoc(eint32("idx", 0), estring("email", "a@example.com"))))
	if _, err := failing.batchWithBulkNamespaces(withEmail); err == nil {
		t.Fatal("bulk result masker failure should propagate")
	}
	// Recorder sees only the masked byte count.
	rec := &captureRecorder{}
	recorded := bm100(false)
	recorded.curBulkNamespaces = ns
	recorded.recorder = rec
	if _, err := recorded.batchWithBulkNamespaces(bdoc(enested(bsonDoc, "0", bdoc(eint32("idx", 0))))); err != nil {
		t.Fatal(err)
	}
	if len(rec.outputs) != 1 || rec.outputs[0] == 0 {
		t.Fatalf("outputs = %v, want one byte count", rec.outputs)
	}
	// Plain batch skips non-document elements.
	if _, err := relaxed.batch(nonDoc); err != nil {
		t.Fatal(err)
	}
}

func TestBulkWriteResultFieldShapes100(t *testing.T) {
	m := bm100(false)
	doc := bdoc(
		eint32("idx", 0),
		enested(bsonDoc, "errInfo", bdoc(estring("detail", "x"))),
		estring("note", "hello"),
		enested(bsonDoc, "profile", bdoc(estring("email", "a@example.com"))),
		eint32("count", 3),
		[]byte{bsonNull, 'z', 0},
	)
	if _, err := m.bulkWriteResult(doc); err != nil {
		t.Fatal(err)
	}
}

func TestRenderAndScalarMaskBranches100(t *testing.T) {
	if got := renderTopLevelDoc([]byte{1}); got != "<malformed>" {
		t.Fatalf("render short = %q", got)
	}
	if got := renderTopLevelDoc(rawDoc100([]byte{bsonString, 'a', 'b'})); got != "" {
		t.Fatalf("render unterminated = %q, want empty", got)
	}
	// Second field is malformed: rendering keeps the first and marks it.
	doc := rawDoc100(append(estring("name", "Alice"), bsonInt64, 'x', 0, 1, 2))
	if got := renderTopLevelDoc(doc); got != "name=Alice, x=<malformed>" {
		t.Fatalf("render = %q", got)
	}
	if strictUnsupportedBSONValueType(bsonString) {
		t.Fatal("strings are maskable, not unsupported")
	}
	failing := &bsonMasker{ctx: context.Background(), masker: errMasker{}}
	if _, err := failing.maskScalar("age", "age", bsonInt32, []byte{1, 0, 0, 0}); err == nil {
		t.Fatal("scalar masker failure should propagate")
	}
	strict := bm100(true)
	if _, err := strict.maskString("email", "email", []byte{1, 0}); err == nil {
		t.Fatal("strict short string value should fail")
	}
	badLen := []byte{9, 0, 0, 0, 'x', 0}
	if _, err := strict.maskString("email", "email", badLen); err == nil {
		t.Fatal("strict malformed string length should fail")
	}
	if out, err := bm100(false).maskString("email", "email", badLen); err != nil || !bytes.Equal(out, badLen) {
		t.Fatalf("best-effort malformed string = %q %v", out, err)
	}
}
