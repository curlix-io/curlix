// Package mongo implements the MongoDB wire protocol (OP_MSG / BSON) as a masking proxy.
//
// Shape (mirrors the postgres/mysql engines): client->server requests are always forwarded
// byte-identical (never mutated), but are also read-only parsed to learn the target
// database/collection of each recognized command (find/aggregate/getMore/...), keyed by the
// message's requestID; server->client OP_MSG replies are parsed and the string field values inside
// query result batches (cursor.firstBatch / cursor.nextBatch, and OP_MSG document-sequence sections)
// are run through the masker before the message is re-framed. The reply's responseTo correlates the
// request-derived identity; when that is unavailable, cursor.ns provides a fallback for replies
// that carry a cursor namespace. Only replies with neither source resolved have an empty ObjectID.
//
// Safe by construction: only OP_MSG result batches are descended into. Handshake/auth/protocol
// fields are never touched, and any parse error falls back to forwarding the original bytes. When a
// message is modified its optional CRC32C checksum is dropped (the checksumPresent flag is cleared),
// which is always valid since the checksum is optional.
//
// Limitations: OP_REPLY (opcode 1) responses are passed through unmasked; modern mongosh and
// drivers use OP_MSG.
package mongo

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"

	"github.com/curlix-io/curlix/internal/mask"
	"github.com/curlix-io/curlix/internal/statementgate"
	"github.com/curlix-io/curlix/internal/wire"
)

const (
	opMsg               = 2013
	headerLen           = 16
	flagChecksumPresent = 1 << 0
	maxMessageBytes     = 64 << 20 // generous cap (mongod default maxMessageSizeBytes is 48 MiB)
)

// Compile-time assertion that Engine satisfies wire.InjectingEngine (credential injection).
var _ wire.InjectingEngine = (*Engine)(nil)

// Engine is the MongoDB wire-proxy engine.
type Engine struct {
	// orgID scopes mask.Column.ObjectID for path-/table-aware masking labels (see
	// internal/pathlabel). Empty disables that scoping without otherwise affecting masking.
	orgID string
	// clientTLS, when non-nil, makes the proxy terminate client TLS immediately on accept (Mongo
	// has no in-band STARTTLS like Postgres's SSLRequest — the handshake must happen before any
	// wire bytes, mirroring how upstream TLS is already handled for Mongo in
	// internal/agent/nativeproxy/upstreamtls.go's startUpstreamTLS). Required for credential injection
	// (ProxyInject, see clientauth.go) so the client's session-token password does not ride in
	// cleartext.
	clientTLS *tls.Config
	// collector, when non-nil, receives every free-text string field's pre-mask value keyed by its
	// resolved ObjectID/path, feeding an AI classifier's sample buffer
	// (internal/pathlabel/trafficsampler) instead of requiring a second, dedicated read-only DSN to
	// sample from (see docs/AI_PATH_LABELLING_DESIGN.md §5.2). nil leaves this a no-op, exactly as
	// before this feature existed.
	collector     sampleCollector
	strictMasking bool
	// gate, when non-nil, holds write/delete commands for local
	// approval before forwarding (see gate.go). nil forwards verbatim.
	gate *statementgate.Gate
}

// New returns a MongoDB engine.
func New() *Engine { return &Engine{} }

// NewWithClientTLS returns a MongoDB engine that terminates client TLS using cfg before the wire
// protocol begins (see Engine.clientTLS). Mirrors postgres.NewWithClientTLS/mysql.NewWithClientTLS.
func NewWithClientTLS(cfg *tls.Config) *Engine { return &Engine{clientTLS: cfg} }

// WithStrictMasking returns a copy that rejects MongoDB wire opcodes this proxy cannot inspect.
func (e *Engine) WithStrictMasking(strict bool) *Engine {
	c := *e
	c.strictMasking = strict
	return &c
}

// WithOrgID returns a copy of the engine that scopes mask.Column.ObjectID to orgID for path-/
// table-aware masking labels (see internal/pathlabel). Call with "" to leave scoping disabled.
func (e *Engine) WithOrgID(orgID string) *Engine {
	c := *e
	c.orgID = orgID
	return &c
}

// WithSampleCollector returns a copy of the engine that feeds every free-text string field's
// pre-mask value into collector, keyed by its resolved ObjectID/path, for an AI classifier to
// sample from live traffic instead of a second dedicated DSN (see
// docs/AI_PATH_LABELLING_DESIGN.md §5.2). nil (the default) leaves this disabled — the safe no-op
// this package has always had.
func (e *Engine) WithSampleCollector(collector sampleCollector) *Engine {
	c := *e
	c.collector = collector
	return &c
}

// Name implements wire.Engine.
func (*Engine) Name() string { return "mongodb" }

// Proxy implements wire.Engine.
func (e *Engine) Proxy(ctx context.Context, client, upstream net.Conn, masker mask.Masker, recorder wire.Recorder) error {
	client, err := e.terminateClientTLS(client)
	if err != nil {
		return err
	}
	return e.pump(ctx, client, upstream, masker, recorder)
}

// ProxyInject implements wire.InjectingEngine: credential handoff (mirrors postgres.Engine.
// ProxyInject/mysql.Engine.ProxyInject). Rather than forwarding the client's auth verbatim, the
// agent terminates the client's login locally (a session token presented via SASL PLAIN — see
// clientauth.go's package doc for why PLAIN, and why the client must be configured with
// authMechanism=PLAIN to offer it), resolves an upstream credential via resolve, and ORIGINATES
// its own upstream auth (SCRAM-SHA-256, falling back to SCRAM-SHA-1 — see auth.go). The client
// never holds a credential the database would accept directly; after upstream auth succeeds,
// result rows are masked exactly as in the verbatim path.
func (e *Engine) ProxyInject(ctx context.Context, client, upstream net.Conn, masker mask.Masker, resolve wire.CredentialResolver, recorder wire.Recorder) error {
	if resolve == nil {
		return errors.New("mongo: credential injection requires a resolver")
	}
	client, err := e.terminateClientTLS(client)
	if err != nil {
		return err
	}
	clientRW := bufio.NewReadWriter(bufio.NewReader(client), bufio.NewWriter(client))
	secret, startup, requestID, err := terminateClientAuth(clientRW)
	if err != nil {
		return err
	}
	cred, err := resolve(ctx, startup, secret)
	if err != nil {
		_ = sendClientAuthFailed(clientRW, requestID)
		return err
	}

	upstreamRW := bufio.NewReadWriter(bufio.NewReader(upstream), bufio.NewWriter(upstream))
	if err := authenticateUpstream(upstreamRW, cred); err != nil {
		_ = sendClientAuthFailed(clientRW, requestID)
		return err
	}
	if err := sendClientAuthOK(clientRW, requestID); err != nil {
		return err
	}

	// clientRW.Reader/upstreamRW.Reader may hold bytes the wrapped bufio.Reader buffered ahead of
	// what auth actually consumed (unlikely for the fixed-size auth messages here, but pump reads
	// fresh bufio.Readers over the raw net.Conn otherwise) — wrap client/upstream so pump's own
	// buffered reads start from exactly where auth left off, never re-reading or dropping bytes.
	return e.pump(ctx, &bufReaderConn{Conn: client, r: clientRW.Reader}, &bufReaderConn{Conn: upstream, r: upstreamRW.Reader}, masker, recorder)
}

// bufReaderConn wraps a net.Conn so reads are satisfied from r first (which may hold bytes
// already buffered ahead of what a caller consumed) before falling through to the underlying
// connection — the same "don't drop already-buffered bytes" concern postgres/mysql's ProxyInject
// handle by threading their own buffered reader through to the post-auth pump.
type bufReaderConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufReaderConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// terminateClientTLS upgrades client to TLS using e.clientTLS when configured, else returns it
// unchanged. Mongo has no in-band STARTTLS, so (unlike Postgres) there is no negotiation frame to
// consume first — a TLS-terminating listener must always speak TLS immediately on accept.
func (e *Engine) terminateClientTLS(client net.Conn) (net.Conn, error) {
	if e.clientTLS == nil {
		return client, nil
	}
	tconn := tls.Server(client, e.clientTLS)
	if err := tconn.Handshake(); err != nil {
		return nil, fmt.Errorf("mongo: client TLS handshake failed: %w", err)
	}
	return tconn, nil
}

// pump runs the two-goroutine forward/mask loop shared by Proxy and ProxyInject. Called once the
// client connection (already TLS-terminated if configured) has finished any auth handling the
// caller needed to do — for Proxy that's nothing (verbatim passthrough); for ProxyInject
// (clientauth.go/auth.go) it's after the client's login has been captured and upstream auth has
// succeeded.
func (e *Engine) pump(ctx context.Context, client, upstream net.Conn, masker mask.Masker, recorder wire.Recorder) error {
	if masker == nil {
		masker = mask.Noop{}
	}
	if recorder == nil {
		recorder = wire.NoopRecorder{}
	}
	tracker := newRequestTracker()
	errc := make(chan error, 2)
	wire.SafeGo(errc, func() error {
		return e.proxyClientRequests(ctx, bufio.NewReaderSize(client, 1<<16), upstream, recorder, tracker)
	})
	wire.SafeGo(errc, func() error {
		return maskServerWithStrict(ctx, bufio.NewReaderSize(upstream, 1<<16), client, masker, recorder, tracker, e.orgID, e.collector, e.strictMasking)
	})
	err := <-errc
	_ = client.Close()
	_ = upstream.Close()
	<-errc
	if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

// proxyClientRequests forwards client->server messages byte-identical to upstream, while also
// read-only parsing each one (best-effort) to learn its target database/collection for tracker —
// a parse failure never affects forwarding, only leaves that request's eventual reply with no
// resolved identity.
func proxyClientRequests(r *bufio.Reader, w io.Writer, recorder wire.Recorder, tracker *requestTracker) error {
	return proxyClientRequestsWithStrict(r, w, recorder, tracker, false)
}

// proxyClientRequests is the engine's client->server pump: strict
// checks, then the statement gate (when configured), then verbatim
// forwarding. A gate denial returns an error and closes the session;
// the held/rejected command is never forwarded.
func (e *Engine) proxyClientRequests(ctx context.Context, r *bufio.Reader, w io.Writer, recorder wire.Recorder, tracker *requestTracker) error {
	for {
		msg, err := readMessage(r)
		if err != nil {
			return err
		}
		if err := e.checkStrict(msg); err != nil {
			return err
		}
		recorder.RecordInput(len(msg))
		if err := e.checkGate(ctx, msg); err != nil {
			wire.RecordDenied(recorder, "statement_gate")
			return err
		}
		tracker.observe(msg)
		if _, err := w.Write(msg); err != nil {
			return err
		}
	}
}

// checkStrict applies strict-masking client checks to one message.
func (e *Engine) checkStrict(msg []byte) error {
	if !e.strictMasking {
		return nil
	}
	if opcodeOf(msg) != opMsg {
		if _, ok := parseLegacyHandshake(msg); ok {
			return nil
		}
		return fmt.Errorf("mongo: strict masking rejects unsupported client opcode %d", opcodeOf(msg))
	}
	command, ok := parseCommandName(msg)
	if !ok {
		return errors.New("mongo: strict masking rejects malformed or unrecognized OP_MSG client command")
	}
	if _, tracked := parseCommandInfo(msg); !tracked {
		if _, safe := strictSafeCommands[command]; !safe {
			return fmt.Errorf("mongo: strict masking rejects OP_MSG command %q without supported collection identity", command)
		}
	}
	return nil
}

// strictSafeCommands are OP_MSG commands whose replies are limited to connection/session
// control or status metadata and do not return application documents. All other commands must
// resolve to a supported collection identity before strict mode forwards the request.
var strictSafeCommands = map[string]struct{}{
	"hello": {}, "isMaster": {}, "ping": {}, "endSessions": {},
	"saslStart": {}, "saslContinue": {}, "authenticate": {}, "getnonce": {},
	"killCursors": {}, "commitTransaction": {}, "abortTransaction": {},
	"logout": {}, "refreshSessions": {}, "buildInfo": {}, "getParameter": {}, "atlasVersion": {},
}

func proxyClientRequestsWithStrict(r *bufio.Reader, w io.Writer, recorder wire.Recorder, tracker *requestTracker, strict bool) error {
	e := &Engine{strictMasking: strict}
	return e.proxyClientRequests(context.Background(), r, w, recorder, tracker)
}

func maskServer(ctx context.Context, r *bufio.Reader, w io.Writer, masker mask.Masker, recorder wire.Recorder, tracker *requestTracker, orgID string, collector sampleCollector) error {
	return maskServerWithStrict(ctx, r, w, masker, recorder, tracker, orgID, collector, false)
}

func maskServerWithStrict(ctx context.Context, r *bufio.Reader, w io.Writer, masker mask.Masker, recorder wire.Recorder, tracker *requestTracker, orgID string, collector sampleCollector, strict bool) error {
	bm := &bsonMasker{ctx: ctx, masker: masker, recorder: recorder, tracker: tracker, orgID: orgID, collector: collector, strictMasking: strict}
	for {
		msg, err := readMessage(r)
		if err != nil {
			return err
		}
		out, err := transformMessage(bm, msg)
		if err != nil {
			return err
		}
		if _, err := w.Write(out); err != nil {
			return err
		}
	}
}

// maxTrackedRequests bounds requestTracker's in-memory map so a client that issues requests faster
// than it reads replies (or disconnects mid-cursor) cannot grow it without limit (CLAUDE.md's
// no-unbounded-growth rule, mirrored from remotestore's maxPendingLabels).
const maxTrackedRequests = 4096

// requestTracker correlates a request's database/collection (learned by parsing the client's
// find/aggregate/getMore command as it passes through, read-only) with its eventual reply, via the
// wire protocol's requestID/responseTo header fields. Safe for concurrent use: observe runs on the
// client->server goroutine, resolve on the server->client goroutine.
type requestTracker struct {
	mu          sync.Mutex
	pending     map[int32]collectionInfo
	bulkCursors map[int64][]collectionInfo
	handshakes  map[int32]bool
}

type collectionInfo struct {
	db             string
	collection     string
	command        string
	fieldPath      string
	cursorID       int64
	bulkNamespaces []collectionInfo // operation index -> namespace for a MongoDB 8.0 bulkWrite
}

func newRequestTracker() *requestTracker {
	return &requestTracker{
		pending:     make(map[int32]collectionInfo),
		bulkCursors: make(map[int64][]collectionInfo),
		handshakes:  make(map[int32]bool),
	}
}

// observe best-effort parses a client->server message and records its target database/collection,
// keyed by requestID, for later resolution by resolve. bulkWrite additionally carries an operation-index namespace map that is retained by cursor ID for getMore. Any parse failure (or a command this engine
// doesn't track, e.g. "hello"/"ismaster") is silently skipped — the eventual reply simply resolves
// to no ObjectID, exactly as if identity tracking weren't attempted at all.
func (t *requestTracker) observe(msg []byte) {
	if len(msg) < headerLen {
		return
	}
	if _, ok := parseLegacyHandshake(msg); ok {
		t.mu.Lock()
		defer t.mu.Unlock()
		if t.handshakes == nil {
			t.handshakes = make(map[int32]bool)
		}
		if len(t.handshakes) < maxTrackedRequests {
			t.handshakes[int32(binary.LittleEndian.Uint32(msg[4:8]))] = true
		}
		return
	}
	if int32(binary.LittleEndian.Uint32(msg[12:16])) != opMsg {
		return
	}
	requestID := int32(binary.LittleEndian.Uint32(msg[4:8]))
	info, ok := parseCommandInfo(msg)
	if !ok {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, exists := t.pending[requestID]; !exists && len(t.pending) >= maxTrackedRequests {
		// Map iteration order is randomized in Go, so this evicts an arbitrary entry rather than
		// the oldest — acceptable here since this is purely a size cap against a pathological
		// client, not an LRU cache whose eviction policy affects correctness.
		for k := range t.pending {
			delete(t.pending, k)
			break
		}
	}
	t.pending[requestID] = info
}

// resolve looks up and consumes the tracked database/collection for responseTo (the requestID of
// the request this reply answers). Consumed on read so a connection issuing many requests without
// tracked replies (e.g. writes) doesn't leak entries.
func (t *requestTracker) resolve(responseTo int32) (collectionInfo, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	info, ok := t.pending[responseTo]
	if ok {
		delete(t.pending, responseTo)
	}
	return info, ok
}

// setBulkCursor retains a bulkWrite operation-index map while MongoDB's results cursor remains
// open. The map is bounded independently from pending requests.
func (t *requestTracker) setBulkCursor(cursorID int64, namespaces []collectionInfo) {
	if cursorID == 0 || len(namespaces) == 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, exists := t.bulkCursors[cursorID]; !exists && len(t.bulkCursors) >= maxTrackedRequests {
		for id := range t.bulkCursors {
			delete(t.bulkCursors, id)
			break
		}
	}
	t.bulkCursors[cursorID] = append([]collectionInfo(nil), namespaces...)
}

// resolveBulkCursor returns the namespace map for a bulkWrite getMore and removes it when the
// server reports cursor exhaustion.
func (t *requestTracker) resolveBulkCursor(cursorID, nextCursorID int64, exhausted bool) []collectionInfo {
	t.mu.Lock()
	defer t.mu.Unlock()
	namespaces := t.bulkCursors[cursorID]
	delete(t.bulkCursors, cursorID)
	if !exhausted && nextCursorID != 0 && len(namespaces) > 0 {
		t.bulkCursors[nextCursorID] = namespaces
	}
	return append([]collectionInfo(nil), namespaces...)
}

func opcodeOf(msg []byte) int32 {
	if len(msg) < headerLen {
		return -1
	}
	return int32(binary.LittleEndian.Uint32(msg[12:16]))
}

// readMessage reads one complete wire message (header + body) framed by its leading int32 length.
func readMessage(r *bufio.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	total := int(binary.LittleEndian.Uint32(hdr[:]))
	if total < headerLen || total > maxMessageBytes {
		return nil, errors.New("mongo: implausible message length")
	}
	msg := make([]byte, total)
	copy(msg, hdr[:])
	if _, err := io.ReadFull(r, msg[4:]); err != nil {
		return nil, err
	}
	return msg, nil
}

// transformMessage masks an OP_MSG reply. On any non-OP_MSG opcode or benign parse problem it
// returns the original bytes unchanged. A masker failure (mask.ErrMaskerUnavailable in strict
// mode) is returned as an error instead, so the caller aborts rather than forwarding raw content.
func transformMessage(bm *bsonMasker, msg []byte) ([]byte, error) {
	if len(msg) < headerLen+4 {
		if bm.strictMasking {
			return nil, errors.New("mongo: strict masking rejects truncated server message")
		}
		return msg, nil
	}
	if opcodeOf(msg) != opMsg {
		if validateLegacyHandshakeReply(msg) && bm.consumeHandshake(msg) {
			return msg, nil
		}
		if bm.strictMasking {
			return nil, fmt.Errorf("mongo: strict masking rejects unsupported server opcode %d", opcodeOf(msg))
		}
		return msg, nil
	}
	passthrough := func(cause error) ([]byte, error) {
		if bm.strictMasking {
			return nil, fmt.Errorf("mongo: strict masking rejects malformed OP_MSG response: %w", cause)
		}
		return msg, nil
	}

	responseTo := int32(binary.LittleEndian.Uint32(msg[8:12]))
	bm.resolveObjectID(responseTo, msg)
	if bm.strictMasking && bm.curBulkWriteCursor && len(bm.curBulkNamespaces) == 0 {
		return nil, errors.New("mongo: strict masking rejects bulkWrite result cursor without a tracked namespace map")
	}
	flags := binary.LittleEndian.Uint32(msg[16:20])

	end := len(msg)
	if flags&flagChecksumPresent != 0 {
		if end-4 < 20 {
			return passthrough(errors.New("truncated checksum"))
		}
		end -= 4 // strip trailing CRC32C; we will clear the flag below
	}

	sections := make([]byte, 0, end-20)
	changed := false
	off := 20
	for off < end {
		switch msg[off] {
		case 0: // body document
			if off+1+4 > end {
				return passthrough(errors.New("truncated body document length"))
			}
			dl := int(binary.LittleEndian.Uint32(msg[off+1 : off+5]))
			if dl < 5 || off+1+dl > end {
				return passthrough(errors.New("invalid body document length"))
			}
			doc := msg[off+1 : off+1+dl]
			nd, err := bm.body(doc)
			if err != nil {
				if errors.Is(err, mask.ErrMaskerUnavailable) {
					return nil, err
				}
				return passthrough(err)
			}
			if !bytesEqual(nd, doc) {
				changed = true
			}
			sections = append(sections, 0)
			sections = append(sections, nd...)
			off += 1 + dl
		case 1: // document sequence
			if off+1+4 > end {
				return passthrough(errors.New("truncated document sequence length"))
			}
			ss := int(binary.LittleEndian.Uint32(msg[off+1 : off+5]))
			if ss < 4 || off+1+ss > end {
				return passthrough(errors.New("invalid document sequence length"))
			}
			sec := msg[off+1 : off+1+ss]
			ns, ch, err := bm.sequence(sec)
			if err != nil {
				if errors.Is(err, mask.ErrMaskerUnavailable) {
					return nil, err
				}
				return passthrough(err)
			}
			if ch {
				changed = true
			}
			sections = append(sections, 1)
			sections = append(sections, ns...)
			off += 1 + ss
		default:
			return passthrough(fmt.Errorf("unknown section kind %d", msg[off]))
		}
	}

	if !changed {
		return msg, nil
	}

	out := make([]byte, 0, headerLen+4+len(sections))
	out = append(out, msg[:headerLen]...)
	var fb [4]byte
	binary.LittleEndian.PutUint32(fb[:], flags&^flagChecksumPresent)
	out = append(out, fb[:]...)
	out = append(out, sections...)
	binary.LittleEndian.PutUint32(out[0:4], uint32(len(out)))
	return out, nil
}

// sequence masks every document in an OP_MSG document-sequence section. sec is [int32 size][cstring
// identifier][doc...]; size == len(sec).
func (m *bsonMasker) sequence(sec []byte) ([]byte, bool, error) {
	if len(sec) < 5 {
		return nil, false, errBadBSON
	}
	idEnd := indexByte(sec[4:])
	if idEnd < 0 {
		return nil, false, errBadBSON
	}
	idEnd += 4
	prefix := sec[:idEnd+1] // size + identifier (incl NUL)
	rest := sec[idEnd+1:]

	docs := make([]byte, 0, len(rest))
	changed := false
	off := 0
	for off < len(rest) {
		if off+4 > len(rest) {
			return nil, false, errBadBSON
		}
		dl := int(binary.LittleEndian.Uint32(rest[off : off+4]))
		if dl < 5 || off+dl > len(rest) {
			return nil, false, errBadBSON
		}
		doc := rest[off : off+dl]
		nd, err := m.result(doc, "")
		if err != nil {
			return nil, false, err
		}
		if !bytesEqual(nd, doc) {
			changed = true
		}
		docs = append(docs, nd...)
		off += dl
	}

	out := make([]byte, 0, len(prefix)+len(docs))
	out = append(out, prefix...)
	out = append(out, docs...)
	binary.LittleEndian.PutUint32(out[0:4], uint32(len(out)))
	return out, changed, nil
}

func indexByte(b []byte) int {
	for i := range b {
		if b[i] == 0x00 {
			return i
		}
	}
	return -1
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
