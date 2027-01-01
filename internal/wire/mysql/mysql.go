// Package mysql implements the MySQL client/server wire protocol as a masking proxy.
//
// Shape (mirrors the postgres engine): client connects to us, we dial the upstream DB. The
// client->server direction is forwarded verbatim, but COM_QUERY, COM_STMT_EXECUTE, and
// COM_STMT_FETCH are tracked so the server->client direction can parse the corresponding text- or
// binary-protocol result set.
// Eligible free-text values are passed through the masker and rows are re-framed.
//
// Upstream TLS: unlike Postgres (SSLRequest before the protocol) or Mongo (TLS on connect), MySQL
// negotiates TLS *inside* the seq-numbered connection handshake. When the engine is built with an
// upstream tls.Config it therefore drives that negotiation itself: after the client's
// HandshakeResponse it sends its own SSL-request packet to the upstream, completes the TLS handshake,
// re-sends the response over TLS, and then relays the rest of the connection phase with the wire
// sequence id shifted by +1 (the extra packet the agent inserted) until auth completes — after which
// the per-command sequence resets and masking proceeds as usual over the encrypted upstream link.
//
// Limitations (safe by construction — unparsed traffic is forwarded, never corrupted):
//   - Requires plaintext between the client and the agent. If the client negotiates TLS
//     (CLIENT_SSL), the proxy drops to a transparent passthrough (no masking) for that connection.
//   - Logical packets larger than 16 MiB (multi-packet) are passed through unmasked.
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
	"sync"
	"sync/atomic"

	"github.com/curlix-io/curlix/internal/mask"
	"github.com/curlix-io/curlix/internal/statementgate"
	"github.com/curlix-io/curlix/internal/wire"
)

const (
	comQuit             = 0x01
	comInitDB           = 0x02
	comRefresh          = 0x07
	comProcessKill      = 0x0c
	comPing             = 0x0e
	comStmtPrepare      = 0x16
	comStmtSendLongData = 0x18
	comStmtReset        = 0x1a
	comSetOption        = 0x1b
	comResetConnection  = 0x1f

	comQuery                           = 0x03
	comStmtExecute                     = 0x17
	comStmtFetch                       = 0x1c
	comStmtClose                       = 0x19
	comFieldList                       = 0x04
	comBinlogDump                      = 0x12
	comTableDump                       = 0x13
	comBinlogDumpGTID                  = 0x1e
	comClone                           = 0x20
	comSubscribeGroupReplicationStream = 0x21

	capClientCompress                  = 0x00000020
	capClientSSL                       = 0x00000800
	capClientProtocol41                = 0x00000200
	capClientDeprecateEOF              = 0x01000000
	capClientOptionalResultsetMetadata = 0x02000000
	capClientZstd                      = 0x04000000
	capClientQueryAttributes           = 0x08000000

	pktOK          = 0x00
	pktLocalInfile = 0xFB
	pktEOF         = 0xFE
	pktERR         = 0xFF

	statusMoreResults  = 0x0008
	statusCursorExists = 0x0040
	maxPacket          = 0xFFFFFF

	// sslRequestLen is the fixed size of the client SSL-request packet: the leading 32 bytes of a
	// PROTOCOL_41 HandshakeResponse (4 caps + 4 max-packet + 1 charset + 23 reserved), with no
	// username/auth — it tells the server to start TLS now.
	sslRequestLen = 32

	// maxResultColumns bounds the column count read from a result-set header (a lenenc int, up to a
	// full uint64 by encoding, with no correlation to how many column-definition packets actually
	// follow). MySQL's own hard limit is a few thousand columns per table; this is a generous upper
	// bound well above any real query, just tight enough that a corrupted or malicious upstream
	// can't turn one 9-byte header packet into an oversized make([]mask.Column, ...) allocation
	// attempt (worst case with no cap: colCount = 0xFFFFFFFFFFFFFFFF panics makeslice immediately).
	maxResultColumns = 1 << 16

	maxPreparedStatements    = 1024
	maxPreparedResultColumns = 4096
)

// Engine is the MySQL wire-proxy engine.
type Engine struct {
	// clientTLS, when non-nil, lets the engine terminate the native client's TLS in the credential-
	// injection path (ProxyInject) — the client presents an opaque session token instead of a DB
	// password, so the link must be encrypted. nil = no client-TLS termination.
	clientTLS *tls.Config
	// upstreamTLS, when non-nil, makes the engine negotiate TLS to the upstream database during the
	// handshake. upstreamRequired fails the session if the server does not advertise SSL (require/
	// verify-*); when false (prefer) the engine falls back to a plaintext upstream.
	upstreamTLS      *tls.Config
	upstreamRequired bool
	// strictMasking rejects MySQL protocol paths that this proxy cannot inspect and mask.
	strictMasking bool
	// orgID scopes mask.Column.ObjectID for path-/table-aware masking labels (see
	// internal/pathlabel). Empty disables that scoping without otherwise affecting masking.
	orgID string
	// collector, when non-nil, receives every free-text column's pre-mask value keyed by its
	// resolved ObjectID/Path, feeding an AI classifier's sample buffer
	// (internal/pathlabel/trafficsampler) instead of requiring a second, dedicated read-only DSN to
	// sample from (see docs/AI_PATH_LABELLING_DESIGN.md §5.2). nil leaves this a no-op, exactly as
	// before this feature existed.
	collector  sampleCollector
	gate       *statementgate.Gate
	classifier *mask.Classifier
}

// sampleCollector matches trafficsampler.Buffer's Observe method — kept as a local interface so this
// package doesn't import internal/pathlabel/trafficsampler just for a method set.
type sampleCollector interface {
	Observe(objectID, fieldPath, value string)
}

// New returns a MySQL engine (plaintext upstream).
func New() *Engine { return &Engine{} }

// NewWithClientTLS returns a MySQL engine that can terminate client TLS (used by the credential-
// injection path so the session token the client sends is encrypted).
func NewWithClientTLS(cfg *tls.Config) *Engine { return &Engine{clientTLS: cfg} }

// WithUpstreamTLS returns a copy of the engine that negotiates TLS to the upstream using cfg. cfg
// carries the verification posture (ServerName / RootCAs / InsecureSkipVerify) for the upstream host.
func (e *Engine) WithUpstreamTLS(cfg *tls.Config, required bool) *Engine {
	c := *e
	c.upstreamTLS = cfg
	c.upstreamRequired = required
	return &c
}

// WithStrictMasking returns a copy that refuses protocol paths which bypass masking.
// It does not change best-effort behavior unless explicitly enabled by the agent's strict mode.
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

// WithSampleCollector returns a copy of the engine that feeds every free-text column's pre-mask
// value into collector, keyed by its resolved ObjectID/Path, for an AI classifier to sample from
// live traffic instead of a second dedicated DSN (see docs/AI_PATH_LABELLING_DESIGN.md §5.2). nil
// (the default) leaves this disabled — the safe no-op this package has always had.
func (e *Engine) WithSampleCollector(collector sampleCollector) *Engine {
	c := *e
	c.collector = collector
	return &c
}

// Name implements wire.Engine.
func (*Engine) Name() string { return "mysql" }

type responseKind uint8

const (
	responseText responseKind = iota
	responseBinary
	responseFetch
)

type responseRequest struct {
	kind   responseKind
	stmtID uint32
}

type preparedResult struct {
	cols  []mask.Column
	types []byte
}

type state struct {
	caps          uint32 // client-chosen capability flags (immutable after handshake)
	responses     chan responseRequest
	preparedMu    sync.RWMutex
	prepared      map[uint32]preparedResult
	orgID         string          // tenant scope for path-/table-aware masking labels
	collector     sampleCollector // optional pre-mask sample collector
	strictMasking bool
	gate          *statementgate.Gate
	classifier    *mask.Classifier
	ctx           context.Context
	// offset is the wire sequence-id shift applied while the agent has inserted an extra packet into
	// the connection phase (upstream TLS): client→server packets get +offset, server→client packets
	// get −offset. It starts at 1 in that case and drops to 0 once auth completes (after which each
	// command resets the sequence to 0). Zero throughout the plaintext-upstream path.
	offset atomic.Int32
}

func (s *state) deprecateEOF() bool { return s.caps&capClientDeprecateEOF != 0 }

func (s *state) storePreparedResult(stmtID uint32, cols []mask.Column, types []byte) {
	if stmtID == 0 || len(cols) != len(types) || len(cols) > maxPreparedResultColumns {
		return
	}
	meta := preparedResult{
		cols:  append([]mask.Column(nil), cols...),
		types: append([]byte(nil), types...),
	}
	s.preparedMu.Lock()
	if s.prepared == nil {
		s.prepared = make(map[uint32]preparedResult)
	}
	if _, exists := s.prepared[stmtID]; !exists && len(s.prepared) >= maxPreparedStatements {
		s.preparedMu.Unlock()
		return
	}
	s.prepared[stmtID] = meta
	s.preparedMu.Unlock()
}

func (s *state) preparedResult(stmtID uint32) (preparedResult, bool) {
	s.preparedMu.RLock()
	meta, ok := s.prepared[stmtID]
	s.preparedMu.RUnlock()
	return meta, ok
}

func (s *state) deletePreparedResult(stmtID uint32) {
	s.preparedMu.Lock()
	delete(s.prepared, stmtID)
	s.preparedMu.Unlock()
}

// objectID builds the tenant-scoped identifier mask.Column.ObjectID carries for a result column,
// e.g. "org1:mysql:shop:orders". Returns "" when orgID or orgTable is unknown (a computed/derived
// column with no backing table has no org_table in its column-definition packet), which a
// path-aware Masker treats as "no label available" and falls back to bare-key matching.
func (s *state) objectID(schema, orgTable string) string {
	if s.orgID == "" || orgTable == "" {
		return ""
	}
	return s.orgID + ":mysql:" + schema + ":" + orgTable
}

// bufferedNetConn preserves bytes already read ahead by the protocol bufio.Reader when
// upgrading a MySQL connection to TLS. A client may send its TLS ClientHello immediately after
// its SSLRequest; without this wrapper those bytes can be stranded in cb while tls.Server reads
// directly from the underlying socket.
type bufferedNetConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c bufferedNetConn) Read(p []byte) (int, error) {
	return c.reader.Read(p)
}

// Proxy implements wire.Engine.
func (e *Engine) Proxy(ctx context.Context, client, upstream net.Conn, masker mask.Masker, recorder wire.Recorder) error {
	if masker == nil {
		masker = mask.Noop{}
	}
	if recorder == nil {
		recorder = wire.NoopRecorder{}
	}
	cb := bufio.NewReaderSize(client, 1<<16)
	sb := bufio.NewReaderSize(upstream, 1<<16)

	// Handshake is lock-step: server Initial Handshake -> client, then client Handshake Response.
	greetSeq, greeting, _, err := readPacket(sb)
	if err != nil {
		return err
	}
	// Keep result metadata available so binary prepared-statement rows can be decoded.
	greeting = disableUnsupportedCapabilities(greeting)
	if err := writePacket(client, greetSeq, greeting); err != nil {
		return err
	}
	cseq, cpayload, _, err := readPacket(cb)
	if err != nil {
		return err
	}
	var caps uint32
	if len(cpayload) >= 4 {
		caps = disableUnsupportedClientCapabilities(cpayload)
	}
	var offset int32
	if caps&capClientSSL != 0 {
		// Strict masking can inspect TLS only when it terminates the client link and re-encrypts
		// the upstream link. Do not silently downgrade either side to plaintext.
		if e.clientTLS == nil || e.upstreamTLS == nil || !e.upstreamRequired {
			if e.strictMasking {
				return errors.New("mysql: strict masking of client TLS requires client TLS termination and required upstream TLS")
			}
			// Best-effort mode preserves end-to-end TLS passthrough unless both TLS legs can be
			// terminated/re-established without weakening the upstream transport.
			if err := writePacket(upstream, cseq, cpayload); err != nil {
				return err
			}
			return passthrough(cb, sb, client, upstream)
		}

		clientTLS := tls.Server(bufferedNetConn{Conn: client, reader: cb}, e.clientTLS)
		if err := clientTLS.Handshake(); err != nil {
			return fmt.Errorf("mysql: client TLS handshake failed: %w", err)
		}
		client = clientTLS
		cb = bufio.NewReaderSize(clientTLS, 1<<16)
		fullSeq, fullPayload, _, err := readPacket(cb)
		if err != nil {
			return err
		}
		if fullSeq != cseq+1 {
			return fmt.Errorf("mysql: client TLS handshake response sequence %d, want %d", fullSeq, cseq+1)
		}
		cpayload = fullPayload
		caps = disableUnsupportedClientCapabilities(cpayload)
		upstream, sb, offset, err = e.startUpstreamTLS(upstream, greeting, cseq, cpayload, caps)
		if err != nil {
			return err
		}
		// Both peers saw an SSLRequest at the same sequence, so auth packet sequence IDs align.
		offset = 0
	} else if e.upstreamTLS != nil {
		upstream, sb, offset, err = e.startUpstreamTLS(upstream, greeting, cseq, cpayload, caps)
		if err != nil {
			return err
		}
	} else if err := writePacket(upstream, cseq, cpayload); err != nil {
		return err
	}

	s := &state{caps: caps, responses: make(chan responseRequest, 64), prepared: make(map[uint32]preparedResult), orgID: e.orgID, collector: e.collector, strictMasking: e.strictMasking, gate: e.gate, classifier: e.classifier, ctx: ctx}
	s.offset.Store(offset)
	errc := make(chan error, 2)
	wire.SafeGo(errc, func() error { return s.clientToServer(cb, upstream, recorder) })
	wire.SafeGo(errc, func() error { return s.serverToClient(ctx, sb, client, masker, recorder) })
	err = <-errc
	_ = client.Close()
	_ = upstream.Close()
	<-errc
	if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

// startUpstreamTLS negotiates TLS with the upstream during the connection handshake. The client's
// HandshakeResponse (cseq/cpayload) has already been read but not yet forwarded. It sends an
// SSL-request packet (seq cseq), completes the TLS handshake, re-sends the response with CLIENT_SSL
// set as seq cseq+1, and returns the TLS-wrapped upstream conn, a reader over it, and the sequence
// offset (1) to apply for the remainder of the connection phase. When the server does not advertise
// SSL it errors (require/verify-*) or falls back to a plaintext upstream (prefer, offset 0).
func (e *Engine) startUpstreamTLS(upstream net.Conn, greeting []byte, cseq byte, cpayload []byte, caps uint32) (net.Conn, *bufio.Reader, int32, error) {
	canTLS := serverSupportsSSL(greeting) && caps&capClientProtocol41 != 0 && len(cpayload) >= sslRequestLen
	if !canTLS {
		if e.upstreamRequired {
			return nil, nil, 0, fmt.Errorf("mysql: upstream TLS required but %s", tlsUnavailableReason(greeting, caps, cpayload))
		}
		// prefer: continue plaintext.
		if err := writePacket(upstream, cseq, cpayload); err != nil {
			return nil, nil, 0, err
		}
		return upstream, bufio.NewReaderSize(upstream, 1<<16), 0, nil
	}

	// SSL-request packet: the first 32 bytes of the response (caps/max-packet/charset/reserved) with
	// CLIENT_SSL forced on, no username/auth. Same seq as the client's response (the first client
	// packet); the full response then follows as the next sequence id over TLS.
	sslReq := make([]byte, sslRequestLen)
	copy(sslReq, cpayload[:sslRequestLen])
	binary.LittleEndian.PutUint32(sslReq[0:4], caps|capClientSSL)
	if err := writePacket(upstream, cseq, sslReq); err != nil {
		return nil, nil, 0, err
	}
	tconn := tls.Client(upstream, e.upstreamTLS)
	if err := tconn.Handshake(); err != nil {
		return nil, nil, 0, fmt.Errorf("mysql: upstream TLS handshake failed: %w", err)
	}
	// Re-send the full HandshakeResponse over TLS with CLIENT_SSL set, as the next sequence id.
	full := make([]byte, len(cpayload))
	copy(full, cpayload)
	binary.LittleEndian.PutUint32(full[0:4], caps|capClientSSL)
	if err := writePacket(tconn, cseq+1, full); err != nil {
		return nil, nil, 0, err
	}
	return tconn, bufio.NewReaderSize(tconn, 1<<16), 1, nil
}

func tlsUnavailableReason(greeting []byte, caps uint32, cpayload []byte) string {
	switch {
	case !serverSupportsSSL(greeting):
		return "the server does not advertise CLIENT_SSL"
	case caps&capClientProtocol41 == 0:
		return "the client is not using PROTOCOL_41"
	case len(cpayload) < sslRequestLen:
		return "the client handshake response is too short to derive an SSL request"
	default:
		return "TLS is unavailable"
	}
}

// serverSupportsSSL reports whether a v10 Initial Handshake packet advertises CLIENT_SSL.
func serverSupportsSSL(greeting []byte) bool {
	if len(greeting) == 0 || greeting[0] != 0x0a { // protocol version 10
		return false
	}
	off := 1
	for off < len(greeting) && greeting[off] != 0 { // server version cstring
		off++
	}
	off++            // NUL
	off += 4 + 8 + 1 // connection id + auth-plugin-data-part-1 + filler
	if off+2 > len(greeting) {
		return false
	}
	lowerCaps := binary.LittleEndian.Uint16(greeting[off : off+2])
	return uint32(lowerCaps)&capClientSSL != 0
}

// disableUnsupportedCapabilities clears CLIENT_OPTIONAL_RESULTSET_METADATA in a v10 server
// greeting. The proxy needs column definitions to decode COM_STMT_EXECUTE binary rows; when this
// capability is negotiated, a server may omit metadata and leave the proxy unable to decode safely.
// Malformed/non-v10 greetings are returned unchanged.
func disableUnsupportedCapabilities(greeting []byte) []byte {
	if len(greeting) == 0 || greeting[0] != 0x0a {
		return greeting
	}
	off := 1
	for off < len(greeting) && greeting[off] != 0 {
		off++
	}
	if off >= len(greeting) {
		return greeting
	}
	off++ // server-version NUL
	if off+4+8+1+2+1+2+2 > len(greeting) {
		return greeting
	}
	off += 4 + 8 + 1 + 2 + 1 + 2
	out := append([]byte(nil), greeting...)
	lowerOffset := off - 5 // upper caps follow status flags (2), charset (1), and lower caps (2)
	lower := binary.LittleEndian.Uint16(out[lowerOffset : lowerOffset+2])
	lower &^= uint16(capClientCompress)
	binary.LittleEndian.PutUint16(out[lowerOffset:lowerOffset+2], lower)
	upper := binary.LittleEndian.Uint16(out[off : off+2])
	upper &^= uint16((capClientOptionalResultsetMetadata | capClientZstd | capClientQueryAttributes) >> 16)
	binary.LittleEndian.PutUint16(out[off:off+2], upper)
	return out
}

// disableUnsupportedClientCapabilities clears capabilities whose packet framing the proxy does
// not implement. The same flags are removed from the server greeting so conforming clients do not
// negotiate these modes in the first place. Query attributes are included: with them, COM_QUERY
// carries an attribute block before the statement text, which the statement gate cannot score
// as-is (an unbounded DELETE then scores as a plain allow).
func disableUnsupportedClientCapabilities(response []byte) uint32 {
	if len(response) < 4 {
		return 0
	}
	caps := binary.LittleEndian.Uint32(response[:4])
	caps &^= capClientCompress | capClientZstd | capClientOptionalResultsetMetadata | capClientQueryAttributes
	binary.LittleEndian.PutUint32(response[:4], caps)
	return caps
}

func passthrough(cb *bufio.Reader, sb *bufio.Reader, client, upstream net.Conn) error {
	errc := make(chan error, 2)
	go func() { _, e := io.Copy(upstream, cb); errc <- e }()
	go func() { _, e := io.Copy(client, sb); errc <- e }()
	e := <-errc
	_ = client.Close()
	_ = upstream.Close()
	<-errc
	if errors.Is(e, io.EOF) || errors.Is(e, net.ErrClosed) {
		return nil
	}
	return e
}

// strictCommandSupported is the positive allowlist for client commands whose response
// behavior is either masked (query/execute/fetch) or limited to connection/statement control.
// Unknown command bytes are rejected in strict mode rather than guessed to be harmless.
func strictCommandSupported(command byte) bool {
	switch command {
	case comQuit, comInitDB, comQuery, comPing,
		comStmtPrepare, comStmtExecute, comStmtSendLongData, comStmtClose,
		comStmtReset, comSetOption, comStmtFetch, comResetConnection:
		return true
	default:
		return false
	}
}

// clientToServer forwards requests verbatim and queues response metadata for COM_QUERY, COM_STMT_EXECUTE,
// and COM_STMT_FETCH. COM_STMT_CLOSE also releases any cached result metadata.
// During the connection phase of an upstream-TLS session it shifts the sequence id by +offset to
// account for the SSL-request packet the agent inserted.
func (s *state) clientToServer(cb *bufio.Reader, upstream io.Writer, recorder wire.Recorder) error {
	for {
		seq, payload, full, err := readPacket(cb)
		if err != nil {
			return err
		}
		if seq == 0 && len(payload) == 0 && s.strictMasking {
			return errors.New("mysql: strict masking rejects an empty command packet")
		}
		if seq == 0 && len(payload) > 0 {
			if s.strictMasking {
				switch payload[0] {
				case comFieldList, comBinlogDump, comTableDump, comBinlogDumpGTID, comClone, comSubscribeGroupReplicationStream:
					return fmt.Errorf("mysql: strict masking rejects unsupported data-bearing command 0x%02x", payload[0])
				}
				if !strictCommandSupported(payload[0]) {
					return fmt.Errorf("mysql: strict masking rejects unknown or unsupported command 0x%02x", payload[0])
				}
				if full {
					return errors.New("mysql: strict masking cannot inspect fragmented client command packets")
				}
			}
			// Count every client command packet, including prepared-statement and cursor commands.
			// The recorder receives only the byte count, never the packet payload.
			recorder.RecordInput(len(payload))
			if err := s.gateCheck(payload, recorder); err != nil {
				return err
			}
			var request responseRequest
			track := false
			switch payload[0] {
			case comQuery:
				request.kind, track = responseText, true
			case comStmtExecute:
				if len(payload) < 10 {
					if s.strictMasking {
						return errors.New("mysql: malformed COM_STMT_EXECUTE command")
					}
					break
				}
				request.kind = responseBinary
				request.stmtID = binary.LittleEndian.Uint32(payload[1:5])
				track = true
			case comStmtFetch:
				if len(payload) < 9 {
					if s.strictMasking {
						return errors.New("mysql: malformed COM_STMT_FETCH command")
					}
					break
				}
				request.kind = responseFetch
				request.stmtID = binary.LittleEndian.Uint32(payload[1:5])
				if s.strictMasking {
					if _, ok := s.preparedResult(request.stmtID); !ok {
						return fmt.Errorf("mysql: strict masking has no result metadata for statement %d cursor fetch", request.stmtID)
					}
				}
				track = true
			case comStmtClose:
				if !full && len(payload) >= 5 {
					s.deletePreparedResult(binary.LittleEndian.Uint32(payload[1:5]))
				}
			}
			if track && !full && s.responses != nil {
				s.responses <- request
			}
		}
		if err := writePacket(upstream, seq+byte(s.offset.Load()), payload); err != nil {
			return err
		}
	}
}

func (s *state) serverToClient(ctx context.Context, sb *bufio.Reader, client io.Writer, masker mask.Masker, recorder wire.Recorder) error {
	bw := bufio.NewWriterSize(client, 1<<16)
	// Connection phase (only entered when the agent inserted an SSL-request packet for upstream TLS):
	// relay auth packets with the sequence id shifted back by −offset until the auth result (OK/ERR),
	// then drop the offset to 0 so the per-command sequence ids line up for masking below.
	for s.offset.Load() != 0 {
		seq, payload, _, err := readPacket(sb)
		if err != nil {
			_ = bw.Flush()
			return err
		}
		done := len(payload) > 0 && (payload[0] == pktOK || payload[0] == pktERR)
		if done {
			s.offset.Store(0) // before the write, so client→server commands that follow use offset 0
		}
		if len(payload) > 0 && payload[0] == pktERR {
			masked, maskErr := maskMySQLErrorPacket(ctx, payload, masker)
			if maskErr != nil {
				if s.strictMasking {
					return fmt.Errorf("mysql: strict masking cannot safely decode authentication ERR packet: %w", maskErr)
				}
				masked = payload
			}
			payload = masked
		}
		if err := writePacket(bw, seq-1, payload); err != nil { // offset was 1 throughout this phase
			return err
		}
		// Flush each auth packet so the client can respond (the handshake is lock-step).
		if err := bw.Flush(); err != nil {
			return err
		}
		if done {
			break
		}
	}
	for {
		seq, payload, full, err := readPacket(sb)
		if err != nil {
			_ = bw.Flush()
			return err
		}
		pending := false
		request := responseRequest{kind: responseText}
		if s.responses != nil {
			select {
			case request = <-s.responses:
				pending = true
			default:
			}
		}
		if !pending && len(payload) > 0 && payload[0] == pktERR {
			if full && s.strictMasking {
				return errors.New("mysql: strict masking cannot inspect fragmented untracked ERR packet")
			}
			masked, maskErr := maskMySQLErrorPacket(ctx, payload, masker)
			if maskErr != nil {
				if s.strictMasking {
					return fmt.Errorf("mysql: strict masking cannot safely decode untracked ERR packet: %w", maskErr)
				}
				masked = payload
			}
			if len(masked) >= maxPacket {
				if s.strictMasking {
					return errors.New("mysql: strict masking cannot frame untracked ERR packet")
				}
				masked = payload
			}
			payload = masked
		}
		if pending && full && s.strictMasking {
			return errors.New("mysql: strict masking cannot inspect oversized result packets")
		}
		if pending && !full {
			var handleErr error
			if request.kind == responseFetch {
				handleErr = s.handleFetchResponse(ctx, sb, bw, masker, recorder, request, seq, payload)
			} else {
				handleErr = s.handleResultResponse(ctx, sb, bw, masker, recorder, request, seq, payload)
			}
			if handleErr != nil {
				_ = bw.Flush()
				return handleErr
			}
			if err := bw.Flush(); err != nil {
				return err
			}
			continue
		}
		if err := writePacket(bw, seq, payload); err != nil {
			return err
		}
		if sb.Buffered() == 0 {
			if err := bw.Flush(); err != nil {
				return err
			}
		}
	}
}

// handleResultResponse consumes one (or more, for multi-statement) result sets, masking rows.
// first{Seq,Payload} is the first packet of the response, already read by the caller.
func (s *state) handleResultResponse(ctx context.Context, sb *bufio.Reader, bw *bufio.Writer, masker mask.Masker, recorder wire.Recorder, request responseRequest, firstSeq byte, firstPayload []byte) error {
	seq, payload := firstSeq, firstPayload
	for {
		more, done, err := s.handleOneResultSet(ctx, sb, bw, masker, recorder, request, seq, payload)
		if err != nil || done || !more {
			return err
		}
		// Another result set follows (multi-statement): read its first packet and loop.
		seq, payload, _, err = readPacket(sb)
		if err != nil {
			return err
		}
	}
}

// handleFetchResponse masks the binary rows returned by COM_STMT_FETCH. Unlike COM_STMT_EXECUTE,
// the fetch response has no column-count or column-definition packets; it relies on the metadata
// captured from the matching execute response.
func (s *state) handleFetchResponse(ctx context.Context, sb *bufio.Reader, bw *bufio.Writer, masker mask.Masker, recorder wire.Recorder, request responseRequest, firstSeq byte, firstPayload []byte) error {
	meta, hasMeta := s.preparedResult(request.stmtID)
	if !hasMeta && s.strictMasking {
		return fmt.Errorf("mysql: strict masking has no result metadata for statement %d cursor fetch", request.stmtID)
	}

	seq, payload := firstSeq, firstPayload
	for {
		if len(payload) == 0 {
			if s.strictMasking {
				return errors.New("mysql: strict masking cannot decode an empty cursor-fetch packet")
			}
			if err := writePacket(bw, seq, payload); err != nil {
				return err
			}
			return nil
		}
		if payload[0] == pktERR {
			masked, err := maskMySQLErrorPacket(ctx, payload, masker)
			if err != nil {
				if s.strictMasking {
					return fmt.Errorf("mysql: strict masking cannot safely decode ERR packet: %w", err)
				}
				masked = payload
			}
			if len(masked) >= maxPacket {
				if s.strictMasking {
					return errors.New("mysql: strict masking cannot frame masked ERR packet")
				}
				masked = payload
			}
			return writePacket(bw, seq, masked)
		}
		if isTerminator(payload, s.deprecateEOF()) {
			return writePacket(bw, seq, payload)
		}

		if hasMeta {
			maskedPayload, _, ok, err := maskBinaryRow(ctx, payload, meta.cols, meta.types, masker, s.collector)
			if err != nil {
				return err
			}
			if !ok {
				if s.strictMasking {
					return errors.New("mysql: strict masking cannot safely decode a prepared-statement cursor-fetch row")
				}
			} else if len(maskedPayload) < maxPacket {
				payload = maskedPayload
				recorder.RecordOutput(len(payload))
			} else if s.strictMasking {
				return errors.New("mysql: strict masking cannot frame the masked cursor-fetch row within the MySQL packet limit")
			}
		}
		// Without metadata (best-effort only; strict returned above) rows forward unmasked.

		if err := writePacket(bw, seq, payload); err != nil {
			return err
		}
		nextSeq, nextPayload, full, err := readPacket(sb)
		if err != nil {
			return err
		}
		seq, payload = nextSeq, nextPayload
		if full {
			if s.strictMasking {
				return errors.New("mysql: strict masking cannot inspect fragmented prepared-statement cursor-fetch rows")
			}
			if err := writePacket(bw, seq, payload); err != nil {
				return err
			}
			return forwardRest(sb, bw)
		}
	}
}

// handleOneResultSet processes a single response whose first packet is first{Seq,Payload}. It
// returns more=true when SERVER_MORE_RESULTS_EXISTS was set on the terminator, and done=true when
// the response was a non-result-set reply (OK/ERR) or it fell back to raw forwarding.
func (s *state) handleOneResultSet(ctx context.Context, sb *bufio.Reader, bw *bufio.Writer, masker mask.Masker, recorder wire.Recorder, request responseRequest, seq byte, payload []byte) (more bool, done bool, err error) {
	// Non-result-set response (OK/ERR/LOCAL INFILE): forward and we're done.
	if len(payload) > 0 && payload[0] == pktERR {
		masked, err := maskMySQLErrorPacket(ctx, payload, masker)
		if err != nil {
			if s.strictMasking {
				return false, false, fmt.Errorf("mysql: strict masking cannot safely decode ERR packet: %w", err)
			}
			masked = payload
		}
		if len(masked) >= maxPacket {
			if s.strictMasking {
				return false, false, errors.New("mysql: strict masking cannot frame masked ERR packet")
			}
			masked = payload
		}
		return false, true, writePacket(bw, seq, masked)
	}
	if len(payload) > 0 && payload[0] == pktLocalInfile {
		if s.strictMasking {
			return false, false, errors.New("mysql: strict masking rejects LOCAL INFILE uploads")
		}
		return false, true, writePacket(bw, seq, payload)
	}
	if len(payload) == 0 || payload[0] == pktOK {
		return false, true, writePacket(bw, seq, payload)
	}
	// Otherwise the first packet is the column count (lenenc int).
	colCount, _, ok := readLenEncInt(payload, 0)
	if !ok {
		if s.strictMasking {
			return false, false, errors.New("mysql: strict masking cannot parse result metadata")
		}
		return false, true, writePacket(bw, seq, payload)
	}
	if colCount > maxResultColumns {
		return false, false, fmt.Errorf("mysql: result set column count %d exceeds limit %d", colCount, maxResultColumns)
	}
	if err := writePacket(bw, seq, payload); err != nil {
		return false, false, err
	}

	cols := make([]mask.Column, 0, colCount)
	columnTypes := make([]byte, 0, colCount)
	for i := uint64(0); i < colCount; i++ {
		cseq, cpayload, full, err := readPacket(sb)
		if err != nil {
			return false, false, err
		}
		if full {
			if s.strictMasking {
				return false, false, errors.New("mysql: strict masking cannot inspect oversized result column metadata")
			}
			if err := writePacket(bw, cseq, cpayload); err != nil {
				return false, false, err
			}
			return false, true, forwardRest(sb, bw)
		}
		name, schema, orgTable, orgName, freeText := columnIdentity(cpayload)
		typ, typeOK := columnWireType(cpayload)
		if !typeOK {
			if request.kind == responseBinary && s.strictMasking {
				return false, false, errors.New("mysql: cannot decode prepared-statement result column type")
			}
			typ = 0x99 // explicit unknown sentinel; never reinterpret as GEOMETRY
		}
		cols = append(cols, mask.Column{
			Name: name, Path: orgName, ObjectID: s.objectID(schema, orgTable),
			Text: true, FreeText: freeText, TypeKind: mysqlTypeKind(typ),
		})
		columnTypes = append(columnTypes, typ)
		if err := writePacket(bw, cseq, cpayload); err != nil {
			return false, false, err
		}
	}

	// Cache the column layout for a later COM_STMT_FETCH, whose response contains binary rows
	// without repeating the result-set metadata.
	if request.kind == responseBinary {
		s.storePreparedResult(request.stmtID, cols, columnTypes)
	}

	// Pre-DEPRECATE_EOF protocols send an EOF after the column definitions.
	if !s.deprecateEOF() {
		eseq, epayload, _, err := readPacket(sb)
		if err != nil {
			return false, false, err
		}
		if err := writePacket(bw, eseq, epayload); err != nil {
			return false, false, err
		}
		// A cursor execute ends after column metadata. The EOF's CURSOR_EXISTS status tells
		// us not to wait for rows here; they arrive later in COM_STMT_FETCH responses.
		if request.kind == responseBinary && resultStatus(epayload, false)&statusCursorExists != 0 {
			return false, false, nil
		}
	}

	// Rows until the terminating EOF/OK.
	for {
		rseq, rpayload, full, err := readPacket(sb)
		if err != nil {
			return false, false, err
		}
		if full {
			if s.strictMasking {
				return false, false, errors.New("mysql: strict masking cannot inspect fragmented result rows")
			}
			if err := writePacket(bw, rseq, rpayload); err != nil {
				return false, false, err
			}
			return false, true, forwardRest(sb, bw)
		}
		if isTerminator(rpayload, s.deprecateEOF()) {
			more = resultStatus(rpayload, s.deprecateEOF())&statusMoreResults != 0
			return more, false, writePacket(bw, rseq, rpayload)
		}
		var newPayload []byte
		var ok bool
		if request.kind == responseBinary {
			newPayload, _, ok, err = maskBinaryRow(ctx, rpayload, cols, columnTypes, masker, s.collector)
		} else {
			newPayload, _, ok, err = maskTextRow(ctx, rpayload, cols, masker, s.collector)
		}
		if err != nil {
			return false, false, err
		}
		if !ok && s.strictMasking {
			return false, false, errors.New("mysql: strict masking cannot safely decode a result row")
		}
		if ok && len(newPayload) < maxPacket {
			rpayload = newPayload
			recorder.RecordOutput(len(rpayload))
		} else if ok && s.strictMasking {
			return false, false, errors.New("mysql: strict masking cannot frame the masked result row within the MySQL packet limit")
		}
		if err := writePacket(bw, rseq, rpayload); err != nil {
			return false, false, err
		}
	}
}

// maskMySQLErrorPacket masks the free-text message in a MySQL ERR packet while preserving the
// error code and optional SQLSTATE. Constraint and conversion errors can echo rejected values.
func maskMySQLErrorPacket(ctx context.Context, payload []byte, masker mask.Masker) ([]byte, error) {
	if len(payload) < 3 || payload[0] != pktERR {
		return nil, errors.New("mysql: malformed ERR packet")
	}
	messageOffset := 3
	if len(payload) > 3 && payload[3] == '#' {
		if len(payload) < 9 {
			return nil, errors.New("mysql: truncated ERR SQLSTATE")
		}
		messageOffset = 9
	}
	if messageOffset == len(payload) {
		return append([]byte(nil), payload...), nil
	}
	masked, err := masker.MaskRow(ctx, []mask.Column{{Name: "message", Path: "message", Text: true, FreeText: true}}, [][]byte{append([]byte(nil), payload[messageOffset:]...)})
	if err != nil {
		return nil, err
	}
	if len(masked) != 1 || masked[0] == nil {
		return nil, errors.New("mysql: invalid ERR message masking result")
	}
	out := make([]byte, 0, messageOffset+len(masked[0]))
	out = append(out, payload[:messageOffset]...)
	out = append(out, masked[0]...)
	return out, nil
}

func forwardRest(sb *bufio.Reader, bw *bufio.Writer) error {
	if err := bw.Flush(); err != nil {
		return err
	}
	_, err := io.Copy(bw, sb)
	if err != nil {
		return err
	}
	return bw.Flush()
}

// ---- protocol helpers ----

func readPacket(r *bufio.Reader) (seq byte, payload []byte, full bool, err error) {
	var hdr [4]byte
	if _, err = io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, false, err
	}
	n := int(hdr[0]) | int(hdr[1])<<8 | int(hdr[2])<<16
	seq = hdr[3]
	payload = make([]byte, n)
	if _, err = io.ReadFull(r, payload); err != nil {
		return 0, nil, false, err
	}
	return seq, payload, n == maxPacket, nil
}

func writePacket(w io.Writer, seq byte, payload []byte) error {
	n := len(payload)
	if _, err := w.Write([]byte{byte(n), byte(n >> 8), byte(n >> 16), seq}); err != nil {
		return err
	}
	_, err := w.Write(payload)
	return err
}

func readLenEncInt(p []byte, off int) (val uint64, n int, ok bool) {
	if off >= len(p) {
		return 0, 0, false
	}
	switch b := p[off]; {
	case b < 0xFB:
		return uint64(b), 1, true
	case b == 0xFC:
		if off+3 > len(p) {
			return 0, 0, false
		}
		return uint64(p[off+1]) | uint64(p[off+2])<<8, 3, true
	case b == 0xFD:
		if off+4 > len(p) {
			return 0, 0, false
		}
		return uint64(p[off+1]) | uint64(p[off+2])<<8 | uint64(p[off+3])<<16, 4, true
	case b == 0xFE:
		if off+9 > len(p) {
			return 0, 0, false
		}
		return binary.LittleEndian.Uint64(p[off+1 : off+9]), 9, true
	default: // 0xFB (NULL) / 0xFF are not valid lengths in this context
		return 0, 0, false
	}
}

func appendLenEncInt(b []byte, v uint64) []byte {
	switch {
	case v < 0xFB:
		return append(b, byte(v))
	case v <= 0xFFFF:
		return append(b, 0xFC, byte(v), byte(v>>8))
	case v <= 0xFFFFFF:
		return append(b, 0xFD, byte(v), byte(v>>8), byte(v>>16))
	default:
		var t [8]byte
		binary.LittleEndian.PutUint64(t[:], v)
		return append(append(b, 0xFE), t[:]...)
	}
}

// lenEncStrSpan returns the total bytes a lenenc string occupies at off. l is checked against
// len(p) before being converted to int: a wire-reported length far larger than the buffer itself
// (e.g. near uint64's max, from a truncated/corrupted 8-byte length field) would otherwise
// overflow int on conversion and wrap negative, making the off+total>len(p) bounds check below
// pass when it shouldn't — the caller then advances its offset by that negative "span" and panics
// on the next out-of-range slice read. No legitimate string length can exceed the remaining buffer.
func lenEncStrSpan(p []byte, off int) (int, bool) {
	l, n, ok := readLenEncInt(p, off)
	if !ok || l > uint64(len(p)) {
		return 0, false
	}
	total := n + int(l)
	if off+total > len(p) {
		return 0, false
	}
	return total, true
}

// columnName extracts the column name (5th lenenc string) from a PROTOCOL_41 column-definition packet.
func columnName(p []byte) string {
	name, _, _, _, _ := columnIdentity(p)
	return name
}

// nonFreeTextColumnTypes are MySQL COLUMN_DEFINITION41 wire "type" byte values (see
// https://dev.mysql.com/doc/dev/mysql-server/latest/page_protocol_basic_dt_integers.html /
// MYSQL_TYPE_* in mysql_com.h) whose text-format wire representation is a fixed, driver-decoded
// format — never free-form prose a PII detector should scan. Same rationale and consequence as
// nonFreeTextTypeOIDs in the Postgres engine: a detector confidently misclassifying an ordinary
// DATETIME/DECIMAL value as PII and redacting it produces a value the client's type decoder can no
// longer parse, corrupting the response rather than just over-redacting free text.
var nonFreeTextColumnTypes = map[byte]bool{
	0x00: true, // DECIMAL
	0x01: true, // TINY
	0x02: true, // SHORT
	0x03: true, // LONG
	0x04: true, // FLOAT
	0x05: true, // DOUBLE
	0x06: true, // NULL
	0x07: true, // TIMESTAMP
	0x08: true, // LONGLONG
	0x09: true, // INT24
	0x0a: true, // DATE
	0x0b: true, // TIME
	0x0c: true, // DATETIME
	0x0d: true, // YEAR
	0x0e: true, // NEWDATE
	0x10: true, // BIT
	0x11: true, // TIMESTAMP2
	0x12: true, // DATETIME2
	0x13: true, // TIME2
	0xf6: true, // NEWDECIMAL
	0xff: true, // GEOMETRY
}

// mysqlTypeKind maps only wire types with an unambiguous, text-protocol-safe replacement.
// MySQL has no distinct boolean wire type: TINYINT(1) shares the integer type code and safely
// uses the numeric-zero placeholder (also valid for false). UUIDs stored in ordinary CHAR/BINARY
// columns cannot be distinguished from other values. Those, BIT, and GEOMETRY stay
// TypeKindUnspecified rather than guessing.
func mysqlTypeKind(typ byte) mask.TypeKind {
	switch typ {
	case 0x00, // DECIMAL
		0x01, // TINY
		0x02, // SHORT
		0x03, // LONG
		0x04, // FLOAT
		0x05, // DOUBLE
		0x08, // LONGLONG
		0x09, // INT24
		0x0d, // YEAR
		0xf6: // NEWDECIMAL
		return mask.TypeKindNumeric
	case 0x0a, 0x0e: // DATE, NEWDATE
		return mask.TypeKindSQLDate
	case 0x07, 0x0c, 0x11, 0x12: // TIMESTAMP, DATETIME, TIMESTAMP2, DATETIME2
		return mask.TypeKindSQLDateTime
	case 0x0b, 0x13: // TIME, TIME2
		return mask.TypeKindSQLTime
	default:
		return mask.TypeKindUnspecified
	}
}

// columnIdentity extracts the column name, schema, org_table (the real, unaliased table name —
// distinct from the possibly-aliased "table" field), org_name (the real, unaliased column name —
// distinct from the possibly-aliased "name" field; see docs/PATH_LABEL_IDENTITY_GAPS_DESIGN.md's
// Gap A for why this matters: a query aliasing a column, e.g. "SELECT email AS contact_info", must
// still resolve a path-scoped label keyed on "email", not the display name "contact_info"), and
// free-text eligibility from a PROTOCOL_41 column-definition packet. Field order: catalog(0),
// schema(1), table(2, aliased), org_table(3, real name), name(4, aliased), org_name(5, real column
// name), then a fixed-size tail (length_of_fixed_fields lenenc, charset(2), column_length(4),
// type(1), flags(2), decimals(1), filler(2)) that carries the column's true wire type. Returns
// freeText=true (fail toward scanning) when the type byte can't be located, matching the
// pre-existing behavior for columns this parser can't fully decode. orgName falls back to name
// (the aliased display name) whenever it can't be decoded, so a caller keying a lookup on orgName
// degrades to today's alias-sensitive behavior rather than an empty lookup key.
func columnIdentity(p []byte) (name, schema, orgTable, orgName string, freeText bool) {
	freeText = true
	off := 0
	spans := make([]int, 0, 4)
	for i := 0; i < 4; i++ { // catalog, schema, table, org_table
		start := off
		span, ok := lenEncStrSpan(p, off)
		if !ok {
			return "", "", "", "", freeText
		}
		spans = append(spans, start)
		off += span
	}
	schema = lenEncStr(p, spans[1])
	orgTable = lenEncStr(p, spans[3])

	l, n, ok := readLenEncInt(p, off)
	if !ok || l > uint64(len(p)) {
		return "", "", "", "", freeText
	}
	off += n
	if off+int(l) > len(p) {
		return "", "", "", "", freeText
	}
	name = string(p[off : off+int(l)])
	off += int(l)
	orgName = name

	orgNameStart := off
	orgNameSpan, ok := lenEncStrSpan(p, off)
	if !ok {
		return name, schema, orgTable, orgName, freeText
	}
	if s := lenEncStr(p, orgNameStart); s != "" {
		orgName = s
	}
	off += orgNameSpan

	// length_of_fixed_fields (lenenc, always 0x0c per protocol) then charset(2) column_length(4).
	_, n, ok = readLenEncInt(p, off)
	if !ok {
		return name, schema, orgTable, orgName, freeText
	}
	off += n + 2 + 4
	if off >= len(p) {
		return name, schema, orgTable, orgName, freeText
	}
	freeText = !nonFreeTextColumnTypes[p[off]]
	return name, schema, orgTable, orgName, freeText
}

// columnWireType extracts the MYSQL_TYPE_* byte from a COLUMN_DEFINITION41 packet.
func columnWireType(p []byte) (byte, bool) {
	off := 0
	for i := 0; i < 6; i++ {
		span, ok := lenEncStrSpan(p, off)
		if !ok {
			return 0, false
		}
		off += span
	}
	fixedLen, n, ok := readLenEncInt(p, off)
	if !ok || fixedLen != 0x0c {
		return 0, false
	}
	off += n + 2 + 4
	if off >= len(p) {
		return 0, false
	}
	return p[off], true
}

// lenEncStr decodes the lenenc string starting at off, returning "" on any parse failure.
func lenEncStr(p []byte, off int) string {
	l, n, ok := readLenEncInt(p, off)
	if !ok || l > uint64(len(p)) {
		return ""
	}
	off += n
	if off+int(l) > len(p) {
		return ""
	}
	return string(p[off : off+int(l)])
}

// isTerminator reports whether a result-set packet is the closing EOF (classic) or OK (DEPRECATE_EOF).
// A text row never begins with 0xFE (that would encode a >16 MiB first field), so this is unambiguous.
func isTerminator(p []byte, deprecateEOF bool) bool {
	if len(p) == 0 || p[0] != pktEOF {
		return false
	}
	return deprecateEOF || len(p) < 9
}

// resultStatus extracts the status flags from a terminating EOF/OK packet (for SERVER_MORE_RESULTS).
func resultStatus(p []byte, deprecateEOF bool) uint16 {
	if len(p) == 0 || p[0] != pktEOF {
		return 0
	}
	if !deprecateEOF { // EOF: header(1) warnings(2) status(2)
		if len(p) >= 5 {
			return uint16(p[3]) | uint16(p[4])<<8
		}
		return 0
	}
	// OK: header(1) affected_rows(lenenc) last_insert_id(lenenc) status(2)
	off := 1
	_, n, ok := readLenEncInt(p, off)
	if !ok {
		return 0
	}
	off += n
	_, n, ok = readLenEncInt(p, off)
	if !ok {
		return 0
	}
	off += n
	if off+2 <= len(p) {
		return uint16(p[off]) | uint16(p[off+1])<<8
	}
	return 0
}

// maskTextRow decodes a text-protocol row, masks each field, and re-encodes it. ok=false signals
// the caller to forward the original packet unchanged (protocol-parse drift, safe by construction).
// err is non-nil only when the masker itself failed (e.g. mask.ErrMaskerUnavailable in strict mode)
// — the caller must abort rather than forward that row. Also returns the masked field values
// for content-free output-byte accounting without re-parsing the re-encoded packet.
func maskTextRow(ctx context.Context, payload []byte, cols []mask.Column, masker mask.Masker, collector sampleCollector) ([]byte, [][]byte, bool, error) {
	vals := make([][]byte, 0, len(cols))
	off := 0
	for off < len(payload) {
		if payload[off] == 0xFB { // NULL
			vals = append(vals, nil)
			off++
			continue
		}
		l, n, ok := readLenEncInt(payload, off)
		if !ok || l > uint64(len(payload)) {
			return nil, nil, false, nil
		}
		off += n
		if off+int(l) > len(payload) {
			return nil, nil, false, nil
		}
		v := make([]byte, l)
		copy(v, payload[off:off+int(l)])
		vals = append(vals, v)
		off += int(l)
	}

	mc := make([]mask.Column, len(vals))
	for i := range vals {
		if i < len(cols) {
			mc[i] = cols[i]
		} else {
			mc[i] = mask.Column{Text: true, FreeText: true}
		}
		if collector != nil && mc[i].FreeText && mc[i].ObjectID != "" && vals[i] != nil {
			collector.Observe(mc[i].ObjectID, mc[i].Path, string(vals[i]))
		}
	}
	masked, err := masker.MaskRow(ctx, mc, vals)
	if err != nil {
		return nil, nil, false, err
	}
	if len(masked) != len(vals) {
		return nil, nil, false, nil
	}

	out := make([]byte, 0, len(payload))
	for _, v := range masked {
		if v == nil {
			out = append(out, 0xFB)
			continue
		}
		out = appendLenEncInt(out, uint64(len(v)))
		out = append(out, v...)
	}
	return out, masked, true, nil
}

// binaryLenEncTypes are MySQL types encoded as length-encoded strings in binary rows.
var binaryLenEncTypes = map[byte]bool{
	0x00: true, // DECIMAL
	0x0f: true, // VARCHAR
	0x10: true, // BIT
	0xf5: true, // JSON
	0xf6: true, // NEWDECIMAL
	0xf7: true, // ENUM
	0xf8: true, // SET
	0xf9: true, // TINY_BLOB
	0xfa: true, // MEDIUM_BLOB
	0xfb: true, // LONG_BLOB
	0xfc: true, // BLOB
	0xfd: true, // VAR_STRING
	0xfe: true, // STRING
	0xff: true, // GEOMETRY
}

func binaryValueSpan(p []byte, off int, typ byte) (int, bool) {
	var fixed int
	switch typ {
	case 0x01:
		fixed = 1 // TINY
	case 0x02:
		fixed = 2 // SHORT
	case 0x03, 0x04, 0x09:
		fixed = 4 // LONG, FLOAT, INT24
	case 0x05, 0x08:
		fixed = 8 // DOUBLE, LONGLONG
	case 0x0d:
		fixed = 2 // YEAR
	}
	if fixed != 0 {
		if off+fixed > len(p) {
			return 0, false
		}
		return fixed, true
	}
	if binaryLenEncTypes[typ] {
		return lenEncStrSpan(p, off)
	}
	switch typ {
	case 0x06: // NULL
		return 0, true
	case 0x0a, 0x0e: // DATE / NEWDATE: length 0 or 4
		if off >= len(p) {
			return 0, false
		}
		n := int(p[off])
		if (n != 0 && n != 4) || off+1+n > len(p) {
			return 0, false
		}
		return 1 + n, true
	case 0x0b, 0x13: // TIME / TIME2: length 0, 8 or 12
		if off >= len(p) {
			return 0, false
		}
		n := int(p[off])
		if (n != 0 && n != 8 && n != 12) || off+1+n > len(p) {
			return 0, false
		}
		return 1 + n, true
	case 0x07, 0x0c, 0x11, 0x12: // TIMESTAMP / DATETIME variants: length 0, 4, 7 or 11
		if off >= len(p) {
			return 0, false
		}
		n := int(p[off])
		if (n != 0 && n != 4 && n != 7 && n != 11) || off+1+n > len(p) {
			return 0, false
		}
		return 1 + n, true
	default:
		return 0, false
	}
}

// encodeBinaryTypedPlaceholder converts the canonical text placeholder emitted by PathOverlay
// into the native MySQL binary-row representation for the column's wire type. It deliberately
// accepts only the exact placeholders associated with the supplied TypeKind; arbitrary text is
// never parsed or coerced into a numeric/date value.
func encodeBinaryTypedPlaceholder(typ byte, kind mask.TypeKind, value []byte) ([]byte, bool) {
	switch kind {
	case mask.TypeKindNumeric:
		if !bytes.Equal(value, []byte("0")) {
			return nil, false
		}
		switch typ {
		case 0x00, 0xf6: // DECIMAL / NEWDECIMAL: length-encoded string
			return append(appendLenEncInt([]byte(nil), 1), '0'), true
		case 0x01: // TINY
			return []byte{0}, true
		case 0x02, 0x0d: // SHORT / YEAR
			return []byte{0, 0}, true
		case 0x03, 0x04, 0x09: // LONG / FLOAT / INT24
			return []byte{0, 0, 0, 0}, true
		case 0x05, 0x08: // DOUBLE / LONGLONG
			return []byte{0, 0, 0, 0, 0, 0, 0, 0}, true
		default:
			return nil, false
		}
	case mask.TypeKindSQLDate:
		if !bytes.Equal(value, []byte("2000-01-01")) || (typ != 0x0a && typ != 0x0e) {
			return nil, false
		}
		// Binary DATE: length, year (little-endian), month, day.
		return []byte{4, 0xd0, 0x07, 1, 1}, true
	case mask.TypeKindSQLDateTime:
		if !bytes.Equal(value, []byte("2000-01-01 00:00:00")) {
			return nil, false
		}
		switch typ {
		case 0x07, 0x0c, 0x11, 0x12:
			// Binary TIMESTAMP/DATETIME: length, year, month, day, hour, minute, second.
			return []byte{7, 0xd0, 0x07, 1, 1, 0, 0, 0}, true
		default:
			return nil, false
		}
	case mask.TypeKindSQLTime:
		if !bytes.Equal(value, []byte("00:00:00")) || (typ != 0x0b && typ != 0x13) {
			return nil, false
		}
		// Binary TIME: length, sign, days, hours, minutes, seconds.
		return []byte{8, 0, 0, 0, 0, 0, 0, 0, 0}, true
	default:
		return nil, false
	}
}

// maskBinaryRow decodes a binary-protocol row, masks only free-text columns, and re-encodes it.
// Unknown types and malformed lengths return ok=false; strict mode rejects these rows upstream.
func maskBinaryRow(ctx context.Context, payload []byte, cols []mask.Column, types []byte, masker mask.Masker, collector sampleCollector) ([]byte, [][]byte, bool, error) {
	if len(payload) == 0 || payload[0] != 0x00 || len(cols) != len(types) {
		return nil, nil, false, nil
	}
	nullLen := (len(cols) + 7 + 2) / 8
	if 1+nullLen > len(payload) {
		return nil, nil, false, nil
	}
	bitmap := payload[1 : 1+nullLen]
	off := 1 + nullLen
	values := make([][]byte, len(cols))
	spans := make([]int, len(cols))
	for i := range cols {
		if bitmap[(i+2)/8]&(1<<uint((i+2)%8)) != 0 {
			continue
		}
		span, ok := binaryValueSpan(payload, off, types[i])
		if !ok {
			return nil, nil, false, nil
		}
		start := off
		if binaryLenEncTypes[types[i]] {
			// binaryValueSpan already validated this length-encoded span.
			l, n, _ := readLenEncInt(payload, off)
			values[i] = append([]byte(nil), payload[off+n:off+n+int(l)]...)
		} else {
			values[i] = append([]byte(nil), payload[off:off+span]...)
		}
		spans[i] = span
		off = start + span
	}
	if off != len(payload) {
		return nil, nil, false, nil
	}

	for i := range cols {
		if collector != nil && cols[i].FreeText && cols[i].ObjectID != "" && values[i] != nil {
			collector.Observe(cols[i].ObjectID, cols[i].Path, string(values[i]))
		}
	}
	// MaskRow may mutate values in place; snapshot originals to detect replacements.
	originals := make([][]byte, len(values))
	for i := range values {
		if values[i] != nil {
			originals[i] = append([]byte(nil), values[i]...)
		}
	}
	masked, err := masker.MaskRow(ctx, cols, values)
	if err != nil {
		return nil, nil, false, err
	}
	if len(masked) != len(values) {
		return nil, nil, false, nil
	}

	out := append([]byte{payload[0]}, bitmap...)
	off = 1 + nullLen
	for i := range masked {
		if values[i] == nil {
			if masked[i] != nil {
				return nil, nil, false, nil
			}
			continue
		}
		if masked[i] == nil {
			if !cols[i].FreeText {
				return nil, nil, false, nil
			}
			out[1+(i+2)/8] |= 1 << uint((i+2)%8)
			off += spans[i]
			continue
		}
		if !cols[i].FreeText {
			if bytes.Equal(masked[i], originals[i]) {
				out = append(out, payload[off:off+spans[i]]...)
				off += spans[i]
				continue
			}
			encoded, ok := encodeBinaryTypedPlaceholder(types[i], cols[i].TypeKind, masked[i])
			if !ok {
				return nil, nil, false, nil
			}
			out = append(out, encoded...)
			off += spans[i]
			continue
		}
		if binaryLenEncTypes[types[i]] {
			// Only free-text columns reach here; non-free-text columns continued above.
			out = appendLenEncInt(out, uint64(len(masked[i])))
			out = append(out, masked[i]...)
		} else {
			if len(masked[i]) != spans[i] {
				return nil, nil, false, nil
			}
			out = append(out, payload[off:off+spans[i]]...)
		}
		off += spans[i]
	}
	return out, masked, true, nil
}

// renderTextRow formats a row for readable unit-test assertions; session recording retains byte
// counts only and never receives this rendered content.
func renderTextRow(cols []mask.Column, values [][]byte) string {
	if len(values) == 0 {
		return ""
	}
	var b strings.Builder
	for i, v := range values {
		if i > 0 {
			b.WriteString(", ")
		}
		name := ""
		if i < len(cols) {
			name = cols[i].Name
		}
		if name == "" {
			name = fmt.Sprintf("col%d", i)
		}
		b.WriteString(name)
		b.WriteByte('=')
		if v == nil {
			b.WriteString("NULL")
		} else {
			b.Write(v)
		}
	}
	return b.String()
}
