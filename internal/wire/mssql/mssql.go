// Package mssql implements a Microsoft SQL Server TDS wire-protocol
// masking proxy (TDS 7.x tabular results).
//
// Scope, honestly bounded:
//   - Client LOGIN7 auth is forwarded verbatim (like the
//     Postgres/MySQL verbatim paths). In strict mode the PRELOGIN
//     exchange is negotiated by the agent: when the client asks for
//     encryption and the server supports it, both hops are
//     TLS-terminated (encapsulated handshake, then raw TLS records)
//     so the session stays inspectable; otherwise encryption is
//     advertised as unsupported/off and the session stays plaintext.
//     Strict masking still rejects unparseable response streams and
//     encrypted sessions it did not negotiate.
//   - SQLBatch statements are decoded (UCS-2) and RPC procedure names
//     plus embedded UCS-2 text runs are extracted, so the statement
//     gate can hold/block them before they reach the upstream.
//   - Server COLMETADATA/ROW (and NBCROW) values for the common
//     character types (BIGVARCHAR/BIGCHAR/BIGNVARCHAR/BIGNCHAR) are
//     masked through the configured masker; other supported fixed and
//     nullable types are length-skipped. Unknown tokens/types pass
//     through in best-effort mode and are rejected in strict mode.
package mssql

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
	"unicode/utf16"

	"github.com/curlix-io/curlix/internal/mask"
	"github.com/curlix-io/curlix/internal/statementgate"
	"github.com/curlix-io/curlix/internal/wire"
)

// TDS packet types.
const (
	pktSQLBatch  = 1
	pktRPC       = 3
	pktResponse  = 4
	pktAttention = 6
	pktLogin7    = 16
	pktPreLogin  = 18
)

const (
	statusEOM   = 0x01
	maxPacket   = 1 << 20
	maxMessage  = 64 << 20
	headerBytes = 8
)

// Engine is the MSSQL wire-proxy engine.
type Engine struct {
	strictMasking bool
	gate          *statementgate.Gate
	classifier    *mask.Classifier
	clientTLS     *tls.Config
	upstreamTLS   *tls.Config
}

// New returns an MSSQL engine.
func New() *Engine { return &Engine{} }

// WithStrictMasking returns a copy that rejects response streams it
// cannot parse for masking rather than forwarding them.
func (e *Engine) WithStrictMasking(strict bool) *Engine {
	c := *e
	c.strictMasking = strict
	return &c
}

// WithStatementGate returns a copy that holds/blocks risky statements
// before forwarding. nil disables the gate.
func (e *Engine) WithStatementGate(gate *statementgate.Gate) *Engine {
	c := *e
	c.gate = gate
	return &c
}

// WithClassifier sets the column classifier for the strict-mode
// derived-statement guard. Nil means defaults only.
func (e *Engine) WithClassifier(clf *mask.Classifier) *Engine {
	c := *e
	c.classifier = clf
	return &c
}

// Name implements wire.Engine.
func (*Engine) Name() string { return "mssql" }

// Proxy implements wire.Engine.
func (e *Engine) Proxy(ctx context.Context, client, upstream net.Conn, masker mask.Masker, recorder wire.Recorder) error {
	if masker == nil {
		masker = mask.Noop{}
	}
	if recorder == nil {
		recorder = wire.NoopRecorder{}
	}
	clientConn, upstreamConn := client, upstream
	clientReader := bufio.NewReaderSize(client, 1<<16)
	upstreamReader := bufio.NewReaderSize(upstream, 1<<16)
	if e.strictMasking {
		var err error
		clientConn, upstreamConn, clientReader, upstreamReader, err = e.negotiateStrictPrelogin(ctx, client, upstream)
		if err != nil {
			return err
		}
	}
	errc := make(chan error, 2)
	wire.SafeGo(errc, func() error { return e.clientToServer(ctx, clientReader, upstreamConn, recorder) })
	wire.SafeGo(errc, func() error {
		return e.serverToClient(ctx, upstreamReader, clientConn, masker, recorder)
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

type message struct {
	typ     byte
	payload []byte
	spid    uint16
	raw     [][]byte // original packets, for verbatim forwarding
}

// readMessage reassembles one TDS message from its packets.
func readMessage(r *bufio.Reader) (*message, error) {
	var msg *message
	for {
		hdr := make([]byte, headerBytes)
		if _, err := io.ReadFull(r, hdr); err != nil {
			return nil, err
		}
		length := int(binary.BigEndian.Uint16(hdr[2:4]))
		if length < headerBytes || length > maxPacket {
			return nil, fmt.Errorf("mssql: bad packet length %d", length)
		}
		body := make([]byte, length-headerBytes)
		if _, err := io.ReadFull(r, body); err != nil {
			return nil, err
		}
		if msg == nil {
			msg = &message{typ: hdr[0], spid: binary.BigEndian.Uint16(hdr[4:6])}
		}
		msg.payload = append(msg.payload, body...)
		if len(msg.payload) > maxMessage {
			return nil, errors.New("mssql: message too large")
		}
		msg.raw = append(msg.raw, append(hdr, body...))
		if hdr[1]&statusEOM != 0 {
			return msg, nil
		}
	}
}

// writeMessage chunks payload into TDS packets of at most 4096 bytes.
func writeMessage(w io.Writer, typ byte, spid uint16, payload []byte) error {
	const chunk = 4096 - headerBytes
	packetID := byte(1)
	for {
		n := len(payload)
		last := true
		if n > chunk {
			n = chunk
			last = false
		}
		hdr := make([]byte, headerBytes)
		hdr[0] = typ
		if last {
			hdr[1] = statusEOM
		}
		binary.BigEndian.PutUint16(hdr[2:4], uint16(headerBytes+n))
		binary.BigEndian.PutUint16(hdr[4:6], spid)
		hdr[6] = packetID
		packetID++
		if _, err := w.Write(hdr); err != nil {
			return err
		}
		if n > 0 {
			if _, err := w.Write(payload[:n]); err != nil {
				return err
			}
		}
		payload = payload[n:]
		if last {
			return nil
		}
	}
}

func (e *Engine) clientToServer(ctx context.Context, r *bufio.Reader, upstream io.Writer, recorder wire.Recorder) error {
	for {
		msg, err := readMessage(r)
		if err != nil {
			return err
		}
		recorder.RecordInput(len(msg.payload))
		if e.gate != nil || e.strictMasking {
			for _, stmt := range Statements(msg.typ, msg.payload) {
				if e.strictMasking && mask.DerivedSensitive(stmt, e.classifier) {
					wire.RecordDenied(recorder, "strict_lineage")
					return errors.New("mssql: strict masking rejects statement derived from a sensitive column")
				}
				if e.gate == nil {
					continue
				}
				if err := e.gate.Check(ctx, "mssql", stmt); err != nil {
					wire.RecordDenied(recorder, "statement_gate")
					return err
				}
			}
		}
		if e.strictMasking && msg.typ == pktPreLogin {
			if !isPreloginPayload(msg.payload) {
				// A prelogin packet that is not a prelogin option
				// list is an encapsulated TLS handshake record.
				// Strict masking cannot inspect an encrypted
				// session, so refuse it instead of forwarding or
				// rewriting bytes inside the handshake.
				wire.RecordDenied(recorder, "strict_masking")
				return errors.New("mssql: strict masking rejects TDS encryption (configure the client for no encryption)")
			}
			// Advertise encryption as unsupported so the session
			// stays plaintext and maskable.
			if err := writeMessage(upstream, msg.typ, msg.spid, rewritePreloginEncryption(msg.payload, encryptNotSup)); err != nil {
				return err
			}
			continue
		}
		for _, pkt := range msg.raw {
			if _, err := upstream.Write(pkt); err != nil {
				return err
			}
		}
	}
}

const (
	encryptOff    = 0
	encryptOn     = 1
	encryptNotSup = 2
	encryptReq    = 3
)

// rewritePreloginEncryption sets the ENCRYPTION option (token 0x01)
// in a PRELOGIN payload to value. Malformed payloads pass through
// unchanged; strict response masking still fails closed later.
func rewritePreloginEncryption(payload []byte, value byte) []byte {
	out := append([]byte(nil), payload...)
	for i := 0; i+5 <= len(out); i += 5 {
		token := out[i]
		if token == 0xFF {
			break
		}
		off := int(binary.BigEndian.Uint16(out[i+1 : i+3]))
		length := int(binary.BigEndian.Uint16(out[i+3 : i+5]))
		if token == 0x01 && length >= 1 && off >= 0 && off < len(out) {
			out[off] = value
			return out
		}
	}
	return out
}

// isPreloginPayload reports whether payload is a well-formed PRELOGIN
// option list carrying VERSION and ENCRYPTION. The server's prelogin
// reply arrives as a response packet (type 4), not a prelogin packet,
// so the reply is recognized by shape on the first server message
// only; a login/result token stream does not parse as this shape.
func isPreloginPayload(payload []byte) bool {
	var seen [8]bool
	end := 0
	for i := 0; ; i += 5 {
		if i >= len(payload) {
			return false
		}
		token := payload[i]
		if token == 0xFF {
			break
		}
		if token > 7 || seen[token] || i+5 > len(payload) {
			return false
		}
		seen[token] = true
		off := int(binary.BigEndian.Uint16(payload[i+1 : i+3]))
		length := int(binary.BigEndian.Uint16(payload[i+3 : i+5]))
		if off+length > len(payload) {
			return false
		}
		if token == 0x00 && length != 6 {
			return false
		}
		if token == 0x01 && (length != 1 || payload[off] > encryptReq) {
			return false
		}
		if off+length > end {
			end = off + length
		}
	}
	return seen[0x00] && seen[0x01] && end == len(payload)
}

func (e *Engine) serverToClient(ctx context.Context, r *bufio.Reader, client io.Writer, masker mask.Masker, recorder wire.Recorder) error {
	first := true
	for {
		msg, err := readMessage(r)
		if err != nil {
			return err
		}
		recorder.RecordOutput(len(msg.payload))
		isFirst := first
		first = false
		if e.strictMasking && msg.typ == pktPreLogin && !isPreloginPayload(msg.payload) {
			wire.RecordDenied(recorder, "strict_masking")
			return errors.New("mssql: strict masking rejects TDS encryption (configure the client for no encryption)")
		}
		if e.strictMasking && isPreloginPayload(msg.payload) &&
			(msg.typ == pktPreLogin || (isFirst && msg.typ == pktResponse)) {
			if err := writeMessage(client, msg.typ, msg.spid, rewritePreloginEncryption(msg.payload, encryptOff)); err != nil {
				return err
			}
			continue
		}
		if msg.typ != pktResponse {
			for _, pkt := range msg.raw {
				if _, err := client.Write(pkt); err != nil {
					return err
				}
			}
			continue
		}
		masked, err := MaskResponse(ctx, msg.payload, masker)
		if err != nil {
			if e.strictMasking {
				wire.RecordDenied(recorder, "strict_masking")
				return fmt.Errorf("mssql: strict masking rejects unparseable response: %w", err)
			}
			for _, pkt := range msg.raw {
				if _, err := client.Write(pkt); err != nil {
					return err
				}
			}
			continue
		}
		if err := writeMessage(client, msg.typ, msg.spid, masked); err != nil {
			return err
		}
	}
}

// Statements extracts gateable statement text from a client message:
// the SQLBatch text, or for RPC the procedure name plus embedded
// UCS-2 text runs (which include sp_executesql's statement parameter).
func Statements(typ byte, payload []byte) []string {
	body := skipAllHeaders(payload)
	switch typ {
	case pktSQLBatch:
		if s := strings.TrimSpace(decodeUCS2(body)); s != "" {
			return []string{s}
		}
	case pktRPC:
		var out []string
		if len(body) >= 2 {
			if binary.LittleEndian.Uint16(body[:2]) == 0xFFFF {
				// ProcID form; name unknown, text runs still gated below.
			} else {
				n := int(binary.LittleEndian.Uint16(body[:2]))
				if len(body) >= 2+2*n {
					if name := strings.TrimSpace(decodeUCS2(body[2 : 2+2*n])); name != "" {
						out = append(out, "EXEC "+name)
					}
				}
			}
		}
		for _, run := range ucs2Runs(body) {
			if len(run) >= 12 && !strings.HasPrefix(run, "EXEC ") {
				out = append(out, run)
			}
		}
		return out
	}
	return nil
}

// skipAllHeaders strips the ALL_HEADERS block when present.
func skipAllHeaders(payload []byte) []byte {
	if len(payload) < 4 {
		return payload
	}
	total := int(binary.LittleEndian.Uint32(payload[:4]))
	if total >= 4 && total <= len(payload) {
		return payload[total:]
	}
	return payload
}

func decodeUCS2(b []byte) string {
	u := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		u = append(u, binary.LittleEndian.Uint16(b[i:i+2]))
	}
	return string(utf16.Decode(u))
}

func encodeUCS2(s string) []byte {
	u := utf16.Encode([]rune(s))
	out := make([]byte, 0, len(u)*2)
	var tmp [2]byte
	for _, c := range u {
		binary.LittleEndian.PutUint16(tmp[:], c)
		out = append(out, tmp[:]...)
	}
	return out
}

// ucs2Runs finds printable UCS-2LE runs (for RPC parameter text).
func ucs2Runs(b []byte) []string {
	var out []string
	var cur []uint16
	flush := func() {
		if len(cur) >= 6 {
			out = append(out, string(utf16.Decode(cur)))
		}
		cur = nil
	}
	for i := 0; i+1 < len(b); i += 2 {
		c := binary.LittleEndian.Uint16(b[i : i+2])
		if c >= 0x20 && c < 0xD800 {
			cur = append(cur, c)
		} else {
			flush()
		}
	}
	flush()
	return out
}

// --- response token stream masking -------------------------------------------

type column struct {
	name    string
	typ     byte
	maxLen  int  // declared max length in bytes (character types)
	unicode bool // UCS-2 encoded values
	text    bool // maskable character type
}

// fixedTypeLen maps fixed-length TDS types to value byte lengths.
var fixedTypeLen = map[byte]int{
	0x1F: 0, // NULLTYPE
	0x30: 1, // INT1
	0x32: 1, // BIT
	0x34: 2, // INT2
	0x38: 4, // INT4
	0x3A: 4, // DATETIM4
	0x3B: 4, // FLT4
	0x3C: 8, // MONEY
	0x3D: 8, // DATETIME
	0x3E: 8, // FLT8
	0x7A: 4, // MONEY4
	0x7F: 8, // INT8
}

// nullableTypeLen: type-info carries one length byte; row values are
// length-prefixed with one byte (0 = NULL).
var nullableTypes = map[byte]bool{
	0x26: true, // INTN
	0x68: true, // BITN
	0x6D: true, // FLTN
	0x6E: true, // MONEYN
	0x6F: true, // DATETIMN
}

// charTypes: type-info is maxLen LE16 + 5-byte collation; row values
// are length-prefixed LE16 (0xFFFF = NULL).
var charTypes = map[byte]bool{
	0xA7: true, // BIGVARCHAR
	0xAF: true, // BIGCHAR
	0xE7: true, // BIGNVARCHAR
	0xEF: true, // BIGNCHAR
}

func isUnicodeType(typ byte) bool { return typ == 0xE7 || typ == 0xEF }

// MaskResponse masks character values in ROW/NBCROW tokens of one
// tabular-result payload. It returns an error on any token/type it
// cannot safely parse; callers decide strict vs best-effort.
func MaskResponse(ctx context.Context, payload []byte, masker mask.Masker) ([]byte, error) {
	var out bytes.Buffer
	var cols []column
	r := &reader{b: payload}
	for r.remaining() > 0 {
		token, _ := r.byte_() // remaining() > 0 guarantees one byte
		switch token {
		case 0x81: // COLMETADATA
			raw, parsed, err := parseColMetadata(r)
			if err != nil {
				return nil, err
			}
			cols = parsed
			out.WriteByte(token)
			out.Write(raw)
		case 0xD1: // ROW
			row, err := maskRow(ctx, r, cols, masker, nil)
			if err != nil {
				return nil, err
			}
			out.WriteByte(token)
			out.Write(row)
		case 0xD2: // NBCROW: null bitmap, then non-null values
			if cols == nil {
				return nil, errors.New("NBCROW without COLMETADATA")
			}
			bitmap, err := r.bytes((len(cols) + 7) / 8)
			if err != nil {
				return nil, err
			}
			row, err := maskRow(ctx, r, cols, masker, bitmap)
			if err != nil {
				return nil, err
			}
			out.WriteByte(token)
			out.Write(bitmap)
			out.Write(row)
		case 0xFD, 0xFE, 0xFF: // DONE / DONEPROC / DONEINPROC
			raw, err := r.bytes(12)
			if err != nil {
				return nil, err
			}
			out.WriteByte(token)
			out.Write(raw)
		case 0xAE: // FEATUREEXTACK: (feature id, LE32 length, data)*, 0xFF terminator
			start := r.off
			for {
				feature, err := r.byte_()
				if err != nil {
					return nil, err
				}
				if feature == 0xFF {
					break
				}
				n, err := r.le32()
				if err != nil {
					return nil, err
				}
				if _, err := r.bytes(int(n)); err != nil {
					return nil, err
				}
			}
			out.WriteByte(token)
			out.Write(r.b[start:r.off])
		case 0xE4: // SESSIONSTATE: LE32 length + that many bytes
			start := r.off
			n, err := r.le32()
			if err != nil {
				return nil, err
			}
			if _, err := r.bytes(int(n)); err != nil {
				return nil, err
			}
			out.WriteByte(token)
			out.Write(r.b[start:r.off])
		case 0x79: // RETURNSTATUS
			raw, err := r.bytes(4)
			if err != nil {
				return nil, err
			}
			out.WriteByte(token)
			out.Write(raw)
		default:
			// Length-prefixed tokens (ERROR/INFO/ENVCHANGE/LOGINACK/
			// ORDER/TABNAME/COLINFO/RETURNVALUE/feature ext ack...):
			// copy verbatim when the length fits.
			raw, err := r.lengthPrefixed()
			if err != nil {
				return nil, fmt.Errorf("unsupported token 0x%02x", token)
			}
			out.WriteByte(token)
			out.Write(raw)
		}
	}
	return out.Bytes(), nil
}

func parseColMetadata(r *reader) ([]byte, []column, error) {
	start := r.off
	count, err := r.le16()
	if err != nil {
		return nil, nil, err
	}
	if count == 0xFFFF {
		return r.b[start:r.off], nil, nil
	}
	cols := make([]column, 0, count)
	for i := 0; i < int(count); i++ {
		if _, err := r.bytes(4); err != nil { // user type
			return nil, nil, err
		}
		if _, err := r.bytes(2); err != nil { // flags
			return nil, nil, err
		}
		typ, err := r.byte_()
		if err != nil {
			return nil, nil, err
		}
		col := column{typ: typ, unicode: isUnicodeType(typ), text: charTypes[typ]}
		switch {
		case charTypes[typ]:
			maxLen, err := r.le16()
			if err != nil {
				return nil, nil, err
			}
			col.maxLen = int(maxLen)
			if _, err := r.bytes(5); err != nil { // collation
				return nil, nil, err
			}
		case nullableTypes[typ]:
			if _, err := r.byte_(); err != nil { // max length byte
				return nil, nil, err
			}
		case fixedTypeLen[typ] >= 0 && isFixedType(typ):
			// no type-info
		default:
			return nil, nil, fmt.Errorf("unsupported column type 0x%02x", typ)
		}
		nameLen, err := r.byte_()
		if err != nil {
			return nil, nil, err
		}
		nameBytes, err := r.bytes(int(nameLen) * 2)
		if err != nil {
			return nil, nil, err
		}
		col.name = decodeUCS2(nameBytes)
		cols = append(cols, col)
	}
	return r.b[start:r.off], cols, nil
}

func isFixedType(typ byte) bool {
	_, ok := fixedTypeLen[typ]
	return ok
}

// maskRow reads one row's values, masks text columns, re-encodes.
// bitmap non-nil marks NULL columns (NBCROW) that carry no bytes.
func maskRow(ctx context.Context, r *reader, cols []column, masker mask.Masker, bitmap []byte) ([]byte, error) {
	if cols == nil {
		return nil, errors.New("ROW without COLMETADATA")
	}
	type value struct {
		raw  []byte // full wire encoding including length prefix
		text string
		null bool
	}
	values := make([]value, len(cols))
	maskCols := make([]mask.Column, len(cols))
	row := make([][]byte, len(cols))
	for i, col := range cols {
		maskCols[i] = mask.Column{Name: col.name, Text: col.text, FreeText: col.text, TypeOID: uint32(col.typ)}
		if bitmap != nil && bitmap[i/8]>>(uint(i)%8)&1 == 1 {
			values[i].null = true
			continue
		}
		switch {
		case charTypes[col.typ]:
			n, err := r.le16()
			if err != nil {
				return nil, err
			}
			if n == 0xFFFF {
				values[i].null = true
				values[i].raw = []byte{0xFF, 0xFF}
				continue
			}
			b, err := r.bytes(int(n))
			if err != nil {
				return nil, err
			}
			if col.unicode {
				values[i].text = decodeUCS2(b)
			} else {
				values[i].text = string(b)
			}
			row[i] = []byte(values[i].text)
		case nullableTypes[col.typ]:
			n, err := r.byte_()
			if err != nil {
				return nil, err
			}
			b, err := r.bytes(int(n))
			if err != nil {
				return nil, err
			}
			values[i].raw = append([]byte{n}, b...)
			values[i].null = n == 0
		default: // fixed
			b, err := r.bytes(fixedTypeLen[col.typ])
			if err != nil {
				return nil, err
			}
			values[i].raw = b
		}
	}
	masked, err := masker.MaskRow(ctx, maskCols, row)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	for i, col := range cols {
		if bitmap != nil && values[i].null && values[i].raw == nil {
			continue // NBCROW null: no bytes on the wire
		}
		if !charTypes[col.typ] || values[i].null {
			out.Write(values[i].raw)
			continue
		}
		text := string(masked[i])
		var b []byte
		if col.unicode {
			b = encodeUCS2(text)
		} else {
			b = []byte(text)
		}
		if col.maxLen > 0 && col.maxLen != 0xFFFF && len(b) > col.maxLen {
			b = b[:col.maxLen]
			if col.unicode && len(b)%2 == 1 {
				b = b[:len(b)-1]
			}
		}
		var lenBuf [2]byte
		binary.LittleEndian.PutUint16(lenBuf[:], uint16(len(b)))
		out.Write(lenBuf[:])
		out.Write(b)
	}
	return out.Bytes(), nil
}

type reader struct {
	b   []byte
	off int
}

func (r *reader) remaining() int { return len(r.b) - r.off }

func (r *reader) bytes(n int) ([]byte, error) {
	if n < 0 || r.off+n > len(r.b) {
		return nil, io.ErrUnexpectedEOF
	}
	b := r.b[r.off : r.off+n]
	r.off += n
	return b, nil
}

func (r *reader) byte_() (byte, error) {
	b, err := r.bytes(1)
	if err != nil {
		return 0, err
	}
	return b[0], nil
}

func (r *reader) le16() (uint16, error) {
	b, err := r.bytes(2)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint16(b), nil
}

func (r *reader) le32() (uint32, error) {
	b, err := r.bytes(4)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint32(b), nil
}

// lengthPrefixed reads a LE16 length + that many bytes, returning both.
func (r *reader) lengthPrefixed() ([]byte, error) {
	start := r.off
	n, err := r.le16()
	if err != nil {
		return nil, err
	}
	if _, err := r.bytes(int(n)); err != nil {
		return nil, err
	}
	return r.b[start:r.off], nil
}
