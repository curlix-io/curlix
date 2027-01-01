// Package postgres implements the PostgreSQL v3 frontend/backend wire protocol as a masking proxy.
//
// Shape: the client connects to us; we dial the upstream DB. The client->server direction is
// forwarded verbatim (we never rewrite queries). The server->client direction is parsed message by
// message; RowDescription ('T') is tracked for column names/formats and DataRow ('D') values are run
// through the masker before being re-encoded and forwarded. Everything else (auth, errors, command
// completion) passes through unchanged in best-effort mode; strict mode rejects unparsed COPY/replication/
// function-call responses and unsupported binary-format DataRows rather than forwarding them unmasked.
// Binary bool, date/time, interval, timetz, UUID, selected numeric, JSON/JSONB, and bytea DataRows
// support confirmed path labels with native type-valid replacements; JSON content is inspectable. An additional auth-specific exception applies in both modes: AuthenticationSASL's mechanism list has
// "SCRAM-SHA-256-PLUS" stripped before forwarding — see stripSASLPlusMechanism for why.
//
// Client-side SSL: when the engine is built with a TLS config the proxy *terminates* the client's
// SSLRequest (answers 'S' and completes a TLS handshake), so the StartupMessage — and, in the
// credential-injection path, the session token sent as the cleartext password — travel encrypted.
// Without a TLS config the proxy declines SSL ('N'). GSSAPI encryption is always declined.
// The proxy still speaks plaintext to the upstream (the agent reaches the DB over the trusted
// in-network path); upstream TLS is a separate later addition.
package postgres

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"

	"github.com/curlix-io/curlix/internal/mask"
	"github.com/curlix-io/curlix/internal/statementgate"
	"github.com/curlix-io/curlix/internal/wire"
)

const (
	sslRequestCode    = 80877103
	gssRequestCode    = 80877104
	cancelRequestCode = 80877102

	// maxBackendMessageBytes bounds a single server->client message's payload. Postgres itself caps
	// any one field at 1 GiB ("invalid memory alloc request size"), so no legitimate row/column-
	// definition message can exceed this by much — but the wire length prefix is a raw uint32
	// (up to ~4 GiB) read directly off a connection to a real, trusted-in-network upstream that
	// could still be corrupted, buggy, or (via CURLIX_AGENT_UPSTREAM_TLS/verify-*) a MITM'd/compromised
	// endpoint. Without this cap, a single garbage length field triggers a multi-GiB allocation
	// attempt before io.ReadFull ever gets a chance to fail on the short read.
	maxBackendMessageBytes = 1 << 30
)

var errProtocol = errors.New("postgres: malformed message")

// Engine is the Postgres wire-proxy engine.
type Engine struct {
	// clientTLS, when non-nil, makes the proxy terminate client TLS (answer the SSLRequest with 'S'
	// and complete the handshake) instead of declining it. nil = decline SSL ('N').
	clientTLS *tls.Config
	// orgID scopes mask.Column.ObjectID for path-/table-aware masking labels (see
	// internal/pathlabel), mirroring mysql.Engine.orgID/WithOrgID. Empty disables that scoping
	// without otherwise affecting masking.
	orgID string
	// catalog resolves tableOIDs to (schema, table) names via a dedicated agent-owned connection
	// (see catalog.go) — nil leaves ObjectID unresolved.
	catalog *CatalogResolver
	// collector, when non-nil, receives every free-text column's pre-mask value keyed by its resolved
	// ObjectID/Path, feeding an AI classifier's sample buffer (internal/pathlabel/trafficsampler)
	// instead of requiring a second, dedicated read-only DSN to sample from (see
	// docs/AI_PATH_LABELLING_DESIGN.md §5.2). nil leaves this a no-op.
	collector     sampleCollector
	strictMasking bool
	classifier    *mask.Classifier
	gate          *statementgate.Gate
}

// sampleCollector matches trafficsampler.Buffer's Observe method — kept as a local interface so this
// package doesn't import internal/pathlabel/trafficsampler just for a method set.
type sampleCollector interface {
	Observe(objectID, fieldPath, value string)
}

// New returns a Postgres engine that declines client SSL (plaintext client link).
func New() *Engine { return &Engine{} }

// NewWithClientTLS returns a Postgres engine that terminates client TLS using cfg, so the startup
// handshake (and the injected-credential session token) is encrypted on the client link.
func NewWithClientTLS(cfg *tls.Config) *Engine { return &Engine{clientTLS: cfg} }

// WithOrgID returns a copy of the engine that scopes mask.Column.ObjectID to orgID for path-/
// table-aware masking labels (see internal/pathlabel). Call with "" to leave scoping disabled.
func (e *Engine) WithOrgID(orgID string) *Engine {
	c := *e
	c.orgID = orgID
	return &c
}

// WithStrictMasking returns a copy that rejects Postgres response paths that the wire proxy cannot
// inspect, rather than forwarding potentially unmasked data.
func (e *Engine) WithStrictMasking(strict bool) *Engine {
	c := *e
	c.strictMasking = strict
	return &c
}

// WithCatalogResolver returns a copy of the engine that resolves tableOID -> (schema, table)
// identity via resolver for every RowDescription, enabling PathOverlay for this connection. nil
// (the default) leaves ObjectID unresolved — the safe no-op this package has always had.
func (e *Engine) WithCatalogResolver(resolver *CatalogResolver) *Engine {
	c := *e
	c.catalog = resolver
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
func (*Engine) Name() string { return "postgres" }

// Proxy implements wire.Engine.
func (e *Engine) Proxy(ctx context.Context, client, upstream net.Conn, masker mask.Masker, recorder wire.Recorder) error {
	if masker == nil {
		masker = mask.Noop{}
	}
	if recorder == nil {
		recorder = wire.NoopRecorder{}
	}
	client, cr, err := negotiateStartup(client, e.clientTLS)
	if err != nil {
		return err
	}
	// Read-only: peeks the database name out of the StartupMessage without consuming any bytes from
	// cr, so the client->server verbatim-forwarding goroutine below still sees and relays every byte
	// unchanged. Needed because pg_class/pg_namespace are scoped per-database, so the catalog
	// resolver (when configured) must know which database this session is using. A peek failure
	// (unparseable/oversized StartupMessage) just leaves database == "", which resolveObjectID below
	// already treats as "no label available" — never an error.
	database := peekStartupDatabase(cr)

	errc := make(chan error, 2)
	// client -> server: forward verbatim (the StartupMessage and everything after are buffered in
	// cr), teeing only byte counts into the recorder (the request payload itself is never recorded).
	wire.SafeGo(errc, func() error {
		if e.gate != nil || e.strictMasking {
			return e.gatedClientToServerClient(ctx, cr, client, upstream, recorder, true)
		}
		_, err := io.Copy(upstream, io.TeeReader(cr, wire.RecorderInputWriter(recorder)))
		return err
	})
	// server -> client: parse + mask DataRows.
	wire.SafeGo(errc, func() error {
		return pipeBackendWithStrict(ctx, upstream, client, masker, recorder, e.objectIDFor(database), e.collector, e.strictMasking)
	})

	err = <-errc
	_ = client.Close()
	_ = upstream.Close()
	<-errc
	if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

// objectIDFor returns a function that resolves mask.Column.ObjectID and the real, unaliased column
// name for a (tableOID, attnum) pair within database, or nil when this engine has no orgID/catalog
// resolver configured — pipeBackend/pipeBackendReader treat a nil resolver the same as an
// unresolved lookup (empty ObjectID, columnName falling back to the wire's own name). Resolving the
// column name closes docs/PATH_LABEL_IDENTITY_GAPS_DESIGN.md's Gap A: RowDescription's own name
// field reflects any client-side alias ("SELECT email AS contact_info"), not the real column, so a
// path-scoped label confirmed on "email" would otherwise never match an aliased query.
func (e *Engine) objectIDFor(database string) objectIDResolver {
	if e.orgID == "" || e.catalog == nil || database == "" {
		return nil
	}
	return func(ctx context.Context, tableOID uint32, attnum int16) (objID, columnName string) {
		schema, table, ok := e.catalog.Resolve(ctx, database, tableOID)
		if !ok {
			return "", ""
		}
		objID = e.orgID + ":postgres:" + schema + ":" + table
		columnName, _ = e.catalog.ResolveColumn(ctx, database, tableOID, attnum)
		return objID, columnName
	}
}

// peekStartupDatabase best-effort extracts the "database" startup parameter from the StartupMessage
// cr is positioned at, using Peek so no bytes are consumed (cr must still yield the identical bytes
// to the verbatim client->server forwarding goroutine). Returns "" on any parse failure, a
// CancelRequest/SSLRequest/GSSENCRequest (negotiateStartup already consumes those before returning
// cr, so this only ever sees a real StartupMessage — but a wrong-version or oversized one still
// falls through to "" rather than erroring), or when "database" is absent (libpq's own default:
// the requested "user" value).
func peekStartupDatabase(cr *bufio.Reader) string {
	hdr, err := cr.Peek(8)
	if err != nil {
		return ""
	}
	length := binary.BigEndian.Uint32(hdr[0:4])
	version := binary.BigEndian.Uint32(hdr[4:8])
	if version != startupProtocolV3 || length < 8 || length > sniffStartupCap {
		return ""
	}
	full, err := cr.Peek(int(length))
	if err != nil {
		return ""
	}
	body := full[8:]
	parts := strings.Split(string(body), "\x00")
	var user string
	for i := 0; i+1 < len(parts); i += 2 {
		switch parts[i] {
		case "database":
			return parts[i+1]
		case "user":
			user = parts[i+1]
		}
	}
	return user
}

// ProxyInject implements wire.InjectingEngine: credential handoff (design phase 3). Rather than
// forwarding the client's auth verbatim, the agent terminates the client login locally (cleartext
// password = an opaque session token), resolves an upstream credential via resolve, and
// ORIGINATES its own upstream auth (trust / cleartext / md5 / SCRAM-SHA-256). The client never holds
// a credential the database would accept directly; after upstream auth succeeds, result rows are
// masked exactly as in the verbatim path.
func (e *Engine) ProxyInject(ctx context.Context, client, upstream net.Conn, masker mask.Masker, resolve wire.CredentialResolver, recorder wire.Recorder) error {
	if masker == nil {
		masker = mask.Noop{}
	}
	if recorder == nil {
		recorder = wire.NoopRecorder{}
	}
	if resolve == nil {
		return errors.New("postgres: credential injection requires a resolver")
	}
	client, cr, err := negotiateStartup(client, e.clientTLS)
	if err != nil {
		return err
	}
	startup, err := readStartupParams(cr)
	if err != nil {
		return err
	}
	token, err := requestClientPassword(client, cr)
	if err != nil {
		return err
	}
	cred, err := resolve(ctx, startup, token)
	if err != nil {
		// 28000 = invalid_authorization_specification: a clean "auth failed" for the native client.
		_ = writeClientError(client, "28000", "curlix: access denied for this session")
		return err
	}

	ur := bufio.NewReaderSize(upstream, 1<<16)
	if err := authenticateUpstream(upstream, ur, cred, startup["database"]); err != nil {
		_ = writeClientError(client, "28000", "curlix: upstream authentication failed")
		return err
	}
	if err := sendClientAuthOK(client); err != nil {
		return err
	}

	// The upstream credential's own Database (when set) is what the connection actually ends up
	// using — see authenticateUpstream's db-selection precedence — so prefer that over the client's
	// requested startup["database"] for catalog-lookup scoping.
	database := cred.Database
	if database == "" {
		database = startup["database"]
	}

	errc := make(chan error, 2)
	// client -> upstream: forward queries verbatim (startup + auth already consumed from cr).
	wire.SafeGo(errc, func() error {
		if e.gate != nil || e.strictMasking {
			return e.gatedClientToServerClient(ctx, cr, client, upstream, recorder, false)
		}
		_, err := io.Copy(upstream, io.TeeReader(cr, wire.RecorderInputWriter(recorder)))
		return err
	})
	// upstream -> client: parse + mask DataRows, reusing the reader that buffered the post-auth tail.
	wire.SafeGo(errc, func() error {
		return pipeBackendReaderWithStrict(ctx, ur, client, masker, recorder, e.objectIDFor(database), e.collector, e.strictMasking)
	})

	err = <-errc
	_ = client.Close()
	_ = upstream.Close()
	<-errc
	if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

// writeClientError sends a FATAL ErrorResponse to the native client (used when login is denied), so
// tools like psql/pgAdmin show a clean authentication failure instead of a dropped connection.
func writeClientError(w io.Writer, sqlstate, message string) error {
	var payload []byte
	add := func(field byte, val string) {
		payload = append(payload, field)
		payload = append(payload, val...)
		payload = append(payload, 0)
	}
	add('S', "FATAL")
	add('V', "FATAL")
	add('C', sqlstate)
	add('M', message)
	payload = append(payload, 0) // terminator
	return writeMessage(w, msgErrorResponse, payload)
}

// negotiateStartup consumes any leading SSLRequest / GSSENCRequest frames from the client. When
// clientTLS is non-nil an SSLRequest is *accepted* ('S') and the connection is upgraded to TLS;
// otherwise SSL is declined ('N'). GSSAPI encryption is always declined. It returns the (possibly
// TLS-wrapped) client connection and a buffered reader positioned at the StartupMessage — the first
// non-negotiation frame is prepended back so the caller can read/forward it intact.
func negotiateStartup(client net.Conn, clientTLS *tls.Config) (net.Conn, *bufio.Reader, error) {
	var hdr [8]byte
	for {
		if _, err := io.ReadFull(client, hdr[:]); err != nil {
			return nil, nil, err
		}
		length := binary.BigEndian.Uint32(hdr[0:4])
		code := binary.BigEndian.Uint32(hdr[4:8])
		if length == 8 && (code == sslRequestCode || code == gssRequestCode) {
			if code == sslRequestCode && clientTLS != nil {
				if _, err := client.Write([]byte{'S'}); err != nil {
					return nil, nil, err
				}
				tconn := tls.Server(client, clientTLS)
				if err := tconn.Handshake(); err != nil {
					return nil, nil, fmt.Errorf("postgres: client TLS handshake failed: %w", err)
				}
				client = tconn // subsequent reads/writes are encrypted
				continue       // read the StartupMessage (sent over TLS) next
			}
			// No TLS configured, or a GSSENCRequest: decline and wait for the next frame.
			if _, err := client.Write([]byte{'N'}); err != nil {
				return nil, nil, err
			}
			continue
		}
		// CancelRequest or a normal StartupMessage: not a negotiation frame. Prepend the 8 bytes we
		// already read so the caller sees the whole message, and hand back a buffered reader.
		cr := bufio.NewReaderSize(io.MultiReader(bytes.NewReader(append([]byte(nil), hdr[:]...)), client), 1<<16)
		return client, cr, nil
	}
}

// objectIDResolver resolves mask.Column.ObjectID and the real, unaliased column name for a
// RowDescription column's (tableOID, attnum) — see Engine.objectIDFor. nil means "not configured,"
// which parseRowDescription treats identically to tableOID == 0 (no backing table): ObjectID stays
// "" and Path falls back to the wire's own (possibly aliased) column name.
type objectIDResolver func(ctx context.Context, tableOID uint32, attnum int16) (objID, columnName string)

// pipeBackend reads typed backend messages from server, masks DataRows, and writes to client.
func pipeBackend(ctx context.Context, server io.Reader, client io.Writer, masker mask.Masker, recorder wire.Recorder, resolveObjectID objectIDResolver, collector sampleCollector) error {
	return pipeBackendReader(ctx, bufio.NewReaderSize(server, 1<<16), client, masker, recorder, resolveObjectID, collector)
}

func pipeBackendWithStrict(ctx context.Context, server io.Reader, client io.Writer, masker mask.Masker, recorder wire.Recorder, resolveObjectID objectIDResolver, collector sampleCollector, strict bool) error {
	return pipeBackendReaderWithStrict(ctx, bufio.NewReaderSize(server, 1<<16), client, masker, recorder, resolveObjectID, collector, strict)
}

// pipeBackendReader is pipeBackend over an already-buffered reader. The injection path uses it so
// the post-auth bytes the auth handshake left buffered in br are not lost.
func pipeBackendReader(ctx context.Context, br *bufio.Reader, client io.Writer, masker mask.Masker, recorder wire.Recorder, resolveObjectID objectIDResolver, collector sampleCollector) error {
	return pipeBackendReaderWithStrict(ctx, br, client, masker, recorder, resolveObjectID, collector, false)
}

func pipeBackendReaderWithStrict(ctx context.Context, br *bufio.Reader, client io.Writer, masker mask.Masker, recorder wire.Recorder, resolveObjectID objectIDResolver, collector sampleCollector, strict bool) error {
	bw := bufio.NewWriterSize(client, 1<<16)
	var cols []mask.Column
	header := make([]byte, 5)
	for {
		if _, err := io.ReadFull(br, header); err != nil {
			_ = bw.Flush()
			return err
		}
		typ := header[0]
		length := binary.BigEndian.Uint32(header[1:5]) // length includes itself (4), excludes type
		if length < 4 || length > maxBackendMessageBytes {
			return errProtocol
		}
		payload := make([]byte, int(length)-4)
		if _, err := io.ReadFull(br, payload); err != nil {
			_ = bw.Flush()
			return err
		}

		switch typ {
		case 'H', 'W', 'd', 'V': // COPY streams and FunctionCallResponse are not decoded into DataRows.
			if strict {
				if err := bw.Flush(); err != nil {
					return err
				}
				if err := writeClientError(client, "0A000", "curlix: COPY/replication streams and function-call results are not supported in strict masking mode"); err != nil {
					return err
				}
				return fmt.Errorf("postgres: strict masking rejects an unparsed COPY/replication/function-call response")
			}
		case msgAuthentication:
			payload = stripSASLPlusMechanism(payload)
		case msgErrorResponse, 'N': // ErrorResponse / NoticeResponse may echo sensitive values.
			masked, err := maskDiagnosticFields(ctx, payload, masker)
			if err != nil {
				if errors.Is(err, mask.ErrMaskerUnavailable) {
					return err
				}
				if strict {
					return fmt.Errorf("postgres: strict masking cannot safely decode diagnostic response: %w", err)
				}
				break
			}
			payload = masked
		case 'A': // NotificationResponse carries an arbitrary application payload.
			masked, err := maskNotificationPayload(ctx, payload, masker)
			if err != nil {
				if errors.Is(err, mask.ErrMaskerUnavailable) {
					return err
				}
				if strict {
					return fmt.Errorf("postgres: strict masking cannot safely decode notification payload: %w", err)
				}
				break
			}
			payload = masked
		case 'T': // RowDescription
			if strict {
				if err := validateTextRowDescription(payload); err != nil {
					return fmt.Errorf("postgres: strict masking rejects unsupported RowDescription: %w", err)
				}
			}
			cols = parseRowDescription(ctx, payload, resolveObjectID)
		case 'D': // DataRow
			if strict {
				if err := validateDataRowPayload(payload, len(cols)); err != nil {
					return fmt.Errorf("postgres: strict masking rejects malformed or mismatched DataRow: %w", err)
				}
			}
			masked, _, err := maskDataRow(ctx, payload, cols, masker, collector)
			if err != nil {
				if errors.Is(err, mask.ErrMaskerUnavailable) {
					return err
				}
				if strict {
					return fmt.Errorf("postgres: strict masking cannot safely decode DataRow: %w", err)
				}
				// Protocol-parse drift: safe by construction, forward the original bytes unmasked.
				break
			}
			payload = masked
			recorder.RecordOutput(len(payload))
		}

		if err := writeMessage(bw, typ, payload); err != nil {
			return err
		}
		// Flush at a query boundary (ReadyForQuery) or whenever the read buffer is drained, to keep
		// interactive latency low without flushing on every row.
		if typ == 'Z' || br.Buffered() == 0 {
			if err := bw.Flush(); err != nil {
				return err
			}
		}
	}
}

// stripSASLPlusMechanism removes "SCRAM-SHA-256-PLUS" from an AuthenticationSASL ('R', subtype 10)
// mechanism list before it reaches the native client. Everything else in the server->client stream
// passes through byte-for-byte (see the package doc comment) — this is the one exception, and it
// exists because this proxy always terminates client TLS and upstream TLS as two independent TLS
// sessions (see negotiateStartup and agent.upstreamTLSPolicy). SCRAM-SHA-256-PLUS's channel-binding
// proof (tls-server-end-point) is cryptographically tied to a *specific* TLS session; a client
// computing it against the client<->proxy certificate can never satisfy a server checking it against
// the proxy<->server certificate. Forwarding PLUS verbatim would let a client pick a mechanism this
// split-TLS proxy can never make work, turning a real client-side setting (channel_binding=require)
// into a hard, confusing auth failure. Stripping it here just leaves plain SCRAM-SHA-256 (no channel
// binding) on the list, which the verbatim path already forwards and relays correctly today. Any
// other message type, and any AuthenticationSASL that doesn't include PLUS, is returned unchanged.
func stripSASLPlusMechanism(payload []byte) []byte {
	const authSASLPlus = "SCRAM-SHA-256-PLUS"
	if len(payload) < 4 || binary.BigEndian.Uint32(payload[0:4]) != authSASL {
		return payload
	}
	body := payload[4:]
	if !bytes.Contains(body, []byte(authSASLPlus+"\x00")) {
		return payload
	}
	mechanisms := strings.Split(string(body), "\x00")
	out := append([]byte(nil), payload[0:4]...)
	for _, m := range mechanisms {
		if m == "" || m == authSASLPlus {
			continue
		}
		out = append(out, m...)
		out = append(out, 0)
	}
	out = append(out, 0) // list terminator
	return out
}

func writeMessage(w io.Writer, typ byte, payload []byte) error {
	var hdr [5]byte
	hdr[0] = typ
	binary.BigEndian.PutUint32(hdr[1:5], uint32(len(payload)+4))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.Write(payload)
	return err
}

// nonFreeTextTypeOIDs are well-known Postgres built-in type OIDs (see pg_type.dat / the "OID"
// column of https://www.postgresql.org/docs/current/datatype-oid.html) whose text-format wire
// representation is a fixed, driver-decoded format — never free-form prose a PII detector should
// scan. A free-text PII detector (Presidio DATE_TIME et al.) confidently misclassifying an ordinary
// timestamp/numeric/uuid value and redacting it produces a value the client's type decoder can no
// longer parse (e.g. psycopg2 raising "unable to parse date"), corrupting the response rather than
// just over-redacting — this is a protocol-correctness bug, not a masking-precision tradeoff, so
// these types are excluded from scanning unconditionally rather than via a configurable allowlist.
// 19 (name) is Postgres's internal catalog-identifier type: pg_class.relname, pg_namespace.nspname,
// pg_proc.proname, etc. — table/column/function/role names. The Query schema explorer queries
// these system catalogs over this same masked connection to list tables/columns/functions; a table
// name is structural metadata, never user data, and must never be run through a free-text PII
// detector (a real false positive hit this: "access_request_rules" scored as an NRP/nationality-
// religious-political entity and got redacted to "[redacted]" in the explorer sidebar — corrupting
// schema browsing itself, not protecting anything).
// binaryTextTypeOIDs lists PostgreSQL types whose binary send representation is raw UTF-8
// text, so the byte-oriented masker can inspect and replace them without type-specific decoding.
// Bool, date/time, UUID (OID 2950), and selected numeric OIDs are handled separately: PathOverlay
// may return a canonical textual placeholder, which maskDataRow converts to the native binary form.
var binaryTextTypeOIDs = map[uint32]bool{
	25:   true, // text
	1042: true, // bpchar
	1043: true, // varchar
}

var nonFreeTextTypeOIDs = map[uint32]bool{
	16:   true, // bool
	17:   true, // bytea (opaque bytes; not eligible for content detection)
	19:   true, // name
	20:   true, // int8
	21:   true, // int2
	23:   true, // int4
	26:   true, // oid
	700:  true, // float4
	701:  true, // float8
	1082: true, // date
	1083: true, // time
	1114: true, // timestamp
	1184: true, // timestamptz
	1186: true, // interval
	1266: true, // timetz
	1700: true, // numeric
	2950: true, // uuid
}

// postgresTypeKind maps selected Postgres built-in types to mask.TypeKind, letting PathOverlay
// substitute a type-valid placeholder for a *confirmed* label's redaction request on these columns
// instead of unconditionally skipping them — see docs/PATH_LABEL_IDENTITY_GAPS_DESIGN.md's Gap B.
// Deliberately a strict subset of nonFreeTextTypeOIDs, not a 1:1 mapping: 19 (name) is
// Postgres's internal catalog-identifier type (never real user data, so redacting it is never the
// right behavior regardless of any label). JSON/JSONB are handled as inspectable structured text
// with a JSON-valid null placeholder for confirmed labels. Every OID present here MUST have a corresponding entry
// in PathOverlay's replacement logic: scalar kinds use typeValidPlaceholder, while JSON uses the
// explicit JSON-valid null replacement in profileAction.
var postgresTypeKind = map[uint32]mask.TypeKind{
	16:   mask.TypeKindBool,
	20:   mask.TypeKindNumeric,
	21:   mask.TypeKindNumeric,
	23:   mask.TypeKindNumeric,
	26:   mask.TypeKindNumeric,
	700:  mask.TypeKindNumeric,
	701:  mask.TypeKindNumeric,
	1082: mask.TypeKindSQLDate,     // date
	1083: mask.TypeKindSQLTime,     // time
	1114: mask.TypeKindSQLDateTime, // timestamp
	1184: mask.TypeKindSQLDateTime, // timestamptz
	1186: mask.TypeKindNumeric,     // interval: zero is a valid interval
	1266: mask.TypeKindSQLTimeTZ,   // timetz: retain an explicit UTC offset
	1700: mask.TypeKindNumeric,
	2950: mask.TypeKindUUID,
	17:   mask.TypeKindBytes, // bytea: opaque bytes; confirmed labels redact to empty bytea
	114:  mask.TypeKindJSON,
	3802: mask.TypeKindJSON,
}

// postgresBinaryDateTimeTypeOIDs are built-in PostgreSQL date/time values whose binary
// representations can safely carry the canonical PathOverlay zero placeholders.
var postgresBinaryDateTimeTypeOIDs = map[uint32]bool{
	1082: true, // date
	1083: true, // time
	1114: true, // timestamp
	1184: true, // timestamptz
	1186: true, // interval
	1266: true, // timetz
}

// postgresBinaryBoolTypeOIDs are built-in PostgreSQL bool values with a one-byte binary encoding.
var postgresBinaryBoolTypeOIDs = map[uint32]bool{
	16: true, // bool
}

// postgresBinaryByteaTypeOIDs are opaque byte strings. They can be replaced by an empty bytea,
// but are never sent to text PII detectors because arbitrary binary content is not safe text.
var postgresBinaryByteaTypeOIDs = map[uint32]bool{
	17: true, // bytea
}

// postgresBinaryNumericTypeOIDs are built-in PostgreSQL numeric types with fixed or documented
// binary encodings that this proxy can safely replace with numeric zero.
var postgresBinaryNumericTypeOIDs = map[uint32]bool{
	20:   true, // int8
	21:   true, // int2
	23:   true, // int4
	26:   true, // oid (uint32)
	700:  true, // float4
	701:  true, // float8
	1700: true, // numeric
}

// postgresBinaryJSONTypeOIDs are built-in PostgreSQL JSON types whose binary send formats
// contain UTF-8 JSON text. jsonb has a leading version byte that is validated and restored.
var postgresBinaryJSONTypeOIDs = map[uint32]bool{
	114:  true, // json
	3802: true, // jsonb
}

// parseRowDescription extracts column names, text/binary format, free-text eligibility, and — when
// resolveObjectID is non-nil — path-scoped-label identity plus the real, unaliased column name (see
// Engine.objectIDFor and docs/PATH_LABEL_IDENTITY_GAPS_DESIGN.md's Gap A) from a 'T' message
// payload. tableOID == 0 (no backing table, e.g. a computed/derived column) always skips
// resolution, the same way mysql's state.objectID treats an empty org_table.
func parseRowDescription(ctx context.Context, p []byte, resolveObjectID objectIDResolver) []mask.Column {
	if len(p) < 2 {
		return nil
	}
	n := int(binary.BigEndian.Uint16(p[0:2]))
	off := 2
	cols := make([]mask.Column, 0, n)
	for i := 0; i < n; i++ {
		end := indexZero(p, off)
		if end < 0 {
			break
		}
		name := string(p[off:end])
		off = end + 1
		// tableOID(4) colAttr(2) typeOID(4) typeSize(2) typeMod(4) formatCode(2) = 18 bytes
		if off+18 > len(p) {
			break
		}
		tableOID := binary.BigEndian.Uint32(p[off : off+4])
		colAttr := int16(binary.BigEndian.Uint16(p[off+4 : off+6]))
		typeOID := binary.BigEndian.Uint32(p[off+6 : off+10])
		formatCode := binary.BigEndian.Uint16(p[off+16 : off+18])
		off += 18
		var objID string
		path := name // falls back to the wire's own (possibly aliased) name when unresolved
		if resolveObjectID != nil && tableOID != 0 {
			var realName string
			objID, realName = resolveObjectID(ctx, tableOID, colAttr)
			if realName != "" {
				path = realName
			}
		}
		cols = append(cols, mask.Column{
			Name:         name,
			Path:         path,
			ObjectID:     objID,
			Text:         formatCode == 0 || (formatCode == 1 && (binaryTextTypeOIDs[typeOID] || typeOID == 16 || typeOID == 17 || typeOID == 2950 || postgresBinaryNumericTypeOIDs[typeOID] || postgresBinaryDateTimeTypeOIDs[typeOID] || postgresBinaryJSONTypeOIDs[typeOID])),
			BinaryFormat: formatCode == 1,
			TypeOID:      typeOID,
			FreeText:     !nonFreeTextTypeOIDs[typeOID],
			TypeKind:     postgresTypeKind[typeOID],
		})
	}
	return cols
}

// maskNotificationPayload masks the arbitrary payload in a PostgreSQL NotificationResponse while
// preserving the backend PID and channel name.
func maskNotificationPayload(ctx context.Context, payload []byte, masker mask.Masker) ([]byte, error) {
	if len(payload) < 6 {
		return nil, errProtocol
	}
	channelEnd := bytes.IndexByte(payload[4:], 0)
	if channelEnd < 0 {
		return nil, errProtocol
	}
	valueStart := 4 + channelEnd + 1
	valueEnd := bytes.IndexByte(payload[valueStart:], 0)
	if valueEnd < 0 || valueStart+valueEnd != len(payload)-1 {
		return nil, errProtocol
	}
	value := payload[valueStart : valueStart+valueEnd]
	masked, err := masker.MaskRow(ctx, []mask.Column{{Name: "payload", Path: "payload", Text: true, FreeText: true}}, [][]byte{append([]byte(nil), value...)})
	if err != nil {
		return nil, err
	}
	if len(masked) != 1 || masked[0] == nil {
		return nil, errProtocol
	}
	out := make([]byte, 0, valueStart+len(masked[0])+1)
	out = append(out, payload[:valueStart]...)
	out = append(out, masked[0]...)
	out = append(out, 0)
	return out, nil
}

// maskDiagnosticFields masks the free-text fields of ErrorResponse/NoticeResponse messages. Server
// diagnostics can echo query literals or rejected values, so they must not bypass the same content
// masker used for DataRows. Structural fields (severity, SQLSTATE, positions, object names) remain
// unchanged.
func maskDiagnosticFields(ctx context.Context, payload []byte, masker mask.Masker) ([]byte, error) {
	if len(payload) == 0 {
		return nil, errProtocol
	}
	out := make([]byte, 0, len(payload))
	for off := 0; off < len(payload); {
		code := payload[off]
		off++
		if code == 0 {
			if off != len(payload) {
				return nil, errProtocol
			}
			return append(out, 0), nil
		}
		end := bytes.IndexByte(payload[off:], 0)
		if end < 0 {
			return nil, errProtocol
		}
		value := payload[off : off+end]
		off += end + 1
		name := diagnosticFieldName(code)
		if name != "" && len(value) > 0 {
			masked, err := masker.MaskRow(ctx, []mask.Column{{Name: name, Path: name, Text: true, FreeText: true}}, [][]byte{append([]byte(nil), value...)})
			if err != nil {
				return nil, err
			}
			if len(masked) != 1 || masked[0] == nil {
				return nil, errProtocol
			}
			value = masked[0]
		}
		out = append(out, code)
		out = append(out, value...)
		out = append(out, 0)
	}
	return nil, errProtocol
}

func diagnosticFieldName(code byte) string {
	switch code {
	case 'M':
		return "message"
	case 'D':
		return "detail"
	case 'H':
		return "hint"
	case 'q':
		return "internal_query"
	case 'W':
		return "where"
	default:
		return ""
	}
}

// validateTextRowDescription rejects malformed metadata and binary-format columns whose wire
// representation is not raw text understood by the byte-oriented masker. Only text, bpchar, and
// varchar are safe to inspect without type-specific binary decoding. Supported typed scalar OIDs
// (bool, date/time, UUID, and selected numerics) have dedicated native placeholder encoders.
func validateTextRowDescription(p []byte) error {
	if len(p) < 2 {
		return errProtocol
	}
	n := int(binary.BigEndian.Uint16(p[:2]))
	off := 2
	for i := 0; i < n; i++ {
		end := indexZero(p, off)
		if end < 0 {
			return errProtocol
		}
		off = end + 1
		if off+18 > len(p) {
			return errProtocol
		}
		formatCode := binary.BigEndian.Uint16(p[off+16 : off+18])
		typeOID := binary.BigEndian.Uint32(p[off+6 : off+10])
		if formatCode > 1 {
			return errors.New("unsupported column format code")
		}
		if formatCode == 1 && !binaryTextTypeOIDs[typeOID] && typeOID != 16 && typeOID != 17 && typeOID != 2950 && !postgresBinaryNumericTypeOIDs[typeOID] && !postgresBinaryDateTimeTypeOIDs[typeOID] && !postgresBinaryJSONTypeOIDs[typeOID] {
			return errors.New("unsupported binary-format column type")
		}
		off += 18
	}
	if off != len(p) {
		return errProtocol
	}
	return nil
}

// validateDataRowPayload validates every field boundary and the column count before strict-mode
// masking. It also rejects trailing bytes that maskDataRow's compatibility parser intentionally
// ignores in best-effort mode.
func validateDataRowPayload(p []byte, expectedColumns int) error {
	if len(p) < 2 {
		return errProtocol
	}
	n := int(binary.BigEndian.Uint16(p[:2]))
	if n != expectedColumns {
		return errProtocol
	}
	off := 2
	for i := 0; i < n; i++ {
		if off+4 > len(p) {
			return errProtocol
		}
		fieldLen := int32(binary.BigEndian.Uint32(p[off : off+4]))
		off += 4
		if fieldLen < -1 {
			return errProtocol
		}
		if fieldLen >= 0 {
			if int(fieldLen) > len(p)-off {
				return errProtocol
			}
			off += int(fieldLen)
		}
	}
	if off != len(p) {
		return errProtocol
	}
	return nil
}

// maskDataRow decodes a 'D' payload, runs the masker, and re-encodes it. Also returns the masked
// field values for content-free output-byte accounting without re-parsing the re-encoded payload.
func maskDataRow(ctx context.Context, p []byte, cols []mask.Column, masker mask.Masker, collector sampleCollector) ([]byte, [][]byte, error) {
	if len(p) < 2 {
		return p, nil, nil
	}
	n := int(binary.BigEndian.Uint16(p[0:2]))
	off := 2
	row := make([][]byte, n)
	for i := 0; i < n; i++ {
		if off+4 > len(p) {
			return nil, nil, errProtocol
		}
		flen := int32(binary.BigEndian.Uint32(p[off : off+4]))
		off += 4
		if flen < 0 {
			row[i] = nil
			continue
		}
		if off+int(flen) > len(p) {
			return nil, nil, errProtocol
		}
		v := make([]byte, flen)
		copy(v, p[off:off+int(flen)])
		row[i] = v
		off += int(flen)
	}

	mc := make([]mask.Column, n)
	for i := 0; i < n; i++ {
		if i < len(cols) {
			mc[i] = cols[i]
		} else {
			mc[i] = mask.Column{Text: true, FreeText: true} // unknown column on protocol drift: treat as text
		}
	}
	originalRow := make([][]byte, len(row))
	maskInput := make([][]byte, len(row))
	for i := range row {
		if row[i] != nil {
			originalRow[i] = append([]byte(nil), row[i]...)
			maskInput[i] = append([]byte(nil), row[i]...)
		}
		if i < len(cols) && cols[i].BinaryFormat && postgresBinaryJSONTypeOIDs[cols[i].TypeOID] && row[i] != nil {
			decoded, ok := decodePostgresBinaryJSON(cols[i].TypeOID, row[i])
			if !ok {
				return nil, nil, errProtocol
			}
			row[i] = decoded
			maskInput[i] = append([]byte(nil), decoded...)
		}
		if i < len(cols) && cols[i].TypeKind == mask.TypeKindJSON && row[i] != nil && !json.Valid(row[i]) {
			return nil, nil, errProtocol
		}
		if collector != nil && mc[i].FreeText && mc[i].ObjectID != "" && row[i] != nil {
			collector.Observe(mc[i].ObjectID, mc[i].Path, string(row[i]))
		}
	}
	masked, err := masker.MaskRow(ctx, mc, row)
	if err != nil {
		return nil, nil, err
	}
	if len(masked) != n {
		return nil, nil, errProtocol
	}
	// PathOverlay returns canonical text placeholders. The per-column type OID is retained
	// alongside the parsed column metadata so replacements can be re-encoded without guessing.
	for i := range masked {
		if i >= len(cols) || masked[i] == nil {
			continue
		}
		if bytes.Equal(masked[i], maskInput[i]) {
			if cols[i].BinaryFormat && postgresBinaryJSONTypeOIDs[cols[i].TypeOID] {
				masked[i] = originalRow[i]
			}
			continue
		}
		if cols[i].TypeKind == mask.TypeKindJSON {
			if !json.Valid(masked[i]) {
				return nil, nil, errProtocol
			}
			if cols[i].BinaryFormat {
				encoded, ok := encodePostgresBinaryJSON(cols[i].TypeOID, masked[i])
				if !ok {
					return nil, nil, errProtocol
				}
				masked[i] = encoded
			}
			continue
		}
		if !cols[i].BinaryFormat {
			continue
		}
		if binaryTextTypeOIDs[cols[i].TypeOID] {
			// Binary format for text/bpchar/varchar is raw text bytes; replacement is already valid.
			continue
		}
		if postgresBinaryDateTimeTypeOIDs[cols[i].TypeOID] {
			encoded, ok := encodePostgresBinaryDateTime(cols[i].TypeOID, masked[i])
			if !ok {
				return nil, nil, errProtocol
			}
			masked[i] = encoded
			continue
		}
		if postgresBinaryByteaTypeOIDs[cols[i].TypeOID] {
			// bytea's binary representation is the raw byte sequence; an empty byte slice is
			// a valid zero-length bytea replacement.
			continue
		}
		if postgresBinaryBoolTypeOIDs[cols[i].TypeOID] {
			encoded, ok := encodePostgresBinaryBool(masked[i])
			if !ok {
				return nil, nil, errProtocol
			}
			masked[i] = encoded
			continue
		}
		if cols[i].TypeKind == mask.TypeKindUUID {
			encoded, ok := encodePostgresBinaryUUID(masked[i])
			if !ok {
				return nil, nil, errProtocol
			}
			masked[i] = encoded
			continue
		}
		if !postgresBinaryNumericTypeOIDs[cols[i].TypeOID] {
			return nil, nil, errProtocol
		}
		encoded, ok := encodePostgresBinaryNumeric(cols[i].TypeOID, masked[i])
		if !ok {
			return nil, nil, errProtocol
		}
		masked[i] = encoded
	}

	out := make([]byte, 0, len(p))
	var num [2]byte
	binary.BigEndian.PutUint16(num[:], uint16(n))
	out = append(out, num[:]...)
	var l [4]byte
	for i := 0; i < n; i++ {
		if masked[i] == nil {
			binary.BigEndian.PutUint32(l[:], 0xFFFFFFFF) // -1 = NULL
			out = append(out, l[:]...)
			continue
		}
		binary.BigEndian.PutUint32(l[:], uint32(len(masked[i])))
		out = append(out, l[:]...)
		out = append(out, masked[i]...)
	}
	return out, masked, nil
}

// decodePostgresBinaryJSON exposes JSON text from PostgreSQL's binary JSON encodings.
// json carries UTF-8 JSON directly; jsonb prefixes it with version byte 1.
func decodePostgresBinaryJSON(typeOID uint32, value []byte) ([]byte, bool) {
	switch typeOID {
	case 114:
		if !json.Valid(value) {
			return nil, false
		}
		return append([]byte(nil), value...), true
	case 3802:
		if len(value) < 2 || value[0] != 1 || !json.Valid(value[1:]) {
			return nil, false
		}
		return append([]byte(nil), value[1:]...), true
	default:
		return nil, false
	}
}

// encodePostgresBinaryJSON restores the native binary JSON representation after masking.
func encodePostgresBinaryJSON(typeOID uint32, value []byte) ([]byte, bool) {
	if !json.Valid(value) {
		return nil, false
	}
	switch typeOID {
	case 114:
		return append([]byte(nil), value...), true
	case 3802:
		return append([]byte{1}, value...), true
	default:
		return nil, false
	}
}

// encodePostgresBinaryDateTime converts PathOverlay's canonical epoch placeholders to
// PostgreSQL's native date/time binary representations (all are zero at the 2000 epoch).
func encodePostgresBinaryDateTime(typeOID uint32, value []byte) ([]byte, bool) {
	switch typeOID {
	case 1082: // date: int32 days since 2000-01-01
		if !bytes.Equal(value, []byte("2000-01-01")) {
			return nil, false
		}
		return []byte{0, 0, 0, 0}, true
	case 1083: // time: int64 microseconds since midnight
		if !bytes.Equal(value, []byte("00:00:00")) {
			return nil, false
		}
		return []byte{0, 0, 0, 0, 0, 0, 0, 0}, true
	case 1114: // timestamp: int64 microseconds since 2000-01-01
		if !bytes.Equal(value, []byte("2000-01-01 00:00:00")) {
			return nil, false
		}
		return []byte{0, 0, 0, 0, 0, 0, 0, 0}, true
	case 1184: // timestamptz: int64 microseconds since 2000-01-01 UTC
		if !bytes.Equal(value, []byte("2000-01-01 00:00:00")) {
			return nil, false
		}
		return []byte{0, 0, 0, 0, 0, 0, 0, 0}, true
	case 1186: // interval: int64 microseconds, int32 days, int32 months
		if !bytes.Equal(value, []byte("0")) {
			return nil, false
		}
		return make([]byte, 16), true
	case 1266: // timetz: int64 microseconds since midnight, int32 seconds west of UTC
		if !bytes.Equal(value, []byte("00:00:00+00")) {
			return nil, false
		}
		return make([]byte, 12), true
	default:
		return nil, false
	}
}

// encodePostgresBinaryBool converts PathOverlay's canonical false placeholder to PostgreSQL's
// one-byte binary bool representation.
func encodePostgresBinaryBool(value []byte) ([]byte, bool) {
	if !bytes.Equal(value, []byte("false")) {
		return nil, false
	}
	return []byte{0}, true
}

// encodePostgresBinaryNumeric converts the exact PathOverlay numeric-zero placeholder into
// the native binary representation for the supported built-in PostgreSQL numeric OIDs.
func encodePostgresBinaryNumeric(typeOID uint32, value []byte) ([]byte, bool) {
	if !bytes.Equal(value, []byte("0")) {
		return nil, false
	}
	switch typeOID {
	case 21: // int2
		return []byte{0, 0}, true
	case 23, 26: // int4, oid
		return []byte{0, 0, 0, 0}, true
	case 20: // int8
		return []byte{0, 0, 0, 0, 0, 0, 0, 0}, true
	case 700: // float4
		return []byte{0, 0, 0, 0}, true // IEEE-754 positive zero
	case 701: // float8
		return []byte{0, 0, 0, 0, 0, 0, 0, 0}, true // IEEE-754 positive zero
	case 1700: // numeric: ndigits=0, weight=0, positive sign, dscale=0
		return []byte{0, 0, 0, 0, 0, 0, 0, 0}, true
	default:
		return nil, false
	}
}

// encodePostgresBinaryUUID converts a canonical textual UUID placeholder into PostgreSQL's
// fixed 16-byte binary UUID representation. It accepts only the canonical 8-4-4-4-12 form.
func encodePostgresBinaryUUID(value []byte) ([]byte, bool) {
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return nil, false
	}
	hexValue := make([]byte, 0, 32)
	for i, b := range value {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			continue
		}
		if !((b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')) {
			return nil, false
		}
		hexValue = append(hexValue, b)
	}
	out := make([]byte, 16)
	for i := range out {
		hi, lo := hexNibble(hexValue[i*2]), hexNibble(hexValue[i*2+1])
		out[i] = hi<<4 | lo
	}
	return out, true
}

func hexNibble(b byte) byte {
	if b >= '0' && b <= '9' {
		return b - '0'
	}
	if b >= 'a' && b <= 'f' {
		return b - 'a' + 10
	}
	return b - 'A' + 10
}

// renderRow formats a row for readable unit-test assertions; session recording retains byte counts
// only and never receives this rendered content.
func renderRow(cols []mask.Column, values [][]byte) string {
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

func indexZero(p []byte, from int) int {
	for i := from; i < len(p); i++ {
		if p[i] == 0 {
			return i
		}
	}
	return -1
}
