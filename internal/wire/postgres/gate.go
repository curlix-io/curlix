package postgres

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"strings"

	"github.com/curlix-io/curlix/internal/mask"
	"github.com/curlix-io/curlix/internal/statementgate"
	"github.com/curlix-io/curlix/internal/wire"
)

// WithStatementGate returns a copy that holds/blocks risky statements
// (simple Query 'Q' and extended Parse 'P') for local approval before
// forwarding them upstream. nil disables the gate (verbatim forwarding).
// A rejected/expired/blocked statement closes the session fail-closed;
// it is never forwarded.
func (e *Engine) WithStatementGate(gate *statementgate.Gate) *Engine {
	c := *e
	c.gate = gate
	return &c
}

// gatedClientToServer forwards client messages verbatim, except that
// Query/Parse statements pass the statement gate first. When
// includeStartup is true the untyped StartupMessage frame is forwarded
// first (verbatim-auth path); the injection path has already consumed it.
func (e *Engine) gatedClientToServer(ctx context.Context, cr *bufio.Reader, upstream io.Writer, recorder wire.Recorder, includeStartup bool) error {
	return e.gatedClientToServerClient(ctx, cr, nil, upstream, recorder, includeStartup)
}

// gatedClientToServerClient is gatedClientToServer with the client
// connection available so a strict-mode lineage rejection can be
// reported as a clean ErrorResponse instead of a dropped session.
func (e *Engine) gatedClientToServerClient(ctx context.Context, cr *bufio.Reader, client io.Writer, upstream io.Writer, recorder wire.Recorder, includeStartup bool) error {
	if includeStartup {
		var hdr [4]byte
		if _, err := io.ReadFull(cr, hdr[:]); err != nil {
			return err
		}
		length := int(binary.BigEndian.Uint32(hdr[:]))
		if length < 8 || length > 1<<20 {
			return fmt.Errorf("postgres: bad startup length %d", length)
		}
		body := make([]byte, length-4)
		if _, err := io.ReadFull(cr, body); err != nil {
			return err
		}
		recorder.RecordInput(length)
		if _, err := upstream.Write(hdr[:]); err != nil {
			return err
		}
		if _, err := upstream.Write(body); err != nil {
			return err
		}
	}
	for {
		var hdr [5]byte
		if _, err := io.ReadFull(cr, hdr[:]); err != nil {
			return err
		}
		length := int(binary.BigEndian.Uint32(hdr[1:5]))
		if length < 4 || length > maxBackendMessageBytes {
			return fmt.Errorf("postgres: bad client message length %d", length)
		}
		payload := make([]byte, length-4)
		if _, err := io.ReadFull(cr, payload); err != nil {
			return err
		}
		recorder.RecordInput(5 + len(payload))
		if stmt, ok := clientStatement(hdr[0], payload); ok {
			if e.strictMasking && mask.DerivedSensitive(stmt, e.classifier) {
				wire.RecordDenied(recorder, "strict_lineage")
				if client != nil {
					_ = writeClientError(client, "0A000", "curlix: strict masking cannot redact a result derived from a sensitive column; select the column directly")
				}
				return fmt.Errorf("postgres: strict masking rejects statement derived from a sensitive column")
			}
			if e.gate != nil {
				if err := e.gate.Check(ctx, "postgres", stmt); err != nil {
					wire.RecordDenied(recorder, "statement_gate")
					return err
				}
			}
		}
		if _, err := upstream.Write(hdr[:]); err != nil {
			return err
		}
		if len(payload) > 0 {
			if _, err := upstream.Write(payload); err != nil {
				return err
			}
		}
	}
}

// clientStatement extracts the SQL text from a Query ('Q': query
// cstring) or Parse ('P': statement-name cstring, query cstring, ...)
// frontend message.
func clientStatement(typ byte, payload []byte) (string, bool) {
	switch typ {
	case 'Q':
		s := cstring(payload)
		return s, strings.TrimSpace(s) != ""
	case 'P':
		rest := payload
		name := cstring(rest)
		if len(name)+1 > len(rest) {
			return "", false
		}
		s := cstring(rest[len(name)+1:])
		return s, strings.TrimSpace(s) != ""
	}
	return "", false
}

func cstring(b []byte) string {
	if i := indexZero(b, 0); i >= 0 {
		return string(b[:i])
	}
	return string(b)
}

// WithClassifier sets the column classifier (customer mask.columns
// rules + defaults) the strict-mode derived-statement guard uses.
// Nil means defaults only.
func (e *Engine) WithClassifier(clf *mask.Classifier) *Engine {
	c := *e
	c.classifier = clf
	return &c
}
