package mysql

import (
	"context"
	"errors"

	"github.com/curlix-io/curlix/internal/mask"
	"github.com/curlix-io/curlix/internal/statementgate"
	"github.com/curlix-io/curlix/internal/wire"
)

// WithStatementGate returns a copy that holds/blocks risky statements
// (COM_QUERY and COM_STMT_PREPARE text) for local approval before
// forwarding them upstream. nil disables the gate. A
// rejected/expired/blocked statement closes the session fail-closed;
// it is never forwarded. COM_STMT_EXECUTE carries no statement text —
// its statement was gated at PREPARE time.
func (e *Engine) WithStatementGate(gate *statementgate.Gate) *Engine {
	c := *e
	c.gate = gate
	return &c
}

// gateCheck runs the statement gate for one client command packet.
// Non-statement commands and a nil gate pass immediately.
func (s *state) gateCheck(payload []byte, recorder wire.Recorder) error {
	if (s.gate == nil && !s.strictMasking) || len(payload) < 2 {
		return nil
	}
	if payload[0] != comQuery && payload[0] != comStmtPrepare {
		return nil
	}
	statement, err := gateStatementText(payload)
	if err != nil {
		if s.gate != nil && s.gate.RecordOnly() {
			return s.gate.RecordUnscorable("mysql", payload)
		}
		wire.RecordDenied(recorder, "statement_gate")
		return err
	}
	// Strict-mode lineage guard: same generalized classifier as
	// Postgres — derived output from a classified column cannot
	// be masked on the return path, so reject before upstream.
	if s.strictMasking && mask.DerivedSensitive(statement, s.classifier) {
		wire.RecordDenied(recorder, "strict_lineage")
		return errors.New("mysql: strict masking rejects statement derived from a sensitive column")
	}
	if s.gate == nil {
		return nil
	}
	ctx := s.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	if err := s.gate.Check(ctx, "mysql", statement); err != nil {
		wire.RecordDenied(recorder, "statement_gate")
		return err
	}
	return nil
}

// gateStatementText extracts the SQL text the gate must score from a
// COM_QUERY / COM_STMT_PREPARE payload. Plain payloads carry the
// statement directly. A COM_QUERY from a client that negotiated query
// attributes despite the capability being stripped from the greeting
// and handshake response carries an attribute block first: an empty
// block (parameter count 0, optional parameter-set count 1) is
// skipped so the real statement is scored; a non-empty block cannot
// be scored reliably and fails closed instead of letting the prefix
// hide the statement from the analyzer.
func gateStatementText(payload []byte) (string, error) {
	body := payload[1:]
	if payload[0] != comQuery || len(body) == 0 {
		return string(body), nil
	}
	switch body[0] {
	case 0: // parameter_count = 0
		rest := body[1:]
		if len(rest) > 0 && rest[0] == 1 { // parameter_set_count
			rest = rest[1:]
		}
		if len(rest) == 0 || rest[0] < ' ' && rest[0] != '\t' && rest[0] != '\n' && rest[0] != '\r' {
			return "", errors.New("mysql: statement gate rejects malformed query-attribute block")
		}
		return string(rest), nil
	case '\t', '\n', '\r':
		return string(body), nil
	default:
		if body[0] < ' ' {
			return "", errors.New("mysql: statement gate rejects COM_QUERY with query attributes")
		}
		return string(body), nil
	}
}

// WithClassifier sets the column classifier for the strict-mode
// derived-statement guard. Nil means defaults only.
func (e *Engine) WithClassifier(clf *mask.Classifier) *Engine {
	c := *e
	c.classifier = clf
	return &c
}
