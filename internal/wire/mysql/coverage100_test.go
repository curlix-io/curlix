package mysql

import (
	"context"
	"errors"
	"testing"

	"github.com/curlix-io/curlix/internal/statementgate"
	"github.com/curlix-io/curlix/internal/wire"
)

func cov100BlockGate(t *testing.T) *statementgate.Gate {
	t.Helper()
	g, err := statementgate.New(statementgate.Config{BlockAt: 90}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// gateCheck passes through everything that carries no statement text,
// and only gates COM_QUERY / COM_STMT_PREPARE payloads.
func TestGateCheckPassThrough100(t *testing.T) {
	gate := cov100BlockGate(t)
	blocked := append([]byte{comQuery}, []byte("DROP TABLE users; GRANT ALL ON users TO x")...)

	// Nil gate: even a blocked-class statement passes (gate disabled).
	if err := (&state{}).gateCheck(blocked, wire.NoopRecorder{}); err != nil {
		t.Fatalf("nil gate must pass: %v", err)
	}
	// Empty and command-only packets carry no statement.
	s := &state{gate: gate, ctx: context.Background()}
	for _, payload := range [][]byte{nil, {}, {comQuery}, {comStmtPrepare}} {
		if err := s.gateCheck(payload, wire.NoopRecorder{}); err != nil {
			t.Fatalf("short payload %v must pass: %v", payload, err)
		}
	}
	// Non-statement commands are never gated, whatever follows.
	for _, cmd := range []byte{comPing, comQuit, comStmtExecute, comInitDB} {
		payload := append([]byte{cmd}, []byte("DROP TABLE users; GRANT ALL ON users TO x")...)
		if err := s.gateCheck(payload, wire.NoopRecorder{}); err != nil {
			t.Fatalf("command %#x must pass: %v", cmd, err)
		}
	}
	// Low-risk statement text passes the gate.
	if err := s.gateCheck(append([]byte{comQuery}, []byte("SELECT id FROM t WHERE id = 1 LIMIT 1")...), wire.NoopRecorder{}); err != nil {
		t.Fatalf("low-risk query must pass: %v", err)
	}
	// Blocked statement text is denied for both gated commands, and a
	// nil session context falls back to Background instead of panicking.
	for _, cmd := range []byte{comQuery, comStmtPrepare} {
		payload := append([]byte{cmd}, []byte("DROP TABLE users; GRANT ALL ON users TO x")...)
		err := (&state{gate: gate}).gateCheck(payload, wire.NoopRecorder{})
		if !errors.Is(err, statementgate.ErrBlocked) {
			t.Fatalf("command %#x blocked statement = %v", cmd, err)
		}
	}
}

// A record-only gate forwards a COM_QUERY whose query-attribute
// block a governing gate refuses to score, and forwards a
// blocked-class statement, recording both instead of governing.
func TestGateCheckRecordOnly100(t *testing.T) {
	gate, err := statementgate.New(statementgate.Config{
		AllowForceOnly: true, ForceOnlyNoApprover: true, RecordOnly: true,
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	s := &state{gate: gate, ctx: context.Background()}
	if err := s.gateCheck([]byte{comQuery, 0x02, 'S'}, wire.NoopRecorder{}); err != nil {
		t.Fatalf("record-only must forward unscorable: %v", err)
	}
	blocked := append([]byte{comQuery}, []byte("DROP TABLE users; GRANT ALL ON users TO x")...)
	if err := s.gateCheck(blocked, wire.NoopRecorder{}); err != nil {
		t.Fatalf("record-only must forward blocked-class: %v", err)
	}
}
