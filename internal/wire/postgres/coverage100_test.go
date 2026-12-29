package postgres

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/curlix-io/curlix/internal/statementgate"
	"github.com/curlix-io/curlix/internal/wire"
)

// cov100FailWriter fails on the Nth Write (1-based), recording the rest.
type cov100FailWriter struct {
	failOn int
	writes int
	buf    bytes.Buffer
}

func (w *cov100FailWriter) Write(p []byte) (int, error) {
	w.writes++
	if w.writes == w.failOn {
		return 0, errors.New("upstream write failed")
	}
	return w.buf.Write(p)
}

func cov100BlockGate(t *testing.T) *statementgate.Gate {
	t.Helper()
	g, err := statementgate.New(statementgate.Config{BlockAt: 90}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func cov100Gated(t *testing.T, input []byte, upstream io.Writer, includeStartup bool) error {
	t.Helper()
	engine := New().WithStatementGate(cov100BlockGate(t))
	return engine.gatedClientToServer(context.Background(),
		bufio.NewReader(bytes.NewReader(input)), upstream, wire.NoopRecorder{}, includeStartup)
}

// Malformed/truncated client frames and upstream write failures in the
// gated forwarder must surface as errors, never partial forwards.
func TestGatedClientToServerErrors100(t *testing.T) {
	startup := gateStartupMessage()
	query := pgMessage('Q', "SELECT id FROM t WHERE id = 1 LIMIT 1\x00")

	lenFrame := func(length uint32) []byte {
		b := make([]byte, 4)
		binary.BigEndian.PutUint32(b, length)
		return b
	}
	msgLenFrame := func(typ byte, length uint32) []byte {
		b := []byte{typ, 0, 0, 0, 0}
		binary.BigEndian.PutUint32(b[1:5], length)
		return b
	}

	cases := []struct {
		name           string
		input          []byte
		includeStartup bool
		failOn         int // 0 = writer never fails
		wantErr        string
	}{
		{"startup header EOF", nil, true, 0, "EOF"},
		{"startup length too small", lenFrame(4), true, 0, "bad startup length 4"},
		{"startup length too large", lenFrame(1<<20 + 1), true, 0, "bad startup length"},
		{"startup body truncated", append(lenFrame(100), 0, 3, 0, 0), true, 0, "unexpected EOF"},
		{"startup header write fails", startup, true, 1, "upstream write failed"},
		{"startup body write fails", startup, true, 2, "upstream write failed"},
		{"message length too small", msgLenFrame('Q', 3), false, 0, "bad client message length 3"},
		{"message length too large", msgLenFrame('Q', maxBackendMessageBytes+1), false, 0, "bad client message length"},
		{"message payload truncated", append(msgLenFrame('Q', 20), []byte("SE")...), false, 0, "unexpected EOF"},
		{"message header write fails", query, false, 1, "upstream write failed"},
		{"message payload write fails", query, false, 2, "upstream write failed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			upstream := &cov100FailWriter{failOn: tc.failOn}
			err := cov100Gated(t, tc.input, upstream, tc.includeStartup)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want containing %q", err, tc.wantErr)
			}
		})
	}

	// Empty-payload Sync forwards just its header, then EOF ends the loop.
	var upstream bytes.Buffer
	sync := pgMessage('S', "")
	if err := cov100Gated(t, sync, &upstream, false); !errors.Is(err, io.EOF) {
		t.Fatalf("sync then EOF = %v", err)
	}
	if !bytes.Equal(upstream.Bytes(), sync) {
		t.Fatalf("forwarded %q, want sync frame %q", upstream.Bytes(), sync)
	}

	// Non-statement messages forward verbatim without gating.
	var up2 bytes.Buffer
	terminate := pgMessage('X', "")
	if err := cov100Gated(t, terminate, &up2, false); !errors.Is(err, io.EOF) {
		t.Fatalf("terminate then EOF = %v", err)
	}
	if !bytes.Equal(up2.Bytes(), terminate) {
		t.Fatalf("forwarded %q, want %q", up2.Bytes(), terminate)
	}
}

func TestClientStatementCases100(t *testing.T) {
	cases := []struct {
		typ     byte
		payload string
		want    string
		ok      bool
	}{
		{'Q', "SELECT 1\x00", "SELECT 1", true},
		{'Q', "SELECT 1", "SELECT 1", true}, // no NUL terminator
		{'Q', "  \x00", "  ", false},        // whitespace only: nothing to gate
		{'Q', "", "", false},
		{'P', "s1\x00SELECT 2\x00\x00\x00", "SELECT 2", true},
		{'P', "\x00SELECT 2\x00", "SELECT 2", true}, // unnamed statement
		{'P', "name-without-nul", "", false},        // name runs past payload
		{'P', "s1\x00", "", false},                  // empty query
		{'X', "SELECT 1\x00", "", false},            // not a statement message
		{'B', "SELECT 1\x00", "", false},
	}
	for _, tc := range cases {
		got, ok := clientStatement(tc.typ, []byte(tc.payload))
		if got != tc.want || ok != tc.ok {
			t.Errorf("clientStatement(%q, %q) = %q, %v; want %q, %v",
				tc.typ, tc.payload, got, ok, tc.want, tc.ok)
		}
	}
}

// Proxy with a gate set: startup + allowed query are forwarded through
// the gated path; the upstream result still reaches the client.
func TestProxyWithStatementGate100(t *testing.T) {
	clientEnd, agentClient := net.Pipe()
	agentUpstream, upstreamEnd := net.Pipe()
	defer clientEnd.Close()
	defer upstreamEnd.Close()
	deadline(t, clientEnd, agentClient, agentUpstream, upstreamEnd)

	engine := New().WithStatementGate(cov100BlockGate(t))
	proxyErr := make(chan error, 1)
	go func() {
		proxyErr <- engine.Proxy(context.Background(), agentClient, agentUpstream, nil, wire.NoopRecorder{})
	}()

	startup := startupMessage(map[string]string{"user": "alice", "database": "appdb"})
	query := pgMessage('Q', "SELECT id FROM t WHERE id = 1 LIMIT 1\x00")
	upErr := make(chan error, 1)
	go func() {
		got := make([]byte, len(startup)+len(query))
		if _, err := io.ReadFull(upstreamEnd, got); err != nil {
			upErr <- err
			return
		}
		if !bytes.Equal(got[:len(startup)], startup) || !bytes.Equal(got[len(startup):], query) {
			upErr <- errors.New("gated proxy did not forward startup+query verbatim")
			return
		}
		writeMsg(t, upstreamEnd, 'Z', []byte{'I'})
		upErr <- nil
	}()

	if _, err := clientEnd.Write(append(append([]byte{}, startup...), query...)); err != nil {
		t.Fatalf("client write: %v", err)
	}
	cr := bufio.NewReader(clientEnd)
	typ, _, err := readBackendMessage(cr)
	if err != nil || typ != 'Z' {
		t.Fatalf("client read = %q, %v; want ReadyForQuery", typ, err)
	}
	if err := <-upErr; err != nil {
		t.Fatal(err)
	}
	_ = clientEnd.Close()
	_ = upstreamEnd.Close()
	select {
	case err := <-proxyErr:
		if err != nil {
			t.Fatalf("Proxy = %v, want nil on clean close", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Proxy did not return")
	}
}

// ProxyInject with a gate set: after credential handoff, the client's
// allowed query is forwarded through the gated path to upstream.
func TestProxyInjectWithStatementGate100(t *testing.T) {
	clientEnd, agentClient := net.Pipe()
	agentUpstream, upstreamEnd := net.Pipe()
	defer clientEnd.Close()
	defer upstreamEnd.Close()
	deadline(t, clientEnd, agentClient, agentUpstream, upstreamEnd)

	resolve := func(context.Context, map[string]string, string) (wire.UpstreamCredential, error) {
		return wire.UpstreamCredential{Username: "svc", Password: "pw"}, nil
	}
	engine := New().WithStatementGate(cov100BlockGate(t))
	proxyErr := make(chan error, 1)
	go func() {
		proxyErr <- engine.ProxyInject(context.Background(), agentClient, agentUpstream, nil, resolve, wire.NoopRecorder{})
	}()

	// Upstream: trust auth, then record the first forwarded frontend
	// message and close so the session ends cleanly.
	upMsg := make(chan []byte, 1)
	go func() {
		br := bufio.NewReader(upstreamEnd)
		var hdr [8]byte
		if _, err := io.ReadFull(br, hdr[:]); err != nil {
			upMsg <- nil
			return
		}
		body := make([]byte, int(binary.BigEndian.Uint32(hdr[0:4]))-8)
		if _, err := io.ReadFull(br, body); err != nil {
			upMsg <- nil
			return
		}
		writeAuthRaw(upstreamEnd, authOK, nil)
		_ = writeMsgRaw(upstreamEnd, 'Z', []byte{'I'})
		typ, payload, err := readBackendMessage(br)
		if err != nil {
			upMsg <- nil
			return
		}
		upMsg <- append([]byte{typ}, payload...)
		_ = upstreamEnd.Close()
	}()

	if err := writeStartupMessage(clientEnd, "alice", "appdb"); err != nil {
		t.Fatal(err)
	}
	cr := bufio.NewReader(clientEnd)
	typ, payload, err := readBackendMessage(cr)
	if err != nil || typ != msgAuthentication || binary.BigEndian.Uint32(payload[0:4]) != authCleartextPassword {
		t.Fatalf("expected cleartext request, typ=%q err=%v", typ, err)
	}
	if err := writePasswordMessage(clientEnd, "token"); err != nil {
		t.Fatal(err)
	}
	// AuthenticationOk from the agent, then upstream ReadyForQuery.
	for {
		typ, _, err = readBackendMessage(cr)
		if err != nil {
			t.Fatalf("client read auth stream: %v", err)
		}
		if typ == 'Z' {
			break
		}
	}

	query := pgMessage('Q', "SELECT id FROM t WHERE id = 1 LIMIT 1\x00")
	if _, err := clientEnd.Write(query); err != nil {
		t.Fatalf("client query write: %v", err)
	}
	got := <-upMsg
	if !strings.Contains(string(got), "SELECT id FROM t") {
		t.Fatalf("upstream received %q, want forwarded query", got)
	}
	select {
	case err := <-proxyErr:
		if err != nil {
			t.Fatalf("ProxyInject = %v, want nil on clean upstream close", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ProxyInject did not return")
	}
}
