package gateway

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/curlix-io/curlix/internal/tunnel"
	"github.com/curlix-io/curlix/internal/wiremtls"
)

// --- HTTP client error branches ---

func TestCoverage100HTTPClientErrors(t *testing.T) {
	origMarshal, origReq := marshalJSON, newHTTPRequest
	t.Cleanup(func() { marshalJSON, newHTTPRequest = origMarshal, origReq })
	boom := errors.New("boom")
	marshalJSON = func(any) ([]byte, error) { return nil, boom }

	v := NewHTTPAgentAuthVerifier("http://127.0.0.1:1", "", "svc")
	if _, _, ok := v.Verify(context.Background(), "tok"); ok {
		t.Fatal("marshal error must fail closed")
	}
	ad := NewHTTPWireAdmitter("http://127.0.0.1:1", "", "svc")
	if err := ad.Admit(context.Background(), "org", "1.2.3.4:5", "db"); !errors.Is(err, boom) {
		t.Fatalf("admit marshal err = %v", err)
	}
	st := NewHTTPStore("http://127.0.0.1:1", "", "svc")
	if err := st.post(context.Background(), "/x", map[string]any{}, nil); !errors.Is(err, boom) {
		t.Fatalf("store marshal err = %v", err)
	}
	marshalJSON = origMarshal

	// Invalid URL (control char) fails request construction.
	vBad := NewHTTPAgentAuthVerifier("http://\x7f.invalid", "", "svc")
	if _, _, ok := vBad.Verify(context.Background(), "tok"); ok {
		t.Fatal("bad URL must fail closed")
	}
	adBad := NewHTTPWireAdmitter("http://\x7f.invalid", "", "svc")
	if err := adBad.Admit(context.Background(), "org", "1.2.3.4:5", "db"); err == nil {
		t.Fatal("admit bad URL must error")
	}
	stBad := NewHTTPStore("http://\x7f.invalid", "", "svc")
	if err := stBad.post(context.Background(), "/x", map[string]any{}, nil); err == nil {
		t.Fatal("store bad URL must error")
	}
	// Unreachable control plane: transport error fails closed.
	if _, _, ok := v.Verify(context.Background(), "tok"); ok {
		t.Fatal("unreachable verifier must fail closed")
	}
	// Target resolver: URL parse error, then request-construction seam error.
	trBad := NewHTTPTargetResolver("http://\x7f.invalid", "", "svc")
	if _, err := trBad.Resolve(context.Background(), "org", "postgres"); err == nil {
		t.Fatal("resolver bad URL must error")
	}
	newHTTPRequest = func(context.Context, string, string, io.Reader) (*http.Request, error) {
		return nil, boom
	}
	tr := NewHTTPTargetResolver("http://127.0.0.1:1", "", "svc")
	if _, err := tr.Resolve(context.Background(), "org", "postgres"); !errors.Is(err, boom) {
		t.Fatalf("resolver request err = %v", err)
	}
}

// --- ServeAgent registration branches ---

func serveAgentOnce(t *testing.T, g *Gateway, reg tunnel.Control) error {
	t.Helper()
	gw, local := net.Pipe()
	defer local.Close()
	errc := make(chan error, 1)
	go func() { errc <- g.ServeAgent(gw) }()
	sess := tunnel.Client(local)
	if err := sess.SendControl(reg); err != nil {
		t.Fatal(err)
	}
	ack, err := sess.NextControl()
	if err != nil {
		t.Fatal(err)
	}
	if ack.OK {
		t.Fatal("expected rejection ack")
	}
	select {
	case err := <-errc:
		return err
	case <-time.After(2 * time.Second):
		t.Fatal("ServeAgent did not return")
		return nil
	}
}

func TestCoverage100ServeAgentRejections(t *testing.T) {
	// Bearer identity agent mismatch.
	g := New(silentLogger())
	g.SetAgentAuthVerifier(funcAgentAuthVerifier(func(context.Context, string) (string, string, bool) {
		return "org1", "a1", true
	}))
	if err := serveAgentOnce(t, g, tunnel.Control{Kind: tunnel.KindRegister, AgentID: "a2", OrgID: "org1", Token: "t"}); err == nil {
		t.Fatal("bearer agent mismatch must error")
	}
	// Missing agent id (verifier binds org only).
	g2 := New(silentLogger())
	g2.SetAgentAuthVerifier(funcAgentAuthVerifier(func(context.Context, string) (string, string, bool) {
		return "org1", "", true
	}))
	if err := serveAgentOnce(t, g2, tunnel.Control{Kind: tunnel.KindRegister, OrgID: "org1", Token: "t"}); err == nil {
		t.Fatal("missing agent id must error")
	}
	// Missing org id when required.
	g3 := New(silentLogger())
	g3.SetRequireOrgID(true)
	g3.SetAgentAuthVerifier(funcAgentAuthVerifier(func(context.Context, string) (string, string, bool) {
		return "", "a1", true
	}))
	if err := serveAgentOnce(t, g3, tunnel.Control{Kind: tunnel.KindRegister, AgentID: "a1", Token: "t"}); !errors.Is(err, ErrMissingOrgID) {
		t.Fatalf("missing org err = %v", err)
	}
	// First control never arrives: peer closes.
	g4 := New(silentLogger())
	gw, local := net.Pipe()
	errc := make(chan error, 1)
	go func() { errc <- g4.ServeAgent(gw) }()
	local.Close()
	select {
	case err := <-errc:
		if err == nil {
			t.Fatal("closed peer must error")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ServeAgent did not return on closed peer")
	}
}

func selfSignedWithURI(t *testing.T, uri string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7),
		Subject:      pkix.Name{CommonName: "agent"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
	}
	if uri != "" {
		u, err := url.Parse(uri)
		if err != nil {
			t.Fatal(err)
		}
		tmpl.URIs = []*url.URL{u}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func TestCoverage100ServeAgentCertAgentMismatch(t *testing.T) {
	g := New(silentLogger())
	serverCert := selfSignedWithURI(t, "")
	clientCert := selfSignedWithURI(t, wiremtls.SpiffeID("", "org1", "a1"))
	gwRaw, agentRaw := net.Pipe()
	gwTLS := tls.Server(gwRaw, &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		ClientAuth:   tls.RequestClientCert,
	})
	agentTLS := tls.Client(agentRaw, &tls.Config{
		Certificates:       []tls.Certificate{clientCert},
		InsecureSkipVerify: true, //nolint:gosec // test pipe
	})
	errc := make(chan error, 1)
	go func() { errc <- g.ServeAgent(gwTLS) }()
	sess := tunnel.Client(agentTLS)
	if err := sess.SendControl(tunnel.Control{Kind: tunnel.KindRegister, AgentID: "a2", OrgID: "org1"}); err != nil {
		t.Fatal(err)
	}
	ack, err := sess.NextControl()
	if err != nil {
		t.Fatal(err)
	}
	if ack.OK {
		t.Fatal("cert agent mismatch must be rejected")
	}
	if err := <-errc; err == nil {
		t.Fatal("cert agent mismatch must error")
	}
	agentTLS.Close()
}

func TestCoverage100ServeAgentAckFailureAndTranscript(t *testing.T) {
	// Ack write fails: verifier blocks until the peer is gone.
	entered := make(chan struct{})
	release := make(chan struct{})
	g := New(silentLogger())
	g.SetAgentAuthVerifier(funcAgentAuthVerifier(func(context.Context, string) (string, string, bool) {
		close(entered)
		<-release
		return "org1", "a1", true
	}))
	gw, local := net.Pipe()
	errc := make(chan error, 1)
	go func() { errc <- g.ServeAgent(gw) }()
	sess := tunnel.Client(local)
	go func() {
		_ = sess.SendControl(tunnel.Control{Kind: tunnel.KindRegister, AgentID: "a1", OrgID: "org1", Token: "t"})
	}()
	<-entered
	local.Close()
	close(release)
	select {
	case err := <-errc:
		if err == nil {
			t.Fatal("ack to closed peer must error")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ServeAgent did not return after ack failure")
	}

	// Transcript control after registration is handled, then peer closes.
	transcriptSeen := make(chan struct{}, 1)
	g2 := New(silentLogger())
	g2.SetStore(transcriptSignalStore{seen: transcriptSeen})
	g2.SetAgentAuthVerifier(funcAgentAuthVerifier(func(context.Context, string) (string, string, bool) {
		return "org1", "a1", true
	}))
	gw2, local2 := net.Pipe()
	errc2 := make(chan error, 1)
	go func() { errc2 <- g2.ServeAgent(gw2) }()
	sess2 := tunnel.Client(local2)
	if err := sess2.SendControl(tunnel.Control{Kind: tunnel.KindRegister, AgentID: "a1", OrgID: "org1", Token: "t"}); err != nil {
		t.Fatal(err)
	}
	if ack, err := sess2.NextControl(); err != nil || !ack.OK {
		t.Fatalf("ack = %+v err=%v", ack, err)
	}
	if err := sess2.SendControl(tunnel.Control{Kind: tunnel.KindTranscript, SessionID: "s1"}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-transcriptSeen:
	case <-time.After(2 * time.Second):
		t.Fatal("transcript control was not handled")
	}
	local2.Close()
	<-errc2
}

func TestCoverage100ServeAgentReplacedAndRegisterNoOrg(t *testing.T) {
	g := New(silentLogger())
	g.SetAgentAuthVerifier(funcAgentAuthVerifier(func(context.Context, string) (string, string, bool) {
		return "org1", "a1", true
	}))
	register := func() (*tunnel.Session, net.Conn, chan error) {
		gw, local := net.Pipe()
		errc := make(chan error, 1)
		go func() { errc <- g.ServeAgent(gw) }()
		sess := tunnel.Client(local)
		if err := sess.SendControl(tunnel.Control{Kind: tunnel.KindRegister, AgentID: "a1", OrgID: "org1", Token: "t"}); err != nil {
			t.Fatal(err)
		}
		if ack, err := sess.NextControl(); err != nil || !ack.OK {
			t.Fatalf("ack = %+v err=%v", ack, err)
		}
		return sess, local, errc
	}
	_, local1, errc1 := register()
	_, local2, errc2 := register() // same identity: replaces and closes the first tunnel
	select {
	case <-errc1:
	case <-time.After(2 * time.Second):
		t.Fatal("replaced agent session was not closed")
	}
	local1.Close()
	local2.Close()
	<-errc2

	// register() with no org: second same-id registration replaces vian agents map.
	g2 := New(silentLogger())
	first := &agentConn{id: "a1"}
	if _, err := g2.register(first); err != nil {
		t.Fatal(err)
	}
	replaced, err := g2.register(&agentConn{id: "a1"})
	if err != nil || replaced != first {
		t.Fatalf("replaced = %v err=%v", replaced, err)
	}
}

type errListener struct{ err error }

func (l errListener) Accept() (net.Conn, error) { return nil, l.err }
func (l errListener) Close() error              { return nil }
func (l errListener) Addr() net.Addr            { return &net.TCPAddr{} }

func TestCoverage100ListenAgentsAcceptError(t *testing.T) {
	g := New(silentLogger())
	boom := errors.New("accept boom")
	if err := g.ListenAgents(context.Background(), errListener{boom}); !errors.Is(err, boom) {
		t.Fatalf("ListenAgents err = %v", err)
	}
}

// --- Replay emission / handling ---

type replayErrStore struct{ replayCaptureStore }

func (s *replayErrStore) ReplayEvent(context.Context, string, ReplayEvent) error {
	return errors.New("ingest boom")
}

func TestCoverage100EmitReplayCases(t *testing.T) {
	g := New(silentLogger())
	rec := &replayCaptureStore{}
	g.SetStore(rec)
	// Actor defaults + error truncation.
	g.emitReplay("s1", ReplayEvent{OrganizationID: "org1", Kind: "error", Error: strings.Repeat("x", 600)})
	// ActorID set, ActorType empty.
	g.emitReplay("s1", ReplayEvent{OrganizationID: "org1", Kind: "result", ActorID: "a1"})
	events := rec.waitEvents(2)
	if len(events) != 2 {
		t.Fatalf("events = %+v", events)
	}
	if events[0].ActorID != "curlix" || events[0].ActorType != "service" || len(events[0].Error) != 512 {
		t.Fatalf("defaults/truncation: %+v", events[0])
	}
	if events[1].ActorType != "service" {
		t.Fatalf("actor type default: %+v", events[1])
	}
	// Queue full drops and counts.
	g2 := New(silentLogger())
	g2.SetStore(&replayCaptureStore{})
	g2.replayQueue = make(chan replayJob, 1)
	g2.replayQueue <- replayJob{sessionID: "s", ev: ReplayEvent{OrganizationID: "org1"}}
	g2.replayOnce.Do(func() {}) // worker already "started": nothing drains
	g2.emitReplay("s1", ReplayEvent{OrganizationID: "org1", Kind: "result"})
	if g2.ReplayDropped() != 1 {
		t.Fatalf("dropped = %d", g2.ReplayDropped())
	}
}

func TestCoverage100ReplayWorker(t *testing.T) {
	// Store without ReplayStore: job skipped.
	g := New(silentLogger())
	g.replayQueue = make(chan replayJob, 1)
	g.replayQueue <- replayJob{sessionID: "s", ev: ReplayEvent{OrganizationID: "org1"}}
	close(g.replayQueue)
	g.replayWorker()
	// Ingest error counts as dropped.
	g2 := New(silentLogger())
	g2.SetStore(&replayErrStore{})
	g2.replayQueue = make(chan replayJob, 1)
	g2.replayQueue <- replayJob{sessionID: "s", ev: ReplayEvent{OrganizationID: "org1", Kind: "result"}}
	close(g2.replayQueue)
	g2.replayWorker()
	if g2.ReplayDropped() != 1 {
		t.Fatalf("dropped = %d", g2.ReplayDropped())
	}
}

func TestCoverage100HandleReplayEventsCases(t *testing.T) {
	g := New(silentLogger())
	rec := &replayCaptureStore{}
	g.SetStore(rec)
	ac := &agentConn{id: "a1", orgID: "org1"}
	g.handleReplayEvents(ac, tunnel.Control{Kind: tunnel.KindReplayEvents, SessionID: ""})
	g.handleReplayEvents(&agentConn{id: "a1"}, tunnel.Control{Kind: tunnel.KindReplayEvents, SessionID: "s1"})
	neg := int64(-1)
	g.handleReplayEvents(ac, tunnel.Control{
		Kind: tunnel.KindReplayEvents, SessionID: "s1",
		ReplayEvents: []tunnel.ReplayEvent{
			{Kind: "result", RowCount: &neg, Detail: map[string]any{
				"s": "v", "n": float64(1), "b": true, "z": nil,
			}},
			{Kind: "result", Detail: map[string]any{"big": strings.Repeat("x", 9000)}},
			{Kind: "result", Detail: map[string]any{"nan": math.NaN()}},
		},
	})
	events := rec.waitEvents(1)
	if len(events) != 1 {
		t.Fatalf("events = %+v", events)
	}
	if events[0].RowCount != nil || events[0].Detail["s"] != "v" {
		t.Fatalf("negative counts cleared / detail kept: %+v", events[0])
	}
	// Give any wrongly-forwarded extra events a chance to land.
	time.Sleep(50 * time.Millisecond)
	rec.mu.Lock()
	n := len(rec.events)
	rec.mu.Unlock()
	if n != 1 {
		t.Fatalf("oversized/NaN detail events must be dropped, got %d events", n)
	}
}

func TestCoverage100NewReplaySessionIDRandError(t *testing.T) {
	orig := randRead
	t.Cleanup(func() { randRead = orig })
	randRead = func([]byte) (int, error) { return 0, errors.New("no entropy") }
	if id := newReplaySessionID("gw"); !strings.HasPrefix(id, "gw-") {
		t.Fatalf("fallback id = %q", id)
	}
}

func TestCoverage100HeartbeatSendError(t *testing.T) {
	orig := heartbeatEvery
	t.Cleanup(func() { heartbeatEvery = orig })
	heartbeatEvery = time.Millisecond
	gw, local := net.Pipe()
	sess := tunnel.Server(gw)
	done := make(chan struct{})
	go func() { agentHeartbeatLoop(sess); close(done) }()
	// Heartbeat write blocks on the unread pipe; closing the peer fails it.
	time.Sleep(30 * time.Millisecond)
	local.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("heartbeat loop did not exit on send error")
	}
	gw.Close()
}

// --- Revocation watch ---

func TestCoverage100WatchRevocationErrorThenClose(t *testing.T) {
	g := New(silentLogger())
	called := make(chan struct{}, 4)
	g.SetRevocationChecker(RevocationCheckerFunc(func(context.Context, string, string) (bool, error) {
		called <- struct{}{}
		return false, errors.New("store blip")
	}))
	g.SetRevocationCheckInterval(time.Millisecond)
	gw, local := net.Pipe()
	ac := &agentConn{id: "a1", orgID: "org1", sess: tunnel.Server(gw)}
	done := make(chan struct{})
	go func() { g.watchRevocation(ac); close(done) }()
	<-called // at least one erroring check (logged + retried)
	local.Close()
	ac.sess.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("watchRevocation did not exit on session close")
	}
}

// --- SNI peek / parse ---

type bufConn struct {
	net.Conn
	r io.Reader
}

func (c *bufConn) Read(p []byte) (int, error)       { return c.r.Read(p) }
func (c *bufConn) Write(p []byte) (int, error)      { return len(p), nil }
func (c *bufConn) Close() error                     { return nil }
func (c *bufConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *bufConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (c *bufConn) SetDeadline(time.Time) error      { return nil }
func (c *bufConn) SetReadDeadline(time.Time) error  { return nil }
func (c *bufConn) SetWriteDeadline(time.Time) error { return nil }

type deadlineErrConn struct{ bufConn }

func (c *deadlineErrConn) SetReadDeadline(time.Time) error { return errors.New("no deadline") }

type errAfterReader struct {
	data []byte
	err  error
}

func (r *errAfterReader) Read(p []byte) (int, error) {
	if len(r.data) > 0 {
		n := copy(p, r.data)
		r.data = r.data[n:]
		return n, nil
	}
	return 0, r.err
}

// clientHelloRecord builds a TLS record carrying a ClientHello with the given
// raw extensions block.
func clientHelloRecord(exts []byte) []byte {
	body := []byte{0x03, 0x03}
	body = append(body, make([]byte, 32)...) // random
	body = append(body, 0)                   // session id len
	body = append(body, 0, 2, 0x13, 0x01)    // cipher suites
	body = append(body, 1, 0)                // compression methods
	body = append(body, byte(len(exts)>>8), byte(len(exts)))
	body = append(body, exts...)
	hs := []byte{0x01, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	hs = append(hs, body...)
	rec := []byte{0x16, 0x03, 0x01, byte(len(hs) >> 8), byte(len(hs))}
	return append(rec, hs...)
}

func sniExtension(host string) []byte {
	name := append([]byte{0, byte(len(host) >> 8), byte(len(host))}, host...)
	list := append([]byte{byte(len(name) >> 8), byte(len(name))}, name...)
	ext := []byte{0, 0, byte(len(list) >> 8), byte(len(list))}
	return append(ext, list...)
}

func TestCoverage100PeekClientHelloCases(t *testing.T) {
	// SetReadDeadline failure.
	if _, _, err := PeekClientHelloSNI(&deadlineErrConn{}, time.Second); err == nil {
		t.Fatal("deadline error must propagate")
	}
	// Record length zero / oversized: not TLS we can use, no error.
	for _, hdr := range [][]byte{{0x16, 0x03, 0x01, 0, 0}, {0x16, 0x03, 0x01, 0xff, 0xff}} {
		sni, replay, err := PeekClientHelloSNI(&bufConn{r: bytes.NewReader(hdr)}, 0)
		if err != nil || sni != "" || replay == nil {
			t.Fatalf("hdr %v: sni=%q err=%v", hdr, sni, err)
		}
	}
	// Header promises more than arrives, then a hard read error.
	boom := errors.New("read boom")
	conn := &bufConn{r: &errAfterReader{data: []byte{0x16, 0x03, 0x01, 0, 100, 1, 2, 3}, err: boom}}
	if _, _, err := PeekClientHelloSNI(conn, 0); !errors.Is(err, boom) {
		t.Fatalf("peek err = %v", err)
	}
	if err := wrapPeekErr(boom); !errors.Is(err, boom) {
		t.Fatalf("wrapPeekErr = %v", err)
	}
}

func TestCoverage100ParseClientHelloCases(t *testing.T) {
	mk := func(body []byte) []byte {
		hs := []byte{0x01, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
		return append(hs, body...)
	}
	base := func() []byte {
		body := []byte{0x03, 0x03}
		body = append(body, make([]byte, 32)...)
		return body
	}
	cases := map[string][]byte{
		"body too short":    mk(make([]byte, 10)),
		"no session id len": mk(base()),
	}
	// Truncated right after compression methods (no extensions length).
	b := append(base(), 0, 0, 2, 0x13, 0x01, 1, 0)
	cases["no extensions length"] = mk(b)
	// Extension data length overruns the extensions block.
	exts := []byte{0, 0, 0, 50, 1, 2}
	full := clientHelloRecord(exts)
	cases["ext overrun"] = full[5:]
	// Only a non-SNI extension.
	exts = []byte{0, 43, 0, 2, 3, 4}
	cases["non-sni only"] = clientHelloRecord(exts)[5:]
	// SNI extension data shorter than the list length field.
	exts = []byte{0, 0, 0, 1, 0}
	cases["sni ext too short"] = clientHelloRecord(exts)[5:]
	// Server name list length overruns the extension data.
	exts = []byte{0, 0, 0, 3, 0, 10, 0}
	cases["list overrun"] = clientHelloRecord(exts)[5:]
	// No extensions at all.
	cases["no extensions"] = clientHelloRecord(nil)[5:]

	for name, msg := range cases {
		if sni, ok := parseClientHelloSNI(msg); ok || sni != "" {
			t.Fatalf("%s: got %q ok=%v", name, sni, ok)
		}
	}
	// Non-SNI extension before SNI is skipped.
	exts = append([]byte{0, 43, 0, 2, 3, 4}, sniExtension("org1.gateway.curlix.io")...)
	if sni, ok := parseClientHelloSNI(clientHelloRecord(exts)[5:]); !ok || sni != "org1.gateway.curlix.io" {
		t.Fatalf("sni after other ext = %q ok=%v", sni, ok)
	}
}

func TestCoverage100ResolveOrgFromSNICases(t *testing.T) {
	g := New(silentLogger())
	boom := errors.New("read boom")
	conn := &bufConn{r: &errAfterReader{data: []byte{0x16, 0x03, 0x01, 0, 100, 1}, err: boom}}
	if org, _, ok := g.resolveOrgFromSNI(conn, "db"); ok || org != "" {
		t.Fatalf("peek error: org=%q ok=%v", org, ok)
	}
	// SNI that is only the suffix: empty org label.
	rec := clientHelloRecord(sniExtension(".gateway.curlix.io"))
	if org, _, ok := g.resolveOrgFromSNI(&bufConn{r: bytes.NewReader(rec)}, "db"); ok || org != "" {
		t.Fatalf("empty label: org=%q ok=%v", org, ok)
	}
}

// --- serveClient tunnel-open / store-ended failures ---

type endedErrStore struct{ replayCaptureStore }

func (s *endedErrStore) SessionEnded(context.Context, string, SessionResult) error {
	return errors.New("ended boom")
}

func TestCoverage100ServeClientTunnelOpenFailure(t *testing.T) {
	g := New(silentLogger())
	g.SetStore(&endedErrStore{})
	g.SetTargetResolver(funcResolver(func(context.Context, string, string) (tunnel.Target, error) {
		return tunnel.Target{Addr: "upstream:5432", DBType: "postgres"}, nil
	}))
	gw, local := net.Pipe()
	sess := tunnel.Server(gw)
	sess.Close() // Open on a closed session fails
	local.Close()
	ac := &agentConn{id: "a1", orgID: "org1", sess: sess}
	g.agents["a1"] = ac
	g.orgAgents["org1"] = ac

	clientGW, client := net.Pipe()
	defer client.Close()
	if err := g.ServeClient(clientGW, "org1", "db"); err == nil {
		t.Fatal("tunnel open failure must error")
	}
}

func TestCoverage100ServeClientStoreEndedFailure(t *testing.T) {
	g := New(silentLogger())
	g.SetStore(&endedErrStore{})
	g.SetTargetResolver(funcResolver(func(context.Context, string, string) (tunnel.Target, error) {
		return tunnel.Target{Addr: "upstream:5432", DBType: "postgres"}, nil
	}))
	agentSide, gwSide := net.Pipe()
	defer agentSide.Close()
	agentSess := tunnel.Client(agentSide)
	go func() {
		st, err := agentSess.Accept()
		if err == nil {
			st.Close()
		}
	}()
	ac := &agentConn{id: "a1", orgID: "org1", sess: tunnel.Server(gwSide)}
	g.agents["a1"] = ac
	g.orgAgents["org1"] = ac

	clientGW, client := net.Pipe()
	errc := make(chan error, 1)
	go func() { errc <- g.ServeClient(clientGW, "org1", "db") }()
	time.Sleep(50 * time.Millisecond)
	client.Close()
	select {
	case <-errc:
	case <-time.After(2 * time.Second):
		t.Fatal("ServeClient did not return")
	}
}

// --- misc small branches ---

type eofConn struct{ net.Conn }

func (eofConn) Read([]byte) (int, error)    { return 0, io.EOF }
func (eofConn) Write(p []byte) (int, error) { return len(p), nil }
func (eofConn) Close() error                { return nil }

type closedConn struct{ net.Conn }

func (closedConn) Read([]byte) (int, error)    { return 0, net.ErrClosed }
func (closedConn) Write(p []byte) (int, error) { return len(p), nil }
func (closedConn) Close() error                { return nil }

func TestCoverage100MiscBranches(t *testing.T) {
	// relayCounted treats EOF as clean.
	if _, _, err := relayCounted(eofConn{}, eofConn{}, nil); err != nil {
		t.Fatalf("relayCounted EOF err = %v", err)
	}
	// ...and a closed-connection error from either direction as clean too.
	if _, _, err := relayCounted(closedConn{}, newBlockingConn(), nil); err != nil {
		t.Fatalf("relayCounted ErrClosed err = %v", err)
	}
	// peerWireIdentity: TLS conn with no peer cert.
	gw, local := net.Pipe()
	defer local.Close()
	defer gw.Close()
	tconn := tls.Server(gw, &tls.Config{Certificates: []tls.Certificate{selfSignedWithURI(t, "")}})
	if _, _, ok := peerWireIdentity(tconn); ok {
		t.Fatal("no peer cert must not verify")
	}
	// Nil rate limiter allows.
	var nilLimiter *connRateLimiter
	if err := nilLimiter.Allow("1.2.3.4", "org"); err != nil {
		t.Fatalf("nil limiter err = %v", err)
	}
	// Login sniffer gives up at the cap on endless SSLRequest frames.
	sniffer := newLoginUserSniffer("postgres")
	frame := make([]byte, 8)
	binary.BigEndian.PutUint32(frame[0:4], 8)
	binary.BigEndian.PutUint32(frame[4:8], pgSSLRequestCode)
	var buf bytes.Buffer
	for buf.Len() < sniffCap {
		buf.Write(frame)
	}
	if _, err := sniffer.Write(buf.Bytes()); err != nil {
		t.Fatal(err)
	}
	if !sniffer.done || sniffer.username() != "" {
		t.Fatalf("sniffer done=%v user=%q", sniffer.done, sniffer.username())
	}
}

type blockingConn struct {
	net.Conn
	done chan struct{}
	once sync.Once
}

func newBlockingConn() *blockingConn { return &blockingConn{done: make(chan struct{})} }
func (c *blockingConn) Read([]byte) (int, error) {
	<-c.done
	return 0, net.ErrClosed
}
func (c *blockingConn) Write(p []byte) (int, error) { return len(p), nil }
func (c *blockingConn) Close() error {
	c.once.Do(func() { close(c.done) })
	return nil
}

type relayErrConn struct{ net.Conn }

func (relayErrConn) Read([]byte) (int, error)    { return 0, errors.New("relay boom") }
func (relayErrConn) Write(p []byte) (int, error) { return len(p), nil }
func (relayErrConn) Close() error                { return nil }
func (relayErrConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 1234}
}

func TestCoverage100ServeClientRelayError(t *testing.T) {
	g := New(silentLogger())
	g.SetStore(&endedErrStore{})
	g.SetTargetResolver(funcResolver(func(context.Context, string, string) (tunnel.Target, error) {
		return tunnel.Target{Addr: "upstream:5432", DBType: "postgres"}, nil
	}))
	agentSide, gwSide := net.Pipe()
	defer agentSide.Close()
	agentSess := tunnel.Client(agentSide)
	go func() {
		st, err := agentSess.Accept()
		if err == nil {
			defer st.Close()
			_, _ = io.Copy(io.Discard, st)
		}
	}()
	ac := &agentConn{id: "a1", orgID: "org1", sess: tunnel.Server(gwSide)}
	g.agents["a1"] = ac
	g.orgAgents["org1"] = ac
	if err := g.ServeClient(relayErrConn{}, "org1", "db"); err == nil {
		t.Fatal("relay error must propagate")
	}
}

type transcriptSignalStore struct{ seen chan struct{} }

func (s transcriptSignalStore) SessionStarted(context.Context, SessionRecord) (string, error) {
	return "", nil
}
func (s transcriptSignalStore) SessionEnded(context.Context, string, SessionResult) error {
	return nil
}
func (s transcriptSignalStore) SessionTranscript(context.Context, string, TranscriptChunks) error {
	select {
	case s.seen <- struct{}{}:
	default:
	}
	return nil
}
