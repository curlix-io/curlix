package grpclistener

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/curlix-io/curlix/internal/analyzer"
	"github.com/curlix-io/curlix/internal/mask"
	"github.com/curlix-io/curlix/internal/statementgate"
)

func TestCoverageConfigAndCodecCases(t *testing.T) {
	off := false
	if (Masking{Enabled: &off, Entities: []string{"*"}}).active() {
		t.Fatal("disabled masking must be inactive")
	}
	cfg := testConfig()
	cfg.Masking.Entities = []string{"*"}
	cfg.MaxMessageBytes = 1234
	cfg.ApprovalTTL = ""
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if cfg.maxMessageBytes() != 1234 || cfg.approvalTTL() != defaultApprovalTTL {
		t.Fatal("bounds helpers")
	}
	if _, err := ParseConfigs(`[{"name":"","listen":"127.0.0.1:1","upstream":"127.0.0.1:2","callers":[{"name":"r","token":"reader-token-1234567"}]}]`); err == nil {
		t.Fatal("invalid entry must fail ParseConfigs")
	}
	bad := testConfig()
	bad.Callers[0].Name = " "
	if err := bad.Validate(); err == nil {
		t.Fatal("empty caller name must fail")
	}
	var codec rawCodec
	if _, err := codec.Marshal("nope"); err == nil {
		t.Fatal("raw codec marshal type check")
	}
	if err := codec.Unmarshal([]byte("x"), "nope"); err == nil {
		t.Fatal("raw codec unmarshal type check")
	}
	if codec.Name() != "proto" {
		t.Fatal("codec name")
	}
	// New: invalid config, gate failure seam, "*" entities, default dial.
	if _, err := New(Config{}, Options{}); err == nil {
		t.Fatal("New must validate")
	}
	origGate := newGate
	newGate = func(statementgate.Config, *slog.Logger, func() time.Time) (*statementgate.Gate, error) {
		return nil, errors.New("gate boom")
	}
	if _, err := New(testConfig(), Options{}); err == nil {
		t.Fatal("gate failure must surface")
	}
	newGate = origGate
	srv, err := New(cfg, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if srv.masker == nil || srv.masker.masker == nil {
		t.Fatal("* entities must build the default detector")
	}
	// No approver, no thresholds: forced-block-only gate.
	plain := testConfig()
	plain.ApproverToken, plain.ApproverListen = "", ""
	plain.Callers = plain.Callers[:1]
	if _, err := New(plain, Options{}); err != nil {
		t.Fatalf("plain read-only listener: %v", err)
	}
}

func testCAPEM(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test-ca"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IsCA:         true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestCoverageDialUpstream(t *testing.T) {
	cfg := testConfig()
	conn, err := dialUpstream(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()

	cfg.UpstreamTLS = true
	cfg.UpstreamInsecureSkipVerify = true
	cfg.UpstreamServerName = "api.internal"
	conn, err = dialUpstream(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()

	origRead := readCAFile
	defer func() { readCAFile = origRead }()
	cfg.UpstreamCAFile = "/nope/ca.pem"
	readCAFile = func(string) ([]byte, error) { return nil, errors.New("read boom") }
	if _, err := dialUpstream(context.Background(), cfg); err == nil {
		t.Fatal("CA read failure must surface")
	}
	readCAFile = func(string) ([]byte, error) { return []byte("not pem"), nil }
	if _, err := dialUpstream(context.Background(), cfg); err == nil {
		t.Fatal("CA parse failure must surface")
	}
	ca := testCAPEM(t)
	readCAFile = func(string) ([]byte, error) { return ca, nil }
	conn, err = dialUpstream(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
}

func TestCoverageRunAndRunAll(t *testing.T) {
	// Listen failure.
	origListen := listenTCP
	listenTCP = func(string, string) (net.Listener, error) { return nil, errors.New("listen boom") }
	srv, err := New(testConfig(), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Run(context.Background()); err == nil {
		t.Fatal("listen failure must surface")
	}
	// GRPCServer failure after listen succeeds.
	listenTCP = origListen
	origLoad := loadKeyPair
	loadKeyPair = func(string, string) (tls.Certificate, error) { return tls.Certificate{}, errors.New("key boom") }
	tlsCfg := testConfig()
	tlsCfg.Listen = "127.0.0.1:0"
	tlsCfg.ListenCertFile, tlsCfg.ListenKeyFile = "cert.pem", "key.pem"
	srv, err = New(tlsCfg, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srv.GRPCServer(); err == nil {
		t.Fatal("listen TLS failure must surface")
	}
	if err := srv.Run(context.Background()); err == nil {
		t.Fatal("Run must surface GRPCServer failure")
	}
	loadKeyPair = func(string, string) (tls.Certificate, error) { return tls.Certificate{}, nil }
	if _, err := srv.GRPCServer(); err != nil {
		t.Fatal(err)
	}
	loadKeyPair = origLoad

	// Full Run with approver, cancelled cleanly.
	cfg := testConfig()
	cfg.Listen = "127.0.0.1:0"
	cfg.ApproverListen = "127.0.0.1:0"
	srv, err = New(cfg, Options{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Run(ctx) }()
	time.Sleep(100 * time.Millisecond)
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("clean shutdown: %v", err)
	}
	// Serve failure: closed listener.
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_ = lis.Close()
	listenTCP = func(string, string) (net.Listener, error) { return lis, nil }
	srv, err = New(cfg, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Run(context.Background()); err == nil {
		t.Fatal("serve failure must surface")
	}
	listenTCP = origListen

	// RunAll: empty, invalid, and one good listener cancelled.
	ctx, cancel = context.WithCancel(context.Background())
	done = make(chan error, 1)
	go func() { done <- RunAll(ctx, nil, Options{}) }()
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := RunAll(context.Background(), []Config{{}}, Options{}); err == nil {
		t.Fatal("RunAll invalid config must fail")
	}
	ctx, cancel = context.WithCancel(context.Background())
	go func() { done <- RunAll(ctx, []Config{cfg}, Options{}) }()
	time.Sleep(100 * time.Millisecond)
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("RunAll clean shutdown: %v", err)
	}
	// RunAll listener failure surfaces.
	badCfg := cfg
	badCfg.Listen = "127.0.0.1:1" // privileged/unbindable in test env may vary; use occupied port instead
	occ, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = occ.Close() }()
	badCfg.Listen = occ.Addr().String()
	badCfg.ApproverListen = "127.0.0.1:0"
	if err := RunAll(context.Background(), []Config{badCfg}, Options{}); err == nil {
		t.Fatal("RunAll bind failure must surface")
	}
}

func TestCoverageAuthAndDecideCases(t *testing.T) {
	srv, err := New(testConfig(), Options{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := metadata.NewIncomingContext(context.Background(),
		metadata.Pairs("x-curlix-caller-token", "reader-token-1234567"))
	caller, ok := srv.authenticate(ctx)
	if !ok || caller.Name != "reader" {
		t.Fatalf("x-curlix-caller-token auth: %+v %v", caller, ok)
	}
	ctx = metadata.NewIncomingContext(context.Background(),
		metadata.Pairs("authorization", "Bearer wrong-token-1234567"))
	if _, ok := srv.authenticate(ctx); ok {
		t.Fatal("wrong token must not authenticate")
	}
	if !methodMatches("/shop.Users/*", "/shop.Users/GetUser") ||
		!methodMatches("/shop.Users/Get*", "/shop.Users/GetUser") ||
		!methodMatches("/shop.Users/GetUser", "/shop.Users/GetUser") ||
		methodMatches("/shop.Users/GetUser", "/shop.Users/ListUsers") {
		t.Fatal("method pattern matching")
	}
	limited := Caller{Name: "x", SafetyRules: SafetyRules{AllowedMethods: []string{"/shop.Users/*"}}}
	if _, deny := decide(limited, "/shop.Admin/GetThing"); deny != "method_not_allowed" {
		t.Fatalf("allowedMethods deny: %q", deny)
	}
	blocker := Caller{Name: "x"}
	if force, deny := decide(blocker, "/shop.Users/DeleteUser"); deny != "" || force != "block" {
		t.Fatalf("default write action must force block: %q %q", force, deny)
	}
	// forwardMetadata copies custom keys, strips credentials.
	ctx = metadata.NewIncomingContext(context.Background(), metadata.Pairs(
		"authorization", "Bearer secret", "x-request-id", "req-1", "grpc-timeout", "1S"))
	out := srv.forwardMetadata(ctx)
	if out.Get("x-request-id")[0] != "req-1" {
		t.Fatal("custom metadata must forward")
	}
	if strings.Contains(strings.Join(out.Get("authorization"), ","), "secret") {
		t.Fatal("caller credential must not forward")
	}
	// maskedStatusMessage variants.
	bare, err := New(func() Config { c := testConfig(); c.Masking = Masking{}; return c }(), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if bare.maskedStatusMessage("hello alice@example.com") != "hello alice@example.com" {
		t.Fatal("no masking configured: message passes through")
	}
	fieldsOnly := &Server{masker: &protoMasker{}}
	if fieldsOnly.maskedStatusMessage("hi") != "hi" {
		t.Fatal("field-only masking: message passes through")
	}
	broken := &Server{masker: &protoMasker{masker: mask.NewLocal(mask.LocalConfig{
		AdHocRecognizers: []any{map[string]any{"supported_entity": "X", "patterns": []any{
			map[string]any{"regex": "["}}}}})}}
	if broken.maskedStatusMessage("hi alice@example.com") != "upstream error" {
		t.Fatal("detector failure must redact the message")
	}
}

// stubStream is a minimal grpc.ServerStream for handle/forward cases.
type stubStream struct {
	grpc.ServerStream
	ctx     context.Context
	recvErr error
	recvMsg []byte
	sent    [][]byte
	sendErr error
}

func (s *stubStream) Context() context.Context { return s.ctx }
func (s *stubStream) RecvMsg(m any) error {
	if s.recvErr != nil {
		return s.recvErr
	}
	*(m.(*[]byte)) = s.recvMsg
	s.recvErr = io.EOF
	return nil
}
func (s *stubStream) SendMsg(m any) error {
	if s.sendErr != nil {
		return s.sendErr
	}
	s.sent = append(s.sent, m.([]byte))
	return nil
}
func (s *stubStream) SendHeader(metadata.MD) error { return nil }
func (s *stubStream) SetTrailer(metadata.MD)       {}
func (s *stubStream) SetHeader(metadata.MD) error  { return nil }

func TestCoverageHandleCases(t *testing.T) {
	srv, err := New(testConfig(), Options{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := metadata.NewIncomingContext(context.Background(),
		metadata.Pairs("authorization", "Bearer admin-token-12345678"))
	// First-message read failure (non-EOF).
	stub := &stubStream{ctx: ctx, recvErr: errors.New("read boom")}
	if err := srv.handle(nil, stub); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("bad first message: %v", err)
	}
	// Upstream dial failure.
	dialFail, err := New(testConfig(), Options{Dial: func(context.Context, Config) (*grpc.ClientConn, error) {
		return nil, errors.New("dial boom")
	}})
	if err != nil {
		t.Fatal(err)
	}
	stub = &stubStream{ctx: ctx, recvMsg: fieldString(1, "x")}
	// Method is unknown via stub stream (unknown verb = write); use the
	// admin caller so safety rules allow and forwarding is attempted.
	stub.ctx = metadata.NewIncomingContext(context.Background(),
		metadata.Pairs("authorization", "Bearer admin-token-12345678"))
	if err := dialFail.handle(nil, stub); status.Code(err) != codes.Unavailable {
		t.Fatalf("dial failure: %v", err)
	}
	// NewStream failure: closed client conn.
	closedConn, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	_ = closedConn.Close()
	streamFail, err := New(testConfig(), Options{Dial: func(context.Context, Config) (*grpc.ClientConn, error) {
		return closedConn, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	stub = &stubStream{ctx: stub.ctx, recvMsg: fieldString(1, "x")}
	if err := streamFail.handle(nil, stub); status.Code(err) != codes.Unavailable {
		t.Fatalf("new stream failure: %v", err)
	}
}

func TestCoveragePumpAndProtoMask(t *testing.T) {
	boom := errors.New("boom")
	// firstErr half-close, send failure, recv failure, recv EOF,
	// second send failure, clean two-message pump.
	if err := pumpClientToUpstream(nil, io.EOF, nil, nil, func() error { return boom }); err != boom {
		t.Fatal("half-close path")
	}
	if err := pumpClientToUpstream([]byte("a"), nil, nil,
		func([]byte) error { return boom }, func() error { return nil }); err != boom {
		t.Fatal("first send failure")
	}
	recvBoom := func(*[]byte) error { return boom }
	if err := pumpClientToUpstream([]byte("a"), nil, recvBoom,
		func([]byte) error { return nil }, func() error { return nil }); err != boom {
		t.Fatal("recv failure")
	}
	if err := pumpClientToUpstream([]byte("a"), nil,
		func(*[]byte) error { return io.EOF },
		func([]byte) error { return nil }, func() error { return boom }); err != boom {
		t.Fatal("close-send failure")
	}
	sends := 0
	msgs := [][]byte{[]byte("b")}
	err := pumpClientToUpstream([]byte("a"), nil,
		func(m *[]byte) error {
			if len(msgs) == 0 {
				return io.EOF
			}
			*m = msgs[0]
			msgs = msgs[1:]
			return nil
		},
		func([]byte) error {
			sends++
			if sends == 2 {
				return boom
			}
			return nil
		},
		func() error { return nil })
	if err != boom {
		t.Fatal("second send failure")
	}

	// Proto masking cases.
	pm := &protoMasker{fields: map[int]bool{9: true, 10: true, 11: true, 12: true}, strict: true,
		masker: mask.NewLocal(mask.LocalConfig{Entities: []string{"EMAIL_ADDRESS"}})}
	// Redact every wire type.
	msg := fieldString(9, "secret")
	msg = append(msg, fieldVarint(10, 7)...)
	msg = append(msg, binaryAppendTag(11, 1, make([]byte, 8))...)
	msg = append(msg, binaryAppendTag(12, 5, make([]byte, 4))...)
	out, count, err := pm.maskMessage(msg)
	if err != nil || count != 4 || strings.Contains(string(out), "secret") {
		t.Fatalf("redact all wire types: %q %d %v", out, count, err)
	}
	// Malformed messages fail.
	for name, bad := range map[string][]byte{
		"bad tag varint":    {0xff},
		"field zero":        {0x00},
		"bad wire type":     {0x0b},
		"truncated varint":  {0x08, 0x80},
		"truncated fixed64": binaryAppendTag(1, 1, []byte{1, 2}),
		"truncated fixed32": binaryAppendTag(1, 5, []byte{1}),
		"bad length varint": {0x0a, 0xff},
		"length overflow":   {0x0a, 0x7f, 'x'},
	} {
		if _, _, err := pm.maskMessage(bad); err == nil {
			t.Errorf("%s must fail", name)
		}
	}
	// Fixed-width fields pass through unchanged.
	fixed := append(binaryAppendTag(1, 1, make([]byte, 8)), binaryAppendTag(2, 5, make([]byte, 4))...)
	if out, _, err := pm.maskMessage(fixed); err != nil || string(out) != string(fixed) {
		t.Fatalf("fixed pass-through: %v", err)
	}
	// Empty length-delimited and text with no entity pass through.
	empty := append(fieldBytes(1, nil), fieldString(2, "hello world")...)
	if out, count, err := pm.maskMessage(empty); err != nil || count != 0 || string(out) != string(empty) {
		t.Fatalf("empty/text pass-through: %q %d %v", out, count, err)
	}
	// Opaque bytes: strict refuses, non-strict forwards.
	opaque := fieldBytes(1, []byte{0xff, 0x00, 0xfe, 0x01})
	if _, _, err := pm.maskMessage(opaque); err == nil {
		t.Fatal("strict opaque must refuse")
	}
	loose := &protoMasker{fields: map[int]bool{}, masker: pm.masker}
	if out, _, err := loose.maskMessage(opaque); err != nil || string(out) != string(opaque) {
		t.Fatalf("non-strict opaque pass-through: %v", err)
	}
	// Nested message with no change; nested with masked email.
	nestedClean := fieldBytes(1, fieldVarint(1, 3))
	if out, count, err := pm.maskMessage(nestedClean); err != nil || count != 0 {
		t.Fatalf("nested clean: %q %d %v", out, count, err)
	}
	nestedPII := fieldBytes(1, fieldString(1, "alice@example.com"))
	out, count, err = pm.maskMessage(nestedPII)
	if err != nil || count != 1 || strings.Contains(string(out), "alice@example.com") {
		t.Fatalf("nested masking: %q %d %v", out, count, err)
	}
	// Field-only masker leaves text alone.
	fieldsOnly := &protoMasker{fields: map[int]bool{}}
	if out, _, err := fieldsOnly.maskMessage(fieldString(1, "alice@example.com")); err != nil ||
		!strings.Contains(string(out), "alice@example.com") {
		t.Fatal("field-only masker must not entity-mask")
	}
	// Detector failure redacts the string.
	broken := &protoMasker{fields: map[int]bool{}, masker: mask.NewLocal(mask.LocalConfig{
		AdHocRecognizers: []any{map[string]any{"supported_entity": "X", "patterns": []any{
			map[string]any{"regex": "["}}}}})}
	out, count, err = broken.maskMessage(fieldString(1, "alice@example.com"))
	if err != nil || count != 1 || strings.Contains(string(out), "alice@example.com") {
		t.Fatalf("detector failure must redact: %q %d %v", out, count, err)
	}
	// Depth and budget bounds.
	deep := fieldString(1, "x")
	for i := 0; i < maxProtoDepth+2; i++ {
		deep = fieldBytes(1, deep)
	}
	if _, _, err := pm.maskMessage(deep); err == nil {
		t.Fatal("strict depth overflow must refuse")
	}
	if _, _, err := loose.maskMessage(deep); err != nil {
		t.Fatalf("non-strict depth overflow passes through: %v", err)
	}
	pm.budget = 0
	// maskMessage resets budget; exercise walk directly for budget.
	pm2 := &protoMasker{fields: map[int]bool{}, strict: true, budget: 0}
	if _, err := pm2.walk(fieldString(1, "alice@example.com"), 0); err == nil {
		t.Fatal("strict budget overflow must refuse")
	}
	pm3 := &protoMasker{fields: map[int]bool{}, budget: 0}
	if _, err := pm3.walk(fieldString(1, "hello"), 0); err != nil {
		t.Fatal("non-strict budget overflow passes through")
	}
	pm4 := &protoMasker{fields: map[int]bool{9: true}, budget: 1}
	changedThenBudget := append(fieldString(9, "secret"), fieldString(1, "hello")...)
	out, err = pm4.walk(changedThenBudget, 0)
	if err != nil || strings.Contains(string(out), "secret") || !strings.Contains(string(out), "hello") {
		t.Fatalf("budget remainder verbatim: %q %v", out, err)
	}
	// Printable-text classification.
	if isPrintableText([]byte{0xff}) || isPrintableText([]byte("a\x01b")) || isPrintableText([]byte("a\x7fb")) {
		t.Fatal("non-printable must be rejected")
	}
	if !isPrintableText([]byte("a\tb\nc")) {
		t.Fatal("tab/newline are printable")
	}
}

func binaryAppendTag(num, wireType int, payload []byte) []byte {
	out := []byte{byte(num<<3 | wireType)}
	return append(out, payload...)
}

func TestCoverageForwardCases(t *testing.T) {
	// Strict masking refuses an opaque upstream response.
	cfg := testConfig()
	cfg.Masking.Strict = true
	upstream := &fakeUpstream{respOverride: fieldBytes(1, []byte{0xff, 0x00, 0xfe, 0x01})}
	_, conn := startProxy(t, cfg, upstream, nil)
	if _, err := invoke(t, conn, "reader-token-1234567", "/shop.Users/GetUser"); status.Code(err) != codes.Internal {
		t.Fatalf("unmaskable response: %v", err)
	}
	// Client half-closes with no message: call completes empty.
	upstream2 := &fakeUpstream{}
	srv, conn2 := startProxy(t, testConfig(), upstream2, nil)
	stream, err := conn2.NewStream(callCtx("reader-token-1234567"),
		&grpc.StreamDesc{ServerStreams: true, ClientStreams: true},
		"/shop.Users/WatchUsers", grpc.ForceCodec(rawCodec{}))
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.CloseSend(); err != nil {
		t.Fatal(err)
	}
	var resp []byte
	if err := stream.RecvMsg(&resp); err != io.EOF {
		t.Fatalf("empty stream: %v", err)
	}
	// SendMsg failure to the caller surfaces from forward.
	ctx := metadata.NewIncomingContext(context.Background(),
		metadata.Pairs("authorization", "Bearer reader-token-1234567"))
	stub := &stubStream{ctx: ctx, recvErr: io.EOF, sendErr: errors.New("send boom")}
	caller := srv.cfg.Callers[0]
	err = srv.forward(time.Now(), caller, "/shop.Users/GetUser",
		analyzer.AnalyzeGRPC("/shop.Users/GetUser"), fieldString(1, "x"), nil, stub)
	if err == nil || !strings.Contains(err.Error(), "send boom") {
		t.Fatalf("send failure: %v", err)
	}
}

func TestCoverageRunErrorAfterCancelAndCloseConn(t *testing.T) {
	occ, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = occ.Close() }()
	for i := 0; i < 50; i++ {
		cfg := testConfig()
		cfg.Listen = "127.0.0.1:0"
		cfg.ApproverListen = occ.Addr().String() // approver bind fails
		srv, err := New(cfg, Options{})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_ = srv.Run(ctx) // either branch is a clean nil here
	}
	srv, err := New(testConfig(), Options{})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	srv.conn = conn
	srv.closeConn()
	srv.closeConn() // idempotent
	if srv.conn != nil {
		t.Fatal("conn must be cleared")
	}
}

func TestRunResultMapping(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	if err := runResult(ctx, errors.New("boom")); err == nil {
		t.Fatal("failure without shutdown must surface")
	}
	cancel()
	if err := runResult(ctx, errors.New("boom")); err != nil {
		t.Fatal("failure racing shutdown is clean")
	}
}
