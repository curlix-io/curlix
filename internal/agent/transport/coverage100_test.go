package transport

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"

	"github.com/curlix-io/curlix/internal/agent"
	"github.com/curlix-io/curlix/internal/certstore"
	agentv1 "github.com/curlix-io/curlix/internal/genpb/curlix/agent/v1"
	dispatchv1 "github.com/curlix-io/curlix/internal/genpb/curlix/connector/v1"
)

func covLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// --- pki error branches ---

type covErrReader struct{}

func (covErrReader) Read([]byte) (int, error) { return 0, errors.New("no entropy") }

// covLimitedReader serves n bytes from crypto/rand-equivalent zeros, then fails.
type covLimitedReader struct{ remaining int }

func (r *covLimitedReader) Read(p []byte) (int, error) {
	if r.remaining <= 0 {
		return 0, errors.New("entropy exhausted")
	}
	n := len(p)
	if n > r.remaining {
		n = r.remaining
	}
	for i := 0; i < n; i++ {
		p[i] = byte(i + 1)
	}
	r.remaining -= n
	return n, nil
}

func TestCoverage100GenerateKeyAndCSRErrors(t *testing.T) {
	origGen, origMarshal, origCSR := generateECKey, marshalPKCS8, createCSR
	t.Cleanup(func() { generateECKey, marshalPKCS8, createCSR = origGen, origMarshal, origCSR })

	generateECKey = func(elliptic.Curve, io.Reader) (*ecdsa.PrivateKey, error) {
		return nil, errors.New("entropy boom")
	}
	if _, _, err := generateKeyAndCSR("", "org-1", "agent-1"); err == nil {
		t.Fatal("key generation failure must error")
	}
	generateECKey = origGen
	marshalPKCS8 = func(any) ([]byte, error) { return nil, errors.New("marshal boom") }
	if _, _, err := generateKeyAndCSR("", "org-1", "agent-1"); err == nil {
		t.Fatal("marshal failure must error")
	}
	marshalPKCS8 = origMarshal
	createCSR = func(io.Reader, *x509.CertificateRequest, any) ([]byte, error) {
		return nil, errors.New("csr boom")
	}
	if _, _, err := generateKeyAndCSR("", "org-1", "agent-1"); err == nil {
		t.Fatal("CSR creation failure must error")
	}
}

// --- material branches ---

type covOmitCAGateway struct {
	dispatchv1.UnimplementedConnectorGatewayServer
	ca *testCA
}

func (g *covOmitCAGateway) signCSR(csrPEM string) (string, error) {
	block, _ := pem.Decode([]byte(csrPEM))
	if block == nil {
		return "", errors.New("bad csr")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return "", err
	}
	uri, _ := url.Parse(spiffeID("curlix.agent", "org-1", "agent-1"))
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(9),
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs:         []*url.URL{uri},
	}
	der, err := x509.CreateCertificate(covRand{}, tmpl, g.ca.cert, csr.PublicKey, g.ca.key)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), nil
}

type covRand struct{}

func (covRand) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(i*7 + 3)
	}
	return len(p), nil
}

func (g *covOmitCAGateway) Enroll(_ context.Context, req *dispatchv1.EnrollRequest) (*dispatchv1.EnrollResponse, error) {
	cert, err := g.signCSR(req.GetCsrPem())
	if err != nil {
		return nil, err
	}
	return &dispatchv1.EnrollResponse{ClientCertPem: cert}, nil // no CA bundle
}

func (g *covOmitCAGateway) Renew(_ context.Context, req *dispatchv1.RenewRequest) (*dispatchv1.RenewResponse, error) {
	cert, err := g.signCSR(req.GetCsrPem())
	if err != nil {
		return nil, err
	}
	return &dispatchv1.RenewResponse{ClientCertPem: cert}, nil // no CA bundle
}

func TestCoverage100MaterialBranches(t *testing.T) {
	ctx := context.Background()
	ca := newTestCA(t)

	// Stored valid cert without a stored CA: config CA is used.
	dir := t.TempDir()
	certPEM, keyPEM := issuedTestMaterial(t, ca, time.Now().Add(48*time.Hour))
	if err := os.WriteFile(filepath.Join(dir, "client.crt"), certPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "client.key"), keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	c := New(Config{TenantID: "org-1", AgentID: "agent-1", CABundlePEM: ca.certPEM, TLSDir: dir}, nil, covLogger())
	mat, err := c.ensureTLSMaterial(ctx)
	if err != nil || mat == nil || string(mat.caBundlePEM) != string(ca.certPEM) {
		t.Fatalf("pickCA fallback = %+v err=%v", mat, err)
	}

	// TLSDir set but no CA and only an expired stored cert: bearer mode.
	dir2 := t.TempDir()
	expCert, expKey := issuedTestMaterial(t, ca, time.Now().Add(-time.Hour))
	if err := certstore.NewDiskStore(dir2).Save(ctx, &certstore.Material{
		ClientCertPEM: expCert, ClientKeyPEM: expKey,
	}); err != nil {
		t.Fatal(err)
	}
	c2 := New(Config{TenantID: "org-1", AgentID: "agent-1", TLSDir: dir2}, nil, covLogger())
	if mat, err := c2.ensureTLSMaterial(ctx); err != nil || mat != nil {
		t.Fatalf("expired stored, no CA = %v err=%v, want bearer", mat, err)
	}

	// Enroll/Renew responses without a CA bundle keep the configured/current CA.
	target, stop := startTLSGRPCServer(t, ca, &covOmitCAGateway{ca: ca})
	defer stop()
	c3 := New(Config{
		Target: target, TenantID: "org-1", AgentID: "agent-1",
		CABundlePEM: ca.certPEM, EnrollToken: "tok", TLSDir: t.TempDir(),
	}, nil, covLogger())
	mat, err = c3.enroll(ctx)
	if err != nil || string(mat.caBundlePEM) != string(ca.certPEM) {
		t.Fatalf("enroll omit-CA = %+v err=%v", mat, err)
	}
	current := &tlsMaterial{caBundlePEM: ca.certPEM, clientCertPEM: certPEM, clientKeyPEM: keyPEM}
	mat, err = c3.renewCert(ctx, current)
	if err != nil || string(mat.caBundlePEM) != string(ca.certPEM) {
		t.Fatalf("renew omit-CA = %+v err=%v", mat, err)
	}

	// Save failure after enroll: TLSDir under a regular file cannot be created.
	filePath := filepath.Join(t.TempDir(), "afile")
	if err := os.WriteFile(filePath, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	c4 := New(Config{
		Target: target, TenantID: "org-1", AgentID: "agent-1",
		CABundlePEM: ca.certPEM, EnrollToken: "tok", TLSDir: filepath.Join(filePath, "tls"),
	}, nil, covLogger())
	if _, err := c4.ensureTLSMaterial(ctx); err == nil {
		t.Fatal("save failure after enroll must error")
	}
	// Save failure after renew.
	c5 := New(Config{
		Target: target, TenantID: "org-1", AgentID: "agent-1",
		CABundlePEM: ca.certPEM, TLSDir: filepath.Join(filePath, "tls"),
	}, nil, covLogger())
	if _, err := c5.renewCert(ctx, current); err == nil {
		t.Fatal("save failure after renew must error")
	}
}

func TestCoverage100GRPCClientAndRenewErrors(t *testing.T) {
	orig := grpcNewClient
	t.Cleanup(func() { grpcNewClient = orig })
	grpcNewClient = func(string, ...grpc.DialOption) (*grpc.ClientConn, error) {
		return nil, errors.New("dial construct boom")
	}
	ca := newTestCA(t)
	certPEM, keyPEM := issuedTestMaterial(t, ca, time.Now().Add(48*time.Hour))
	c := New(Config{
		Target: "127.0.0.1:1", TenantID: "org-1", AgentID: "agent-1",
		CABundlePEM: ca.certPEM, EnrollToken: "tok",
	}, nil, covLogger())
	if _, err := c.enroll(context.Background()); err == nil {
		t.Fatal("enroll dial-construction error must propagate")
	}
	current := &tlsMaterial{caBundlePEM: ca.certPEM, clientCertPEM: certPEM, clientKeyPEM: keyPEM}
	if _, err := c.renewCert(context.Background(), current); err == nil {
		t.Fatal("renew dial-construction error must propagate")
	}
	grpcNewClient = orig

	// renewCert: CSR generation failure and invalid current material.
	origGen := generateECKey
	generateECKey = func(elliptic.Curve, io.Reader) (*ecdsa.PrivateKey, error) {
		return nil, errors.New("entropy boom")
	}
	if _, err := c.renewCert(context.Background(), current); err == nil {
		t.Fatal("renew CSR failure must propagate")
	}
	generateECKey = origGen
	bad := &tlsMaterial{caBundlePEM: ca.certPEM, clientCertPEM: []byte("junk"), clientKeyPEM: []byte("junk")}
	if _, err := c.renewCert(context.Background(), bad); err == nil {
		t.Fatal("renew with invalid current material must error")
	}
}

func TestCoverage100SVIDExpirationSeam(t *testing.T) {
	orig := checkSVIDExpiration
	t.Cleanup(func() { checkSVIDExpiration = orig })
	checkSVIDExpiration = func(int64) error { return errors.New("expired by seam") }
	exp := time.Now().Add(time.Hour).Unix()
	c := svidClient(t, svidJWT(fmt.Sprintf(`{"exp":%d}`, exp)))
	if mat, err := c.loadSVIDIfAvailable(context.Background()); err == nil || mat != nil {
		t.Fatalf("seam-expired SVID = %v err=%v", mat, err)
	}
}

// --- renewal loop branches ---

func covRunRenewalLoop(t *testing.T, c *Client, runFor time.Duration) {
	t.Helper()
	origInterval := proactiveRenewalCheckInterval
	proactiveRenewalCheckInterval = 2 * time.Millisecond
	defer func() { proactiveRenewalCheckInterval = origInterval }()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { c.renewalLoop(ctx); close(done) }()
	time.Sleep(runFor)
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("renewalLoop did not stop")
	}
}

func TestCoverage100RenewalLoopBranches(t *testing.T) {
	// Bearer mode: material nil every tick.
	covRunRenewalLoop(t, New(Config{ForceBearer: true}, nil, covLogger()), 50*time.Millisecond)
	// SVID material: SPIRE owns renewal.
	exp := time.Now().Add(time.Hour).Unix()
	covRunRenewalLoop(t, svidClient(t, svidJWT(fmt.Sprintf(`{"exp":%d}`, exp))), 50*time.Millisecond)

	ca := newTestCA(t)
	// Cert comfortably valid: no renewal attempted.
	dir := t.TempDir()
	certPEM, keyPEM := issuedTestMaterial(t, ca, time.Now().Add(72*time.Hour))
	if err := certstore.NewDiskStore(dir).Save(context.Background(), &certstore.Material{
		CABundlePEM: ca.certPEM, ClientCertPEM: certPEM, ClientKeyPEM: keyPEM,
	}); err != nil {
		t.Fatal(err)
	}
	covRunRenewalLoop(t, New(Config{
		Target: "127.0.0.1:1", TenantID: "org-1", AgentID: "agent-1",
		CABundlePEM: ca.certPEM, TLSDir: dir,
	}, nil, covLogger()), 50*time.Millisecond)

	// Cert within renewal skew, renew fails (gateway rejects): logged, retried.
	target, stop := startTLSGRPCServer(t, ca, &fakeRenewGateway{ca: ca, wantErr: true})
	defer stop()
	dir2 := t.TempDir()
	soonCert, soonKey := issuedTestMaterial(t, ca, time.Now().Add(2*time.Hour))
	if err := certstore.NewDiskStore(dir2).Save(context.Background(), &certstore.Material{
		CABundlePEM: ca.certPEM, ClientCertPEM: soonCert, ClientKeyPEM: soonKey,
	}); err != nil {
		t.Fatal(err)
	}
	covRunRenewalLoop(t, New(Config{
		Target: target, TenantID: "org-1", AgentID: "agent-1",
		CABundlePEM: ca.certPEM, TLSDir: dir2,
	}, nil, covLogger()), 100*time.Millisecond)
}

// --- Run loop branches ---

func TestCoverage100RunIdentityErrorReconnect(t *testing.T) {
	origStart := reconnectBackoffStart
	reconnectBackoffStart = 2 * time.Millisecond
	defer func() { reconnectBackoffStart = origStart }()
	ca := newTestCA(t)
	c := New(Config{
		Target: "127.0.0.1:1", TenantID: "org-1", AgentID: "agent-1",
		CABundlePEM: ca.certPEM, TLSDir: t.TempDir(), // CA but no cert/token: identity error
		Reconnect: true, MaxBackoff: 3 * time.Millisecond,
	}, agent.NewRegistry(), covLogger())
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() { errc <- c.Run(ctx) }()
	time.Sleep(100 * time.Millisecond)
	cancel()
	select {
	case err := <-errc:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run err = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not stop")
	}
}

type covPreConnectWaitGateway struct {
	dispatchv1.UnimplementedConnectorGatewayServer
	calls chan struct{}
}

func (g *covPreConnectWaitGateway) PreConnect(context.Context, *dispatchv1.PreConnectRequest) (*dispatchv1.PreConnectResponse, error) {
	select {
	case g.calls <- struct{}{}:
	default:
	}
	return &dispatchv1.PreConnectResponse{Ok: false, RetryAfterSeconds: 3600, Reason: "draining"}, nil
}

func covBufconnClient(t *testing.T, srv dispatchv1.ConnectorGatewayServer) (*grpc.ClientConn, func()) {
	t.Helper()
	lis := bufconn.Listen(1024 * 1024)
	gs := grpc.NewServer()
	dispatchv1.RegisterConnectorGatewayServer(gs, srv)
	go gs.Serve(lis)
	conn := dialBufconn(t, gs, lis)
	return conn, func() { conn.Close(); gs.Stop() }
}

func TestCoverage100PreConnectWaitCapAndSVIDToken(t *testing.T) {
	conn, stop := covBufconnClient(t, &covPreConnectWaitGateway{calls: make(chan struct{}, 4)})
	defer stop()
	c := New(Config{TenantID: "org-1", AgentID: "agent-1", Token: "static"}, agent.NewRegistry(), covLogger())
	ok, wait, _ := c.preConnect(context.Background(), dispatchv1.NewConnectorGatewayClient(conn), true,
		&tlsMaterial{svid: "svid-token"})
	if ok || wait != preConnectWaitCap {
		t.Fatalf("preConnect wait cap: ok=%v wait=%v", ok, wait)
	}
}

func TestCoverage100RunPreConnectWait(t *testing.T) {
	// Real TCP listener serving PreConnect=wait; client dials insecure.
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gs := grpc.NewServer()
	gw := &covPreConnectWaitGateway{calls: make(chan struct{}, 4)}
	dispatchv1.RegisterConnectorGatewayServer(gs, gw)
	go gs.Serve(lis)
	defer gs.Stop()

	// No reconnect: Run returns nil on wait.
	c := New(Config{
		Target: lis.Addr().String(), TenantID: "org-1", AgentID: "agent-1",
		Insecure: true, Reconnect: false,
	}, agent.NewRegistry(), covLogger())
	if err := c.Run(context.Background()); err != nil {
		t.Fatalf("Run pre-connect wait no-reconnect = %v", err)
	}
	for len(gw.calls) > 0 {
		<-gw.calls
	}
	// Reconnect: waits, ctx cancel during the wait returns ctx.Err.
	c2 := New(Config{
		Target: lis.Addr().String(), TenantID: "org-1", AgentID: "agent-1",
		Insecure: true, Reconnect: true,
	}, agent.NewRegistry(), covLogger())
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() { errc <- c2.Run(ctx) }()
	<-gw.calls
	time.Sleep(100 * time.Millisecond) // let Run reach the wait select
	cancel()
	select {
	case err := <-errc:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run err = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not stop during pre-connect wait")
	}
}

type covAuthRejectGateway struct {
	dispatchv1.UnimplementedConnectorGatewayServer
	calls chan struct{}
}

func (g *covAuthRejectGateway) Connect(stream dispatchv1.ConnectorGateway_ConnectServer) error {
	select {
	case g.calls <- struct{}{}:
	default:
	}
	return status.Error(codes.Unauthenticated, "credential revoked")
}

func TestCoverage100RunAuthFailureFloor(t *testing.T) {
	origStart, origFloor := reconnectBackoffStart, authFailureBackoffFloor
	reconnectBackoffStart = time.Millisecond
	authFailureBackoffFloor = 30 * time.Millisecond
	defer func() { reconnectBackoffStart, authFailureBackoffFloor = origStart, origFloor }()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gs := grpc.NewServer()
	gw := &covAuthRejectGateway{calls: make(chan struct{}, 16)}
	dispatchv1.RegisterConnectorGatewayServer(gs, gw)
	go gs.Serve(lis)
	defer gs.Stop()
	c := New(Config{
		Target: lis.Addr().String(), TenantID: "org-1", AgentID: "agent-1",
		Insecure: true, Reconnect: true, MaxBackoff: time.Second,
	}, agent.NewRegistry(), covLogger())
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() { errc <- c.Run(ctx) }()
	<-gw.calls
	time.Sleep(80 * time.Millisecond) // at least one floored sleep + retry
	cancel()
	select {
	case <-errc:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not stop")
	}
}

// --- serve watchdog / SVID / work / metadata ---

type covStream struct {
	ctx     context.Context
	sent    chan *dispatchv1.ConnectorMessage
	recvCh  chan *dispatchv1.GatewayMessage
	sendFn  func(*dispatchv1.ConnectorMessage) error
	recvErr error
}

func (s *covStream) Send(m *dispatchv1.ConnectorMessage) error {
	if s.sendFn != nil {
		return s.sendFn(m)
	}
	s.sent <- m
	return nil
}
func (s *covStream) Recv() (*dispatchv1.GatewayMessage, error) {
	if s.recvErr != nil {
		return nil, s.recvErr
	}
	select {
	case m := <-s.recvCh:
		return m, nil
	case <-s.ctx.Done():
		return nil, s.ctx.Err()
	}
}
func (s *covStream) Header() (metadata.MD, error) { return nil, nil }
func (s *covStream) Trailer() metadata.MD         { return nil }
func (s *covStream) CloseSend() error             { return nil }
func (s *covStream) Context() context.Context     { return s.ctx }
func (s *covStream) SendMsg(any) error            { return nil }
func (s *covStream) RecvMsg(any) error            { return nil }

type covClient struct {
	connectFn func(ctx context.Context) (grpc.BidiStreamingClient[dispatchv1.ConnectorMessage, dispatchv1.GatewayMessage], error)
}

func (c covClient) Connect(ctx context.Context, _ ...grpc.CallOption) (grpc.BidiStreamingClient[dispatchv1.ConnectorMessage, dispatchv1.GatewayMessage], error) {
	return c.connectFn(ctx)
}
func (c covClient) Enroll(context.Context, *dispatchv1.EnrollRequest, ...grpc.CallOption) (*dispatchv1.EnrollResponse, error) {
	return nil, errors.New("unused")
}
func (c covClient) PreConnect(context.Context, *dispatchv1.PreConnectRequest, ...grpc.CallOption) (*dispatchv1.PreConnectResponse, error) {
	return nil, errors.New("unused")
}
func (c covClient) Renew(context.Context, *dispatchv1.RenewRequest, ...grpc.CallOption) (*dispatchv1.RenewResponse, error) {
	return nil, errors.New("unused")
}

func TestCoverage100ServeWatchdog(t *testing.T) {
	origReg, origSilence := registerTimeout, gatewaySilenceTimeout
	defer func() { registerTimeout, gatewaySilenceTimeout = origReg, origSilence }()
	c := New(Config{TenantID: "org-1", AgentID: "agent-1"}, agent.NewRegistry(), covLogger())

	// Watchdog fires while Connect itself is blocked.
	registerTimeout = 20 * time.Millisecond
	gatewaySilenceTimeout = time.Hour
	blocking := covClient{connectFn: func(ctx context.Context) (grpc.BidiStreamingClient[dispatchv1.ConnectorMessage, dispatchv1.GatewayMessage], error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}}
	if err := c.serve(context.Background(), blocking, false, nil); err == nil ||
		!strings.Contains(err.Error(), "no registration") {
		t.Fatalf("connect watchdog err = %v", err)
	}
	// Watchdog fires while Register send is blocked.
	sendBlocking := covClient{connectFn: func(ctx context.Context) (grpc.BidiStreamingClient[dispatchv1.ConnectorMessage, dispatchv1.GatewayMessage], error) {
		return &covStream{ctx: ctx, sendFn: func(*dispatchv1.ConnectorMessage) error {
			<-ctx.Done()
			return ctx.Err()
		}}, nil
	}}
	if err := c.serve(context.Background(), sendBlocking, false, nil); err == nil ||
		!strings.Contains(err.Error(), "no registration") {
		t.Fatalf("send watchdog err = %v", err)
	}
	// Watchdog fires waiting for Registered (Recv blocked).
	recvBlocking := covClient{connectFn: func(ctx context.Context) (grpc.BidiStreamingClient[dispatchv1.ConnectorMessage, dispatchv1.GatewayMessage], error) {
		return &covStream{ctx: ctx, sent: make(chan *dispatchv1.ConnectorMessage, 4),
			recvCh: make(chan *dispatchv1.GatewayMessage)}, nil
	}}
	if err := c.serve(context.Background(), recvBlocking, false, nil); err == nil ||
		!strings.Contains(err.Error(), "no registration") {
		t.Fatalf("recv watchdog err = %v", err)
	}
	// Registered, then silence: silence watchdog fires.
	registerTimeout = time.Hour
	gatewaySilenceTimeout = 20 * time.Millisecond
	silent := covClient{connectFn: func(ctx context.Context) (grpc.BidiStreamingClient[dispatchv1.ConnectorMessage, dispatchv1.GatewayMessage], error) {
		st := &covStream{ctx: ctx, sent: make(chan *dispatchv1.ConnectorMessage, 4),
			recvCh: make(chan *dispatchv1.GatewayMessage, 1)}
		st.recvCh <- &dispatchv1.GatewayMessage{Msg: &dispatchv1.GatewayMessage_Registered{
			Registered: &dispatchv1.Registered{SessionId: "s1"}}}
		return st, nil
	}}
	if err := c.serve(context.Background(), silent, false, nil); err == nil ||
		!strings.Contains(err.Error(), "no message") {
		t.Fatalf("silence watchdog err = %v", err)
	}
	// Plain Recv error (no watchdog) propagates as-is.
	registerTimeout = time.Hour
	recvErrClient := covClient{connectFn: func(ctx context.Context) (grpc.BidiStreamingClient[dispatchv1.ConnectorMessage, dispatchv1.GatewayMessage], error) {
		return &covStream{ctx: ctx, sent: make(chan *dispatchv1.ConnectorMessage, 4),
			recvErr: errors.New("stream reset")}, nil
	}}
	if err := c.serve(context.Background(), recvErrClient, false, nil); err == nil ||
		!strings.Contains(err.Error(), "stream reset") {
		t.Fatalf("recv err = %v", err)
	}
	sendErrClient := covClient{connectFn: func(ctx context.Context) (grpc.BidiStreamingClient[dispatchv1.ConnectorMessage, dispatchv1.GatewayMessage], error) {
		return &covStream{ctx: ctx, sendFn: func(*dispatchv1.ConnectorMessage) error {
			return errors.New("register send failed")
		}}, nil
	}}
	if err := c.serve(context.Background(), sendErrClient, false, nil); err == nil ||
		!strings.Contains(err.Error(), "register send failed") {
		t.Fatalf("register send err = %v", err)
	}
}

func TestCoverage100ServeSVIDTokenAndDial(t *testing.T) {
	c := New(Config{TenantID: "org-1", AgentID: "agent-1", Token: "static", Target: "127.0.0.1:1"},
		agent.NewRegistry(), covLogger())
	var gotAuth string
	client := covClient{connectFn: func(ctx context.Context) (grpc.BidiStreamingClient[dispatchv1.ConnectorMessage, dispatchv1.GatewayMessage], error) {
		if md, ok := metadata.FromOutgoingContext(ctx); ok {
			if vals := md.Get("authorization"); len(vals) > 0 {
				gotAuth = vals[0]
			}
		}
		return nil, errors.New("connect refused")
	}}
	_ = c.serve(context.Background(), client, true, &tlsMaterial{svid: "svid-token"})
	if gotAuth != "Bearer svid-token" {
		t.Fatalf("serve auth = %q", gotAuth)
	}
	conn, err := c.dial(&tlsMaterial{svid: "svid-token"})
	if err != nil {
		t.Fatalf("dial SVID = %v", err)
	}
	conn.Close()
}

func TestCoverage100HandleWorkErrorAndMetadataCases(t *testing.T) {
	reg := agent.NewRegistry()
	reg.Register("fail_tool", func(context.Context, map[string]any) (agent.Result, error) {
		return agent.Result{"ok": false, "error": "tool exploded"}, nil
	})
	c := New(Config{TenantID: "org-1", AgentID: "agent-1"}, reg, covLogger())
	st := &covStream{ctx: context.Background(), sent: make(chan *dispatchv1.ConnectorMessage, 8)}
	ss := &safeStream{stream: st}
	goal, err := agent.EncodeToolRequest("fail_tool", map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	c.handleWork(context.Background(), ss, "run-1", &dispatchv1.WorkAssignment{
		RunId: "run-1",
		Start: &agentv1.StartRun{Goal: goal},
	})
	close(st.sent)
	var sawErrorFinish bool
	for m := range st.sent {
		if ev := m.GetWorkEvent().GetEvent(); ev != nil && ev.GetFinished() != nil &&
			strings.Contains(ev.GetFinished().GetResponseJson(), "tool exploded") {
			sawErrorFinish = true
		}
	}
	if !sawErrorFinish {
		t.Fatal("expected error finished event")
	}

	// Metadata discovery: empty request id ignored; missing fields answered.
	st2 := &covStream{ctx: context.Background(), sent: make(chan *dispatchv1.ConnectorMessage, 8)}
	ss2 := &safeStream{stream: st2}
	c.handleMetadataDiscovery(context.Background(), ss2, &dispatchv1.MetadataDiscoveryRequest{})
	if len(st2.sent) != 0 {
		t.Fatal("empty request id must be ignored")
	}
	c.handleMetadataDiscovery(context.Background(), ss2, &dispatchv1.MetadataDiscoveryRequest{RequestId: "r1"})
	select {
	case m := <-st2.sent:
		resp := m.GetMetadataDiscoveryResponse()
		if resp == nil || resp.GetSuccess() || !strings.Contains(resp.GetError(), "missing required fields") {
			t.Fatalf("metadata missing-fields resp = %+v", resp)
		}
	default:
		t.Fatal("expected metadata error response")
	}
}

func (c covClient) DescribeDatabaseConnection(context.Context, *dispatchv1.DescribeDatabaseConnectionRequest, ...grpc.CallOption) (*dispatchv1.DescribeDatabaseConnectionResponse, error) {
	return nil, errors.New("unused")
}
