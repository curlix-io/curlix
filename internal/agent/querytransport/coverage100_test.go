package querytransport

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/curlix-io/curlix/internal/certstore"
	queryv1 "github.com/curlix-io/curlix/internal/genpb/curlix/studiogateway/v1"
)

func covLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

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
	if _, _, err := generateKeyAndCSR("", "%zz", "agent-1"); err == nil {
		t.Fatal("invalid SPIFFE URI must error")
	}
	createCSR = func(io.Reader, *x509.CertificateRequest, any) ([]byte, error) {
		return nil, errors.New("csr boom")
	}
	if _, _, err := generateKeyAndCSR("", "org-1", "agent-1"); err == nil {
		t.Fatal("CSR creation failure must error")
	}
	if jitteredBackoff(0) != 0 || jitteredBackoff(-time.Second) != 0 {
		t.Fatal("non-positive backoff must stay 0")
	}
	// certValid: PEM block whose bytes are not a certificate.
	junk := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("not a cert")})
	if certValid(junk, 0) {
		t.Fatal("junk certificate must not be valid")
	}
}

type covOmitCARenewGateway struct {
	queryv1.UnimplementedStudioGatewayServer
	ca *queryTestCA
}

func (g *covOmitCARenewGateway) Renew(_ context.Context, req *queryv1.RenewRequest) (*queryv1.RenewResponse, error) {
	block, _ := pem.Decode([]byte(req.GetCsrPem()))
	if block == nil {
		return nil, errors.New("bad csr")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(11),
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(covRand{}, tmpl, g.ca.cert, csr.PublicKey, g.ca.key)
	if err != nil {
		return nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return &queryv1.RenewResponse{ClientCertPem: string(certPEM)}, nil // no CA bundle
}

type covRand struct{}

func (covRand) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(i*7 + 3)
	}
	return len(p), nil
}

func TestCoverage100MaterialBranches(t *testing.T) {
	ctx := context.Background()
	ca := newQueryTestCA(t)
	target, stop := startQueryTLSGRPCServer(t, ca, &covOmitCARenewGateway{ca: ca})
	defer stop()
	certPEM, keyPEM := issuedQueryTestMaterial(t, ca, time.Now().Add(48*time.Hour))
	current := &tlsMaterial{caBundlePEM: ca.pem, clientCertPEM: certPEM, clientKeyPEM: keyPEM}
	c := New(Config{
		Target: target, TenantID: "org-1", AgentID: "agent-1",
		CABundlePEM: ca.pem, TLSDir: t.TempDir(),
	}, covLogger())
	mat, err := c.renewCert(ctx, current)
	if err != nil || string(mat.caBundlePEM) != string(ca.pem) {
		t.Fatalf("renew omit-CA = %+v err=%v", mat, err)
	}
	// Save failure after renew: TLSDir under a regular file.
	filePath := filepath.Join(t.TempDir(), "afile")
	if err := os.WriteFile(filePath, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	c2 := New(Config{
		Target: target, TenantID: "org-1", AgentID: "agent-1",
		CABundlePEM: ca.pem, TLSDir: filepath.Join(filePath, "tls"),
	}, covLogger())
	if _, err := c2.renewCert(ctx, current); err == nil {
		t.Fatal("save failure after renew must error")
	}
	// renewCert CSR failure + invalid current material.
	origGen := generateECKey
	generateECKey = func(elliptic.Curve, io.Reader) (*ecdsa.PrivateKey, error) {
		return nil, errors.New("entropy boom")
	}
	if _, err := c.renewCert(ctx, current); err == nil {
		t.Fatal("renew CSR failure must propagate")
	}
	if _, err := c.enrollWithToken(ctx, "tok"); err == nil {
		t.Fatal("enroll CSR failure must propagate")
	}
	generateECKey = origGen
	bad := &tlsMaterial{caBundlePEM: ca.pem, clientCertPEM: []byte("junk"), clientKeyPEM: []byte("junk")}
	if _, err := c.renewCert(ctx, bad); err == nil {
		t.Fatal("renew with invalid current material must error")
	}
	// grpc client construction failure in enroll + renew.
	origGRPC := grpcNewClient
	grpcNewClient = func(string, ...grpc.DialOption) (*grpc.ClientConn, error) {
		return nil, errors.New("dial construct boom")
	}
	defer func() { grpcNewClient = origGRPC }()
	if _, err := c.enrollWithToken(ctx, "tok"); err == nil {
		t.Fatal("enroll dial-construction error must propagate")
	}
	if _, err := c.renewCert(ctx, current); err == nil {
		t.Fatal("renew dial-construction error must propagate")
	}
}

func TestCoverage100EnsureTLSMaterialStoreLoadError(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(500)
		_, _ = w.Write([]byte(`{"__type":"InternalServiceError","message":"boom"}`))
	}))
	defer ts.Close()
	t.Setenv("AWS_ACCESS_KEY_ID", "k")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "s")
	t.Setenv("AWS_REGION", "us-east-1")
	t.Setenv("AWS_ENDPOINT_URL_SECRETS_MANAGER", ts.URL)
	t.Setenv("AWS_MAX_ATTEMPTS", "1")
	ca := newQueryTestCA(t)
	c := New(Config{
		TenantID: "org-1", AgentID: "agent-1", CABundlePEM: ca.pem,
		TLSDir: t.TempDir(), IdentitySecretARN: "arn:aws:secretsmanager:us-east-1:1:secret:x",
	}, covLogger())
	if _, err := c.ensureTLSMaterial(context.Background()); err == nil {
		t.Fatal("store load error must propagate")
	}
}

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
	covRunRenewalLoop(t, New(Config{ForceBearer: true}, covLogger()), 50*time.Millisecond)
	ca := newQueryTestCA(t)
	// Cert comfortably valid.
	dir := t.TempDir()
	certPEM, keyPEM := issuedQueryTestMaterial(t, ca, time.Now().Add(72*time.Hour))
	if err := certstore.NewDiskStore(dir).Save(context.Background(), &certstore.Material{
		CABundlePEM: ca.pem, ClientCertPEM: certPEM, ClientKeyPEM: keyPEM,
	}); err != nil {
		t.Fatal(err)
	}
	covRunRenewalLoop(t, New(Config{
		Target: "127.0.0.1:1", TenantID: "org-1", AgentID: "agent-1",
		CABundlePEM: ca.pem, TLSDir: dir,
	}, covLogger()), 50*time.Millisecond)
	// Cert within skew, renew rejected.
	target, stop := startQueryTLSGRPCServer(t, ca, &fakeRenewGateway{ca: ca, wantErr: true})
	defer stop()
	dir2 := t.TempDir()
	soonCert, soonKey := issuedQueryTestMaterial(t, ca, time.Now().Add(2*time.Hour))
	if err := certstore.NewDiskStore(dir2).Save(context.Background(), &certstore.Material{
		CABundlePEM: ca.pem, ClientCertPEM: soonCert, ClientKeyPEM: soonKey,
	}); err != nil {
		t.Fatal(err)
	}
	covRunRenewalLoop(t, New(Config{
		Target: target, TenantID: "org-1", AgentID: "agent-1",
		CABundlePEM: ca.pem, TLSDir: dir2,
	}, covLogger()), 100*time.Millisecond)
}

func TestCoverage100RunIdentityErrorReconnect(t *testing.T) {
	origStart := reconnectBackoffStart
	reconnectBackoffStart = 2 * time.Millisecond
	defer func() { reconnectBackoffStart = origStart }()
	ca := newQueryTestCA(t)
	c := New(Config{
		Target: "127.0.0.1:1", TenantID: "org-1", AgentID: "agent-1",
		CABundlePEM: ca.pem, TLSDir: t.TempDir(),
		Reconnect: true, MaxBackoff: 3 * time.Millisecond,
	}, covLogger())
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
	queryv1.UnimplementedStudioGatewayServer
	calls chan struct{}
}

func (g *covPreConnectWaitGateway) PreConnect(context.Context, *queryv1.PreConnectRequest) (*queryv1.PreConnectResponse, error) {
	select {
	case g.calls <- struct{}{}:
	default:
	}
	return &queryv1.PreConnectResponse{Ok: false, RetryAfterSeconds: 3600, Reason: "draining"}, nil
}

func TestCoverage100RunPreConnectWaitAndCap(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gs := grpc.NewServer()
	gw := &covPreConnectWaitGateway{calls: make(chan struct{}, 4)}
	queryv1.RegisterStudioGatewayServer(gs, gw)
	go gs.Serve(lis)
	defer gs.Stop()

	c := New(Config{
		Target: lis.Addr().String(), TenantID: "org-1", AgentID: "agent-1",
		Token: "bearer-tok", Insecure: true, Reconnect: false,
	}, covLogger())
	if err := c.Run(context.Background()); err != nil {
		t.Fatalf("Run pre-connect wait no-reconnect = %v", err)
	}
	for len(gw.calls) > 0 {
		<-gw.calls
	}
	c2 := New(Config{
		Target: lis.Addr().String(), TenantID: "org-1", AgentID: "agent-1",
		Token: "bearer-tok", Insecure: true, Reconnect: true,
	}, covLogger())
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() { errc <- c2.Run(ctx) }()
	<-gw.calls
	time.Sleep(100 * time.Millisecond)
	cancel()
	select {
	case err := <-errc:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run err = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not stop during pre-connect wait")
	}
	// Wait cap directly via a fake client.
	fake := covClient{preConnectResp: &queryv1.PreConnectResponse{Ok: false, RetryAfterSeconds: 3600}}
	ok, wait, _ := c.preConnect(context.Background(), fake, true)
	if ok || wait != preConnectWaitCap {
		t.Fatalf("preConnect cap ok=%v wait=%v", ok, wait)
	}
	// Dial with an invalid CA bundle (bearer + private CA path) errors.
	bad := New(Config{Target: "127.0.0.1:1", CABundlePEM: []byte("not a pem")}, covLogger())
	if _, err := bad.dial(nil); err == nil {
		t.Fatal("dial with invalid CA must error")
	}
	ca := newQueryTestCA(t)
	good := New(Config{Target: "127.0.0.1:1", CABundlePEM: ca.pem}, covLogger())
	conn, err := good.dial(nil)
	if err != nil {
		t.Fatalf("dial with valid CA: %v", err)
	}
	_ = conn.Close()
}

type covAuthRejectGateway struct {
	queryv1.UnimplementedStudioGatewayServer
	calls chan struct{}
}

func (g *covAuthRejectGateway) Connect(stream queryv1.StudioGateway_ConnectServer) error {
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
	queryv1.RegisterStudioGatewayServer(gs, gw)
	go gs.Serve(lis)
	defer gs.Stop()
	c := New(Config{
		Target: lis.Addr().String(), TenantID: "org-1", AgentID: "agent-1",
		Insecure: true, Reconnect: true, MaxBackoff: time.Second,
	}, covLogger())
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() { errc <- c.Run(ctx) }()
	<-gw.calls
	time.Sleep(80 * time.Millisecond)
	cancel()
	select {
	case <-errc:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not stop")
	}
}

// --- serve watchdog / heartbeat / assignment ---

type covStream struct {
	ctx     context.Context
	sent    chan *queryv1.AgentMessage
	recvCh  chan *queryv1.GatewayMessage
	sendFn  func(*queryv1.AgentMessage) error
	recvErr error
}

func (s *covStream) Send(m *queryv1.AgentMessage) error {
	if s.sendFn != nil {
		return s.sendFn(m)
	}
	s.sent <- m
	return nil
}
func (s *covStream) Recv() (*queryv1.GatewayMessage, error) {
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
	connectFn      func(ctx context.Context) (grpc.BidiStreamingClient[queryv1.AgentMessage, queryv1.GatewayMessage], error)
	preConnectResp *queryv1.PreConnectResponse
}

func (c covClient) Connect(ctx context.Context, _ ...grpc.CallOption) (grpc.BidiStreamingClient[queryv1.AgentMessage, queryv1.GatewayMessage], error) {
	return c.connectFn(ctx)
}
func (c covClient) Enroll(context.Context, *queryv1.EnrollRequest, ...grpc.CallOption) (*queryv1.EnrollResponse, error) {
	return nil, errors.New("unused")
}
func (c covClient) PreConnect(context.Context, *queryv1.PreConnectRequest, ...grpc.CallOption) (*queryv1.PreConnectResponse, error) {
	if c.preConnectResp != nil {
		return c.preConnectResp, nil
	}
	return nil, errors.New("unused")
}
func (c covClient) Renew(context.Context, *queryv1.RenewRequest, ...grpc.CallOption) (*queryv1.RenewResponse, error) {
	return nil, errors.New("unused")
}

func TestCoverage100ServeWatchdog(t *testing.T) {
	origReg, origSilence := registerTimeout, gatewaySilenceTimeout
	defer func() { registerTimeout, gatewaySilenceTimeout = origReg, origSilence }()
	c := New(Config{TenantID: "org-1", AgentID: "agent-1", Token: "bearer-tok"}, covLogger())
	registerTimeout = 20 * time.Millisecond
	gatewaySilenceTimeout = time.Hour

	blocking := covClient{connectFn: func(ctx context.Context) (grpc.BidiStreamingClient[queryv1.AgentMessage, queryv1.GatewayMessage], error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}}
	if err := c.serve(context.Background(), blocking, true); err == nil ||
		!strings.Contains(err.Error(), "no registration") {
		t.Fatalf("connect watchdog err = %v", err)
	}
	sendBlocking := covClient{connectFn: func(ctx context.Context) (grpc.BidiStreamingClient[queryv1.AgentMessage, queryv1.GatewayMessage], error) {
		return &covStream{ctx: ctx, sendFn: func(*queryv1.AgentMessage) error {
			<-ctx.Done()
			return ctx.Err()
		}}, nil
	}}
	if err := c.serve(context.Background(), sendBlocking, true); err == nil ||
		!strings.Contains(err.Error(), "no registration") {
		t.Fatalf("send watchdog err = %v", err)
	}
	recvBlocking := covClient{connectFn: func(ctx context.Context) (grpc.BidiStreamingClient[queryv1.AgentMessage, queryv1.GatewayMessage], error) {
		return &covStream{ctx: ctx, sent: make(chan *queryv1.AgentMessage, 4),
			recvCh: make(chan *queryv1.GatewayMessage)}, nil
	}}
	if err := c.serve(context.Background(), recvBlocking, true); err == nil ||
		!strings.Contains(err.Error(), "no registration") {
		t.Fatalf("recv watchdog err = %v", err)
	}
	// Registered, a Ping (watchdog reset), then silence.
	registerTimeout = time.Hour
	gatewaySilenceTimeout = 30 * time.Millisecond
	silent := covClient{connectFn: func(ctx context.Context) (grpc.BidiStreamingClient[queryv1.AgentMessage, queryv1.GatewayMessage], error) {
		st := &covStream{ctx: ctx, sent: make(chan *queryv1.AgentMessage, 8),
			recvCh: make(chan *queryv1.GatewayMessage, 2)}
		st.recvCh <- &queryv1.GatewayMessage{Msg: &queryv1.GatewayMessage_Registered{
			Registered: &queryv1.Registered{LeaseId: "lease-1"}}}
		st.recvCh <- &queryv1.GatewayMessage{Msg: &queryv1.GatewayMessage_Ping{Ping: &queryv1.Ping{}}}
		return st, nil
	}}
	if err := c.serve(context.Background(), silent, true); err == nil ||
		!strings.Contains(err.Error(), "no message") {
		t.Fatalf("silence watchdog err = %v", err)
	}
	gatewaySilenceTimeout = time.Hour
	recvErrClient := covClient{connectFn: func(ctx context.Context) (grpc.BidiStreamingClient[queryv1.AgentMessage, queryv1.GatewayMessage], error) {
		return &covStream{ctx: ctx, sent: make(chan *queryv1.AgentMessage, 4),
			recvErr: errors.New("stream reset")}, nil
	}}
	if err := c.serve(context.Background(), recvErrClient, true); err == nil ||
		!strings.Contains(err.Error(), "stream reset") {
		t.Fatalf("recv err = %v", err)
	}
	sendErrClient := covClient{connectFn: func(ctx context.Context) (grpc.BidiStreamingClient[queryv1.AgentMessage, queryv1.GatewayMessage], error) {
		return &covStream{ctx: ctx, sendFn: func(*queryv1.AgentMessage) error {
			return errors.New("register send failed")
		}}, nil
	}}
	if err := c.serve(context.Background(), sendErrClient, true); err == nil ||
		!strings.Contains(err.Error(), "register send failed") {
		t.Fatalf("register send err = %v", err)
	}
}

func TestCoverage100HeartbeatTick(t *testing.T) {
	orig := heartbeatInterval
	heartbeatInterval = 5 * time.Millisecond
	defer func() { heartbeatInterval = orig }()
	c := New(Config{}, covLogger())
	st := &covStream{ctx: context.Background(), sent: make(chan *queryv1.AgentMessage, 8)}
	ss := &safeStream{stream: st}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { c.heartbeatLoop(ctx, ss); close(done) }()
	select {
	case m := <-st.sent:
		if m.GetHeartbeat() == nil {
			t.Fatalf("expected heartbeat, got %+v", m)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no heartbeat tick")
	}
	cancel()
	<-done
}

func TestCoverage100HandleAssignmentEncodeAndSuccess(t *testing.T) {
	origExec, origMarshal := executeLocallyFn, marshalJSON
	t.Cleanup(func() { executeLocallyFn, marshalJSON = origExec, origMarshal })
	executeLocallyFn = func(*Client, context.Context, *queryv1.ExecuteRequest) (map[string]any, error) {
		return map[string]any{"status": "success"}, nil
	}
	c := New(Config{MaxSessions: 2}, covLogger())
	assign := &queryv1.ExecuteAssignment{
		SessionId: "s1",
		Request:   &queryv1.ExecuteRequest{DbType: "postgres", DatabaseName: "app", QueryContent: "SELECT 1"},
	}
	// Encode error event.
	marshalJSON = func(any) ([]byte, error) { return nil, errors.New("encode boom") }
	f := newFakeBidiStream()
	c.handleAssignment(context.Background(), &safeStream{stream: f}, assign)
	var sawEncodeErr bool
	for len(f.sendCh) > 0 {
		m := <-f.sendCh
		if ev := m.GetSessionEvent().GetEvent(); ev != nil && ev.GetError() != nil &&
			ev.GetError().GetCode() == "encode_error" {
			sawEncodeErr = true
		}
	}
	if !sawEncodeErr {
		t.Fatal("expected encode_error event")
	}
	// Success finished event.
	marshalJSON = origMarshal
	f2 := newFakeBidiStream()
	c.handleAssignment(context.Background(), &safeStream{stream: f2}, assign)
	var sawFinished bool
	for len(f2.sendCh) > 0 {
		m := <-f2.sendCh
		if ev := m.GetSessionEvent().GetEvent(); ev != nil && ev.GetFinished() != nil &&
			strings.Contains(ev.GetFinished().GetResponseJson(), "success") {
			sawFinished = true
		}
	}
	if !sawFinished {
		t.Fatal("expected finished event")
	}
	// Invalid masking plan surfaces from executeLocally.
	c2 := New(Config{Targets: []Target{{DBType: "postgres", DatabaseName: "app", Host: "127.0.0.1:1"}}}, covLogger())
	if _, err := c2.executeLocally(context.Background(), &queryv1.ExecuteRequest{
		DbType: "postgres", DatabaseName: "app", QueryContent: "SELECT 1",
		MaskingPlanJson: `{"version":"banana"}`,
	}); err == nil {
		t.Fatal("invalid masking plan must error")
	}
}
