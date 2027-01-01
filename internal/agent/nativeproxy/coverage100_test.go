package nativeproxy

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
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/curlix-io/curlix/internal/config"
	"github.com/curlix-io/curlix/internal/mask"
	"github.com/curlix-io/curlix/internal/pathlabel/remotestore"
	"github.com/curlix-io/curlix/internal/statementgate"
	"github.com/curlix-io/curlix/internal/tunnel"
	"github.com/curlix-io/curlix/internal/wire"
	"github.com/curlix-io/curlix/internal/wiremtls"
)

func covLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func covWaitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestCoverage100CertGenerationErrors(t *testing.T) {
	origGen, origInt, origCreate, origMarshal := generateECKey, randInt, createCertificate, marshalECKey
	t.Cleanup(func() {
		generateECKey, randInt, createCertificate, marshalECKey = origGen, origInt, origCreate, origMarshal
	})
	boom := errors.New("boom")
	generateECKey = func(elliptic.Curve, io.Reader) (*ecdsa.PrivateKey, error) { return nil, boom }
	if _, err := buildClientTLSConfig(config.NativeProxy{ClientTLSSelfSigned: true}, covLogger()); err == nil {
		t.Fatal("self-signed generation error must propagate")
	}
	if _, err := generateSelfSignedCert(); err == nil {
		t.Fatal("generateSelfSignedCert error must propagate")
	}
	generateECKey = origGen
	randInt = func(io.Reader, *big.Int) (*big.Int, error) { return nil, boom }
	if _, _, err := generateSelfSignedCertPEM(); err == nil {
		t.Fatal("serial generation error must propagate")
	}
	randInt = origInt
	createCertificate = func(io.Reader, *x509.Certificate, *x509.Certificate, any, any) ([]byte, error) {
		return nil, boom
	}
	if _, _, err := generateSelfSignedCertPEM(); err == nil {
		t.Fatal("certificate creation error must propagate")
	}
	createCertificate = origCreate
	marshalECKey = func(*ecdsa.PrivateKey) ([]byte, error) { return nil, boom }
	if _, _, err := generateSelfSignedCertPEM(); err == nil {
		t.Fatal("key marshal error must propagate")
	}
	marshalECKey = origMarshal

	// ensureSelfSignedCert: store load error (secret ARN + failing Secrets Manager),
	// generate error, and save error (disk dir under a regular file).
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
	if _, _, err := ensureSelfSignedCert(context.Background(), t.TempDir(),
		"arn:aws:secretsmanager:us-east-1:1:secret:x"); err == nil {
		t.Fatal("store load error must propagate")
	}
	generateECKey = func(elliptic.Curve, io.Reader) (*ecdsa.PrivateKey, error) { return nil, boom }
	if _, _, err := ensureSelfSignedCert(context.Background(), t.TempDir(), ""); err == nil {
		t.Fatal("generate error must propagate from ensureSelfSignedCert")
	}
	generateECKey = origGen
	filePath := filepath.Join(t.TempDir(), "afile")
	if err := os.WriteFile(filePath, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ensureSelfSignedCert(context.Background(), filepath.Join(filePath, "tls"), ""); err == nil {
		t.Fatal("save error must propagate from ensureSelfSignedCert")
	}
}

func TestCoverage100ListenerSelfSignedPaths(t *testing.T) {
	origEnsure := ensureSelfSignedCert
	t.Cleanup(func() { ensureSelfSignedCert = origEnsure })
	ctx := context.Background()
	cfg := config.NativeProxy{ClientTLSSelfSigned: true, DBType: "postgres", OrgID: "org-1"}

	ensureSelfSignedCert = func(context.Context, string, string) ([]byte, []byte, error) {
		return nil, nil, errors.New("persist boom")
	}
	if _, err := listenerClientTLSConfig(ctx, cfg, nil); err == nil {
		t.Fatal("ensure error must propagate")
	}
	if _, err := k8sAPIListenerClientTLS(ctx, config.NativeProxy{K8sClientTLSSelfSigned: true}, covLogger()); err == nil {
		t.Fatal("k8s ensure error must propagate")
	}
	ensureSelfSignedCert = func(context.Context, string, string) ([]byte, []byte, error) {
		return []byte("junk"), []byte("junk"), nil
	}
	if _, err := listenerClientTLSConfig(ctx, cfg, covLogger()); err == nil {
		t.Fatal("invalid persisted PEM must error")
	}
	if _, err := k8sAPIListenerClientTLS(ctx, config.NativeProxy{K8sClientTLSSelfSigned: true}, covLogger()); err == nil {
		t.Fatal("k8s invalid persisted PEM must error")
	}
	certPEM, keyPEM, err := selfSignedCertPEMForTest(t)
	if err != nil {
		t.Fatal(err)
	}
	ensureSelfSignedCert = func(context.Context, string, string) ([]byte, []byte, error) {
		return certPEM, keyPEM, nil
	}
	tlsCfg, err := listenerClientTLSConfig(ctx, cfg, covLogger())
	if err != nil || tlsCfg == nil || len(tlsCfg.Certificates) != 1 {
		t.Fatalf("listener self-signed = %+v err=%v", tlsCfg, err)
	}
	k8sCfg, err := k8sAPIListenerClientTLS(ctx, config.NativeProxy{K8sClientTLSSelfSigned: true}, covLogger())
	if err != nil || k8sCfg == nil {
		t.Fatalf("k8s self-signed = %+v err=%v", k8sCfg, err)
	}
}

func TestCoverage100ReportAndTranscriptErrors(t *testing.T) {
	ctx := context.Background()
	origMarshal, origReq := marshalJSON, newHTTPRequest
	t.Cleanup(func() { marshalJSON, newHTTPRequest = origMarshal, origReq })
	boom := errors.New("boom")
	cfg := config.NativeProxy{
		ListenerCertReportURL: "http://127.0.0.1:1/report", OrgID: "org-1",
	}
	marshalJSON = func(any) ([]byte, error) { return nil, boom }
	reportListenerCert(ctx, cfg, "postgres", []byte("pem"), covLogger())
	rec := &httpTranscriptRecorder{sessionID: "s1", reportURL: "http://127.0.0.1:1/t", maxBytes: 1 << 20}
	rec.RecordInput(10)
	flushHTTPTranscript(ctx, rec, covLogger())
	marshalJSON = origMarshal
	newHTTPRequest = func(context.Context, string, string, io.Reader) (*http.Request, error) {
		return nil, boom
	}
	reportListenerCert(ctx, cfg, "postgres", []byte("pem"), covLogger())
	flushHTTPTranscript(ctx, rec, covLogger())
	newHTTPRequest = origReq
	// Transport error (connection refused) for both.
	reportListenerCert(ctx, cfg, "postgres", []byte("pem"), covLogger())
	flushHTTPTranscript(ctx, rec, covLogger())
	// Non-2xx transcript flush.
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(500)
		_, _ = w.Write([]byte("nope"))
	}))
	defer ts.Close()
	rec2 := &httpTranscriptRecorder{sessionID: "s2", reportURL: ts.URL, maxBytes: 1 << 20}
	rec2.RecordOutput(5)
	flushHTTPTranscript(ctx, rec2, covLogger())
	// Replay recorder variant.
	repCfg := config.NativeProxy{
		SessionReplayEnabled: true, SessionTranscriptReportURL: ts.URL, AgentID: "agent-1",
	}
	rep := newHTTPReplayRecorder(repCfg, "kubernetes")
	rep.RecordInput(3)
	flushHTTPTranscript(ctx, rep, covLogger())
	// Truncated recorder ignores further appends.
	tr := &httpTranscriptRecorder{maxBytes: 4}
	tr.RecordInput(10) // truncates
	tr.RecordInput(1)  // already truncated: early return
	if !tr.truncated || len(tr.chunks) != 0 {
		t.Fatalf("truncated recorder = %+v", tr)
	}
	// Local session id entropy failure falls back to time-derived id.
	origRand := randRead
	randRead = func([]byte) (int, error) { return 0, boom }
	defer func() { randRead = origRand }()
	if id := newLocalSessionID(); !strings.HasPrefix(id, "local-") {
		t.Fatalf("fallback session id = %q", id)
	}
}

func TestCoverage100CredentialExchangeErrors(t *testing.T) {
	ctx := context.Background()
	origMarshal, origReq := marshalJSON, newHTTPRequest
	t.Cleanup(func() { marshalJSON, newHTTPRequest = origMarshal, origReq })
	boom := errors.New("boom")
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(400)
		_, _ = w.Write([]byte("plain rejection reason"))
	}))
	defer plain.Close()

	dbResolver := NewHTTPCredentialResolver(config.NativeProxy{
		InjectCredentials: true, CredentialExchangeURL: plain.URL,
	})
	if dbResolver == nil {
		t.Fatal("expected db credential resolver")
	}
	k8sResolver := NewHTTPK8sCredentialResolver(config.NativeProxy{
		K8sCredentialExchangeURL: plain.URL,
	})
	if k8sResolver == nil {
		t.Fatal("expected k8s credential resolver")
	}
	// Plain-text rejection: reason falls back to raw body.
	if _, err := dbResolver(ctx, map[string]string{"user": "u", "database": "db"}, "tok"); err == nil ||
		!strings.Contains(err.Error(), "plain rejection reason") {
		t.Fatalf("db exchange err = %v", err)
	}
	if _, err := k8sResolver(ctx, "tok"); err == nil ||
		!strings.Contains(err.Error(), "plain rejection reason") {
		t.Fatalf("k8s exchange err = %v", err)
	}
	marshalJSON = func(any) ([]byte, error) { return nil, boom }
	if _, err := dbResolver(ctx, map[string]string{"user": "u", "database": "db"}, "tok"); err == nil {
		t.Fatal("db marshal error must propagate")
	}
	if _, err := k8sResolver(ctx, "tok"); err == nil {
		t.Fatal("k8s marshal error must propagate")
	}
	marshalJSON = origMarshal
	newHTTPRequest = func(context.Context, string, string, io.Reader) (*http.Request, error) {
		return nil, boom
	}
	if _, err := dbResolver(ctx, map[string]string{"user": "u", "database": "db"}, "tok"); err == nil {
		t.Fatal("db request error must propagate")
	}
	if _, err := k8sResolver(ctx, "tok"); err == nil {
		t.Fatal("k8s request error must propagate")
	}
	// Overlay / recognizers fetch request-construction errors.
	overlay := newOverlaySource(config.NativeProxy{PIIOverlayURL: "http://127.0.0.1:1/o"})
	if _, _, _, err := overlay.fetch(ctx); err == nil {
		t.Fatal("overlay request error must propagate")
	}
	recog := newRecognizersSource(config.NativeProxy{PIIRecognizersURL: "http://127.0.0.1:1/r"})
	if _, err := recog.fetch(ctx); err == nil {
		t.Fatal("recognizers request error must propagate")
	}
	newHTTPRequest = origReq
	// Recognizers invalid URL fails in requestURL before any request.
	badRecog := newRecognizersSource(config.NativeProxy{PIIRecognizersURL: "http://%zz"})
	if _, err := badRecog.fetch(ctx); err == nil {
		t.Fatal("invalid recognizers URL must error")
	}
}

type covDetector struct{ replaced chan struct{} }

func (d *covDetector) MaskRow(_ context.Context, _ []mask.Column, row [][]byte) ([][]byte, error) {
	return row, nil
}
func (d *covDetector) Detect(context.Context, string) (string, float64, bool) { return "", 0, false }
func (d *covDetector) ReplaceConfig([]any, []string, float64) {
	select {
	case d.replaced <- struct{}{}:
	default:
	}
}
func (d *covDetector) Enabled() bool { return true }

func TestCoverage100SyncLoopTicksAndNilLoggers(t *testing.T) {
	origOverlayMin, origRecogMin := overlayMinPoll, recognizersMinPoll
	overlayMinPoll, recognizersMinPoll = 5*time.Millisecond, 5*time.Millisecond
	t.Cleanup(func() { overlayMinPoll, recognizersMinPoll = origOverlayMin, origRecogMin })

	var overlayHits, recogHits int
	_ = overlayHits
	_ = recogHits
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(r.URL.Path, "overlay") {
			_, _ = w.Write([]byte(`{"columns":{}}`))
		} else {
			_, _ = w.Write([]byte(`{"recognizers":[],"entities":[]}`))
		}
	}))
	defer ts.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	overlay := mask.NewRoleOverlayWithRules(nil)
	startOverlaySync(ctx, config.NativeProxy{
		PIIOverlayURL: ts.URL + "/overlay", PIIOverlayPollSeconds: 0,
	}, overlay, covLogger())
	det := &covDetector{replaced: make(chan struct{}, 8)}
	// nil logger exercises the default-logger branch.
	startRecognizersSync(ctx, config.NativeProxy{
		PIIRecognizersURL: ts.URL + "/recognizers", PIIRecognizersPollSeconds: 0,
	}, det, nil)
	// Wait for at least one ticker-driven refresh beyond the initial seed.
	covWaitFor(t, "recognizers ticker refresh", func() bool { return len(det.replaced) >= 2 })
	time.Sleep(50 * time.Millisecond) // overlay ticker refresh
	cancel()

	logProtocolCoverage(nil, "postgres")
	serveK8sStream(context.Background(), nil, nil, tunnel.OpenMeta{Target: "k"}, config.NativeProxy{}, nil)
	if err := RunK8sAPIListener(context.Background(), config.NativeProxy{}, nil); err == nil {
		t.Fatal("k8s listener without cert must error")
	}
	func() {
		defer recoverConn(nil, nil)
		panic("boom")
	}()
	func() {
		defer recoverBackground(nil, "test loop")
		panic("boom")
	}()
}

func TestCoverage100MaskerAndSamplerBranches(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// Masking off: remote detector disabled, detector return is nil.
	_, detector, _ := BuildMaskerWithPathLabelSync(ctx, config.NativeProxy{MaskMode: "off"}, covLogger())
	if detector != nil {
		t.Fatal("detector must be nil when masking is off")
	}
	cfg := config.NativeProxy{
		PathLabelURL:                "http://127.0.0.1:1/path-labels",
		TrafficSamplerLLMEndpoint:   "http://127.0.0.1:1/llm",
		TrafficSamplerLLMCategories: []string{"pii"},
	}
	store := remotestore.New(cfg, nil)
	buf := buildTrafficSampler(cfg, store)
	if buf == nil {
		t.Fatal("expected traffic sampler buffer")
	}
	if collectorOrNil(buf) == nil {
		t.Fatal("collectorOrNil must wrap a non-nil buffer")
	}
	startTrafficSampler(ctx, cfg, buf, store, covLogger())
	time.Sleep(20 * time.Millisecond)
}

func TestCoverage100UpstreamTLSBranches(t *testing.T) {
	origPool := systemCertPool
	systemCertPool = func() (*x509.CertPool, error) { return nil, errors.New("pool boom") }
	defer func() { systemCertPool = origPool }()
	if _, err := buildUpstreamTLSPolicy(config.NativeProxy{UpstreamTLSMode: "verify-ca"}); err == nil {
		t.Fatal("system pool error must propagate")
	}
	systemCertPool = origPool

	// verify-ca with a presented intermediate chain.
	rootKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rootTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	rootCert, _ := x509.ParseCertificate(rootDER)
	interKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	interTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "inter"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true,
	}
	interDER, err := x509.CreateCertificate(rand.Reader, interTmpl, rootCert, &interKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	interCert, _ := x509.ParseCertificate(interDER)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "db"},
		DNSNames:  []string{"localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, interCert, &leafKey.PublicKey, interKey)
	if err != nil {
		t.Fatal(err)
	}
	leafCert, _ := x509.ParseCertificate(leafDER)
	rootPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})
	policy, err := buildUpstreamTLSPolicy(config.NativeProxy{
		UpstreamTLSMode: "verify-ca", UpstreamTLSCAPEM: rootPEM,
	})
	if err != nil {
		t.Fatal(err)
	}
	verify := policy.configFor("localhost").VerifyConnection
	if err := verify(tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{leafCert, interCert},
	}); err != nil {
		t.Fatalf("verify-ca chain: %v", err)
	}
}

func TestCoverage100ReplayCountingAndFlushError(t *testing.T) {
	// Masker returning more cells than it received: counting stops at input length.
	growing := covGrowingMasker{}
	cm := countingMasker{next: growing, sum: &replaySummary{}}
	out, err := cm.MaskRow(context.Background(),
		[]mask.Column{{Name: "email"}}, [][]byte{[]byte("a@b.c")})
	if err != nil || len(out) != 2 {
		t.Fatalf("growing masker out=%v err=%v", out, err)
	}
	// flushReplayEvents send failure logs.
	agentEnd, gatewayEnd := net.Pipe()
	sess := tunnel.Client(agentEnd)
	_ = gatewayEnd.Close()
	_ = sess.Close()
	rec := &replayRecorder{
		transcriptRecorder: &transcriptRecorder{sessionID: "s1"},
		sum:                &replaySummary{},
		protocol:           "postgres",
	}
	flushReplayEvents(rec, sess, covLogger())
	_ = agentEnd.Close()
}

type covGrowingMasker struct{}

func (covGrowingMasker) MaskRow(_ context.Context, _ []mask.Column, row [][]byte) ([][]byte, error) {
	return append(row, []byte("extra")), nil
}

var _ wire.Recorder = (*httpReplayRecorder)(nil)

// --- listener / tunnel run loops ---

type covListener struct {
	conns  chan net.Conn
	errs   chan error
	closed chan struct{}
}

func newCovListener() *covListener {
	return &covListener{
		conns: make(chan net.Conn, 4), errs: make(chan error, 4),
		closed: make(chan struct{}),
	}
}
func (l *covListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case err := <-l.errs:
		return nil, err
	case <-l.closed:
		return nil, errors.New("listener closed")
	}
}
func (l *covListener) Close() error {
	select {
	case <-l.closed:
	default:
		close(l.closed)
	}
	return nil
}
func (l *covListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1} }

func TestCoverage100RunListenerAcceptAndSessionErrors(t *testing.T) {
	upstreamLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstreamLn.Close()
	go func() {
		for {
			c, err := upstreamLn.Accept()
			if err != nil {
				return
			}
			// Malformed backend frame: absurd message length.
			_, _ = c.Write([]byte{'D', 0xff, 0xff, 0xff, 0xff})
			time.Sleep(200 * time.Millisecond)
			_ = c.Close()
		}
	}()
	ln := newCovListener()
	origListen := listenTCP
	listenTCP = func(string, string) (net.Listener, error) { return ln, nil }
	defer func() { listenTCP = origListen }()

	buf := &syncBuffer{}
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() {
		errc <- RunListener(ctx, config.NativeProxy{
			DBType: "postgres", ListenAddr: "127.0.0.1:0",
			UpstreamAddr: upstreamLn.Addr().String(),
		}, slog.New(slog.NewTextHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	}()
	ln.errs <- errors.New("accept boom") // logged, loop continues
	clientEnd, serverEnd := net.Pipe()
	ln.conns <- serverEnd
	// Garbage mongo wire bytes, then close: session ends with an error.
	go func() {
		// Plausible StartupMessage header; the backend frame is the bad part.
		_, _ = clientEnd.Write([]byte{0, 0, 0, 8, 0, 3, 0, 0})
		time.Sleep(500 * time.Millisecond)
		_ = clientEnd.Close()
	}()
	covWaitFor(t, "accept error log", func() bool {
		return strings.Contains(buf.String(), "accept:")
	})
	covWaitFor(t, "session ended log", func() bool {
		return strings.Contains(buf.String(), "session ended")
	})
	cancel()
	select {
	case err := <-errc:
		if err != nil {
			t.Fatalf("RunListener err = %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("RunListener did not stop")
	}
}

func TestCoverage100RunK8sListenerBranches(t *testing.T) {
	certPEM, keyPEM, err := selfSignedCertPEMForTest(t)
	if err != nil {
		t.Fatal(err)
	}
	base := config.NativeProxy{
		K8sClientTLSCertPEM: certPEM, K8sClientTLSKeyPEM: keyPEM,
		K8sCredentialExchangeURL: "http://127.0.0.1:1/exchange",
		K8sAPIListenAddr:         "127.0.0.1:0",
	}
	origListen := listenTCP
	defer func() { listenTCP = origListen }()

	// Accept error with live ctx returns the error.
	lnErr := newCovListener()
	listenTCP = func(string, string) (net.Listener, error) { return lnErr, nil }
	cfg := base
	cfg.K8sAPIUpstreamAddr = "127.0.0.1:1"
	errc := make(chan error, 1)
	go func() { errc <- RunK8sAPIListener(context.Background(), cfg, covLogger()) }()
	lnErr.errs <- errors.New("accept boom")
	select {
	case err := <-errc:
		if err == nil || !strings.Contains(err.Error(), "accept boom") {
			t.Fatalf("RunK8sAPIListener accept err = %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("RunK8sAPIListener did not return on accept error")
	}

	// Dial failure to upstream, then proxy session error.
	upstreamLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstreamLn.Close()
	go func() {
		for {
			c, err := upstreamLn.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	buf := &syncBuffer{}
	ln := newCovListener()
	listenTCP = func(string, string) (net.Listener, error) { return ln, nil }
	ctx, cancel := context.WithCancel(context.Background())
	errc2 := make(chan error, 1)
	cfg2 := base
	cfg2.K8sAPIUpstreamAddr = "127.0.0.1:1"
	go func() {
		errc2 <- RunK8sAPIListener(ctx, cfg2, slog.New(slog.NewTextHandler(buf, nil)))
	}()
	c1, s1 := net.Pipe()
	ln.conns <- s1
	covWaitFor(t, "k8s dial error log", func() bool {
		return strings.Contains(buf.String(), "dial kubernetes API server")
	})
	_ = c1.Close()
	cancel()
	select {
	case <-errc2:
	case <-time.After(3 * time.Second):
		t.Fatal("RunK8sAPIListener did not stop")
	}

	buf2 := &syncBuffer{}
	ln2 := newCovListener()
	listenTCP = func(string, string) (net.Listener, error) { return ln2, nil }
	ctx2, cancel2 := context.WithCancel(context.Background())
	errc3 := make(chan error, 1)
	cfg3 := base
	cfg3.K8sAPIUpstreamAddr = upstreamLn.Addr().String()
	go func() {
		errc3 <- RunK8sAPIListener(ctx2, cfg3, slog.New(slog.NewTextHandler(buf2, nil)))
	}()
	c2, s2 := net.Pipe()
	ln2.conns <- s2
	go func() {
		_, _ = c2.Write([]byte("not http at all\r\n\r\n"))
		time.Sleep(50 * time.Millisecond)
		_ = c2.Close()
	}()
	covWaitFor(t, "k8s proxy session log", func() bool {
		return strings.Contains(buf2.String(), "k8s API proxy session ended")
	})
	cancel2()
	select {
	case <-errc3:
	case <-time.After(3 * time.Second):
		t.Fatal("RunK8sAPIListener did not stop")
	}
}

func covRunTunnelBriefly(t *testing.T, cfg config.NativeProxy, wait time.Duration) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() { errc <- RunTunnel(ctx, cfg, Deps{}, covLogger()) }()
	time.Sleep(wait)
	cancel()
	select {
	case <-errc:
	case <-time.After(3 * time.Second):
		t.Fatal("RunTunnel did not stop")
	}
}

func TestCoverage100RunTunnelBranches(t *testing.T) {
	origBackoff := reconnectBaseBackoff
	reconnectBaseBackoff = 20 * time.Millisecond
	defer func() { reconnectBaseBackoff = origBackoff }()
	certPEM, keyPEM, err := selfSignedCertPEMForTest(t)
	if err != nil {
		t.Fatal(err)
	}
	// Bearer mode with a valid CA bundle; gateway accepts then drops, so the
	// tunnel session ends with an error and reconnects.
	gwLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer gwLn.Close()
	go func() {
		for {
			c, err := gwLn.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	covRunTunnelBriefly(t, config.NativeProxy{
		AgentID: "a1", OrgID: "org-1", GatewayAddr: gwLn.Addr().String(),
		AgentKey: "reusable-key", CABundle: certPEM,
	}, 200*time.Millisecond)
	// Bearer mode with an invalid CA bundle + unreachable gateway (dial retry).
	covRunTunnelBriefly(t, config.NativeProxy{
		AgentID: "a1", OrgID: "org-1", GatewayAddr: "127.0.0.1:1",
		AgentKey: "reusable-key", CABundle: []byte("not a pem"),
	}, 100*time.Millisecond)
	// Profile cert that does not parse: retry loop.
	covRunTunnelBriefly(t, config.NativeProxy{
		AgentID: "a1", OrgID: "org-1", GatewayAddr: "127.0.0.1:1",
		WireMtlsClientCertPEM: []byte("junk"), WireMtlsClientKeyPEM: []byte("junk"),
	}, 300*time.Millisecond)

	junk := &wiremtls.Material{ClientCertPEM: []byte("junk"), ClientKeyPEM: []byte("junk")}
	valid := &wiremtls.Material{ClientCertPEM: certPEM, ClientKeyPEM: keyPEM}
	// IAM enrollment: invalid material first, then valid (dial then fails).
	origIAM := ensureMaterialViaIAM
	iamCtx, iamCancel := context.WithCancel(context.Background())
	calls := 0
	ensureMaterialViaIAM = func(context.Context, wiremtls.IamEnrollConfig, wiremtls.EnrollConfig) (*wiremtls.Material, error) {
		calls++
		switch calls {
		case 1:
			return nil, errors.New("iam enroll boom")
		case 2:
			iamCancel()
			return junk, nil
		default:
			return valid, nil
		}
	}
	iamErrc := make(chan error, 1)
	go func() {
		iamErrc <- RunTunnel(iamCtx, config.NativeProxy{
			AgentID: "a1", OrgID: "org-1", GatewayAddr: "127.0.0.1:1",
			WireMtlsIamAuthEnabled: true, WireMtlsEnrollURL: "https://enroll.example",
			WireMtlsServerName: "localhost", WireMtlsServerCABundlePEM: certPEM,
		}, Deps{}, covLogger())
	}()
	select {
	case <-iamErrc:
	case <-time.After(3 * time.Second):
		t.Fatal("IAM RunTunnel did not stop")
	}
	// Invalid then valid IAM material: retry succeeds and loop continues.
	calls = 0
	ensureMaterialViaIAM = func(context.Context, wiremtls.IamEnrollConfig, wiremtls.EnrollConfig) (*wiremtls.Material, error) {
		calls++
		if calls == 1 {
			return junk, nil
		}
		return valid, nil
	}
	covRunTunnelBriefly(t, config.NativeProxy{
		AgentID: "a1", OrgID: "org-1", GatewayAddr: "127.0.0.1:1",
		WireMtlsIamAuthEnabled: true, WireMtlsEnrollURL: "https://enroll.example",
		WireMtlsServerName: "localhost", WireMtlsServerCABundlePEM: certPEM,
	}, 100*time.Millisecond)
	ensureMaterialViaIAM = origIAM
	// Valid IAM material path (dial then fails and retries).
	ensureMaterialViaIAM = func(context.Context, wiremtls.IamEnrollConfig, wiremtls.EnrollConfig) (*wiremtls.Material, error) {
		return valid, nil
	}
	covRunTunnelBriefly(t, config.NativeProxy{
		AgentID: "a1", OrgID: "org-1", GatewayAddr: "127.0.0.1:1",
		WireMtlsIamAuthEnabled: true, WireMtlsEnrollURL: "https://enroll.example",
		WireMtlsServerName: "localhost", WireMtlsServerCABundlePEM: certPEM,
	}, 100*time.Millisecond)
	ensureMaterialViaIAM = origIAM
	// Token enrollment: invalid material first, then valid.
	origEnsure := ensureMaterial
	enrollCtx, enrollCancel := context.WithCancel(context.Background())
	calls = 0
	ensureMaterial = func(context.Context, wiremtls.EnrollConfig) (*wiremtls.Material, error) {
		calls++
		switch calls {
		case 1:
			return nil, errors.New("enroll boom")
		case 2:
			enrollCancel()
			return junk, nil
		default:
			return valid, nil
		}
	}
	enrollErrc := make(chan error, 1)
	go func() {
		enrollErrc <- RunTunnel(enrollCtx, config.NativeProxy{
			AgentID: "a1", OrgID: "org-1", GatewayAddr: "127.0.0.1:1",
			WireMtlsEnrollURL: "https://enroll.example", WireMtlsEnrollToken: "tok",
			WireMtlsServerName: "localhost", WireMtlsServerCABundlePEM: certPEM,
		}, Deps{}, covLogger())
	}()
	select {
	case <-enrollErrc:
	case <-time.After(3 * time.Second):
		t.Fatal("enroll RunTunnel did not stop")
	}
	calls = 0
	ensureMaterial = func(context.Context, wiremtls.EnrollConfig) (*wiremtls.Material, error) {
		calls++
		if calls == 1 {
			return junk, nil
		}
		return valid, nil
	}
	covRunTunnelBriefly(t, config.NativeProxy{
		AgentID: "a1", OrgID: "org-1", GatewayAddr: "127.0.0.1:1",
		WireMtlsEnrollURL: "https://enroll.example", WireMtlsEnrollToken: "tok",
		WireMtlsServerName: "localhost", WireMtlsServerCABundlePEM: certPEM,
	}, 100*time.Millisecond)
	ensureMaterial = origEnsure
}

func TestCoverage100ServeTunnelAckErrorAndK8sStream(t *testing.T) {
	// Gateway drops before ack.
	agentEnd, gatewayEnd := net.Pipe()
	go func() {
		gwSess := tunnel.Server(gatewayEnd)
		_, _ = gwSess.NextControl()
		_ = gwSess.Close()
		_ = gatewayEnd.Close()
	}()
	if err := ServeTunnelConn(context.Background(), agentEnd,
		config.NativeProxy{AgentID: "a1", OrgID: "org-1"}, Deps{}, covLogger()); err == nil {
		t.Fatal("ack failure must error")
	}
	_ = agentEnd.Close()

	// Kubernetes stream dispatch through serveStream.
	clientEnd, serverEnd := net.Pipe()
	defer clientEnd.Close()
	defer serverEnd.Close()
	clientSess := tunnel.Client(clientEnd)
	defer clientSess.Close()
	serverSess := tunnel.Server(serverEnd)
	defer serverSess.Close()
	meta := tunnel.OpenMeta{Target: "k8s", Addr: "10.0.0.1:443", DBType: "kubernetes"}
	if _, err := clientSess.Open(meta.Encode()); err != nil {
		t.Fatalf("open: %v", err)
	}
	st, err := serverSess.Accept()
	if err != nil {
		t.Fatalf("accept: %v", err)
	}
	// No k8s client TLS configured: serveK8sStream logs and returns.
	serveStream(context.Background(), st, serverSess, config.NativeProxy{},
		Deps{Masker: mask.Noop{}}, covLogger())
}

func TestCoverage100HeartbeatSendError(t *testing.T) {
	orig := heartbeatInterval
	heartbeatInterval = 5 * time.Millisecond
	defer func() { heartbeatInterval = orig }()
	// The peer never reads, so the first heartbeat write blocks in the pipe;
	// closing the peer then makes that write fail inside the tick branch.
	agentEnd, gatewayEnd := net.Pipe()
	sess := tunnel.Client(agentEnd)
	defer sess.Close()
	done := make(chan struct{})
	go func() { heartbeatLoop(context.Background(), sess); close(done) }()
	time.Sleep(50 * time.Millisecond)
	_ = gatewayEnd.Close()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("heartbeatLoop did not stop after send failure")
	}
	_ = agentEnd.Close()
}

func TestCoverage100ServeTunnelConnContextCancel(t *testing.T) {
	agentEnd, gatewayEnd := net.Pipe()
	defer gatewayEnd.Close()
	gwSess := tunnel.Server(gatewayEnd)
	defer gwSess.Close()
	go func() {
		if _, err := gwSess.NextControl(); err == nil {
			_ = gwSess.SendControl(tunnel.Control{Kind: tunnel.KindRegisterAck, OK: true})
		}
	}()
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() {
		errc <- ServeTunnelConn(ctx, agentEnd,
			config.NativeProxy{AgentID: "a1", OrgID: "org-1"}, Deps{Masker: mask.Noop{}}, covLogger())
	}()
	time.Sleep(50 * time.Millisecond) // registration completes
	cancel()
	select {
	case <-errc:
	case <-time.After(3 * time.Second):
		t.Fatal("ServeTunnelConn did not stop on ctx cancel")
	}
	_ = agentEnd.Close()
}

// TestCoverage100StatementGateBuildAndModes: malformed gate config
// fails closed at build time and in both run modes, block-only and
// hold modes build a working gate, a hold approver that cannot listen
// is logged (not fatal), a listening approver serves until ctx ends,
// the defensive constructor-error branch propagates, and the MSSQL
// engine is built with the gate attached.
func TestCoverage100StatementGateBuildAndModes(t *testing.T) {
	ctx := context.Background()
	bad := config.NativeProxy{DBType: "postgres", ListenAddr: "127.0.0.1:0", UpstreamAddr: "127.0.0.1:5432",
		StatementGateJSON: `{"holdAt":`}
	if gate, err := buildStatementGate(ctx, bad, covLogger(), nil); err == nil || gate != nil {
		t.Fatalf("malformed gate config: gate=%v err=%v", gate, err)
	}
	if err := RunListener(ctx, bad, covLogger()); err == nil ||
		!strings.Contains(err.Error(), "statement gate") {
		t.Fatalf("RunListener must fail closed on malformed gate config, got %v", err)
	}
	tunnelCfg := config.NativeProxy{GatewayAddr: "127.0.0.1:1", StatementGateJSON: bad.StatementGateJSON}
	if err := RunTunnel(ctx, tunnelCfg, Deps{}, covLogger()); err == nil {
		t.Fatal("RunTunnel must fail closed on malformed gate config")
	}

	// Block-only: no approver API, safe statements pass the gate.
	buf := &syncBuffer{}
	logger := slog.New(slog.NewTextHandler(buf, nil))
	gate, err := buildStatementGate(ctx,
		config.NativeProxy{StatementGateJSON: `{"blockAt":90}`}, logger, nil)
	if err != nil || gate == nil {
		t.Fatalf("block-only gate: %v %v", gate, err)
	}
	if !strings.Contains(buf.String(), "block-only") {
		t.Fatalf("block-only log missing: %s", buf.String())
	}
	if err := gate.Check(ctx, "postgres", "SELECT 1"); err != nil {
		t.Fatalf("safe statement must pass block-only gate: %v", err)
	}
	engine, err := engineFactoryWithGate(nil, "org-1", nil, nil, true, gate, nil)("mssql")
	if err != nil || engine == nil || engine.Name() != "mssql" {
		t.Fatalf("mssql engine with gate: %v %v", engine, err)
	}

	// Hold mode with an unusable approver address: gate still builds,
	// the approver failure is logged rather than crashing startup.
	buf = &syncBuffer{}
	logger = slog.New(slog.NewTextHandler(buf, nil))
	holdBad := `{"holdAt":25,"blockAt":90,"approverToken":"approver-token-123456",` +
		`"approverListen":"127.0.0.1:notaport"}`
	gate, err = buildStatementGate(ctx, config.NativeProxy{StatementGateJSON: holdBad}, logger, nil)
	if err != nil || gate == nil {
		t.Fatalf("hold gate with bad approver addr: %v %v", gate, err)
	}
	covWaitFor(t, "approver failure log", func() bool {
		return strings.Contains(buf.String(), "approver API failed")
	})

	// Hold mode with a real approver address: it accepts connections
	// until the context ends.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	holdCtx, cancel := context.WithCancel(ctx)
	hold := `{"holdAt":25,"blockAt":90,"approverToken":"approver-token-123456",` +
		`"approverListen":"` + addr + `"}`
	gate, err = buildStatementGate(holdCtx, config.NativeProxy{StatementGateJSON: hold}, covLogger(), nil)
	if err != nil || gate == nil {
		t.Fatalf("hold gate: %v %v", gate, err)
	}
	covWaitFor(t, "approver listening", func() bool {
		conn, dialErr := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if dialErr != nil {
			return false
		}
		_ = conn.Close()
		return true
	})
	cancel()

	// Defensive branch: constructor failure propagates (ParseConfig
	// validation makes this unreachable without the seam today).
	orig := newStatementGate
	t.Cleanup(func() { newStatementGate = orig })
	newStatementGate = func(statementgate.Config, *slog.Logger, func() time.Time) (*statementgate.Gate, error) {
		return nil, errors.New("gate boom")
	}
	if gate, err := buildStatementGate(ctx,
		config.NativeProxy{StatementGateJSON: `{"blockAt":90}`}, covLogger(), nil); err == nil ||
		!strings.Contains(err.Error(), "gate boom") || gate != nil {
		t.Fatalf("constructor error must propagate: gate=%v err=%v", gate, err)
	}
}
