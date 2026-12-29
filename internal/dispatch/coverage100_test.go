package dispatch

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	cryptorand "crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	agentv1 "github.com/curlix-io/curlix/internal/genpb/curlix/agent/v1"
	dispatchv1 "github.com/curlix-io/curlix/internal/genpb/curlix/connector/v1"
	queryv1 "github.com/curlix-io/curlix/internal/genpb/curlix/studiogateway/v1"

	"github.com/curlix-io/curlix/internal/config"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

// covStore wraps a Store with per-method fault injection.
type covStore struct {
	Store
	setExErr error
	hsetErr  error
	hgetErr  error
	subErr   error
}

func (s covStore) SetEx(ctx context.Context, k, v string, exp int64) error {
	if s.setExErr != nil {
		return s.setExErr
	}
	return s.Store.SetEx(ctx, k, v, exp)
}
func (s covStore) HSet(ctx context.Context, k, f, v string) error {
	if s.hsetErr != nil {
		return s.hsetErr
	}
	return s.Store.HSet(ctx, k, f, v)
}
func (s covStore) HGet(ctx context.Context, k, f string) (string, bool, error) {
	if s.hgetErr != nil {
		return "", false, s.hgetErr
	}
	return s.Store.HGet(ctx, k, f)
}
func (s covStore) Subscribe(ctx context.Context, ch string) (<-chan string, error) {
	if s.subErr != nil {
		return nil, s.subErr
	}
	return s.Store.Subscribe(ctx, ch)
}

func covCert(uri string) *x509.Certificate {
	cert := &x509.Certificate{}
	if uri != "" {
		u, err := url.Parse(uri)
		if err != nil {
			panic(err)
		}
		cert.URIs = []*url.URL{u}
	}
	return cert
}

func covPeerCtx(uri string, mdPairs ...string) context.Context {
	ctx := context.Background()
	if len(mdPairs) > 0 {
		ctx = metadata.NewIncomingContext(ctx, metadata.Pairs(mdPairs...))
	}
	return peerCtxWith(ctx, covCert(uri))
}

func peerCtxWith(ctx context.Context, cert *x509.Certificate) context.Context {
	return peer.NewContext(ctx, &peer.Peer{
		AuthInfo: credentials.TLSInfo{State: tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}},
	})
}

func TestCoverage100LoadConfigMuxMaxConns(t *testing.T) {
	config.ResetResolutionForTest()
	defer config.ResetResolutionForTest()
	t.Setenv("CURLIX_GATEWAY_MUX_MAX_CONNS", "7")
	if got := LoadConfig().MuxMaxConns; got != 7 {
		t.Fatalf("mux max conns %d", got)
	}
	t.Setenv("CURLIX_GATEWAY_MUX_MAX_CONNS", "bogus")
	if got := LoadConfig().MuxMaxConns; got != 1024 {
		t.Fatalf("mux max conns fallback %d", got)
	}
	// Route fallbacks: agent data port only, query enroll port only.
	routes := Config{AgentPort: 7100, QueryEnrollPort: 7201}.defaultMuxRoutes()
	if routes["enroll"] != "127.0.0.1:7100" || routes["gateway"] != "127.0.0.1:7201" {
		t.Fatalf("routes %v", routes)
	}
}

func TestCoverage100LoadCAAndCSR(t *testing.T) {
	certPEM, keyPEM := testCA(t)
	if _, err := loadCA(certPEM, nil); err == nil {
		t.Fatal("partial CA (cert only) must error")
	}
	if _, err := loadCA(nil, keyPEM); err == nil {
		t.Fatal("partial CA (key only) must error")
	}
	if _, err := loadCA([]byte("not pem"), keyPEM); err == nil {
		t.Fatal("bad CA cert must error")
	}
	if _, err := loadCA(certPEM, []byte("not pem")); err == nil {
		t.Fatal("bad CA key must error")
	}
	if _, err := parseCertPEM([]byte("no pem here")); err == nil {
		t.Fatal("parseCertPEM without PEM must error")
	}
	if _, err := parseCSR("  "); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("empty CSR code=%v", status.Code(err))
	}
	garbage := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: []byte{1, 2, 3}}))
	if _, err := parseCSR(garbage); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("garbage CSR code=%v err=%v", status.Code(err), err)
	}
	// Tampered signature: flip the last DER byte (inside the signature).
	csrPEM, _ := testCSR(t)
	block, _ := pem.Decode([]byte(csrPEM))
	der := append([]byte(nil), block.Bytes...)
	der[len(der)-1] ^= 0xff
	tampered := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
	if _, err := parseCSR(tampered); status.Code(err) != codes.InvalidArgument ||
		!strings.Contains(err.Error(), "signature") {
		t.Fatalf("tampered CSR err=%v", err)
	}
}

type covFailReader struct{}

func (covFailReader) Read([]byte) (int, error) { return 0, errors.New("entropy unavailable") }

func TestCoverage100IssueClientCert(t *testing.T) {
	certPEM, keyPEM := testCA(t)
	ca, err := loadCA(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	csrPEM, _ := testCSR(t)
	csr, err := parseCSR(csrPEM)
	if err != nil {
		t.Fatal(err)
	}
	// ttl<=0 defaults to 90 days; over-long common name is truncated.
	long := strings.Repeat("x", 100)
	pemOut, notAfter, err := ca.issueClientCert(csr, agentSPIFFE("tenant-a", "conn-1"), long, 0)
	if err != nil {
		t.Fatal(err)
	}
	cert := parseCert(t, string(pemOut))
	if len(cert.Subject.CommonName) != 64 {
		t.Fatalf("common name len %d", len(cert.Subject.CommonName))
	}
	if days := time.Until(notAfter).Hours() / 24; days < 89 || days > 91 {
		t.Fatalf("default ttl days %.1f", days)
	}
	// Unparseable SPIFFE URI.
	if _, _, err := ca.issueClientCert(csr, "spiffe://curlix.agent/tenant/%zz/agent/x", "x", 1); err == nil {
		t.Fatal("bad URI must error")
	}
	// Entropy failure while drawing the serial.
	orig := cryptorand.Reader
	cryptorand.Reader = covFailReader{}
	_, _, err = ca.issueClientCert(csr, agentSPIFFE("tenant-a", "conn-1"), "x", 1)
	cryptorand.Reader = orig
	if err == nil {
		t.Fatal("entropy failure must error")
	}
	// CA key that is not a signer cannot issue.
	broken := &certificateAuthority{cert: ca.cert, key: "not-a-signer", certPEM: ca.certPEM}
	if _, _, err := broken.issueClientCert(csr, agentSPIFFE("tenant-a", "conn-1"), "x", 1); err == nil {
		t.Fatal("non-signer CA key must error")
	}
}

func TestCoverage100CertIdentityAndMTLSConfig(t *testing.T) {
	if _, ok := certIdentityFromContext(peerCtx(covCert(""))); ok {
		t.Fatal("cert without URI SAN must not yield identity")
	}
	if _, ok := certIdentityFromContext(peerCtx(covCert("https://example.com/x"))); ok {
		t.Fatal("non-SPIFFE URI must not yield identity")
	}
	noTLS := peer.NewContext(context.Background(), &peer.Peer{})
	if _, ok := certIdentityFromContext(noTLS); ok {
		t.Fatal("peer without TLS auth info must not yield identity")
	}
	certPEM, _ := testCA(t)
	if _, err := mtlsTLSConfig(nil, certPEM); err == nil {
		t.Fatal("nil server config must error")
	}
	if _, err := mtlsTLSConfig(&tls.Config{MinVersion: tls.VersionTLS12}, []byte("not pem")); err == nil {
		t.Fatal("bad CA PEM must error")
	}
	// Claimed id disagreeing with the cert is denied.
	svc := testService(NewMemoryStore())
	ctx := covPeerCtx("spiffe://curlix.agent/tenant/tenant-a/agent/conn-1")
	if _, err := svc.resolveIdentity(ctx, false, true, "tenant-a", "conn-2"); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("claimed id mismatch code=%v err=%v", status.Code(err), err)
	}
	// Metadata present but no authorization header.
	mdCtx := metadata.NewIncomingContext(context.Background(), metadata.Pairs("x-other", "v"))
	if got := bearerFromContext(mdCtx); got != "" {
		t.Fatalf("bearer from unrelated metadata %q", got)
	}
}

func TestCoverage100ServerTLSForms(t *testing.T) {
	certPEM, keyPEM := testCA(t)
	// Explicit server cert wins.
	cfg, err := serverTLS(certPEM, keyPEM, nil, nil, "")
	if err != nil || cfg == nil || len(cfg.Certificates) != 1 {
		t.Fatalf("explicit server TLS cfg=%v err=%v", cfg, err)
	}
	// CA present but unusable key: auto-issue error surfaces.
	if _, err := serverTLS(nil, nil, certPEM, []byte("not pem"), "localhost"); err == nil {
		t.Fatal("bad CA key must error")
	}
	// PKCS#8 EC CA key.
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), cryptorand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(ecKey)
	if err != nil {
		t.Fatal(err)
	}
	// CA cert signed by a different key than pkcs8: reissue a CA around ecKey.
	caCertPEM := covSelfSignedCA(t, ecKey)
	if _, err := issueServerCert(caCertPEM,
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}), "localhost"); err != nil {
		t.Fatalf("pkcs8 CA key: %v", err)
	}
	// RSA CA with PKCS#1 key.
	rsaKey, err := rsa.GenerateKey(cryptorand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaCA := covSelfSignedCA(t, rsaKey)
	if _, err := issueServerCert(rsaCA,
		pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsaKey)}),
		"localhost"); err != nil {
		t.Fatalf("pkcs1 CA key: %v", err)
	}
	// Mismatched CA cert/key pair cannot sign.
	if _, err := issueServerCert(rsaCA, keyPEM, "localhost"); err == nil {
		t.Fatal("mismatched CA pair must error")
	}
	// Server key generation failure.
	origGen := generateServerKey
	generateServerKey = func() (*ecdsa.PrivateKey, error) { return nil, errors.New("keygen boom") }
	_, err = issueServerCert(certPEM, keyPEM, "localhost")
	generateServerKey = origGen
	if err == nil {
		t.Fatal("entropy failure must error")
	}
}

func covSelfSignedCA(t *testing.T, key any) []byte {
	t.Helper()
	var pub any
	switch k := key.(type) {
	case *ecdsa.PrivateKey:
		pub = &k.PublicKey
	case *rsa.PrivateKey:
		pub = &k.PublicKey
	default:
		t.Fatalf("key type %T", key)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "cov CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(cryptorand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestCoverage100EnrollValidationCases(t *testing.T) {
	ctx := context.Background()
	csrPEM, _ := testCSR(t)
	// Misconfigured CA (partial material) is a fleetCA error.
	certPEM, _ := testCA(t)
	broken := NewService(Config{ReplicaID: "r", AgentCACertPEM: certPEM}, NewMemoryStore(), nil)
	if _, err := broken.fleetCA(false); status.Code(err) != codes.FailedPrecondition ||
		!strings.Contains(err.Error(), "misconfigured") {
		t.Fatalf("fleetCA misconfigured err=%v", err)
	}
	if _, _, _, err := broken.renew(ctx, false, csrPEM); err == nil ||
		!strings.Contains(err.Error(), "misconfigured") {
		t.Fatalf("renew misconfigured err=%v", err)
	}
	// Revocation store failure fails enroll closed.
	svc := caService(t, failingStore{NewMemoryStore()})
	if _, _, _, err := svc.enroll(ctx, false, "tok", "tenant-a", "conn-1", "", csrPEM); status.Code(err) != codes.Unavailable {
		t.Fatalf("enroll revocation error code=%v err=%v", status.Code(err), err)
	}
	// Invalid identity segments.
	svc = caService(t, NewMemoryStore())
	for name, args := range map[string][3]string{
		"tenant": {"bad/tenant", "conn-1", ""},
		"id":     {"tenant-a", "bad id", ""},
		"agent":  {"tenant-a", "conn-1", "bad/agent"},
	} {
		if _, _, _, err := svc.enroll(ctx, false, "tok", args[0], args[1], args[2], csrPEM); status.Code(err) != codes.InvalidArgument {
			t.Errorf("%s segment code=%v err=%v", name, status.Code(err), err)
		}
	}
	// Issuance failure after a valid redeem is Internal.
	store := NewMemoryStore()
	svc = caService(t, store)
	seedEnroll(store, false, "tok-issue", EnrollRecord{TenantID: "tenant-a", AgentID: "conn-1",
		NotAfterUnix: time.Now().Unix() + 3600})
	svc.agentCA.key = "not-a-signer"
	if _, _, _, err := svc.enroll(ctx, false, "tok-issue", "tenant-a", "conn-1", "", csrPEM); status.Code(err) != codes.Internal {
		t.Fatalf("enroll issue failure code=%v err=%v", status.Code(err), err)
	}
}

func TestCoverage100RedeemCases(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryStore()
	svc := testService(store)
	exp := time.Now().Unix() + 3600
	// Query agent mismatch.
	seedEnroll(store, true, "tok-query-mismatch", EnrollRecord{TenantID: "tenant-a", AgentID: "agent-1", NotAfterUnix: exp})
	if _, err := svc.redeemEnrollToken(ctx, true, "tok-query-mismatch", "tenant-a", "agent-2", ""); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("query mismatch code=%v", status.Code(err))
	}
	// Used-key already claimed (another replica won) denies.
	seedEnroll(store, false, "tok-claimed", EnrollRecord{TenantID: "tenant-a", AgentID: "conn-1", NotAfterUnix: exp})
	_, usedKey := enrollKeys(false, tokenHash("tok-claimed"))
	store.Set(usedKey, "1")
	if _, err := svc.redeemEnrollToken(ctx, false, "tok-claimed", "tenant-a", "conn-1", ""); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("already claimed code=%v", status.Code(err))
	}
	// Persist (SetEx) failure is best-effort: redeem still succeeds once.
	seedEnroll(store, false, "tok-persist", EnrollRecord{TenantID: "tenant-a", AgentID: "conn-1", NotAfterUnix: exp})
	svcPersist := testService(covStore{Store: store, setExErr: errors.New("redis down")})
	if _, err := svcPersist.redeemEnrollToken(ctx, false, "tok-persist", "tenant-a", "conn-1", ""); err != nil {
		t.Fatalf("persist failure must not fail redeem: %v", err)
	}
	// Token expiring this second: claim TTL floors at 1s instead of going
	// non-positive. Retry across second boundaries with fresh tokens.
	redeemed := false
	for i := 0; i < 10 && !redeemed; i++ {
		tok := fmt.Sprintf("tok-expiring-%d", i)
		seedEnroll(store, false, tok, EnrollRecord{TenantID: "tenant-a", AgentID: "conn-1",
			NotAfterUnix: time.Now().Unix()})
		if _, err := svc.redeemEnrollToken(ctx, false, tok, "tenant-a", "conn-1", ""); err == nil {
			redeemed = true
		}
	}
	if !redeemed {
		t.Fatal("token expiring this second never redeemed")
	}
}

func TestCoverage100RenewQueryAndCases(t *testing.T) {
	store := NewMemoryStore()
	svc := caService(t, store)
	csrPEM, _ := testCSR(t)
	queryCtx := covPeerCtx("spiffe://curlix.query-agent/tenant/tenant-a/agent/agent-1")
	resp, err := svc.QueryServer().Renew(queryCtx, &queryv1.RenewRequest{CsrPem: csrPEM})
	if err != nil {
		t.Fatal(err)
	}
	cert := parseCert(t, resp.GetClientCertPem())
	if sans := certSANs(cert); len(sans) != 1 || sans[0] != "spiffe://curlix.query-agent/tenant/tenant-a/agent/agent-1" {
		t.Fatalf("query renew SANs=%v", sans)
	}
	// Revocation store failure.
	svcFail := caService(t, failingStore{NewMemoryStore()})
	if _, _, _, err := svcFail.renew(queryCtx, true, csrPEM); status.Code(err) != codes.Unavailable {
		t.Fatalf("renew revocation error code=%v err=%v", status.Code(err), err)
	}
	// Bad CSR after identity checks.
	if _, _, _, err := svc.renew(queryCtx, true, "not a csr"); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("renew bad CSR code=%v err=%v", status.Code(err), err)
	}
	// Issuance failure is Internal.
	svc.queryCA.key = "not-a-signer"
	if _, _, _, err := svc.renew(queryCtx, true, csrPEM); status.Code(err) != codes.Internal {
		t.Fatalf("renew issue failure code=%v err=%v", status.Code(err), err)
	}
}

func covDescribeReq() *dispatchv1.DescribeDatabaseConnectionRequest {
	return &dispatchv1.DescribeDatabaseConnectionRequest{AccountKey: "acct", Driver: "postgres", DatabaseName: "app"}
}

func covRegisterSession(svc *Service, tenant, id string) *agentSession {
	sess := &agentSession{tenantID: tenant, agentID: id, sessionID: "sess-" + id,
		outbound: make(chan *dispatchv1.GatewayMessage, 4),
		runs:     map[string]chan *agentv1.AgentEvent{}}
	svc.agents.register(sess)
	return sess
}

func covAnswerDescribe(sess *agentSession) {
	go func() {
		msg := <-sess.outbound
		req := msg.GetMetadataDiscoveryRequest()
		sess.routeMetadata(&dispatchv1.MetadataDiscoveryResponse{
			RequestId: req.GetRequestId(), Success: true})
	}()
}

func TestCoverage100DescribeIdentityModes(t *testing.T) {
	store := NewMemoryStore()
	svc := testService(store)
	sess := covRegisterSession(svc, "tenant-a", "conn-1")

	// mTLS listener mode: identity from cert, metadata agrees.
	covAnswerDescribe(sess)
	ctx := covPeerCtx("spiffe://curlix.agent/tenant/tenant-a/agent/conn-1",
		"x-curlix-organization-id", "tenant-a")
	resp, err := svc.AgentMTLSServer().DescribeDatabaseConnection(ctx, covDescribeReq())
	if err != nil || !resp.GetSuccess() {
		t.Fatalf("mtls describe resp=%v err=%v", resp, err)
	}
	// mTLS mode without a cert denies.
	if _, err := svc.AgentMTLSServer().DescribeDatabaseConnection(context.Background(), covDescribeReq()); err == nil {
		t.Fatal("mtls describe without cert must error")
	}
	// Bearer listener with a peer cert: tenant mismatch denied, match ok.
	mismatch := covPeerCtx("spiffe://curlix.agent/tenant/tenant-a/agent/conn-1",
		"x-curlix-organization-id", "tenant-b")
	if _, err := svc.AgentServer().DescribeDatabaseConnection(mismatch, covDescribeReq()); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("cert tenant mismatch code=%v err=%v", status.Code(err), err)
	}
	covAnswerDescribe(sess)
	match := covPeerCtx("spiffe://curlix.agent/tenant/tenant-a/agent/conn-1")
	if resp, err := svc.AgentServer().DescribeDatabaseConnection(match, covDescribeReq()); err != nil || !resp.GetSuccess() {
		t.Fatalf("cert describe resp=%v err=%v", resp, err)
	}
	// Bearer mode with a bad token.
	bad := metadata.NewIncomingContext(context.Background(), metadata.Pairs(
		"authorization", "Bearer wrong", "x-curlix-organization-id", "tenant-a"))
	if _, err := svc.AgentServer().DescribeDatabaseConnection(bad, covDescribeReq()); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("bad bearer code=%v err=%v", status.Code(err), err)
	}
}

func TestCoverage100DescribeRevocationAmbiguityTimeout(t *testing.T) {
	flatCtx := func(tenant string) context.Context {
		return metadata.NewIncomingContext(context.Background(), metadata.Pairs(
			"authorization", "Bearer flat-conn", "x-curlix-organization-id", tenant))
	}
	// Revocation store failure, then revoked identity.
	svc := testService(failingStore{NewMemoryStore()})
	if _, err := svc.AgentServer().DescribeDatabaseConnection(flatCtx("tenant-a"), covDescribeReq()); status.Code(err) != codes.Unavailable {
		t.Fatalf("revocation error code=%v err=%v", status.Code(err), err)
	}
	store := NewMemoryStore()
	svc = testService(store)
	_ = store.HSet(context.Background(), RevokedHashKey, "tenant-a/conn-1", "x")
	ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs(
		"authorization", "Bearer flat-conn", "x-curlix-organization-id", "tenant-a",
		"x-curlix-agent-id", "conn-1"))
	if _, err := svc.AgentServer().DescribeDatabaseConnection(ctx, covDescribeReq()); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("revoked code=%v err=%v", status.Code(err), err)
	}
	// Ambiguous: two agents, none specified.
	svc = testService(NewMemoryStore())
	covRegisterSession(svc, "tenant-a", "conn-1")
	covRegisterSession(svc, "tenant-a", "conn-2")
	if _, err := svc.AgentServer().DescribeDatabaseConnection(flatCtx("tenant-a"), covDescribeReq()); status.Code(err) != codes.Unavailable ||
		!strings.Contains(err.Error(), "multiple agents") {
		t.Fatalf("ambiguous err=%v", err)
	}
	// Outbound queue full: the send itself times out.
	svc = NewService(Config{ReplicaID: "r", AgentToken: "flat-conn",
		TouchInterval: time.Hour, DescribeTimeout: 30 * time.Millisecond}, NewMemoryStore(), nil)
	sess := covRegisterSession(svc, "tenant-a", "conn-1")
	for i := 0; i < cap(sess.outbound); i++ {
		sess.outbound <- &dispatchv1.GatewayMessage{}
	}
	if _, err := svc.AgentServer().DescribeDatabaseConnection(flatCtx("tenant-a"), covDescribeReq()); status.Code(err) != codes.DeadlineExceeded {
		t.Fatalf("full outbound code=%v err=%v", status.Code(err), err)
	}
}

// --- fake bidi streams ---

type covConnStream struct {
	ctx          context.Context
	recv         chan *dispatchv1.ConnectorMessage
	recvErr      error
	mu           sync.Mutex
	sent         []*dispatchv1.GatewayMessage
	sendErrAfter int // sends beyond this count fail; -1 = never
}

func newCovConnStream(ctx context.Context) *covConnStream {
	return &covConnStream{ctx: ctx, recv: make(chan *dispatchv1.ConnectorMessage, 8), sendErrAfter: -1}
}
func (s *covConnStream) Context() context.Context { return s.ctx }
func (s *covConnStream) Recv() (*dispatchv1.ConnectorMessage, error) {
	if s.recvErr != nil {
		return nil, s.recvErr
	}
	msg, ok := <-s.recv
	if !ok {
		return nil, io.EOF
	}
	return msg, nil
}
func (s *covConnStream) Send(msg *dispatchv1.GatewayMessage) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sendErrAfter >= 0 && len(s.sent) >= s.sendErrAfter {
		return errors.New("send failed")
	}
	s.sent = append(s.sent, msg)
	return nil
}
func (s *covConnStream) sentCount() int { s.mu.Lock(); defer s.mu.Unlock(); return len(s.sent) }
func (s *covConnStream) setSendErrAfter(n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sendErrAfter = n
}
func (s *covConnStream) SetHeader(metadata.MD) error  { return nil }
func (s *covConnStream) SendHeader(metadata.MD) error { return nil }
func (s *covConnStream) SetTrailer(metadata.MD)       {}
func (s *covConnStream) SendMsg(any) error            { return nil }
func (s *covConnStream) RecvMsg(any) error            { return io.EOF }

func covConnRegister(tenant, id string) *dispatchv1.ConnectorMessage {
	return &dispatchv1.ConnectorMessage{Msg: &dispatchv1.ConnectorMessage_Register{
		Register: &dispatchv1.Register{TenantId: tenant, ConnectorId: id}}}
}

func covWaitSent(t *testing.T, count func() int, n int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for count() < n && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	if count() < n {
		t.Fatalf("sent %d, want >= %d", count(), n)
	}
}

func TestCoverage100AgentConnectErrors(t *testing.T) {
	svc := testService(NewMemoryStore())
	// First Recv fails.
	stream := newCovConnStream(ctxToken("flat-conn"))
	stream.recvErr = io.EOF
	if err := svc.AgentServer().Connect(stream); !errors.Is(err, io.EOF) {
		t.Fatalf("recv error: %v", err)
	}
	// First message is not a register.
	stream = newCovConnStream(ctxToken("flat-conn"))
	stream.recv <- &dispatchv1.ConnectorMessage{Msg: &dispatchv1.ConnectorMessage_Heartbeat{Heartbeat: &dispatchv1.Heartbeat{}}}
	if err := svc.AgentServer().Connect(stream); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("non-register code=%v err=%v", status.Code(err), err)
	}
	// Missing tenant (flat token trusts the claim, claim is empty).
	stream = newCovConnStream(ctxToken("flat-conn"))
	stream.recv <- covConnRegister("", "conn-1")
	if err := svc.AgentServer().Connect(stream); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("missing tenant code=%v err=%v", status.Code(err), err)
	}
	// Revocation store failure and revoked identity.
	svcFail := testService(failingStore{NewMemoryStore()})
	stream = newCovConnStream(ctxToken("flat-conn"))
	stream.recv <- covConnRegister("tenant-a", "conn-1")
	if err := svcFail.AgentServer().Connect(stream); status.Code(err) != codes.Unavailable {
		t.Fatalf("revocation error code=%v err=%v", status.Code(err), err)
	}
	store := NewMemoryStore()
	_ = store.HSet(context.Background(), RevokedHashKey, "tenant-a/conn-1", "x")
	svcRevoked := testService(store)
	stream = newCovConnStream(ctxToken("flat-conn"))
	stream.recv <- covConnRegister("tenant-a", "conn-1")
	if err := svcRevoked.AgentServer().Connect(stream); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("revoked code=%v err=%v", status.Code(err), err)
	}
	// Registered reply cannot be sent.
	stream = newCovConnStream(ctxToken("flat-conn"))
	stream.sendErrAfter = 0
	stream.recv <- covConnRegister("tenant-a", "conn-1")
	if err := svc.AgentServer().Connect(stream); err == nil {
		t.Fatal("send failure must surface")
	}
	// Bound token with no pinned id: register claim supplies the id.
	store2 := NewMemoryStore()
	seedBearer(store2, false, "tok-nopin", "tenant-a", "", 0)
	svc2 := testService(store2)
	stream = newCovConnStream(ctxToken("tok-nopin"))
	stream.recv <- covConnRegister("tenant-a", "conn-9")
	close(stream.recv)
	if err := svc2.AgentServer().Connect(stream); !errors.Is(err, io.EOF) {
		t.Fatalf("bound no-pin connect err=%v", err)
	}
	if stream.sentCount() != 1 || stream.sent[0].GetRegistered() == nil {
		t.Fatalf("registered reply missing: %v", stream.sent)
	}
}

func TestCoverage100AgentConnectStreamPaths(t *testing.T) {
	// Heartbeat inbound + outbound send failure ends the stream.
	svc := testService(NewMemoryStore())
	stream := newCovConnStream(ctxToken("flat-conn"))
	stream.recv <- covConnRegister("tenant-a", "conn-1")
	done := make(chan error, 1)
	go func() { done <- svc.AgentServer().Connect(stream) }()
	covWaitSent(t, stream.sentCount, 1)
	stream.recv <- &dispatchv1.ConnectorMessage{Msg: &dispatchv1.ConnectorMessage_Heartbeat{Heartbeat: &dispatchv1.Heartbeat{}}}
	sess := svc.agents.get("tenant-a", "conn-1")
	if sess == nil {
		t.Fatal("session not registered")
	}
	stream.setSendErrAfter(1)
	sess.outbound <- &dispatchv1.GatewayMessage{Msg: &dispatchv1.GatewayMessage_Ping{Ping: &dispatchv1.Ping{}}}
	if err := <-done; err == nil || !strings.Contains(err.Error(), "send failed") {
		t.Fatalf("outbound send error: %v", err)
	}

	// Touch ticker sends Ping (and touches the directory).
	svc = NewService(Config{ReplicaID: "r", AgentToken: "flat-conn",
		TouchInterval: 10 * time.Millisecond}, NewMemoryStore(), nil)
	stream = newCovConnStream(ctxToken("flat-conn"))
	stream.recv <- covConnRegister("tenant-a", "conn-1")
	go func() { done <- svc.AgentServer().Connect(stream) }()
	covWaitSent(t, stream.sentCount, 2) // Registered + Ping
	close(stream.recv)
	if err := <-done; !errors.Is(err, io.EOF) {
		t.Fatalf("ticker connect err=%v", err)
	}

	// Touch ticker Ping send failure ends the stream.
	svc = NewService(Config{ReplicaID: "r", AgentToken: "flat-conn",
		TouchInterval: 10 * time.Millisecond}, NewMemoryStore(), nil)
	stream = newCovConnStream(ctxToken("flat-conn"))
	stream.sendErrAfter = 1
	stream.recv <- covConnRegister("tenant-a", "conn-1")
	if err := svc.AgentServer().Connect(stream); err == nil ||
		!strings.Contains(err.Error(), "send failed") {
		t.Fatalf("ping send error: %v", err)
	}
}

type covQueryStream struct {
	ctx          context.Context
	recv         chan *queryv1.AgentMessage
	recvErr      error
	mu           sync.Mutex
	sent         []*queryv1.GatewayMessage
	sendErrAfter int
}

func newCovQueryStream(ctx context.Context) *covQueryStream {
	return &covQueryStream{ctx: ctx, recv: make(chan *queryv1.AgentMessage, 8), sendErrAfter: -1}
}
func (s *covQueryStream) Context() context.Context { return s.ctx }
func (s *covQueryStream) Recv() (*queryv1.AgentMessage, error) {
	if s.recvErr != nil {
		return nil, s.recvErr
	}
	msg, ok := <-s.recv
	if !ok {
		return nil, io.EOF
	}
	return msg, nil
}
func (s *covQueryStream) Send(msg *queryv1.GatewayMessage) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sendErrAfter >= 0 && len(s.sent) >= s.sendErrAfter {
		return errors.New("send failed")
	}
	s.sent = append(s.sent, msg)
	return nil
}
func (s *covQueryStream) sentCount() int { s.mu.Lock(); defer s.mu.Unlock(); return len(s.sent) }
func (s *covQueryStream) setSendErrAfter(n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sendErrAfter = n
}
func (s *covQueryStream) SetHeader(metadata.MD) error  { return nil }
func (s *covQueryStream) SendHeader(metadata.MD) error { return nil }
func (s *covQueryStream) SetTrailer(metadata.MD)       {}
func (s *covQueryStream) SendMsg(any) error            { return nil }
func (s *covQueryStream) RecvMsg(any) error            { return io.EOF }

func covQueryRegister(tenant, id string) *queryv1.AgentMessage {
	return &queryv1.AgentMessage{Msg: &queryv1.AgentMessage_Register{
		Register: &queryv1.Register{TenantId: tenant, AgentId: id}}}
}

func TestCoverage100QueryConnectErrors(t *testing.T) {
	svc := testService(NewMemoryStore())
	stream := newCovQueryStream(ctxToken("flat-query"))
	stream.recvErr = io.EOF
	if err := svc.QueryServer().Connect(stream); !errors.Is(err, io.EOF) {
		t.Fatalf("recv error: %v", err)
	}
	stream = newCovQueryStream(ctxToken("flat-query"))
	stream.recv <- &queryv1.AgentMessage{Msg: &queryv1.AgentMessage_Heartbeat{Heartbeat: &queryv1.Heartbeat{}}}
	if err := svc.QueryServer().Connect(stream); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("non-register code=%v err=%v", status.Code(err), err)
	}
	// Identity resolution failure (wrong flat token).
	stream = newCovQueryStream(ctxToken("wrong"))
	stream.recv <- covQueryRegister("tenant-a", "agent-1")
	if err := svc.QueryServer().Connect(stream); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("bad token code=%v err=%v", status.Code(err), err)
	}
	stream = newCovQueryStream(ctxToken("flat-query"))
	stream.recv <- covQueryRegister("", "agent-1")
	if err := svc.QueryServer().Connect(stream); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("missing tenant code=%v err=%v", status.Code(err), err)
	}
	svcFail := testService(failingStore{NewMemoryStore()})
	stream = newCovQueryStream(ctxToken("flat-query"))
	stream.recv <- covQueryRegister("tenant-a", "agent-1")
	if err := svcFail.QueryServer().Connect(stream); status.Code(err) != codes.Unavailable {
		t.Fatalf("revocation error code=%v err=%v", status.Code(err), err)
	}
	store := NewMemoryStore()
	_ = store.HSet(context.Background(), RevokedHashKey, "tenant-a/agent-1", "x")
	stream = newCovQueryStream(ctxToken("flat-query"))
	stream.recv <- covQueryRegister("tenant-a", "agent-1")
	if err := testService(store).QueryServer().Connect(stream); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("revoked code=%v err=%v", status.Code(err), err)
	}
	stream = newCovQueryStream(ctxToken("flat-query"))
	stream.sendErrAfter = 0
	stream.recv <- covQueryRegister("tenant-a", "agent-1")
	if err := svc.QueryServer().Connect(stream); err == nil {
		t.Fatal("send failure must surface")
	}
	// Bound token with no pinned agent: register claim supplies the id.
	store2 := NewMemoryStore()
	seedBearer(store2, true, "tok-query-nopin", "tenant-a", "", 0)
	stream = newCovQueryStream(ctxToken("tok-query-nopin"))
	stream.recv <- covQueryRegister("tenant-a", "agent-9")
	close(stream.recv)
	if err := testService(store2).QueryServer().Connect(stream); !errors.Is(err, io.EOF) {
		t.Fatalf("bound no-pin connect err=%v", err)
	}
	if stream.sentCount() != 1 || stream.sent[0].GetRegistered() == nil {
		t.Fatalf("registered reply missing: %v", stream.sent)
	}
}

func TestCoverage100QueryConnectStreamPaths(t *testing.T) {
	svc := testService(NewMemoryStore())
	stream := newCovQueryStream(ctxToken("flat-query"))
	stream.recv <- covQueryRegister("tenant-a", "agent-1")
	done := make(chan error, 1)
	go func() { done <- svc.QueryServer().Connect(stream) }()
	covWaitSent(t, stream.sentCount, 1)
	stream.recv <- &queryv1.AgentMessage{Msg: &queryv1.AgentMessage_Heartbeat{Heartbeat: &queryv1.Heartbeat{}}}
	sess := svc.query.get("tenant-a", "agent-1")
	if sess == nil {
		t.Fatal("session not registered")
	}
	// Directory JSON with no declared targets renders an empty list.
	if raw := sess.directoryJSON(); !strings.Contains(raw, `"targets":[]`) {
		t.Fatalf("directory JSON: %s", raw)
	}
	stream.setSendErrAfter(1)
	sess.outbound <- &queryv1.GatewayMessage{Msg: &queryv1.GatewayMessage_Ping{Ping: &queryv1.Ping{}}}
	if err := <-done; err == nil || !strings.Contains(err.Error(), "send failed") {
		t.Fatalf("outbound send error: %v", err)
	}

	svc = NewService(Config{ReplicaID: "r", QueryToken: "flat-query",
		TouchInterval: 10 * time.Millisecond}, NewMemoryStore(), nil)
	stream = newCovQueryStream(ctxToken("flat-query"))
	stream.recv <- covQueryRegister("tenant-a", "agent-1")
	go func() { done <- svc.QueryServer().Connect(stream) }()
	covWaitSent(t, stream.sentCount, 2)
	close(stream.recv)
	if err := <-done; !errors.Is(err, io.EOF) {
		t.Fatalf("ticker connect err=%v", err)
	}

	svc = NewService(Config{ReplicaID: "r", QueryToken: "flat-query",
		TouchInterval: 10 * time.Millisecond}, NewMemoryStore(), nil)
	stream = newCovQueryStream(ctxToken("flat-query"))
	stream.sendErrAfter = 1
	stream.recv <- covQueryRegister("tenant-a", "agent-1")
	if err := svc.QueryServer().Connect(stream); err == nil ||
		!strings.Contains(err.Error(), "send failed") {
		t.Fatalf("ping send error: %v", err)
	}
}

func TestCoverage100DirectoryTouchClear(t *testing.T) {
	ctx := context.Background()
	connSess := &agentSession{tenantID: "tenant-a", agentID: "conn-1", sessionID: "s1"}
	querySess := &querySession{tenantID: "tenant-a", agentID: "agent-1", sessionID: "s1",
		sessions: map[string]chan *queryv1.ExecuteEvent{}}
	// Nil store: both are no-ops.
	noStore := testService(nil)
	noStore.AgentServer().touchDirectory(ctx, connSess)
	noStore.AgentServer().clearDirectory(ctx, connSess)
	noStore.QueryServer().touchDirectory(ctx, querySess)
	noStore.QueryServer().clearDirectory(ctx, querySess)
	// HSet failure is logged, not fatal; HGet failure skips clear.
	errStore := testService(covStore{Store: NewMemoryStore(),
		hsetErr: errors.New("redis down"), hgetErr: errors.New("redis down")})
	errStore.AgentServer().touchDirectory(ctx, connSess)
	errStore.AgentServer().clearDirectory(ctx, connSess)
	errStore.QueryServer().touchDirectory(ctx, querySess)
	errStore.QueryServer().clearDirectory(ctx, querySess)
	// Clear with no directory entry is a no-op.
	empty := testService(NewMemoryStore())
	empty.AgentServer().clearDirectory(ctx, connSess)
	empty.QueryServer().clearDirectory(ctx, querySess)
	// Masking plan carried as raw JSON object is forwarded.
	req := queryParams{MaskingPlan: []byte(`{"rules":[]}`)}.toRequest()
	if req.GetMaskingPlanJson() != `{"rules":[]}` {
		t.Fatalf("masking plan %q", req.GetMaskingPlanJson())
	}
}

// --- work channel paths ---

func covRecv[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
		var zero T
		return zero
	}
}

func TestCoverage100HandleWorkGuards(t *testing.T) {
	svc := testService(NewMemoryStore())
	ctx := context.Background()
	svc.handleAgentWork(ctx, "{bad json")
	svc.handleAgentWork(ctx, svc.signEnvelope("agent-work", `{"action":"start"}`)) // no run id
	svc.handleAgentWork(ctx, svc.signEnvelope("agent-work", `{"action":"explode","run_id":"r1"}`))
	cancelled := make(chan struct{})
	svc.cancels.add("agent:r2", func() { close(cancelled) })
	svc.handleAgentWork(ctx, svc.signEnvelope("agent-work", `{"action":"cancel","run_id":"r2"}`))
	select {
	case <-cancelled:
	default:
		t.Fatal("agent cancel not delivered")
	}
	svc.handleQueryWork(ctx, "{bad json")
	svc.handleQueryWork(ctx, svc.signEnvelope("query-work", `{"action":"start"}`)) // no session id
	svc.handleQueryWork(ctx, svc.signEnvelope("query-work", `{"action":"explode","session_id":"s1"}`))
	cancelled2 := make(chan struct{})
	svc.cancels.add("query:s2", func() { close(cancelled2) })
	svc.handleQueryWork(ctx, svc.signEnvelope("query-work", `{"action":"cancel","session_id":"s2"}`))
	select {
	case <-cancelled2:
	default:
		t.Fatal("query cancel not delivered")
	}
}

func covAgentWorkSvc(t *testing.T, timeout time.Duration) (*Service, *MemoryStore, *agentSession) {
	t.Helper()
	store := NewMemoryStore()
	svc := NewService(Config{ReplicaID: "r", AgentToken: "flat-conn", JWTSecret: "test-secret-0123456789abcdef0123456789",
		TouchInterval: time.Hour, RunEventTimeout: timeout}, store, nil)
	sess := covRegisterSession(svc, "tenant-a", "conn-1")
	return svc, store, sess
}

func covWork(runID string) agentWork {
	return agentWork{Action: "start", RunID: runID, Goal: "g",
		User: map[string]any{"curlix_organization_id": "tenant-a", "agent_id": "conn-1"}}
}

func TestCoverage100RunAgentWorkPaths(t *testing.T) {
	ctx := context.Background()
	// Default max steps, nil event ignored, finished event published.
	svc, store, sess := covAgentWorkSvc(t, time.Hour)
	events, err := store.Subscribe(ctx, agentEventsChannel("run-1"))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { svc.runAgentWork(ctx, covWork("run-1")); close(done) }()
	assignment := covRecv(t, sess.outbound, "assignment")
	if got := assignment.GetWorkAssignment().GetStart().GetMaxSteps(); got != 6 {
		t.Fatalf("default max steps %d", got)
	}
	sess.mu.Lock()
	runCh := sess.runs["run-1"]
	sess.mu.Unlock()
	runCh <- nil
	sess.routeEvent("run-1", &agentv1.AgentEvent{Event: &agentv1.AgentEvent_Finished{
		Finished: &agentv1.RunFinished{ResponseJson: "{}"}}})
	if raw := covRecv(t, events, "published event"); !strings.Contains(raw, `"run_id":"run-1"`) {
		t.Fatalf("published %s", raw)
	}
	covRecv(t, done, "run completion")

	// Cancel while waiting: CancelWork is sent to the agent.
	svc, _, sess = covAgentWorkSvc(t, time.Hour)
	runCtx, cancel := context.WithCancel(ctx)
	done = make(chan struct{})
	go func() { svc.runAgentWork(runCtx, covWork("run-2")); close(done) }()
	_ = covRecv(t, sess.outbound, "assignment")
	cancel()
	if msg := covRecv(t, sess.outbound, "cancel work"); msg.GetCancelWork() == nil {
		t.Fatalf("expected CancelWork, got %v", msg)
	}
	covRecv(t, done, "cancelled run completion")

	// Outbound queue full and context cancelled before assignment lands.
	svc, _, sess = covAgentWorkSvc(t, time.Hour)
	for i := 0; i < cap(sess.outbound); i++ {
		sess.outbound <- &dispatchv1.GatewayMessage{}
	}
	runCtx, cancel = context.WithCancel(ctx)
	done = make(chan struct{})
	go func() { svc.runAgentWork(runCtx, covWork("run-3")); close(done) }()
	time.Sleep(20 * time.Millisecond)
	cancel()
	covRecv(t, done, "blocked run completion")

	// Event timeout publishes a terminal error.
	svc, store, sess = covAgentWorkSvc(t, 30*time.Millisecond)
	events, err = store.Subscribe(ctx, agentEventsChannel("run-4"))
	if err != nil {
		t.Fatal(err)
	}
	done = make(chan struct{})
	go func() { svc.runAgentWork(ctx, covWork("run-4")); close(done) }()
	_ = covRecv(t, sess.outbound, "assignment")
	if raw := covRecv(t, events, "timeout event"); !strings.Contains(raw, `"run_id":"run-4"`) {
		t.Fatalf("timeout published %s", raw)
	}
	covRecv(t, done, "timeout run completion")
}

func covQueryWorkSvc(t *testing.T, timeout time.Duration) (*Service, *MemoryStore, *querySession) {
	t.Helper()
	store := NewMemoryStore()
	svc := NewService(Config{ReplicaID: "r", QueryToken: "flat-query", JWTSecret: "test-secret-0123456789abcdef0123456789",
		TouchInterval: time.Hour, QueryEventTimeout: timeout}, store, nil)
	sess := &querySession{tenantID: "tenant-a", agentID: "agent-1", sessionID: "sess-1",
		outbound: make(chan *queryv1.GatewayMessage, 4),
		sessions: map[string]chan *queryv1.ExecuteEvent{}}
	svc.query.register(sess)
	return svc, store, sess
}

func covQueryWork(sessionID string) queryWork {
	return queryWork{Action: "start", SessionID: sessionID,
		User:   map[string]any{"curlix_organization_id": "tenant-a", "agent_id": "agent-1"},
		Params: queryParams{DBType: "postgres", QueryContent: "select 1"}}
}

func TestCoverage100RunQueryWorkPaths(t *testing.T) {
	ctx := context.Background()
	svc, store, sess := covQueryWorkSvc(t, time.Hour)
	events, err := store.Subscribe(ctx, queryEventsChannel("sess-run-1"))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { svc.runQueryWork(ctx, covQueryWork("sess-run-1")); close(done) }()
	_ = covRecv(t, sess.outbound, "assignment")
	sess.mu.Lock()
	sessCh := sess.sessions["sess-run-1"]
	sess.mu.Unlock()
	sessCh <- nil
	sess.routeEvent("sess-run-1", &queryv1.ExecuteEvent{Event: &queryv1.ExecuteEvent_Finished{
		Finished: &queryv1.ResultFinished{}}})
	if raw := covRecv(t, events, "published event"); !strings.Contains(raw, `"session_id":"sess-run-1"`) {
		t.Fatalf("published %s", raw)
	}
	covRecv(t, done, "run completion")

	// Cancel while waiting sends CancelSession.
	svc, _, sess = covQueryWorkSvc(t, time.Hour)
	runCtx, cancel := context.WithCancel(ctx)
	done = make(chan struct{})
	go func() { svc.runQueryWork(runCtx, covQueryWork("sess-run-2")); close(done) }()
	_ = covRecv(t, sess.outbound, "assignment")
	cancel()
	if msg := covRecv(t, sess.outbound, "cancel session"); msg.GetCancelSession() == nil {
		t.Fatalf("expected CancelSession, got %v", msg)
	}
	covRecv(t, done, "cancelled run completion")

	// Blocked outbound + cancel.
	svc, _, sess = covQueryWorkSvc(t, time.Hour)
	for i := 0; i < cap(sess.outbound); i++ {
		sess.outbound <- &queryv1.GatewayMessage{}
	}
	runCtx, cancel = context.WithCancel(ctx)
	done = make(chan struct{})
	go func() { svc.runQueryWork(runCtx, covQueryWork("sess-run-3")); close(done) }()
	time.Sleep(20 * time.Millisecond)
	cancel()
	covRecv(t, done, "blocked run completion")

	// Timeout publishes terminal error.
	svc, store, sess = covQueryWorkSvc(t, 30*time.Millisecond)
	events, err = store.Subscribe(ctx, queryEventsChannel("sess-run-4"))
	if err != nil {
		t.Fatal(err)
	}
	done = make(chan struct{})
	go func() { svc.runQueryWork(ctx, covQueryWork("sess-run-4")); close(done) }()
	_ = covRecv(t, sess.outbound, "assignment")
	if raw := covRecv(t, events, "timeout event"); !strings.Contains(raw, `"session_id":"sess-run-4"`) {
		t.Fatalf("timeout published %s", raw)
	}
	covRecv(t, done, "timeout run completion")
}

// --- SNI mux parsing / serving cases ---

func covHelloBody(exts []byte) []byte {
	body := []byte{0x03, 0x03}
	body = append(body, make([]byte, 32)...) // random
	body = append(body, 0)                   // session id
	body = append(body, 0, 2, 0x13, 0x01)    // cipher suites
	body = append(body, 1, 0)                // compression
	if exts != nil {
		body = append(body, byte(len(exts)>>8), byte(len(exts)))
		body = append(body, exts...)
	}
	return body
}

func covHandshake(body []byte) []byte {
	hs := []byte{1, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	return append(hs, body...)
}

func covExt(extType int, data []byte) []byte {
	out := []byte{byte(extType >> 8), byte(extType), byte(len(data) >> 8), byte(len(data))}
	return append(out, data...)
}

func covSNIExt(name string) []byte {
	data := []byte{0, byte(len(name) + 3), 0, byte(len(name) >> 8), byte(len(name))}
	return covExt(0, append(data, name...))
}

func covALPNExt(protos ...string) []byte {
	var list []byte
	for _, p := range protos {
		list = append(list, byte(len(p)))
		list = append(list, p...)
	}
	data := append([]byte{byte(len(list) >> 8), byte(len(list))}, list...)
	return covExt(16, data)
}

func covRecord(payload []byte) []byte {
	rec := []byte{22, 0x03, 0x01, byte(len(payload) >> 8), byte(len(payload))}
	return append(rec, payload...)
}

func TestCoverage100ParseClientHello(t *testing.T) {
	// Valid hello with SNI + ALPN.
	exts := append(covSNIExt("enroll.example.com"), covALPNExt("h2", NativeTunnelALPN)...)
	sni, alpn, complete, err := parseClientHelloSNI(covHandshake(covHelloBody(exts)))
	if err != nil || !complete || sni != "enroll.example.com" || len(alpn) != 2 || alpn[1] != NativeTunnelALPN {
		t.Fatalf("valid hello sni=%q alpn=%v complete=%v err=%v", sni, alpn, complete, err)
	}
	head := func(body []byte) []byte { return covHandshake(body) }
	trunc := map[string][]byte{
		"short":              {1, 0, 0},
		"wrong type":         {2, 0, 0, 0},
		"too large":          {1, 0x01, 0x11, 0x70}, // hsLen 70000
		"incomplete":         {1, 0, 0, 100, 0x03, 0x03},
		"version/random":     head(make([]byte, 10)),
		"session missing":    head(make([]byte, 34)),
		"session overrun":    head(append(make([]byte, 34), 5, 1, 2)),
		"cipher missing":     head(append(make([]byte, 34), 0)),
		"cipher overrun":     head(append(make([]byte, 34), 0, 0, 4, 1)),
		"compress missing":   head(append(make([]byte, 34), 0, 0, 2, 0x13, 0x01)),
		"compress overrun":   head(append(make([]byte, 34), 0, 0, 2, 0x13, 0x01, 5, 1)),
		"extensions overrun": head(append(covHelloBody(nil), 0, 100, 1, 2)),
		"extension overrun":  head(covHelloBody([]byte{0, 0, 0, 50, 1})),
	}
	for name, hs := range trunc {
		if _, _, _, err := parseClientHelloSNI(hs); err == nil {
			// "incomplete"/"short" report complete=false without error.
			if name != "incomplete" && name != "short" {
				t.Errorf("%s: expected error", name)
			}
		}
	}
	if _, _, complete, err := parseClientHelloSNI(trunc["short"]); complete || err != nil {
		t.Fatalf("short: complete=%v err=%v", complete, err)
	}
	if _, _, complete, err := parseClientHelloSNI(trunc["incomplete"]); complete || err != nil {
		t.Fatalf("incomplete: complete=%v err=%v", complete, err)
	}
	// No extensions at all: complete, no SNI, no error.
	if sni, _, complete, err := parseClientHelloSNI(head(covHelloBody(nil))); sni != "" || !complete || err != nil {
		t.Fatalf("no extensions sni=%q complete=%v err=%v", sni, complete, err)
	}
}

func TestCoverage100ParseExtensionsAndReader(t *testing.T) {
	if got := parseServerNameExtension([]byte{0}); got != "" {
		t.Fatalf("short server_name %q", got)
	}
	// Name length overruns the extension.
	if got := parseServerNameExtension([]byte{0, 5, 0, 0, 100, 'a', 'b'}); got != "" {
		t.Fatalf("overrun server_name %q", got)
	}
	// Only a non-host_name entry: no SNI.
	if got := parseServerNameExtension([]byte{0, 5, 1, 0, 2, 'a', 'b'}); got != "" {
		t.Fatalf("non-host server_name %q", got)
	}
	if got := parseALPNExtension([]byte{0}); got != nil {
		t.Fatalf("short alpn %v", got)
	}
	if got := parseALPNExtension([]byte{0, 3, 10, 'h', '2'}); len(got) != 0 {
		t.Fatalf("overrun alpn %v", got)
	}
	if got := parseALPNExtension([]byte{0, 2, 0, 'x'}); len(got) != 0 {
		t.Fatalf("zero-len alpn %v", got)
	}
	r := &byteReader{b: []byte{1}}
	if r.skip(-1) || r.skip(2) {
		t.Fatal("skip must reject negative/overrun")
	}
	if _, ok := r.u16(); ok {
		t.Fatal("u16 past end must fail")
	}
	r.off = 1
	if _, ok := r.u8(); ok {
		t.Fatal("u8 past end must fail")
	}
}

func covPeek(t *testing.T, chunks ...[]byte) error {
	t.Helper()
	client, server := net.Pipe()
	go func() {
		for _, c := range chunks {
			_, _ = client.Write(c)
		}
		client.Close()
	}()
	_, _, _, err := peekClientHelloSNI(server)
	server.Close()
	return err
}

func TestCoverage100PeekClientHello(t *testing.T) {
	if err := covPeek(t); err == nil {
		t.Fatal("immediate close must error")
	}
	if err := covPeek(t, []byte{22, 0x03, 0x01, 0, 0}); err == nil ||
		!strings.Contains(err.Error(), "bad TLS record length") {
		t.Fatalf("zero record length err=%v", err)
	}
	if err := covPeek(t, []byte{22, 0x03, 0x01, 0xff, 0xff}); err == nil {
		t.Fatal("oversize record length must error")
	}
	if err := covPeek(t, []byte{22, 0x03, 0x01, 0, 10, 1, 2, 3}); err == nil {
		t.Fatal("truncated payload must error")
	}
	// Handshake payload that is not a ClientHello.
	if err := covPeek(t, covRecord([]byte{2, 0, 0, 0})); err == nil ||
		!strings.Contains(err.Error(), "not a ClientHello") {
		t.Fatalf("wrong handshake type err=%v", err)
	}
	// Fragmented beyond the record limit: 4 incomplete records.
	first := append([]byte{1, 0, 0xea, 0x60}, make([]byte, 96)...) // hsLen 60000
	frag := [][]byte{covRecord(first)}
	for i := 0; i < 3; i++ {
		frag = append(frag, covRecord(make([]byte, 100)))
	}
	if err := covPeek(t, frag...); err == nil ||
		!strings.Contains(err.Error(), "fragmented") {
		t.Fatalf("fragmented err=%v", err)
	}
	// Accumulated handshake over the size cap.
	big1 := append([]byte{1, 0, 0xea, 0x60}, make([]byte, 18428)...)
	chunks := [][]byte{covRecord(big1), covRecord(make([]byte, 18432)),
		covRecord(make([]byte, 18432)), covRecord(make([]byte, 12000))}
	if err := covPeek(t, chunks...); err == nil ||
		!strings.Contains(err.Error(), "too large") {
		t.Fatalf("too large err=%v", err)
	}
}

type covListener struct {
	conns []net.Conn
	err   error
}

func (l *covListener) Accept() (net.Conn, error) {
	if len(l.conns) > 0 {
		c := l.conns[0]
		l.conns = l.conns[1:]
		return c, nil
	}
	return nil, l.err
}
func (l *covListener) Close() error   { return nil }
func (l *covListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9999} }

func TestCoverage100MuxServeCases(t *testing.T) {
	mux := NewSNIMux(map[string]string{"enroll": "127.0.0.1:1"}, nil, 1)
	if mux.Addr() != nil {
		t.Fatal("Addr before Serve must be nil")
	}
	if err := mux.Close(); err != nil {
		t.Fatalf("Close before Serve: %v", err)
	}
	// Accept error (not from Close) surfaces; Addr is then available.
	mux = NewSNIMux(map[string]string{"enroll": "127.0.0.1:1"}, nil, 1)
	ln := &covListener{err: errors.New("accept boom")}
	if err := mux.Serve(ln); err == nil || !strings.Contains(err.Error(), "accept boom") {
		t.Fatalf("serve accept error: %v", err)
	}
	if mux.Addr() == nil || mux.Addr().String() != "127.0.0.1:9999" {
		t.Fatalf("Addr after Serve: %v", mux.Addr())
	}
	// At the connection limit, new conns are closed and serving continues
	// until the accept error.
	mux = NewSNIMux(map[string]string{"enroll": "127.0.0.1:1"}, nil, 1)
	mux.sem <- struct{}{}
	client, server := net.Pipe()
	ln = &covListener{conns: []net.Conn{server}, err: errors.New("accept boom")}
	if err := mux.Serve(ln); err == nil {
		t.Fatal("serve must surface accept error after limit close")
	}
	_ = client.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := client.Read(make([]byte, 1)); err == nil {
		t.Fatal("over-limit connection was not closed")
	}
	client.Close()
}

type covFailConn struct{ net.Conn }

func (covFailConn) Write([]byte) (int, error) { return 0, errors.New("write failed") }
func (covFailConn) Close() error              { return nil }

func TestCoverage100MuxHandleFailures(t *testing.T) {
	hello := covRecord(covHandshake(covHelloBody(covSNIExt("enroll.example.com"))))
	// Backend dial failure closes the client.
	mux := NewSNIMux(map[string]string{"enroll": "127.0.0.1:1"}, nil, 4)
	client, server := net.Pipe()
	go func() { _, _ = client.Write(hello) }()
	mux.handle(server)
	client.Close()
	// Backend write failure (fault injection) closes the client.
	orig := muxDialBackend
	muxDialBackend = func(string, time.Duration) (net.Conn, error) { return covFailConn{}, nil }
	defer func() { muxDialBackend = orig }()
	client, server = net.Pipe()
	go func() { _, _ = client.Write(hello) }()
	mux.handle(server)
	client.Close()
}

// --- Redis cases ---

func TestCoverage100RedisDialAndRetry(t *testing.T) {
	ctx := context.Background()
	// SELECT failure on dial surfaces.
	f := newFakeRedis(t, func(cmd []string) string {
		if cmd[0] == "SELECT" {
			return "-ERR no such db\r\n"
		}
		return "+OK\r\n"
	})
	s, _ := NewRedisStore("redis://" + f.ln.Addr().String() + "/3")
	if _, _, err := s.Get(ctx, "k"); err == nil || !strings.Contains(err.Error(), "no such db") {
		t.Fatalf("select error: %v", err)
	}
	// Command error: reconnect and retry once, then surface the error.
	f2 := newFakeRedis(t, func(cmd []string) string { return "-ERR always\r\n" })
	s2, _ := NewRedisStore(f2.url())
	if _, _, err := s2.Get(ctx, "k"); err == nil || !strings.Contains(err.Error(), "always") {
		t.Fatalf("retry error: %v", err)
	}
	if cmds := f2.commands(); len(cmds) != 2 {
		t.Fatalf("expected exactly one retry, commands %v", cmds)
	}
	// SetNX against a dead server errors (never reports a win).
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	s3, _ := NewRedisStore("redis://" + addr)
	if won, err := s3.SetNX(ctx, "k", "v", 60); err == nil || won {
		t.Fatalf("SetNX dead server won=%v err=%v", won, err)
	}
	// TLS scheme dials with TLS (handshake against a plaintext fake fails).
	s4, _ := NewRedisStore("rediss://" + f.ln.Addr().String())
	if _, _, err := s4.Get(ctx, "k"); err == nil {
		t.Fatal("rediss against plaintext server must error")
	}
}

func TestCoverage100RedisSubscribeCases(t *testing.T) {
	ctx := context.Background()
	// Confirmation and non-message frames are skipped; payload delivered.
	f := newFakeRedis(t, func(cmd []string) string {
		return "*3\r\n$9\r\nsubscribe\r\n$4\r\nchan\r\n:1\r\n" +
			":7\r\n" +
			"*3\r\n$7\r\nmessage\r\n$4\r\nchan\r\n$7\r\npayload\r\n"
	})
	s, _ := NewRedisStore(f.url())
	subCtx, cancel := context.WithCancel(ctx)
	ch, err := s.Subscribe(subCtx, "chan")
	if err != nil {
		t.Fatal(err)
	}
	if payload := covRecv(t, ch, "subscribe payload"); payload != "payload" {
		t.Fatalf("payload %q", payload)
	}
	cancel()

	// Subscriber not draining: cancel unblocks the delivery goroutine and
	// the channel closes.
	var frames strings.Builder
	for i := 0; i < 70; i++ {
		frames.WriteString("*3\r\n$7\r\nmessage\r\n$4\r\nchan\r\n$1\r\nx\r\n")
	}
	f2 := newFakeRedis(t, func(cmd []string) string { return frames.String() })
	s2, _ := NewRedisStore(f2.url())
	subCtx, cancel = context.WithCancel(ctx)
	ch, err = s2.Subscribe(subCtx, "chan")
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(150 * time.Millisecond) // out buffer (64) fills, goroutine blocks
	cancel()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, open := <-ch; !open {
			return
		}
	}
	t.Fatal("subscribe channel did not close after cancel")
}

func TestCoverage100RedisSubscribeWriteFailure(t *testing.T) {
	f := newFakeRedis(t, func(cmd []string) string { return "+OK\r\n" })
	s, _ := NewRedisStore(f.url())
	orig := subscribeWrite
	subscribeWrite = func(net.Conn, ...string) error { return errors.New("write boom") }
	defer func() { subscribeWrite = orig }()
	if _, err := s.Subscribe(context.Background(), "chan"); err == nil {
		t.Fatal("subscribe write failure must surface")
	}
}

func TestCoverage100RespCodecErrors(t *testing.T) {
	if _, err := respRead(bufio.NewReader(strings.NewReader("*2\r\n+OK\r\n!bad\r\n"))); err == nil {
		t.Fatal("array element error must surface")
	}
	// Write failure surfaces before any read.
	if _, err := respDo(covFailConn{}, bufio.NewReader(strings.NewReader("")), "PING"); err == nil {
		t.Fatal("respDo write failure must surface")
	}
}

// --- Start / Stop ---

func covOccupy(t *testing.T) int {
	t.Helper()
	// Wildcard bind, matching Start's ":port" listeners: a 127.0.0.1
	// occupier does not conflict with a dual-stack wildcard listener
	// on macOS.
	ln, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln.Addr().(*net.TCPAddr).Port
}

func TestCoverage100StartCAAndSubscribeErrors(t *testing.T) {
	ctx := context.Background()
	certPEM, keyPEM := testCA(t)
	// Partial agent CA.
	svc := NewService(Config{ReplicaID: "r", AgentCACertPEM: certPEM,
		AgentCAKeyPEM: []byte("not pem")}, NewMemoryStore(), nil)
	if _, err := Start(ctx, svc); err == nil || !strings.Contains(err.Error(), "agent CA") {
		t.Fatalf("agent CA error: %v", err)
	}
	// Partial query CA.
	svc = NewService(Config{ReplicaID: "r", QueryCACertPEM: []byte("not pem"),
		QueryCAKeyPEM: keyPEM}, NewMemoryStore(), nil)
	if _, err := Start(ctx, svc); err == nil || !strings.Contains(err.Error(), "query CA") {
		t.Fatalf("query CA error: %v", err)
	}
	// Work-channel subscribe failures (agent, then query).
	subFail := covStore{Store: NewMemoryStore(), subErr: errors.New("redis down")}
	svc = NewService(Config{ReplicaID: "r", AgentBearerPort: freePort(t)}, subFail, nil)
	if _, err := Start(ctx, svc); err == nil || !strings.Contains(err.Error(), "subscribe agent work") {
		t.Fatalf("agent subscribe error: %v", err)
	}
	svc = NewService(Config{ReplicaID: "r", QueryBearerPort: freePort(t)}, subFail, nil)
	if _, err := Start(ctx, svc); err == nil || !strings.Contains(err.Error(), "subscribe query work") {
		t.Fatalf("query subscribe error: %v", err)
	}
}

func TestCoverage100StartFullAndPlaintext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	certPEM, keyPEM := testCA(t)
	store := NewMemoryStore()
	cfg := Config{
		ReplicaID: "test-replica", TouchInterval: time.Hour,
		AgentBearerPort: freePort(t), AgentPort: freePort(t),
		AgentEnrollPort: freePort(t), AgentMTLSEnabled: true,
		QueryBearerPort: freePort(t), QueryPort: freePort(t), QueryEnrollPort: freePort(t),
		AgentCACertPEM: certPEM, AgentCAKeyPEM: keyPEM,
		QueryCACertPEM: certPEM, QueryCAKeyPEM: keyPEM,
		AgentGatewayDNS: "localhost", QueryGatewayDNS: "localhost",
		MuxListen: "127.0.0.1:0",
	}
	svc := NewService(cfg, store, nil)
	servers, err := Start(ctx, svc)
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for !servers.MuxHealthy() && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	if !servers.MuxHealthy() {
		t.Fatal("mux should be healthy")
	}
	// Work messages reach the handlers (invalid payloads are dropped).
	_ = store.Publish(ctx, agentWorkChannel("test-replica"), "{bad")
	_ = store.Publish(ctx, queryWorkChannel("test-replica"), "{bad")
	time.Sleep(100 * time.Millisecond)
	servers.Stop()
	if servers.MuxHealthy() {
		t.Fatal("mux should be unhealthy after Stop")
	}

	// No CA, no store: plaintext bearer ports + query enroll warning.
	cfg = Config{
		ReplicaID: "r", TouchInterval: time.Hour,
		AgentPort: freePort(t), QueryPort: freePort(t), QueryEnrollPort: freePort(t),
	}
	servers, err = Start(ctx, NewService(cfg, nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	servers.Stop()
}

func TestCoverage100StartListenerFailures(t *testing.T) {
	ctx := context.Background()
	certPEM, keyPEM := testCA(t)
	ca := func(cfg Config) Config {
		cfg.AgentCACertPEM, cfg.AgentCAKeyPEM = certPEM, keyPEM
		cfg.QueryCACertPEM, cfg.QueryCAKeyPEM = certPEM, keyPEM
		cfg.AgentGatewayDNS, cfg.QueryGatewayDNS = "localhost", "localhost"
		return cfg
	}
	cases := map[string]Config{
		"agent bearer occupied":    {AgentBearerPort: covOccupy(t)},
		"agent mtls occupied":      ca(Config{AgentPort: covOccupy(t), AgentMTLSEnabled: true}),
		"agent enroll occupied":    ca(Config{AgentPort: freePort(t), AgentEnrollPort: covOccupy(t), AgentMTLSEnabled: true}),
		"agent plaintext occupied": {AgentPort: covOccupy(t)},
		"query bearer occupied":    {QueryBearerPort: covOccupy(t)},
		"query mtls occupied":      ca(Config{QueryPort: covOccupy(t)}),
		"query plaintext occupied": {QueryPort: covOccupy(t)},
		"query enroll occupied":    ca(Config{QueryEnrollPort: covOccupy(t)}),
		"mux no routes":            {MuxListen: "127.0.0.1:0"},
		"mux occupied":             {MuxListen: fmt.Sprintf(":%d", covOccupy(t)), NativeAgentAddr: ":18010"},
		"agent server tls bad":     {AgentServerCertPEM: []byte("x"), AgentServerKeyPEM: []byte("y"), AgentBearerPort: freePort(t)},
		"query server tls bad":     {QueryServerCertPEM: []byte("x"), QueryServerKeyPEM: []byte("y"), QueryBearerPort: freePort(t)},
	}
	for name, cfg := range cases {
		cfg.ReplicaID = "r"
		cfg.TouchInterval = time.Hour
		servers, err := Start(ctx, NewService(cfg, NewMemoryStore(), nil))
		if err == nil {
			servers.Stop()
			t.Errorf("%s: expected Start error", name)
		}
	}
	// mTLS config construction failure (fault injection), both fleets.
	orig := mtlsConfigFor
	mtlsConfigFor = func(*tls.Config, []byte) (*tls.Config, error) {
		return nil, errors.New("mtls config boom")
	}
	defer func() { mtlsConfigFor = orig }()
	for name, cfg := range map[string]Config{
		"agent": ca(Config{AgentPort: freePort(t), AgentMTLSEnabled: true}),
		"query": ca(Config{QueryPort: freePort(t)}),
	} {
		cfg.ReplicaID = "r"
		cfg.TouchInterval = time.Hour
		if _, err := Start(ctx, NewService(cfg, NewMemoryStore(), nil)); err == nil {
			t.Errorf("%s mtls config failure must fail Start", name)
		}
	}
}

func TestCoverage100MuxServeErrorAndStopTimeout(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// Mux listener dies underneath Serve: logged, Stop still clean.
	cfg := Config{ReplicaID: "r", TouchInterval: time.Hour,
		MuxListen: "127.0.0.1:0", NativeAgentAddr: ":18010"}
	servers, err := Start(ctx, NewService(cfg, NewMemoryStore(), nil))
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for servers.mux.Addr() == nil && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	servers.mux.lnMu.Lock()
	muxLn := servers.mux.ln
	servers.mux.lnMu.Unlock()
	muxLn.Close()
	time.Sleep(100 * time.Millisecond)
	servers.Stop()

	// Stop force-closes after the drain timeout with a stream held open.
	orig := stopDrainTimeout
	stopDrainTimeout = 50 * time.Millisecond
	defer func() { stopDrainTimeout = orig }()
	port := freePort(t)
	cfg = Config{ReplicaID: "r", TouchInterval: time.Hour,
		AgentBearerPort: port, AgentToken: "flat-conn"}
	servers, err = Start(ctx, NewService(cfg, NewMemoryStore(), nil))
	if err != nil {
		t.Fatal(err)
	}
	conn, err := grpc.NewClient(fmt.Sprintf("127.0.0.1:%d", port),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	stream, err := dispatchv1.NewConnectorGatewayClient(conn).Connect(
		metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer flat-conn"))
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.Send(covConnRegister("tenant-a", "conn-1")); err != nil {
		t.Fatal(err)
	}
	if msg, err := stream.Recv(); err != nil || msg.GetRegistered() == nil {
		t.Fatalf("registered msg=%v err=%v", msg, err)
	}
	start := time.Now()
	servers.Stop()
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("Stop took %v despite drain timeout", elapsed)
	}
}

func TestCoverage100EnvelopeCanonicalAndVerifyCases(t *testing.T) {
	// Canonical JSON: every scalar/container shape, sorted keys, escapes.
	out, err := canonicalJSON(map[string]any{
		"b": []any{nil, true, false, json.Number("12.50"), 1.5, "x"},
		"a": map[string]any{"k": "v"},
	})
	if err != nil || string(out) != `{"a":{"k":"v"},"b":[null,true,false,12.50,1.5,"x"]}` {
		t.Fatalf("canonical = %s err=%v", out, err)
	}
	esc, err := canonicalJSON("q\"bs\\nl\ncr\rtb\tbs\bff\fctl\x01unié")
	if err != nil || string(esc) != `"q\"bs\\nl\ncr\rtb\tbs\bff\fctl\u0001unié"` {
		t.Fatalf("escapes = %s err=%v", esc, err)
	}
	// Default branch: struct marshals then canonicalizes.
	type sample struct {
		B int `json:"b"`
		A int `json:"a"`
	}
	if out, err = canonicalJSON(sample{B: 2, A: 1}); err != nil || string(out) != `{"a":1,"b":2}` {
		t.Fatalf("struct canonical = %s err=%v", out, err)
	}
	// Errors: NaN float, nested NaN in array and map, unmarshalable value.
	for _, v := range []any{math.NaN(), []any{math.NaN()}, map[string]any{"x": math.NaN()}, make(chan int)} {
		if _, err := canonicalJSON(v); err == nil {
			t.Errorf("canonicalJSON(%T) must error", v)
		}
	}

	svc := testService(NewMemoryStore())
	// Sign rejects unusable secrets and invalid payload JSON.
	for _, secret := range []string{"", "  ", "your-secret-key-change-in-production", "UNCONFIGURED", "unconfigured-x"} {
		if envelopeService(secret).signEnvelope("agent-work", `{}`) != "" {
			t.Errorf("secret %q must not sign", secret)
		}
	}
	if svc.signEnvelope("agent-work", "{bad") != "" {
		t.Fatal("invalid payload must not sign")
	}
	signed := svc.signEnvelope("agent-work", `{"run_id":"r1","nested":{"b":1,"a":[true,null]}}`)
	if got := svc.verifyEnvelope(signed, "agent-work"); !strings.Contains(got, `"run_id":"r1"`) {
		t.Fatalf("round trip = %s", got)
	}
	// Verify rejects every malformed/forged shape.
	bad := []string{
		"{bad", `[1,2]`, `"str"`,
		`{"v":2,"purpose":"agent-work","sig":"x","payload":{},"exp":9999999999}`,
		`{"v":"1","purpose":"agent-work","sig":"x","payload":{},"exp":9999999999}`,
		`{"v":1,"purpose":7,"sig":"x","payload":{},"exp":9999999999}`,
		`{"v":1,"purpose":"query-work","sig":"x","payload":{},"exp":9999999999}`,
		`{"v":1,"purpose":"agent-work","payload":{},"exp":9999999999}`,
		`{"v":1,"purpose":"agent-work","sig":7,"payload":{},"exp":9999999999}`,
		`{"v":1,"purpose":"agent-work","sig":"x","payload":[1],"exp":9999999999}`,
		`{"v":1,"purpose":"agent-work","sig":"x","payload":{}}`,
		`{"v":1,"purpose":"agent-work","sig":"x","payload":{},"exp":"9999999999"}`,
		`{"v":1,"purpose":"agent-work","sig":"x","payload":{},"exp":1.5}`,
		`{"v":1,"purpose":"agent-work","sig":"x","payload":{},"exp":1}`,
		`{"v":1,"purpose":"agent-work","sig":"deadbeef","payload":{},"exp":9999999999}`,
	}
	for _, raw := range bad {
		if svc.verifyEnvelope(raw, "agent-work") != "" {
			t.Errorf("verify must reject %s", raw)
		}
	}
	if envelopeService("").verifyEnvelope(signed, "agent-work") != "" {
		t.Fatal("unusable secret must not verify")
	}
}

func TestCoverage100MaskingCapabilityHelpersAndGates(t *testing.T) {
	if !maskingPlanRequiresCapability(map[string]any{"outputs": []any{map[string]any{"name": "x"}}}) {
		t.Fatal("outputs plan must require capability")
	}
	if !maskingPlanRequiresCapability(map[string]any{"unknown_outputs": []any{"email"}}) {
		t.Fatal("unknown outputs plan must require capability")
	}
	if maskingPlanRequiresCapability(map[string]any{}) || maskingPlanRequiresCapability(nil) {
		t.Fatal("empty plan must not require capability")
	}
	agent := &agentSession{capabilities: []string{"masking_plan_v1"}}
	if !agent.hasCapability("masking_plan_v1") || agent.hasCapability("masking_plan_v2") {
		t.Fatal("agent hasCapability wrong")
	}
	query := &querySession{capabilities: []string{"masking_plan_v2"}}
	if !query.hasCapability("masking_plan_v2") || query.hasCapability("masking_plan_v1") {
		t.Fatal("query hasCapability wrong")
	}

	ctx := context.Background()
	// Agent work gate: classified plan, session without capability.
	svc, store, _ := covAgentWorkSvc(t, time.Hour)
	events, err := store.Subscribe(ctx, agentEventsChannel("run-gated"))
	if err != nil {
		t.Fatal(err)
	}
	work := covWork("run-gated")
	work.Goal = `{"arguments":{"masking_plan":{"outputs":[{"name":"email"}]}}}`
	svc.runAgentWork(ctx, work)
	if raw := covRecv(t, events, "gated event"); !strings.Contains(svc.verifyEnvelope(raw, "agent-events"), `"run_id":"run-gated"`) {
		t.Fatalf("gated published %s", raw)
	}
	// Query work gate: classified plan, session without capability.
	ssvc, sstore, _ := covQueryWorkSvc(t, time.Hour)
	sevents, err := sstore.Subscribe(ctx, queryEventsChannel("sess-gated"))
	if err != nil {
		t.Fatal(err)
	}
	swork := covQueryWork("sess-gated")
	swork.Params.MaskingPlan = json.RawMessage(`{"unknown_outputs":["email"]}`)
	ssvc.runQueryWork(ctx, swork)
	if raw := covRecv(t, sevents, "gated query event"); !strings.Contains(ssvc.verifyEnvelope(raw, "query-events"), `"session_id":"sess-gated"`) {
		t.Fatalf("gated query published %s", raw)
	}
}
