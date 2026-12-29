package dispatch

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	dispatchv1 "github.com/curlix-io/curlix/internal/genpb/curlix/connector/v1"
	queryv1 "github.com/curlix-io/curlix/internal/genpb/curlix/studiogateway/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

// --- test PKI helpers ---

func testCA(t *testing.T) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Curlix Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(3650 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalECPrivateKey(key)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}

func testCSR(t *testing.T) (csrPEM string, key *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader,
		&x509.CertificateRequest{Subject: pkix.Name{CommonName: "client"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})), key
}

func caService(t *testing.T, store Store) *Service {
	t.Helper()
	certPEM, keyPEM := testCA(t)
	return NewService(Config{
		ReplicaID: "test-replica", AgentToken: "flat-conn", QueryToken: "flat-query",
		TouchInterval:  time.Hour,
		AgentCACertPEM: certPEM, AgentCAKeyPEM: keyPEM,
		QueryCACertPEM: certPEM, QueryCAKeyPEM: keyPEM,
		AgentGatewayDNS: "localhost", QueryGatewayDNS: "localhost",
	}, store, nil)
}

func seedEnroll(store *MemoryStore, query bool, token string, rec EnrollRecord) {
	rec.TokenHash = tokenHash(token)
	if rec.CreatedUnix == 0 {
		rec.CreatedUnix = 1
	}
	recordKey, _ := enrollKeys(query, rec.TokenHash)
	store.Set(recordKey, mustJSON(rec))
}

func parseCert(t *testing.T, certPEM string) *x509.Certificate {
	t.Helper()
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		t.Fatalf("no cert PEM in %q", certPEM)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func certSANs(cert *x509.Certificate) []string {
	var out []string
	for _, u := range cert.URIs {
		out = append(out, u.String())
	}
	return out
}

// --- enroll ---

func TestEnrollAgentSuccessSingleUse(t *testing.T) {
	store := NewMemoryStore()
	svc := caService(t, store)
	seedEnroll(store, false, "tok-enroll", EnrollRecord{
		TenantID: "tenant-a", AgentID: "conn-1", NotAfterUnix: time.Now().Unix() + 3600})
	csr, _ := testCSR(t)
	resp, err := svc.AgentServer().Enroll(context.Background(), &dispatchv1.EnrollRequest{
		EnrollmentToken: "tok-enroll", TenantId: "tenant-a", ConnectorId: "conn-1", CsrPem: csr})
	if err != nil {
		t.Fatal(err)
	}
	cert := parseCert(t, resp.GetClientCertPem())
	if sans := certSANs(cert); len(sans) != 1 || sans[0] != "spiffe://curlix.agent/tenant/tenant-a/agent/conn-1" {
		t.Fatalf("SANs=%v", sans)
	}
	if len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		t.Fatalf("EKU=%v", cert.ExtKeyUsage)
	}
	if resp.GetCaBundlePem() == "" || resp.GetNotAfterUnix() != cert.NotAfter.Unix() {
		t.Fatalf("bundle/notAfter resp=%v certNotAfter=%d", resp, cert.NotAfter.Unix())
	}
	if ttl := time.Until(cert.NotAfter); ttl < 89*24*time.Hour || ttl > 91*24*time.Hour {
		t.Fatalf("cert TTL=%v want ~90d", ttl)
	}
	// record persisted used=true, used-key claim present (Redis contract)
	raw, ok, _ := store.Get(context.Background(), agentEnrollRecordKey(tokenHash("tok-enroll")))
	if !ok || !strings.Contains(raw, `"used":true`) {
		t.Fatalf("record after enroll raw=%q ok=%v", raw, ok)
	}
	if _, ok, _ := store.Get(context.Background(), agentEnrollUsedKey(tokenHash("tok-enroll"))); !ok {
		t.Fatal("used-key claim missing")
	}
	// single-use: second redeem denied
	csr2, _ := testCSR(t)
	_, err = svc.AgentServer().Enroll(context.Background(), &dispatchv1.EnrollRequest{
		EnrollmentToken: "tok-enroll", TenantId: "tenant-a", ConnectorId: "conn-1", CsrPem: csr2})
	if status.Code(err) != codes.PermissionDenied || !strings.Contains(err.Error(), "already used") {
		t.Fatalf("second enroll code=%v err=%v", status.Code(err), err)
	}
}

func TestEnrollBindingExpiredRevokedUnknownNoCA(t *testing.T) {
	store := NewMemoryStore()
	svc := caService(t, store)
	csr, _ := testCSR(t)
	enroll := func(token, tenant, conn, agent string) error {
		_, err := svc.AgentServer().Enroll(context.Background(), &dispatchv1.EnrollRequest{
			EnrollmentToken: token, TenantId: tenant, ConnectorId: conn, CsrPem: csr})
		return err
	}
	seedEnroll(store, false, "tok-bind", EnrollRecord{TenantID: "tenant-a", AgentID: "conn-1",
		NotAfterUnix: time.Now().Unix() + 3600})
	if err := enroll("tok-bind", "tenant-b", "conn-1", "agent-1"); status.Code(err) != codes.PermissionDenied ||
		!strings.Contains(err.Error(), "tenant mismatch") {
		t.Fatalf("tenant binding err=%v", err)
	}
	if err := enroll("tok-bind", "tenant-a", "conn-2", "agent-1"); !strings.Contains(err.Error(), "agent mismatch") {
		t.Fatalf("agent binding err=%v", err)
	}
	// failed binding attempts must not burn the token
	if err := enroll("tok-bind", "tenant-a", "conn-1", "agent-1"); err != nil {
		t.Fatalf("enroll after binding failures: %v", err)
	}
	seedEnroll(store, false, "tok-expired", EnrollRecord{TenantID: "tenant-a", AgentID: "conn-1",
		NotAfterUnix: time.Now().Unix() - 10})
	if err := enroll("tok-expired", "tenant-a", "conn-1", ""); !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expired err=%v", err)
	}
	if err := enroll("tok-unknown", "tenant-a", "conn-1", ""); !strings.Contains(err.Error(), "unknown") {
		t.Fatalf("unknown err=%v", err)
	}
	if err := enroll("", "tenant-a", "conn-1", ""); !strings.Contains(err.Error(), "missing") {
		t.Fatalf("missing err=%v", err)
	}
	// revoked identity denied before redeem (token not burned)
	seedEnroll(store, false, "tok-revoked", EnrollRecord{TenantID: "tenant-a", AgentID: "conn-9",
		NotAfterUnix: time.Now().Unix() + 3600})
	_ = store.HSet(context.Background(), RevokedHashKey, "tenant-a/conn-9", `{"at":"2026-12-23T00:00:00Z","by":"admin"}`)
	if err := enroll("tok-revoked", "tenant-a", "conn-9", ""); !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("revoked err=%v", err)
	}
	// invalid CSR does not burn token
	seedEnroll(store, false, "tok-csr", EnrollRecord{TenantID: "tenant-a", AgentID: "conn-1",
		NotAfterUnix: time.Now().Unix() + 3600})
	_, err := svc.AgentServer().Enroll(context.Background(), &dispatchv1.EnrollRequest{
		EnrollmentToken: "tok-csr", TenantId: "tenant-a", ConnectorId: "conn-1", CsrPem: "not a csr"})
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("bad csr code=%v err=%v", status.Code(err), err)
	}
	if err := enroll("tok-csr", "tenant-a", "conn-1", ""); err != nil {
		t.Fatalf("enroll after bad CSR burned token: %v", err)
	}
	// no CA -> FAILED_PRECONDITION (both fleets, enroll + renew)
	noCA := testService(NewMemoryStore())
	if _, err := noCA.AgentServer().Enroll(context.Background(), &dispatchv1.EnrollRequest{}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("no-CA enroll code=%v", status.Code(err))
	}
	if _, err := noCA.QueryServer().Renew(context.Background(), &queryv1.RenewRequest{}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("no-CA renew code=%v", status.Code(err))
	}
}

func TestEnrollQuery(t *testing.T) {
	store := NewMemoryStore()
	svc := caService(t, store)
	seedEnroll(store, true, "tok-query", EnrollRecord{TenantID: "tenant-a", AgentID: "agent-1",
		NotAfterUnix: time.Now().Unix() + 3600})
	csr, _ := testCSR(t)
	resp, err := svc.QueryServer().Enroll(context.Background(), &queryv1.EnrollRequest{
		EnrollmentToken: "tok-query", TenantId: "tenant-a", AgentId: "agent-1", CsrPem: csr})
	if err != nil {
		t.Fatal(err)
	}
	cert := parseCert(t, resp.GetClientCertPem())
	if sans := certSANs(cert); len(sans) != 1 || sans[0] != "spiffe://curlix.query-agent/tenant/tenant-a/agent/agent-1" {
		t.Fatalf("query SANs=%v", sans)
	}
	// query token is not redeemable on the agent fleet (separate namespace)
	seedEnroll(store, true, "tok-query-2", EnrollRecord{TenantID: "tenant-a", AgentID: "agent-1",
		NotAfterUnix: time.Now().Unix() + 3600})
	if _, err := svc.AgentServer().Enroll(context.Background(), &dispatchv1.EnrollRequest{
		EnrollmentToken: "tok-query-2", TenantId: "tenant-a", ConnectorId: "agent-1", CsrPem: csr}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("cross-fleet enroll code=%v err=%v", status.Code(err), err)
	}
}

// --- renew ---

func peerCtx(cert *x509.Certificate) context.Context {
	return peer.NewContext(context.Background(), &peer.Peer{
		AuthInfo: credentials.TLSInfo{State: tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}},
	})
}

func TestRenewFromCertIdentity(t *testing.T) {
	store := NewMemoryStore()
	svc := caService(t, store)
	seedEnroll(store, false, "tok-renew", EnrollRecord{TenantID: "tenant-a", AgentID: "conn-1",
		NotAfterUnix: time.Now().Unix() + 3600})
	csr, _ := testCSR(t)
	enrolled, err := svc.AgentServer().Enroll(context.Background(), &dispatchv1.EnrollRequest{
		EnrollmentToken: "tok-renew", TenantId: "tenant-a", ConnectorId: "conn-1", CsrPem: csr})
	if err != nil {
		t.Fatal(err)
	}
	cert := parseCert(t, enrolled.GetClientCertPem())
	csr2, _ := testCSR(t)
	renewed, err := svc.AgentMTLSServer().Renew(peerCtx(cert), &dispatchv1.RenewRequest{CsrPem: csr2})
	if err != nil {
		t.Fatal(err)
	}
	newCert := parseCert(t, renewed.GetClientCertPem())
	if sans := certSANs(newCert); len(sans) != 1 || sans[0] != "spiffe://curlix.agent/tenant/tenant-a/agent/conn-1" {
		t.Fatalf("renewed SANs=%v", sans)
	}
	// no peer cert -> Unauthenticated; wrong-fleet cert -> Unauthenticated
	if _, err := svc.AgentMTLSServer().Renew(context.Background(), &dispatchv1.RenewRequest{CsrPem: csr2}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("renew no cert code=%v", status.Code(err))
	}
	if _, err := svc.QueryMTLSServer().Renew(peerCtx(cert), &queryv1.RenewRequest{CsrPem: csr2}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("renew wrong fleet code=%v", status.Code(err))
	}
	// revoked -> PermissionDenied
	_ = store.HSet(context.Background(), RevokedHashKey, "tenant-a/conn-1", `{"at":"2026-12-23T00:00:00Z","by":"admin"}`)
	if _, err := svc.AgentMTLSServer().Renew(peerCtx(cert), &dispatchv1.RenewRequest{CsrPem: csr2}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("renew revoked code=%v err=%v", status.Code(err), err)
	}
}

// --- mTLS listeners end-to-end ---

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestMTLSListenersConnectMismatchAndEnroll(t *testing.T) {
	store := NewMemoryStore()
	certPEM, keyPEM := testCA(t)
	connPort, connEnrollPort := freePort(t), freePort(t)
	queryPort, queryEnrollPort := freePort(t), freePort(t)
	cfg := Config{
		ReplicaID: "test-replica", TouchInterval: time.Hour,
		AgentPort: connPort, AgentEnrollPort: connEnrollPort, AgentMTLSEnabled: true,
		QueryPort: queryPort, QueryEnrollPort: queryEnrollPort,
		AgentCACertPEM: certPEM, AgentCAKeyPEM: keyPEM,
		QueryCACertPEM: certPEM, QueryCAKeyPEM: keyPEM,
		AgentGatewayDNS: "localhost", QueryGatewayDNS: "localhost",
	}
	svc := NewService(cfg, store, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	servers, err := Start(ctx, svc)
	if err != nil {
		t.Fatal(err)
	}
	defer servers.Stop()

	caPool := x509.NewCertPool()
	caPool.AppendCertsFromPEM(certPEM)
	serverTLS := credentials.NewTLS(&tls.Config{RootCAs: caPool, ServerName: "localhost", MinVersion: tls.VersionTLS12})

	// Enroll over the server-TLS enroll listener (no client cert yet).
	seedEnroll(store, false, "tok-mtls", EnrollRecord{TenantID: "tenant-a", AgentID: "conn-1",
		NotAfterUnix: time.Now().Unix() + 3600})
	enrollConn, err := grpc.NewClient(fmt.Sprintf("127.0.0.1:%d", connEnrollPort),
		grpc.WithTransportCredentials(serverTLS))
	if err != nil {
		t.Fatal(err)
	}
	defer enrollConn.Close()
	csr, clientKey := testCSR(t)
	enrolled, err := dispatchv1.NewConnectorGatewayClient(enrollConn).Enroll(ctx, &dispatchv1.EnrollRequest{
		EnrollmentToken: "tok-mtls", TenantId: "tenant-a", ConnectorId: "conn-1", CsrPem: csr})
	if err != nil {
		t.Fatalf("enroll via 7101-shape listener: %v", err)
	}
	clientCert, err := tls.X509KeyPair([]byte(enrolled.GetClientCertPem()),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: mustECKey(t, clientKey)}))
	if err != nil {
		t.Fatal(err)
	}
	mtlsCreds := credentials.NewTLS(&tls.Config{
		RootCAs: caPool, ServerName: "localhost", MinVersion: tls.VersionTLS12,
		Certificates: []tls.Certificate{clientCert},
	})
	mtlsConn, err := grpc.NewClient(fmt.Sprintf("127.0.0.1:%d", connPort),
		grpc.WithTransportCredentials(mtlsCreds))
	if err != nil {
		t.Fatal(err)
	}
	defer mtlsConn.Close()
	client := dispatchv1.NewConnectorGatewayClient(mtlsConn)

	// PreConnect: matching identity ok, tenant mismatch denied.
	pre, err := client.PreConnect(ctx, &dispatchv1.PreConnectRequest{TenantId: "tenant-a", ConnectorId: "conn-1"})
	if err != nil || !pre.GetOk() {
		t.Fatalf("preconnect ok=%v err=%v", pre, err)
	}
	if _, err := client.PreConnect(ctx, &dispatchv1.PreConnectRequest{TenantId: "tenant-b", ConnectorId: "conn-1"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("preconnect mismatch code=%v err=%v", status.Code(err), err)
	}
	// Connect: claimed tenant mismatch denied.
	stream, err := client.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_ = stream.Send(&dispatchv1.ConnectorMessage{Msg: &dispatchv1.ConnectorMessage_Register{
		Register: &dispatchv1.Register{TenantId: "tenant-b", ConnectorId: "conn-1"}}})
	if _, err := stream.Recv(); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("connect mismatch code=%v err=%v", status.Code(err), err)
	}
	// Connect: cert identity registers (agent_id == agent_id in directory).
	stream2, err := client.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_ = stream2.Send(&dispatchv1.ConnectorMessage{Msg: &dispatchv1.ConnectorMessage_Register{
		Register: &dispatchv1.Register{TenantId: "tenant-a", ConnectorId: "conn-1"}}})
	msg, err := stream2.Recv()
	if err != nil || msg.GetRegistered() == nil {
		t.Fatalf("mtls registered msg=%v err=%v", msg, err)
	}
	raw, ok, _ := store.HGet(ctx, AgentDirectoryKey, "tenant-a:conn-1")
	if !ok || !strings.Contains(raw, `"agent_id":"conn-1"`) {
		t.Fatalf("directory raw=%q ok=%v", raw, ok)
	}
	// No client cert on mTLS data port: handshake/RPC fails.
	noCertConn, err := grpc.NewClient(fmt.Sprintf("127.0.0.1:%d", connPort),
		grpc.WithTransportCredentials(serverTLS))
	if err != nil {
		t.Fatal(err)
	}
	defer noCertConn.Close()
	if _, err := dispatchv1.NewConnectorGatewayClient(noCertConn).PreConnect(ctx,
		&dispatchv1.PreConnectRequest{TenantId: "tenant-a", ConnectorId: "conn-1"}); err == nil {
		t.Fatal("mTLS data port accepted connection without client cert")
	}

	// Query: enroll via 7201-shape, PreConnect on 7200 mTLS.
	seedEnroll(store, true, "tok-query-mtls", EnrollRecord{TenantID: "tenant-a", AgentID: "agent-1",
		NotAfterUnix: time.Now().Unix() + 3600})
	queryEnrollConn, err := grpc.NewClient(fmt.Sprintf("127.0.0.1:%d", queryEnrollPort),
		grpc.WithTransportCredentials(serverTLS))
	if err != nil {
		t.Fatal(err)
	}
	defer queryEnrollConn.Close()
	scsr, skey := testCSR(t)
	sEnrolled, err := queryv1.NewStudioGatewayClient(queryEnrollConn).Enroll(ctx, &queryv1.EnrollRequest{
		EnrollmentToken: "tok-query-mtls", TenantId: "tenant-a", AgentId: "agent-1", CsrPem: scsr})
	if err != nil {
		t.Fatalf("query enroll: %v", err)
	}
	sCert, err := tls.X509KeyPair([]byte(sEnrolled.GetClientCertPem()),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: mustECKey(t, skey)}))
	if err != nil {
		t.Fatal(err)
	}
	queryConn, err := grpc.NewClient(fmt.Sprintf("127.0.0.1:%d", queryPort),
		grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
			RootCAs: caPool, ServerName: "localhost", MinVersion: tls.VersionTLS12,
			Certificates: []tls.Certificate{sCert}})))
	if err != nil {
		t.Fatal(err)
	}
	defer queryConn.Close()
	spre, err := queryv1.NewStudioGatewayClient(queryConn).PreConnect(ctx,
		&queryv1.PreConnectRequest{TenantId: "tenant-a", AgentId: "agent-1"})
	if err != nil || !spre.GetOk() {
		t.Fatalf("query preconnect=%v err=%v", spre, err)
	}
	if _, err := queryv1.NewStudioGatewayClient(queryConn).PreConnect(ctx,
		&queryv1.PreConnectRequest{TenantId: "tenant-b", AgentId: "agent-1"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("query mismatch code=%v err=%v", status.Code(err), err)
	}
}

func mustECKey(t *testing.T, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// Agent mTLS asymmetry: CA + data port but flag off => data port closed.
func TestAgentMTLSAsymmetryFlagOff(t *testing.T) {
	certPEM, keyPEM := testCA(t)
	connPort := freePort(t)
	cfg := Config{ReplicaID: "r", TouchInterval: time.Hour,
		AgentPort: connPort, AgentMTLSEnabled: false,
		AgentCACertPEM: certPEM, AgentCAKeyPEM: keyPEM, AgentGatewayDNS: "localhost"}
	svc := NewService(cfg, NewMemoryStore(), nil)
	servers, err := Start(context.Background(), svc)
	if err != nil {
		t.Fatal(err)
	}
	defer servers.Stop()
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", connPort), 500*time.Millisecond)
	if err == nil {
		conn.Close()
		t.Fatal("agent data port listening despite MTLS_DATA_PLANE_ENABLED off")
	}
}

// --- DescribeDatabaseConnection ---

func TestDescribeRoundtripFakeAgent(t *testing.T) {
	store := NewMemoryStore()
	svc := testService(store)
	conn := bufServer(t, svc)
	client := dispatchv1.NewConnectorGatewayClient(conn)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stream, err := client.Connect(metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer flat-conn"))
	if err != nil {
		t.Fatal(err)
	}
	_ = stream.Send(&dispatchv1.ConnectorMessage{Msg: &dispatchv1.ConnectorMessage_Register{
		Register: &dispatchv1.Register{TenantId: "tenant-a", ConnectorId: "conn-1"}}})
	if msg, err := stream.Recv(); err != nil || msg.GetRegistered() == nil {
		t.Fatalf("registered msg=%v err=%v", msg, err)
	}
	// Fake agent: answer the discovery request down the same stream.
	go func() {
		for {
			msg, err := stream.Recv()
			if err != nil {
				return
			}
			if req := msg.GetMetadataDiscoveryRequest(); req != nil {
				_ = stream.Send(&dispatchv1.ConnectorMessage{Msg: &dispatchv1.ConnectorMessage_MetadataDiscoveryResponse{
					MetadataDiscoveryResponse: &dispatchv1.MetadataDiscoveryResponse{
						RequestId: req.GetRequestId(), Success: true,
						Objects: []*dispatchv1.DatabaseObject{
							{SchemaName: "public", ObjectName: "users", Kind: "r"},
							{SchemaName: "public", ObjectName: "orders", Kind: "r"},
						}}}})
			}
		}
	}()
	describeCtx := metadata.AppendToOutgoingContext(ctx,
		"authorization", "Bearer flat-conn", "x-curlix-organization-id", "tenant-a")
	resp, err := client.DescribeDatabaseConnection(describeCtx, &dispatchv1.DescribeDatabaseConnectionRequest{
		AccountKey: "acct-1", Driver: "postgres", DatabaseName: "app", ObjectType: "tables"})
	if err != nil {
		t.Fatal(err)
	}
	if !resp.GetSuccess() || len(resp.GetObjects()) != 2 || resp.GetObjects()[0].GetObjectName() != "users" {
		t.Fatalf("describe resp=%v", resp)
	}
	// Validation + missing tenant + no agent: terminal errors, no fake success.
	if _, err := client.DescribeDatabaseConnection(describeCtx, &dispatchv1.DescribeDatabaseConnectionRequest{
		Driver: "postgres"}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("describe validation code=%v err=%v", status.Code(err), err)
	}
	noTenant := metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer flat-conn")
	if _, err := client.DescribeDatabaseConnection(noTenant, &dispatchv1.DescribeDatabaseConnectionRequest{
		AccountKey: "a", Driver: "postgres", DatabaseName: "app"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("describe no tenant code=%v err=%v", status.Code(err), err)
	}
	otherTenant := metadata.AppendToOutgoingContext(ctx,
		"authorization", "Bearer flat-conn", "x-curlix-organization-id", "tenant-none")
	if _, err := client.DescribeDatabaseConnection(otherTenant, &dispatchv1.DescribeDatabaseConnectionRequest{
		AccountKey: "a", Driver: "postgres", DatabaseName: "app"}); status.Code(err) != codes.Unavailable {
		t.Fatalf("describe no agent code=%v err=%v", status.Code(err), err)
	}
}

func TestDescribeTimeout(t *testing.T) {
	store := NewMemoryStore()
	svc := NewService(Config{ReplicaID: "r", AgentToken: "flat-conn",
		TouchInterval: time.Hour, DescribeTimeout: 300 * time.Millisecond}, store, nil)
	conn := bufServer(t, svc)
	client := dispatchv1.NewConnectorGatewayClient(conn)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stream, err := client.Connect(metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer flat-conn"))
	if err != nil {
		t.Fatal(err)
	}
	_ = stream.Send(&dispatchv1.ConnectorMessage{Msg: &dispatchv1.ConnectorMessage_Register{
		Register: &dispatchv1.Register{TenantId: "tenant-a", ConnectorId: "conn-1"}}})
	if _, err := stream.Recv(); err != nil {
		t.Fatal(err)
	}
	// Agent never answers discovery.
	describeCtx := metadata.AppendToOutgoingContext(ctx,
		"authorization", "Bearer flat-conn", "x-curlix-organization-id", "tenant-a")
	start := time.Now()
	_, err = client.DescribeDatabaseConnection(describeCtx, &dispatchv1.DescribeDatabaseConnectionRequest{
		AccountKey: "a", Driver: "postgres", DatabaseName: "app"})
	if status.Code(err) != codes.DeadlineExceeded {
		t.Fatalf("describe timeout code=%v err=%v", status.Code(err), err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatalf("describe timeout took %v", time.Since(start))
	}
}

// --- SNI mux ---

// tlsEchoBackend terminates TLS itself (proving mux passthrough) and echoes
// "<name>:<data>"; if requireClientCA is set it demands a client cert and
// echoes the peer SAN instead.
func tlsEchoBackend(t *testing.T, name string, requireClientCA []byte) string {
	t.Helper()
	certPEM, keyPEM := testCA(t) // self-signed, used as server cert
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	if requireClientCA != nil {
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(requireClientCA)
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
		cfg.ClientCAs = pool
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				tlsConn := conn.(*tls.Conn)
				if err := tlsConn.Handshake(); err != nil {
					return
				}
				buf := make([]byte, 256)
				n, _ := tlsConn.Read(buf)
				reply := name + ":" + string(buf[:n])
				if requireClientCA != nil {
					peers := tlsConn.ConnectionState().PeerCertificates
					if len(peers) > 0 && len(peers[0].URIs) > 0 {
						reply = name + ":peer=" + peers[0].URIs[0].String()
					}
				}
				_, _ = io.WriteString(tlsConn, reply)
			}(conn)
		}
	}()
	return ln.Addr().String()
}

func TestSNIMuxRoutingAndFailClosed(t *testing.T) {
	routes := map[string]string{
		"enroll":     tlsEchoBackend(t, "agent", nil),
		"gateway":    tlsEchoBackend(t, "gateway", nil),
		"native":     tlsEchoBackend(t, "native", nil),
		"exact.test": tlsEchoBackend(t, "exact", nil),
	}
	mux := NewSNIMux(routes, nil, 16)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = mux.Serve(ln) }()
	defer mux.Close()
	for deadline := time.Now().Add(2 * time.Second); !mux.Healthy() && time.Now().Before(deadline); {
		time.Sleep(5 * time.Millisecond)
	}
	if !mux.Healthy() {
		t.Fatal("mux not healthy")
	}
	dial := func(serverName string) (string, error) {
		conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
			InsecureSkipVerify: true, ServerName: serverName, MinVersion: tls.VersionTLS12}) //nolint:gosec // test
		if err != nil {
			return "", err
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.WriteString(conn, "ping"); err != nil {
			return "", err
		}
		buf := make([]byte, 256)
		n, err := conn.Read(buf)
		return string(buf[:n]), err
	}
	cases := map[string]string{
		"enroll.curlix.io":  "agent:ping",
		"gateway.curlix.io": "gateway:ping",
		"exact.test":        "exact:ping",
	}
	for host, want := range cases {
		got, err := dial(host)
		if err != nil || got != want {
			t.Fatalf("mux %s got %q err=%v want %q", host, got, err, want)
		}
	}
	// Native tunnel: enroll SNI + ALPN curlix-native-tunnel routes native;
	// the same enroll SNI without that ALPN is agent dispatch (above).
	conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
		InsecureSkipVerify: true, ServerName: "enroll.curlix.io", MinVersion: tls.VersionTLS12,
		NextProtos: []string{NativeTunnelALPN}}) //nolint:gosec // test
	if err != nil {
		t.Fatalf("mux native tunnel dial: %v", err)
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.WriteString(conn, "ping")
	buf := make([]byte, 256)
	n, _ := conn.Read(buf)
	conn.Close()
	if got := string(buf[:n]); got != "native:ping" {
		t.Fatalf("mux native tunnel got %q want native:ping", got)
	}
	// Deleted hosts fail closed: no wire / query / query-enroll SNI
	// routing, and <org>.gateway.* (native protocol ports) never routes
	// through the mux — only exact gateway.* is dispatch.
	for _, host := range []string{"wire.curlix.io", "acme.wire.curlix.io", "query-enroll.curlix.io", "query.curlix.io", "acme.query.curlix.io", "acme.gateway.curlix.io"} {
		if _, err := dial(host); err == nil {
			t.Fatalf("deleted SNI %s routed", host)
		}
	}
	// Unknown SNI and absent SNI are closed fail-closed.
	if _, err := dial("evil.example.com"); err == nil {
		t.Fatal("unknown SNI routed")
	}
	if _, err := dial(""); err == nil {
		t.Fatal("absent SNI routed")
	}
	// Non-TLS garbage is closed.
	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.WriteString(raw, "GET / HTTP/1.0\r\n\r\n")
	if _, err := raw.Read(make([]byte, 16)); err == nil {
		t.Fatal("non-TLS connection not closed")
	}
}

// mTLS passthrough proof: the backend (not the mux) verifies the client
// cert; the mux never terminates TLS.
func TestSNIMuxMTLSPassthrough(t *testing.T) {
	store := NewMemoryStore()
	svc := caService(t, store)
	seedEnroll(store, false, "tok-wire", EnrollRecord{TenantID: "tenant-a", AgentID: "conn-1",
		NotAfterUnix: time.Now().Unix() + 3600})
	csr, clientKey := testCSR(t)
	enrolled, err := svc.AgentServer().Enroll(context.Background(), &dispatchv1.EnrollRequest{
		EnrollmentToken: "tok-wire", TenantId: "tenant-a", ConnectorId: "conn-1", CsrPem: csr})
	if err != nil {
		t.Fatal(err)
	}
	backend := tlsEchoBackend(t, "native", []byte(enrolled.GetCaBundlePem()))
	mux := NewSNIMux(map[string]string{"native": backend}, nil, 16)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = mux.Serve(ln) }()
	defer mux.Close()

	clientCert, err := tls.X509KeyPair([]byte(enrolled.GetClientCertPem()),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: mustECKey(t, clientKey)}))
	if err != nil {
		t.Fatal(err)
	}
	conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
		InsecureSkipVerify: true, ServerName: "enroll.curlix.io", NextProtos: []string{NativeTunnelALPN}, MinVersion: tls.VersionTLS12, //nolint:gosec // test
		Certificates: []tls.Certificate{clientCert}})
	if err != nil {
		t.Fatalf("mTLS through mux: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.WriteString(conn, "ping")
	buf := make([]byte, 256)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	want := "native:peer=spiffe://curlix.agent/tenant/tenant-a/agent/conn-1"
	if got := string(buf[:n]); got != want {
		t.Fatalf("passthrough got %q want %q", got, want)
	}
	// Without a client cert the backend rejects — mux cannot mint identity.
	noCert, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
		InsecureSkipVerify: true, ServerName: "enroll.curlix.io", NextProtos: []string{NativeTunnelALPN}, MinVersion: tls.VersionTLS12}) //nolint:gosec // test
	if err == nil {
		_ = noCert.SetDeadline(time.Now().Add(5 * time.Second))
		_, _ = io.WriteString(noCert, "ping")
		if _, err := noCert.Read(buf); err == nil {
			t.Fatal("backend accepted no-cert client through mux")
		}
		noCert.Close()
	}
}

// --- store / config ---

func TestMemoryStoreSetNXSetEx(t *testing.T) {
	store := NewMemoryStore()
	ctx := context.Background()
	won, err := store.SetNX(ctx, "k", "1", 3600)
	if err != nil || !won {
		t.Fatalf("first SetNX won=%v err=%v", won, err)
	}
	won, _ = store.SetNX(ctx, "k", "1", 3600)
	if won {
		t.Fatal("second SetNX won")
	}
	if err := store.SetEx(ctx, "exp", "v", time.Now().Unix()-1); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := store.Get(ctx, "exp"); ok {
		t.Fatal("expired key still live")
	}
	won, _ = store.SetNX(ctx, "exp", "v2", 0)
	if !won {
		t.Fatal("SetNX after expiry should win")
	}
}

func TestRESPSetNXCodec(t *testing.T) {
	server, client := net.Pipe()
	go func() {
		r := bufio.NewReader(server)
		v, _ := respRead(r)
		arr := v.([]any)
		if arr[0] != "SET" || arr[3] != "NX" || arr[4] != "EX" {
			t.Errorf("command=%v", arr)
		}
		_, _ = server.Write([]byte("+OK\r\n"))
		v, _ = respRead(r)
		_ = v
		_, _ = server.Write([]byte("$-1\r\n")) // NX lost
	}()
	r := bufio.NewReader(client)
	v, err := respDo(client, r, "SET", "k", "1", "NX", "EX", "60")
	if err != nil || v != "OK" {
		t.Fatalf("setnx win v=%v err=%v", v, err)
	}
	v, err = respDo(client, r, "SET", "k", "1", "NX", "EX", "60")
	if err != nil || v != nil {
		t.Fatalf("setnx lose v=%v err=%v", v, err)
	}
}

func TestLoadConfigSlice2Env(t *testing.T) {
	t.Setenv("CURLIX_GATEWAY_PORT", "7100")
	t.Setenv("CURLIX_AGENT_ENROLL_PORT", "7101")
	t.Setenv("CURLIX_AGENT_MTLS_DATA_PLANE_ENABLED", "1")
	t.Setenv("CURLIX_GATEWAY_DISPATCH_PORT", "7200")
	t.Setenv("CURLIX_GATEWAY_DISPATCH_ENROLL_PORT", "7201")
	t.Setenv("CURLIX_AGENT_CLIENT_CERT_TTL_DAYS", "30")
	t.Setenv("CURLIX_GATEWAY_AGENT_CERT_TTL_DAYS", "45")
	t.Setenv("CURLIX_AGENT_MUX_PORT", "8010")
	t.Setenv("CURLIX_GATEWAY_MUX_ROUTES", "native=127.0.0.1:18010,exact.test=127.0.0.1:9999")
	cfg := LoadConfig()
	if cfg.AgentPort != 7100 || cfg.AgentEnrollPort != 7101 || !cfg.AgentMTLSEnabled ||
		cfg.QueryPort != 7200 || cfg.QueryEnrollPort != 7201 ||
		cfg.AgentCertTTLDays != 30 || cfg.QueryCertTTLDays != 45 ||
		cfg.MuxListen != ":8010" || cfg.MuxRoutes["native"] != "127.0.0.1:18010" {
		t.Fatalf("cfg=%+v", cfg)
	}
	if !cfg.Enabled() {
		t.Fatal("cfg not enabled")
	}
	routes := cfg.defaultMuxRoutes()
	if routes["native"] != "127.0.0.1:18010" || routes["gateway"] != "127.0.0.1:7200" || routes["query"] != "" {
		t.Fatalf("routes=%v", routes)
	}
}
