package grpclistener

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
)

// --- protobuf wire helpers (test fixtures) ---

func fieldBytes(num int, payload []byte) []byte {
	out := binary.AppendUvarint(nil, uint64(num<<3|2))
	out = binary.AppendUvarint(out, uint64(len(payload)))
	return append(out, payload...)
}

func fieldString(num int, s string) []byte { return fieldBytes(num, []byte(s)) }

func fieldVarint(num int, v uint64) []byte {
	out := binary.AppendUvarint(nil, uint64(num<<3|0))
	return binary.AppendUvarint(out, v)
}

// --- fake upstream: echoes a PII-bearing response, records calls ---

type fakeUpstream struct {
	mu           sync.Mutex
	calls        []string
	authSeen     []string
	failWith     error
	respOverride []byte
}

func (f *fakeUpstream) handler(_ any, stream grpc.ServerStream) error {
	method, _ := grpc.MethodFromServerStream(stream)
	md, _ := metadata.FromIncomingContext(stream.Context())
	f.mu.Lock()
	f.calls = append(f.calls, method)
	f.authSeen = append(f.authSeen, md.Get("authorization")...)
	fail := f.failWith
	f.mu.Unlock()
	if fail != nil {
		return fail
	}
	for {
		var msg []byte
		err := stream.RecvMsg(&msg)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		// Response: field 1 email string, field 2 nested {field 1 ssn-ish
		// string, field 3 secret}, field 4 varint.
		if f.respOverride != nil {
			if err := stream.SendMsg(f.respOverride); err != nil {
				return err
			}
			continue
		}
		nested := append(fieldString(1, "ssn 123-45-6789"), fieldString(3, "topsecret")...)
		resp := fieldString(1, "alice@example.com")
		resp = append(resp, fieldBytes(2, nested)...)
		resp = append(resp, fieldVarint(4, 42)...)
		if err := stream.SendMsg(resp); err != nil {
			return err
		}
	}
}

func (f *fakeUpstream) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func testConfig() Config {
	return Config{
		Name: "demo", Listen: "127.0.0.1:0", Upstream: "127.0.0.1:50051",
		UpstreamToken:  "upstream-token-123456",
		ApproverToken:  "approver-token-123456",
		ApproverListen: "127.0.0.1:0",
		ApprovalTTL:    "5s",
		Callers: []Caller{
			{Name: "reader", Token: "reader-token-1234567", SafetyRules: SafetyRules{ReadOnly: true}},
			{Name: "writer", Token: "writer-token-1234567", SafetyRules: SafetyRules{WriteAction: WriteHold, BlockedMethods: []string{"/shop.Admin/*"}}},
			{Name: "admin", Token: "admin-token-12345678", SafetyRules: SafetyRules{WriteAction: WriteAllow}},
		},
		Masking: Masking{Entities: []string{"EMAIL_ADDRESS", "US_SSN"}, Fields: []int{3}},
	}
}

// startProxy wires fake upstream -> proxy -> client, all over bufconn.
func startProxy(t *testing.T, cfg Config, upstream *fakeUpstream, audit *bytes.Buffer) (*Server, *grpc.ClientConn) {
	t.Helper()
	upLis := bufconn.Listen(1 << 20)
	upSrv := grpc.NewServer(grpc.UnknownServiceHandler(upstream.handler), grpc.ForceServerCodec(rawCodec{}))
	go func() { _ = upSrv.Serve(upLis) }()
	t.Cleanup(upSrv.Stop)

	dial := func(ctx context.Context, cfg Config) (*grpc.ClientConn, error) {
		return grpc.NewClient("passthrough:///bufnet",
			grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
				return upLis.DialContext(ctx)
			}),
			grpc.WithTransportCredentials(insecure.NewCredentials()),
			grpc.WithDefaultCallOptions(grpc.ForceCodec(rawCodec{})))
	}
	var logger *slog.Logger
	if audit != nil {
		logger = slog.New(slog.NewJSONHandler(audit, nil))
	}
	srv, err := New(cfg, Options{Audit: logger, Dial: dial})
	if err != nil {
		t.Fatal(err)
	}
	grpcSrv, err := srv.GRPCServer()
	if err != nil {
		t.Fatal(err)
	}
	lis := bufconn.Listen(1 << 20)
	go func() { _ = grpcSrv.Serve(lis) }()
	t.Cleanup(grpcSrv.Stop)
	conn, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return lis.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(grpc.ForceCodec(rawCodec{})))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return srv, conn
}

func callCtx(token string) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	_ = cancel
	if token != "" {
		ctx = metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+token)
	}
	return ctx
}

func invoke(t *testing.T, conn *grpc.ClientConn, token, method string) ([]byte, error) {
	t.Helper()
	var resp []byte
	err := conn.Invoke(callCtx(token), method, fieldString(1, "request"), &resp, grpc.ForceCodec(rawCodec{}))
	return resp, err
}

func TestGRPCProxyReadMaskingAndAuth(t *testing.T) {
	upstream := &fakeUpstream{}
	var audit bytes.Buffer
	_, conn := startProxy(t, testConfig(), upstream, &audit)

	// No token: unauthenticated, upstream untouched.
	if _, err := invoke(t, conn, "", "/shop.Users/GetUser"); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("no token: %v", err)
	}
	if upstream.callCount() != 0 {
		t.Fatal("unauthenticated call reached upstream")
	}
	// Reader read: allowed, response masked (email + nested SSN +
	// field 3 redacted), caller token replaced by upstream token.
	resp, err := invoke(t, conn, "reader-token-1234567", "/shop.Users/GetUser")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(resp, []byte("alice@example.com")) || bytes.Contains(resp, []byte("123-45-6789")) ||
		bytes.Contains(resp, []byte("topsecret")) {
		t.Fatalf("response leaked PII: %q", resp)
	}
	if !bytes.Contains(resp, []byte("[REDACTED]")) {
		t.Fatalf("field 3 must be redacted: %q", resp)
	}
	upstream.mu.Lock()
	auth := strings.Join(upstream.authSeen, ",")
	upstream.mu.Unlock()
	if !strings.Contains(auth, "upstream-token-123456") || strings.Contains(auth, "reader-token") {
		t.Fatalf("upstream auth wrong: %q", auth)
	}
	// Reader write: read-only denial, upstream untouched.
	before := upstream.callCount()
	if _, err := invoke(t, conn, "reader-token-1234567", "/shop.Users/DeleteUser"); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("reader write: %v", err)
	}
	if upstream.callCount() != before {
		t.Fatal("read-only write reached upstream")
	}
	// Audit: decisions recorded, no payload/token.
	if strings.Contains(audit.String(), "alice@example.com") || strings.Contains(audit.String(), "reader-token") {
		t.Fatalf("audit leaked: %s", audit.String())
	}
	if !strings.Contains(audit.String(), "grpc_listener_request") {
		t.Fatalf("audit missing records: %s", audit.String())
	}
}

func TestGRPCProxyHoldApproveRejectExpire(t *testing.T) {
	for _, action := range []string{"approve", "reject", "expire"} {
		t.Run(action, func(t *testing.T) {
			cfg := testConfig()
			if action == "expire" {
				cfg.ApprovalTTL = "50ms"
			}
			upstream := &fakeUpstream{}
			srv, conn := startProxy(t, cfg, upstream, nil)
			done := make(chan error, 1)
			go func() {
				_, err := invoke(t, conn, "writer-token-1234567", "/shop.Users/DeleteUser")
				done <- err
			}()
			if action != "expire" {
				deadline := time.Now().Add(2 * time.Second)
				for srv.gate.PendingCount() != 1 {
					if time.Now().After(deadline) {
						t.Fatal("write was not held")
					}
					time.Sleep(5 * time.Millisecond)
				}
				if upstream.callCount() != 0 {
					t.Fatal("held write reached upstream before approval")
				}
				decideViaGate(t, srv, action)
			}
			err := <-done
			if action == "approve" {
				if err != nil {
					t.Fatalf("approved write: %v", err)
				}
				if upstream.callCount() != 1 {
					t.Fatal("approved write must reach upstream exactly once")
				}
			} else {
				if status.Code(err) != codes.PermissionDenied {
					t.Fatalf("%s: %v", action, err)
				}
				if upstream.callCount() != 0 {
					t.Fatalf("%s write must never reach upstream", action)
				}
			}
		})
	}
}

func decideViaGate(t *testing.T, srv *Server, action string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/_curlix/statements", nil)
	req.Header.Set("Authorization", "Bearer approver-token-123456")
	rec := httptest.NewRecorder()
	srv.gate.Handler().ServeHTTP(rec, req)
	var body struct {
		Pending []map[string]any `json:"pending"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil || len(body.Pending) != 1 {
		t.Fatalf("list pending: %v %+v", err, body)
	}
	if summary, _ := body.Pending[0]["summary"].(string); !strings.Contains(summary, "grpc /shop.Users/DeleteUser") {
		t.Fatalf("approver summary: %q", summary)
	}
	id, _ := body.Pending[0]["approval_id"].(string)
	req = httptest.NewRequest(http.MethodPost, "/_curlix/statements/"+id+"/"+action, nil)
	req.Header.Set("Authorization", "Bearer approver-token-123456")
	rec = httptest.NewRecorder()
	srv.gate.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("%s = %d %s", action, rec.Code, rec.Body.String())
	}
}

func TestGRPCProxySafetyRulesAndAnalyzer(t *testing.T) {
	upstream := &fakeUpstream{}
	cfg := testConfig()
	cfg.Analyzer = Analyzer{HoldAt: 80, BlockAt: 90}
	_, conn := startProxy(t, cfg, upstream, nil)
	// Blocked method pattern wins even for hold caller.
	if _, err := invoke(t, conn, "writer-token-1234567", "/shop.Admin/DeleteEverything"); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("blocked method: %v", err)
	}
	// Unknown verb is a write: reader denied.
	if _, err := invoke(t, conn, "reader-token-1234567", "/shop.Users/FrobnicateUser"); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("unknown verb for reader: %v", err)
	}
	// Admin write allowed immediately.
	if _, err := invoke(t, conn, "admin-token-12345678", "/shop.Users/CreateUser"); err != nil {
		t.Fatalf("admin write: %v", err)
	}
	// Analyzer blockAt: credential admin delete scores >= 90? delete
	// 45 + admin 35 + credential 40 + sensitive 20 = capped 100.
	if _, err := invoke(t, conn, "admin-token-12345678", "/admin.Keys/DeleteUserKey"); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("analyzer block: %v", err)
	}
}

func TestGRPCProxyStreamingAndUpstreamError(t *testing.T) {
	upstream := &fakeUpstream{}
	_, conn := startProxy(t, testConfig(), upstream, nil)
	ctx := callCtx("reader-token-1234567")
	stream, err := conn.NewStream(ctx, &grpc.StreamDesc{ServerStreams: true, ClientStreams: true},
		"/shop.Users/WatchUsers", grpc.ForceCodec(rawCodec{}))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if err := stream.SendMsg(fieldString(1, "x")); err != nil {
			t.Fatal(err)
		}
		var resp []byte
		if err := stream.RecvMsg(&resp); err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(resp, []byte("alice@example.com")) {
			t.Fatal("streamed response leaked PII")
		}
	}
	if err := stream.CloseSend(); err != nil {
		t.Fatal(err)
	}
	var resp []byte
	if err := stream.RecvMsg(&resp); !errors.Is(err, io.EOF) {
		t.Fatalf("stream end: %v", err)
	}

	// Upstream error: code passes through, message entity-masked.
	upstream.failWith = status.Error(codes.NotFound, "user alice@example.com not found")
	_, err = invoke(t, conn, "reader-token-1234567", "/shop.Users/GetUser")
	if status.Code(err) != codes.NotFound {
		t.Fatalf("upstream code: %v", err)
	}
	if strings.Contains(err.Error(), "alice@example.com") {
		t.Fatalf("upstream error leaked PII: %v", err)
	}
}

func TestGRPCConfigValidation(t *testing.T) {
	bad := []func(*Config){
		func(c *Config) { c.Name = "" },
		func(c *Config) { c.Listen = "nope" },
		func(c *Config) { c.Upstream = "nope" },
		func(c *Config) { c.Callers = nil },
		func(c *Config) { c.Callers[0].Token = "short" },
		func(c *Config) { c.Callers[0].SafetyRules.WriteAction = "maybe" },
		func(c *Config) { c.Callers[0].SafetyRules.BlockedMethods = []string{"shop.Admin/*"} },
		func(c *Config) { c.Callers = append(c.Callers, c.Callers[0]) },
		func(c *Config) { c.Analyzer = Analyzer{HoldAt: 90, BlockAt: 80} },
		func(c *Config) { c.ApproverToken = "" },  // hold possible
		func(c *Config) { c.ApproverListen = "" }, // hold possible
		func(c *Config) { c.ApproverToken = "x" }, // too short
		func(c *Config) { c.ApprovalTTL = "soon" },
		func(c *Config) { c.MaxMessageBytes = -1 },
		func(c *Config) { c.ListenCertFile = "cert.pem" },
		func(c *Config) { c.Masking.Entities = []string{"NOPE"} },
		func(c *Config) { c.Masking.Fields = []int{0} },
	}
	for i, mutate := range bad {
		cfg := testConfig()
		mutate(&cfg)
		if err := cfg.Validate(); err == nil {
			t.Errorf("bad config %d validated", i)
		}
	}
	if _, err := ParseConfigs(""); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseConfigs("{nope"); err == nil {
		t.Fatal("malformed JSON must fail")
	}
	cfgs, err := ParseConfigs(`[{"name":"a","listen":"127.0.0.1:1","upstream":"127.0.0.1:2","callers":[{"name":"r","token":"reader-token-1234567"}]}]`)
	if err != nil || len(cfgs) != 1 {
		t.Fatalf("parse: %v %+v", err, cfgs)
	}
	dup := `[{"name":"a","listen":"127.0.0.1:1","upstream":"127.0.0.1:2","callers":[{"name":"r","token":"reader-token-1234567"}]},{"name":"a","listen":"127.0.0.1:3","upstream":"127.0.0.1:2","callers":[{"name":"r","token":"reader-token-1234567"}]}]`
	if _, err := ParseConfigs(dup); err == nil {
		t.Fatal("duplicate names must fail")
	}
}

// A malformed masking strategy op fails listener validation at
// startup; the same config with a valid partial op passes.
func TestConfigValidateAnonymizers(t *testing.T) {
	cfg := Config{
		Name: "x", Listen: "127.0.0.1:18082", Upstream: "127.0.0.1:50051",
		Callers: []Caller{{Name: "c", Token: "caller-token-0123456789"}},
		Masking: Masking{
			Entities: []string{"US_SSN"},
			Anonymizers: map[string]any{"US_SSN": map[string]any{
				"type": "partial", "curlix_strategy": true, "keep_last": float64(99),
			}},
		},
	}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "masking anonymizer") {
		t.Fatalf("invalid anonymizer: err = %v", err)
	}
	cfg.Masking.Anonymizers["US_SSN"].(map[string]any)["keep_last"] = float64(4)
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid anonymizer: %v", err)
	}
}

func TestUpstreamCAPEMValidation(t *testing.T) {
	cfg := testConfig()
	cfg.UpstreamCAPEM = "not pem"
	if err := cfg.Validate(); err == nil {
		t.Fatal("bad upstreamCaPem accepted")
	}
	cfg.UpstreamCAPEM = ""
	cfg.UpstreamCAFile = "/tmp/ca.pem"
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	cfg.UpstreamCAPEM = "-----BEGIN CERTIFICATE-----\nMA==\n-----END CERTIFICATE-----\n"
	if err := cfg.Validate(); err == nil {
		t.Fatal("upstreamCaPem + upstreamCaFile accepted")
	}
}

// dialUpstream with a bad CA bundle fails closed before dialing.
func TestDialUpstreamBadCAPEM(t *testing.T) {
	cfg := testConfig()
	cfg.UpstreamCAPEM = "not pem"
	if _, err := dialUpstream(context.Background(), cfg); err == nil {
		t.Fatal("bad upstreamCaPem dial accepted")
	}
}

// Upstream TLS with system roots (no CA bundle) builds a client.
func TestDialUpstreamSystemRoots(t *testing.T) {
	cfg := testConfig()
	cfg.UpstreamTLS = true
	conn, err := dialUpstream(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
}
