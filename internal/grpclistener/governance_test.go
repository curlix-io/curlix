package grpclistener

import (
	"bytes"
	"context"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"

	"github.com/curlix-io/curlix/internal/accessgrant"
	"github.com/curlix-io/curlix/internal/recording"
)

// startGovernedProxy is startProxy with recorder/grants options.
func startGovernedProxy(t *testing.T, cfg Config, upstream *fakeUpstream, opts Options) *grpc.ClientConn {
	t.Helper()
	upLis := bufconn.Listen(1 << 20)
	upSrv := grpc.NewServer(grpc.UnknownServiceHandler(upstream.handler), grpc.ForceServerCodec(rawCodec{}))
	go func() { _ = upSrv.Serve(upLis) }()
	t.Cleanup(upSrv.Stop)
	opts.Dial = func(ctx context.Context, cfg Config) (*grpc.ClientConn, error) {
		return grpc.NewClient("passthrough:///bufnet",
			grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
				return upLis.DialContext(ctx)
			}),
			grpc.WithTransportCredentials(insecure.NewCredentials()),
			grpc.WithDefaultCallOptions(grpc.ForceCodec(rawCodec{})))
	}
	srv, err := New(cfg, opts)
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
	return conn
}

func testRecorder(t *testing.T) *recording.Store {
	t.Helper()
	store, err := recording.NewStore(recording.Config{
		Enabled: true, Dir: filepath.Join(t.TempDir(), "rec"),
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func testGrants(t *testing.T, resources ...string) *accessgrant.Service {
	t.Helper()
	svc, err := accessgrant.New(accessgrant.Config{
		Enabled: true, Listen: "127.0.0.1:0",
		Dir:           filepath.Join(t.TempDir(), "grants"),
		ApproverToken: "grant-approver-token-0123456789",
		Resources:     resources,
	}, accessgrant.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return svc
}

func recordedDecisions(t *testing.T, store *recording.Store, session string) []string {
	t.Helper()
	events, err := store.Replay(session)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]string, 0, len(events))
	for _, e := range events {
		out = append(out, e.Decision)
		if strings.Contains(e.Summary+e.Action, "alice@example.com") {
			t.Fatalf("recording leaked payload: %+v", e)
		}
	}
	return out
}

func TestRecordingCapturesGRPCDecisions(t *testing.T) {
	store := testRecorder(t)
	upstream := &fakeUpstream{}
	var audit bytes.Buffer
	_ = audit
	conn := startGovernedProxy(t, testConfig(), upstream, Options{Recorder: store})
	// Unauthenticated, safety rule deny (read-only write), allow read.
	if _, err := invoke(t, conn, "", "/shop.Customers/GetCustomer"); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("unauthenticated: %v", err)
	}
	if _, err := invoke(t, conn, "reader-token-1234567", "/shop.Customers/DeleteCustomer"); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("read-only write: %v", err)
	}
	resp, err := invoke(t, conn, "reader-token-1234567", "/shop.Customers/GetCustomer")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(resp), "alice@example.com") {
		t.Fatal("response not masked")
	}
	if got := recordedDecisions(t, store, "grpc-demo-unauthenticated"); strings.Join(got, ",") != "deny_unauthenticated" {
		t.Fatalf("unauthenticated recording %v", got)
	}
	if got := recordedDecisions(t, store, "grpc-demo-reader"); strings.Join(got, ",") != "deny_read_only" {
		t.Fatalf("reader recording %v", got)
	}
	// Gate allow lands in the statement-gate session, hash/score only.
	if got := recordedDecisions(t, store, "statement-gate-grpc"); strings.Join(got, ",") != "allow" {
		t.Fatalf("gate recording %v", got)
	}
	if err := store.Verify("statement-gate-grpc"); err != nil {
		t.Fatal(err)
	}
}

func TestRequireGrantEnforcedOnGRPC(t *testing.T) {
	cfg := testConfig()
	cfg.Callers[0].RequireGrant = true
	if _, err := New(cfg, Options{}); err == nil {
		t.Fatal("requireGrant without grants service accepted")
	}
	store := testRecorder(t)
	grants := testGrants(t, "demo")
	upstream := &fakeUpstream{}
	conn := startGovernedProxy(t, cfg, upstream, Options{Recorder: store, Grants: grants})
	// No grant: refused before upstream.
	if _, err := invoke(t, conn, "reader-token-1234567", "/shop.Customers/GetCustomer"); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("no grant: %v", err)
	}
	if upstream.callCount() != 0 {
		t.Fatalf("upstream calls %d", upstream.callCount())
	}
	grant, err := grants.Request("reader", "demo", "incident", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := invoke(t, conn, "reader-token-1234567", "/shop.Customers/GetCustomer"); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("pending grant: %v", err)
	}
	if _, err := grants.Approve(grant.ID, "approver"); err != nil {
		t.Fatal(err)
	}
	if _, err := invoke(t, conn, "reader-token-1234567", "/shop.Customers/GetCustomer"); err != nil {
		t.Fatalf("approved grant: %v", err)
	}
	if upstream.callCount() != 1 {
		t.Fatalf("upstream calls %d", upstream.callCount())
	}
	if _, err := grants.Revoke(grant.ID, "approver"); err != nil {
		t.Fatal(err)
	}
	if _, err := invoke(t, conn, "reader-token-1234567", "/shop.Customers/GetCustomer"); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("revoked grant: %v", err)
	}
	if upstream.callCount() != 1 {
		t.Fatalf("upstream calls %d", upstream.callCount())
	}
	got := recordedDecisions(t, store, "grpc-demo-reader")
	want := []string{"deny_no_grant", "deny_no_grant", "deny_no_grant"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("recorded decisions %v, want %v", got, want)
	}
}
