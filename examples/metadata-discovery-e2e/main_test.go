package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	dispatchv1 "github.com/curlix-io/curlix/internal/genpb/curlix/connector/v1"
)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) Reset() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.buf.Reset()
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func setupTest(t *testing.T) (out, errBuf, logBuf *syncBuffer) {
	t.Helper()
	out, errBuf, logBuf = &syncBuffer{}, &syncBuffer{}, &syncBuffer{}
	origOut, origErr, origExit, origArgs, origServe := stdout, stderr, exitProcess, osArgs, serveGRPC
	origLogOut, origLogFlags := log.Writer(), log.Flags()
	stdout, stderr = out, errBuf
	log.SetOutput(logBuf)
	log.SetFlags(0)
	t.Cleanup(func() {
		stdout, stderr, exitProcess, osArgs, serveGRPC = origOut, origErr, origExit, origArgs, origServe
		log.SetOutput(origLogOut)
		log.SetFlags(origLogFlags)
	})
	return out, errBuf, logBuf
}

// fakeStream is a scripted ConnectorGateway_ConnectServer.
type fakeStream struct {
	grpc.ServerStream
	recv    []*dispatchv1.ConnectorMessage
	recvErr error // returned once recv is exhausted
	sent    []*dispatchv1.GatewayMessage
	sendErr map[int]error // by send index
}

func (f *fakeStream) Recv() (*dispatchv1.ConnectorMessage, error) {
	if len(f.recv) == 0 {
		return nil, f.recvErr
	}
	msg := f.recv[0]
	f.recv = f.recv[1:]
	return msg, nil
}

func (f *fakeStream) Send(msg *dispatchv1.GatewayMessage) error {
	if err := f.sendErr[len(f.sent)]; err != nil {
		return err
	}
	f.sent = append(f.sent, msg)
	return nil
}

func registerMsg() *dispatchv1.ConnectorMessage {
	return &dispatchv1.ConnectorMessage{Msg: &dispatchv1.ConnectorMessage_Register{
		Register: &dispatchv1.Register{TenantId: "org-1", ConnectorId: "agent-1", AgentId: "agent-1"},
	}}
}

func responseMsg(requestID string, success bool, errText string, objects ...string) *dispatchv1.ConnectorMessage {
	resp := &dispatchv1.MetadataDiscoveryResponse{RequestId: requestID, Success: success, Error: errText}
	for _, name := range objects {
		resp.Objects = append(resp.Objects, &dispatchv1.DatabaseObject{ObjectName: name})
	}
	return &dispatchv1.ConnectorMessage{Msg: &dispatchv1.ConnectorMessage_MetadataDiscoveryResponse{
		MetadataDiscoveryResponse: resp,
	}}
}

func TestFakeGatewayConnect(t *testing.T) {
	expectations := []driverExpectation{{driver: "postgres", object: "customers"}, {driver: "mysql", object: "customers"}}
	cases := []struct {
		name       string
		stream     *fakeStream
		wantErrSub string // "" means success
	}{
		{
			name:       "recv error waiting for register",
			stream:     &fakeStream{recvErr: errors.New("stream boom")},
			wantErrSub: "waiting for Register: stream boom",
		},
		{
			name: "first message is not register",
			stream: &fakeStream{recv: []*dispatchv1.ConnectorMessage{
				{Msg: &dispatchv1.ConnectorMessage_Heartbeat{Heartbeat: &dispatchv1.Heartbeat{}}},
			}},
			wantErrSub: "expected Register as the first message",
		},
		{
			name: "send registered fails",
			stream: &fakeStream{
				recv:    []*dispatchv1.ConnectorMessage{registerMsg()},
				sendErr: map[int]error{0: errors.New("send boom")},
			},
			wantErrSub: "send boom",
		},
		{
			name: "send discovery request fails",
			stream: &fakeStream{
				recv:    []*dispatchv1.ConnectorMessage{registerMsg()},
				sendErr: map[int]error{1: errors.New("request boom")},
			},
			wantErrSub: "request boom",
		},
		{
			name: "stream closes awaiting response",
			stream: &fakeStream{
				recv:    []*dispatchv1.ConnectorMessage{registerMsg()},
				recvErr: io.EOF,
			},
			wantErrSub: "stream closed while waiting for response to req-0-postgres",
		},
		{
			name: "await response error",
			stream: &fakeStream{
				recv:    []*dispatchv1.ConnectorMessage{registerMsg()},
				recvErr: errors.New("recv boom"),
			},
			wantErrSub: "recv boom",
		},
		{
			name: "discovery reports failure",
			stream: &fakeStream{recv: []*dispatchv1.ConnectorMessage{
				registerMsg(),
				// Non-response and wrong-id messages are skipped.
				{Msg: &dispatchv1.ConnectorMessage_Heartbeat{Heartbeat: &dispatchv1.Heartbeat{}}},
				responseMsg("req-99-other", true, "", "customers"),
				responseMsg("req-0-postgres", false, "permission denied"),
			}},
			wantErrSub: "driver=postgres: discovery failed: permission denied",
		},
		{
			name: "expected object missing",
			stream: &fakeStream{recv: []*dispatchv1.ConnectorMessage{
				registerMsg(),
				responseMsg("req-0-postgres", true, "", "orders", "items"),
			}},
			wantErrSub: `driver=postgres: expected object "customers"`,
		},
		{
			name: "all drivers report the object",
			stream: &fakeStream{recv: []*dispatchv1.ConnectorMessage{
				registerMsg(),
				responseMsg("req-0-postgres", true, "", "orders", "customers"),
				responseMsg("req-1-mysql", true, "", "customers"),
			}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			setupTest(t)
			result := make(chan error, 1)
			gw := &fakeGateway{
				accountKey: "acct-1", database: "appdb",
				expectations: expectations, result: result,
			}
			err := gw.Connect(tc.stream)
			res := <-result
			if tc.wantErrSub == "" {
				if err != nil || res != nil {
					t.Fatalf("Connect = %v, result = %v, want both nil", err, res)
				}
				// Registered + one request per driver, correctly addressed.
				if len(tc.stream.sent) != 3 {
					t.Fatalf("sent %d messages, want 3", len(tc.stream.sent))
				}
				if got := tc.stream.sent[0].GetRegistered().GetSessionId(); got != "e2e-session" {
					t.Fatalf("session id = %q", got)
				}
				for i, driver := range []string{"postgres", "mysql"} {
					req := tc.stream.sent[i+1].GetMetadataDiscoveryRequest()
					if req.GetDriver() != driver || req.GetAccountKey() != "acct-1" ||
						req.GetDatabaseName() != "appdb" || req.GetRequestId() == "" {
						t.Fatalf("request %d = %+v", i, req)
					}
				}
				return
			}
			if err == nil {
				t.Fatalf("Connect error = nil, want failure %q", tc.wantErrSub)
			}
			if res == nil || !strings.Contains(res.Error(), tc.wantErrSub) {
				t.Fatalf("result = %v, want containing %q", res, tc.wantErrSub)
			}
		})
	}
}

func TestContainsObject(t *testing.T) {
	if containsObject(nil, "customers") {
		t.Fatal("empty objects must not contain anything")
	}
	objs := []*dispatchv1.DatabaseObject{{ObjectName: "orders"}, nil, {ObjectName: "customers"}}
	if !containsObject(objs, "customers") || containsObject(objs, "items") {
		t.Fatal("containsObject mismatch")
	}
}

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

// TestRunAgainstRealGRPCAgent drives run() with a real gRPC client
// playing the agent: register, then answer each discovery request.
func TestRunAgainstRealGRPCAgent(t *testing.T) {
	out, _, logBuf := setupTest(t)
	addr := freeAddr(t)
	code := make(chan int, 1)
	go func() {
		code <- run([]string{"-listen", addr, "-account", "acct-9", "-database", "appdb", "-timeout", "15s"})
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	stream, err := dispatchv1.NewConnectorGatewayClient(conn).Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.Send(registerMsg()); err != nil {
		t.Fatal(err)
	}
	first, err := stream.Recv()
	if err != nil {
		t.Fatal(err)
	}
	if first.GetRegistered().GetSessionId() != "e2e-session" {
		t.Fatalf("first gateway message = %+v", first)
	}
	for _, driver := range []string{"postgres", "mysql", "mongo"} {
		msg, err := stream.Recv()
		if err != nil {
			t.Fatal(err)
		}
		req := msg.GetMetadataDiscoveryRequest()
		if req.GetDriver() != driver || req.GetAccountKey() != "acct-9" || req.GetDatabaseName() != "appdb" {
			t.Fatalf("request = %+v, want driver %s", req, driver)
		}
		if err := stream.Send(responseMsg(req.GetRequestId(), true, "", "customers")); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case got := <-code:
		if got != 0 {
			t.Fatalf("run exit = %d, stdout:\n%s\nlog:\n%s", got, out, logBuf)
		}
	case <-time.After(15 * time.Second):
		t.Fatalf("run did not finish; stdout:\n%s\nlog:\n%s", out, logBuf)
	}
	if !strings.Contains(out.String(), "PASS: all drivers reported the seeded object") {
		t.Fatalf("stdout = %q", out)
	}
	if !strings.Contains(logBuf.String(), "agent registered: tenant=org-1 agent=agent-1") {
		t.Fatalf("log = %q", logBuf)
	}
}

func TestRunFailurePaths(t *testing.T) {
	out, _, logBuf := setupTest(t)

	if got := run([]string{"-bogus-flag"}); got != 2 {
		t.Fatalf("flag error exit = %d, want 2", got)
	}

	// Listen address already in use.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if got := run([]string{"-listen", ln.Addr().String()}); got != 1 {
		t.Fatalf("listen error exit = %d, want 1", got)
	}
	if !strings.Contains(logBuf.String(), "listen "+ln.Addr().String()) {
		t.Fatalf("log = %q", logBuf)
	}

	// Nobody connects: timeout FAIL.
	out.Reset()
	if got := run([]string{"-listen", "127.0.0.1:0", "-timeout", "20ms"}); got != 1 {
		t.Fatalf("timeout exit = %d, want 1", got)
	}
	if !strings.Contains(out.String(), "FAIL: timed out") {
		t.Fatalf("stdout = %q", out)
	}

	// Serve failure is logged; the run still ends via timeout.
	serveGRPC = func(_ *grpc.Server, lis net.Listener) error {
		lis.Close()
		return errors.New("serve boom")
	}
	logBuf.Reset()
	if got := run([]string{"-listen", "127.0.0.1:0", "-timeout", "50ms"}); got != 1 {
		t.Fatalf("serve error exit = %d, want 1", got)
	}
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(logBuf.String(), "grpc serve ended: serve boom") && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if !strings.Contains(logBuf.String(), "grpc serve ended: serve boom") {
		t.Fatalf("log = %q", logBuf)
	}
}

func TestMainExitCode(t *testing.T) {
	setupTest(t)
	var codes []int
	exitProcess = func(code int) { codes = append(codes, code) }
	osArgs = []string{"metadata-discovery-e2e", "-listen", "127.0.0.1:0", "-timeout", "10ms"}
	main()
	if len(codes) != 1 || codes[0] != 1 {
		t.Fatalf("main exit codes = %v, want [1]", codes)
	}
}

// TestRunReportsAgentFailure: an agent whose discovery fails makes
// run() print FAIL and exit 1 (the result-channel error branch).
func TestRunReportsAgentFailure(t *testing.T) {
	out, _, _ := setupTest(t)
	addr := freeAddr(t)
	code := make(chan int, 1)
	go func() {
		code <- run([]string{"-listen", addr, "-timeout", "15s"})
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	stream, err := dispatchv1.NewConnectorGatewayClient(conn).Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.Send(registerMsg()); err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Recv(); err != nil { // Registered
		t.Fatal(err)
	}
	msg, err := stream.Recv()
	if err != nil {
		t.Fatal(err)
	}
	req := msg.GetMetadataDiscoveryRequest()
	if err := stream.Send(responseMsg(req.GetRequestId(), false, "permission denied")); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-code:
		if got != 1 {
			t.Fatalf("run exit = %d, want 1; stdout:\n%s", got, out)
		}
	case <-time.After(15 * time.Second):
		t.Fatalf("run did not finish; stdout:\n%s", out)
	}
	if !strings.Contains(out.String(), "FAIL: driver=postgres: discovery failed: permission denied") {
		t.Fatalf("stdout = %q", out)
	}
}
