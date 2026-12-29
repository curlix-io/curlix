// Command metadata-discovery-e2e is a throwaway stand-in for the Agent Gateway, used only by
// examples/metadata-discovery-e2e/run-e2e.sh. It plays the SaaS-side role in the metadata discovery
// flow documented in docs/METADATA_DISCOVERY.md: accept one agent's Connect stream, send a
// MetadataDiscoveryRequest per configured driver, and check that the matching
// MetadataDiscoveryResponse reports the seeded "customers" table/collection.
//
// This is deliberately not a `go test` — it drives a real `curlix agent` process against real
// Postgres/MySQL/MongoDB containers over the real gRPC Connect stream, which the hermetic
// in-process tests under internal/agent/{dbquery,transport} intentionally do not exercise (see
// CLAUDE.md's testing contract: unit tests stay hermetic, this script is the deliberate exception
// for a manual end-to-end run).
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"time"

	"google.golang.org/grpc"

	dispatchv1 "github.com/curlix-io/curlix/internal/genpb/curlix/connector/v1"
)

// driverExpectation is one metadata-discovery round trip to run against the agent under test.
type driverExpectation struct {
	driver string
	object string // object_name expected somewhere in the response
}

// Seams for tests: process I/O/exit/argv and the gRPC serve call.
// Production values are the real ones; tests substitute buffers, a
// recording exit, fixed argv, and (for the serve-error path) a failing
// serve func, while the happy path runs a real gRPC client against run().
var (
	stdout      io.Writer = os.Stdout
	stderr      io.Writer = os.Stderr
	exitProcess           = os.Exit
	osArgs                = os.Args
	serveGRPC             = func(srv *grpc.Server, lis net.Listener) error { return srv.Serve(lis) }
)

func main() {
	exitProcess(run(osArgs[1:]))
}

// run is main's body, returning the exit code: 0 pass, 1 fail/timeout/
// listen error, 2 flag error.
func run(args []string) int {
	fs := flag.NewFlagSet("metadata-discovery-e2e", flag.ContinueOnError)
	fs.SetOutput(stderr)
	listen := fs.String("listen", ":17100", "address to accept the agent's Connect stream on")
	accountKey := fs.String("account", "e2e-account", "account_key to send in each MetadataDiscoveryRequest")
	database := fs.String("database", "appdb", "database_name to send in each MetadataDiscoveryRequest")
	timeout := fs.Duration("timeout", 30*time.Second, "max time to wait for the whole run")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	expectations := []driverExpectation{
		{driver: "postgres", object: "customers"},
		{driver: "mysql", object: "customers"},
		{driver: "mongo", object: "customers"},
	}

	lis, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Printf("listen %s: %v", *listen, err)
		return 1
	}

	result := make(chan error, 1)
	srv := grpc.NewServer()
	dispatchv1.RegisterConnectorGatewayServer(srv, &fakeGateway{
		accountKey:   *accountKey,
		database:     *database,
		expectations: expectations,
		result:       result,
	})

	go func(serve func(*grpc.Server, net.Listener) error) {
		if err := serve(srv, lis); err != nil {
			log.Printf("grpc serve ended: %v", err)
		}
	}(serveGRPC)
	defer srv.Stop()

	select {
	case err := <-result:
		if err != nil {
			fmt.Fprintln(stdout, "FAIL:", err)
			return 1
		}
		fmt.Fprintln(stdout, "PASS: all drivers reported the seeded object")
		return 0
	case <-time.After(*timeout):
		fmt.Fprintln(stdout, "FAIL: timed out waiting for the agent to connect and respond")
		return 1
	}
}

type fakeGateway struct {
	dispatchv1.UnimplementedConnectorGatewayServer
	accountKey   string
	database     string
	expectations []driverExpectation
	result       chan error
}

func (g *fakeGateway) Connect(stream dispatchv1.ConnectorGateway_ConnectServer) error {
	first, err := stream.Recv()
	if err != nil {
		g.result <- fmt.Errorf("waiting for Register: %w", err)
		return err
	}
	reg := first.GetRegister()
	if reg == nil {
		err := errors.New("expected Register as the first message")
		g.result <- err
		return err
	}
	log.Printf("agent registered: tenant=%s agent=%s", reg.GetTenantId(), reg.GetAgentId())

	if err := stream.Send(&dispatchv1.GatewayMessage{
		Msg: &dispatchv1.GatewayMessage_Registered{Registered: &dispatchv1.Registered{SessionId: "e2e-session"}},
	}); err != nil {
		g.result <- err
		return err
	}

	for i, exp := range g.expectations {
		requestID := fmt.Sprintf("req-%d-%s", i, exp.driver)
		log.Printf("dispatching metadata discovery: driver=%s database=%s", exp.driver, g.database)
		if err := stream.Send(&dispatchv1.GatewayMessage{
			Msg: &dispatchv1.GatewayMessage_MetadataDiscoveryRequest{MetadataDiscoveryRequest: &dispatchv1.MetadataDiscoveryRequest{
				RequestId:    requestID,
				AccountKey:   g.accountKey,
				Driver:       exp.driver,
				DatabaseName: g.database,
			}},
		}); err != nil {
			g.result <- err
			return err
		}

		resp, err := g.awaitResponse(stream, requestID)
		if err != nil {
			g.result <- err
			return err
		}
		if !resp.GetSuccess() {
			err := fmt.Errorf("driver=%s: discovery failed: %s", exp.driver, resp.GetError())
			g.result <- err
			return err
		}
		if !containsObject(resp.GetObjects(), exp.object) {
			err := fmt.Errorf("driver=%s: expected object %q, got %v", exp.driver, exp.object, resp.GetObjects())
			g.result <- err
			return err
		}
		log.Printf("driver=%s: OK, discovered %d object(s)", exp.driver, len(resp.GetObjects()))
	}

	g.result <- nil
	return nil
}

// awaitResponse drains inbound messages until it sees a MetadataDiscoveryResponse matching
// requestID (there is only ever one agent connected, so this never needs to buffer anything else).
func (g *fakeGateway) awaitResponse(stream dispatchv1.ConnectorGateway_ConnectServer, requestID string) (*dispatchv1.MetadataDiscoveryResponse, error) {
	for {
		msg, err := stream.Recv()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil, fmt.Errorf("stream closed while waiting for response to %s", requestID)
			}
			return nil, err
		}
		resp := msg.GetMetadataDiscoveryResponse()
		if resp == nil {
			continue
		}
		if resp.GetRequestId() != requestID {
			continue
		}
		return resp, nil
	}
}

func containsObject(objects []*dispatchv1.DatabaseObject, name string) bool {
	for _, o := range objects {
		if o.GetObjectName() == name {
			return true
		}
	}
	return false
}
