package mongo

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/curlix-io/curlix/internal/mask"
	"github.com/curlix-io/curlix/internal/wire"
	"go.mongodb.org/mongo-driver/bson"
	mongodriver "go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
	"go.mongodb.org/mongo-driver/mongo/readpref"
)

// TestFindMaskingAgainstLiveMongo exercises OP_MSG hello, insert, find, and cursor-batch masking
// through the real proxy and a real MongoDB server. Set MONGO_TEST_URI to enable it.
func TestFindMaskingAgainstLiveMongo(t *testing.T) {
	uri := os.Getenv("MONGO_TEST_URI")
	if uri == "" {
		t.Skip("set MONGO_TEST_URI to run the live MongoDB wire-protocol integration test")
	}
	upstreamURI, err := url.Parse(uri)
	if err != nil || upstreamURI.Scheme != "mongodb" || upstreamURI.Host == "" {
		t.Fatalf("MONGO_TEST_URI must be a mongodb:// URI with a host: %q", uri)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	adminClient, err := mongodriver.Connect(ctx, options.Client().ApplyURI(uri))
	if err != nil {
		t.Fatalf("connect to live MongoDB: %v", err)
	}
	defer adminClient.Disconnect(context.Background())
	if err := adminClient.Ping(ctx, readpref.Primary()); err != nil {
		t.Fatalf("ping live MongoDB: %v", err)
	}

	dbName := "curlix_test"
	collectionName := fmt.Sprintf("curlix_mask_%d", time.Now().UnixNano())
	adminCollection := adminClient.Database(dbName).Collection(collectionName)
	inserted, err := adminCollection.InsertOne(ctx, bson.M{"email": "alice@example.com"})
	if err != nil {
		t.Fatalf("insert integration document: %v", err)
	}
	defer adminCollection.Drop(context.Background())

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen for proxy client: %v", err)
	}
	defer listener.Close()

	proxyCtx, stopProxy := context.WithCancel(ctx)
	defer stopProxy()
	proxyErr := make(chan error, 16)
	var proxyWG sync.WaitGroup
	acceptDone := make(chan struct{})
	go func() {
		defer close(acceptDone)
		for {
			clientConn, err := listener.Accept()
			if err != nil {
				return
			}
			proxyWG.Add(1)
			go func(clientConn net.Conn) {
				defer proxyWG.Done()
				upstreamConn, err := net.DialTimeout("tcp", upstreamURI.Host, 5*time.Second)
				if err != nil {
					_ = clientConn.Close()
					proxyErr <- err
					return
				}
				engine := New().WithStrictMasking(true).WithOrgID("integration")
				if err := engine.Proxy(proxyCtx, clientConn, upstreamConn, mask.NewOverlay(map[string]string{
					"email": "[redacted]",
				}), wire.NoopRecorder{}); err != nil {
					proxyErr <- err
				}
			}(clientConn)
		}
	}()

	clientURI := *upstreamURI
	clientURI.Host = listener.Addr().String()
	clientOptions := options.Client().ApplyURI(clientURI.String()).SetDirect(true)
	client, err := mongodriver.Connect(ctx, clientOptions)
	if err != nil {
		stopProxy()
		t.Fatalf("connect through Curlix Gateway: %v", err)
	}
	defer client.Disconnect(context.Background())
	if err := client.Ping(ctx, readpref.Primary()); err != nil {
		stopProxy()
		t.Fatalf("ping through Curlix Gateway: %v", err)
	}

	var result bson.M
	err = client.Database(dbName).Collection(collectionName).FindOne(ctx, bson.M{"_id": inserted.InsertedID}).Decode(&result)
	if err != nil {
		stopProxy()
		t.Fatalf("find through Curlix Gateway: %v", err)
	}
	if result["email"] != "[redacted]" {
		t.Fatalf("MongoDB result email = %v, want [redacted]", result["email"])
	}

	if err := client.Disconnect(context.Background()); err != nil {
		t.Fatalf("disconnect MongoDB client: %v", err)
	}
	stopProxy()
	_ = listener.Close()
	acceptWait := make(chan struct{})
	go func() {
		<-acceptDone
		proxyWG.Wait()
		close(acceptWait)
	}()
	select {
	case <-acceptWait:
	case <-time.After(5 * time.Second):
		t.Fatal("proxy sessions did not close after the MongoDB client disconnected")
	}
	close(proxyErr)
	for err := range proxyErr {
		if err != nil {
			t.Fatalf("proxy session: %v", err)
		}
	}
}
