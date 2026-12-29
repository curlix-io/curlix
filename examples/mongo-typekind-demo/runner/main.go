// Command mongo-typekind-demo-runner connects to a real curlix-agent (mongo mode) in front of a
// real MongoDB, queries the seeded "users" collection through it, and asserts the confirmed-label
// redaction on the BSON datetime field "dob" actually took effect end to end — proving
// docs/PATH_LABEL_IDENTITY_GAPS_DESIGN.md's Gap B Mongo fix against real infrastructure, not just
// the unit tests in internal/wire/mongo/bson_typekind_test.go.
package main

import (
	"context"
	"fmt"
	"io"
	"log"
	"os"
	"time"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/bson/primitive"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
)

// Seams for tests: process I/O/exit/argv, the mongo client operations, and
// the retry sleep/count. Production values are the real driver calls;
// tests substitute scripted fakes for the poll loop and exercise the real
// defaults against an unreachable address / invalid URI.
var (
	stdout      io.Writer = os.Stdout
	exitProcess           = os.Exit

	connectMongo = func(ctx context.Context, uri string) (*mongo.Client, error) {
		return mongo.Connect(ctx, options.Client().ApplyURI(uri))
	}
	pingMongo = func(ctx context.Context, client *mongo.Client) error {
		return client.Ping(ctx, nil)
	}
	findUser = func(ctx context.Context, client *mongo.Client) (bson.M, error) {
		doc := bson.M{}
		err := client.Database("appdb").Collection("users").FindOne(ctx, bson.M{"_id": int32(1)}).Decode(&doc)
		return doc, err
	}
	disconnectMongo = func(client *mongo.Client) error {
		return client.Disconnect(context.Background())
	}
	sleep        = time.Sleep
	pingAttempts = 30
)

func uriFromEnv() string {
	agentURI := os.Getenv("AGENT_MONGO_URI")
	if agentURI == "" {
		agentURI = "mongodb://agent:27020"
	}
	return agentURI
}

func main() {
	exitProcess(run(context.Background(), uriFromEnv(), stdout))
}

// run is main's body, returning the exit code: 0 pass, 1 fail.
func run(parent context.Context, agentURI string, out io.Writer) int {
	ctx, cancel := context.WithTimeout(parent, 90*time.Second)
	defer cancel()

	client, err := connectWithRetry(ctx, agentURI)
	if err != nil {
		log.Printf("%v", err)
		return 1
	}
	defer func() { _ = disconnectMongo(client) }()

	// The confirmed label the stub control plane serves doesn't take effect immediately: the
	// agent's remotestore.Store only pulls it on its next poll tick
	// (CURLIX_AGENT_PATH_LABEL_POLL_SECONDS, floored at remotestore.minPollSeconds=15s), and only
	// after this query's own first Lookup calls SeedObject to register the ObjectID with the
	// poller at all. So this retries the query itself until the redaction is observed, rather than
	// assuming the label is live on the first attempt — that propagation delay is real, documented
	// behavior (see remotestore.go's Start/refreshPull), not a bug in the runner.
	var doc bson.M
	var lastDobStr string
	redacted := false
	for !redacted {
		select {
		case <-ctx.Done():
			fmt.Fprintf(out, "FAIL: timed out waiting for the confirmed label to take effect; last dob seen: %s\n", lastDobStr)
			return 1
		default:
		}

		var err error
		doc, err = findUser(ctx, client)
		if err != nil {
			log.Printf("query through agent failed: %v", err)
			return 1
		}
		if dob, ok := doc["dob"].(primitive.DateTime); ok {
			lastDobStr = dob.Time().String()
			if dob.Time().Unix() == 0 {
				redacted = true
				break
			}
		}
		fmt.Fprintf(out, "waiting for the confirmed label to propagate (dob still raw: %s)...\n", lastDobStr)
		sleep(2 * time.Second)
	}

	fmt.Fprintf(out, "Document received through curlix-agent: %+v\n\n", doc)

	if !checkDocument(doc, out) {
		return 1
	}
	fmt.Fprintln(out, "\nEnd-to-end Mongo TypeKind redaction test PASSED.")
	return 0
}

// checkDocument asserts the control field passed through untouched and the
// typed dob field was redacted to the epoch datetime. Extracted from run
// so every failure shape is unit-testable (the poll loop above only exits
// once dob is already the epoch datetime).
func checkDocument(doc bson.M, out io.Writer) bool {
	pass := true

	name, _ := doc["name"].(string)
	if name != "Alice Smith" {
		fmt.Fprintf(out, "FAIL: expected control field name=%q untouched, got %q\n", "Alice Smith", name)
		pass = false
	} else {
		fmt.Fprintln(out, "PASS: control field 'name' passed through untouched")
	}

	dob, dobIsDate := doc["dob"].(primitive.DateTime)
	switch {
	case !dobIsDate:
		fmt.Fprintf(out, "FAIL: expected 'dob' to still decode as a BSON datetime, got %T\n", doc["dob"])
		pass = false
	case dob.Time().Unix() != 0:
		fmt.Fprintf(out, "FAIL: expected 'dob' redacted to the zero-valued epoch datetime, got %v\n", dob.Time())
		pass = false
	default:
		fmt.Fprintln(out, "PASS: typed field 'dob' redacted to the zero-valued epoch datetime (Gap B fix confirmed)")
	}

	return pass
}

// connectWithRetry retries the initial ping for up to ~30s — the agent container has no healthcheck
// (its distroless base image has no shell to probe with), so the runner absorbs the startup race
// itself instead.
func connectWithRetry(ctx context.Context, uri string) (*mongo.Client, error) {
	client, err := connectMongo(ctx, uri)
	if err != nil {
		return nil, fmt.Errorf("connect: %w", err)
	}
	var lastErr error
	for i := 0; i < pingAttempts; i++ {
		if lastErr = pingMongo(ctx, client); lastErr == nil {
			return client, nil
		}
		sleep(time.Second)
	}
	return nil, fmt.Errorf("ping through agent (after retries): %w", lastErr)
}
