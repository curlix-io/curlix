package main

import (
	"bytes"
	"context"
	"errors"
	"log"
	"os"
	"strings"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/bson/primitive"
	"go.mongodb.org/mongo-driver/mongo"
)

func setupTest(t *testing.T) *bytes.Buffer {
	t.Helper()
	logBuf := &bytes.Buffer{}
	origOut, origExit := stdout, exitProcess
	origConnect, origPing, origFind, origDisconnect := connectMongo, pingMongo, findUser, disconnectMongo
	origSleep, origAttempts := sleep, pingAttempts
	origLogOut, origLogFlags := log.Writer(), log.Flags()
	log.SetOutput(logBuf)
	log.SetFlags(0)
	sleep = func(time.Duration) {}
	t.Cleanup(func() {
		stdout, exitProcess = origOut, origExit
		connectMongo, pingMongo, findUser, disconnectMongo = origConnect, origPing, origFind, origDisconnect
		sleep, pingAttempts = origSleep, origAttempts
		log.SetOutput(origLogOut)
		log.SetFlags(origLogFlags)
	})
	return logBuf
}

// stubClient installs scripted connect/ping/find/disconnect fakes. The
// client itself is nil: the fakes never dereference it.
func stubClient(t *testing.T, docs []bson.M, findErr error) *int {
	t.Helper()
	disconnects := 0
	connectMongo = func(context.Context, string) (*mongo.Client, error) { return nil, nil }
	pingMongo = func(context.Context, *mongo.Client) error { return nil }
	findUser = func(context.Context, *mongo.Client) (bson.M, error) {
		if findErr != nil {
			return nil, findErr
		}
		doc := docs[0]
		if len(docs) > 1 {
			docs = docs[1:]
		}
		return doc, nil
	}
	disconnectMongo = func(*mongo.Client) error { disconnects++; return nil }
	return &disconnects
}

func epochDoc(name string) bson.M {
	return bson.M{"name": name, "dob": primitive.NewDateTimeFromTime(time.Unix(0, 0).UTC())}
}

func TestRunPassesAfterPropagation(t *testing.T) {
	setupTest(t)
	raw := bson.M{"name": "Alice Smith", "dob": primitive.NewDateTimeFromTime(time.Date(1990, 5, 14, 0, 0, 0, 0, time.UTC))}
	noDob := bson.M{"name": "Alice Smith"}
	disconnects := stubClient(t, []bson.M{raw, noDob, epochDoc("Alice Smith")}, nil)
	var sleeps []time.Duration
	sleep = func(d time.Duration) { sleeps = append(sleeps, d) }

	var out bytes.Buffer
	if got := run(context.Background(), "mongodb://agent:27020", &out); got != 0 {
		t.Fatalf("run exit = %d, out:\n%s", got, out.String())
	}
	for _, want := range []string{
		"waiting for the confirmed label to propagate (dob still raw:",
		"Document received through curlix-agent:",
		"PASS: control field 'name' passed through untouched",
		"PASS: typed field 'dob' redacted",
		"End-to-end Mongo TypeKind redaction test PASSED.",
	} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("out missing %q:\n%s", want, out.String())
		}
	}
	if len(sleeps) != 2 || sleeps[0] != 2*time.Second {
		t.Fatalf("poll sleeps = %v, want two 2s waits", sleeps)
	}
	if *disconnects != 1 {
		t.Fatalf("disconnects = %d, want 1", *disconnects)
	}
}

func TestRunFailurePaths(t *testing.T) {
	t.Run("connect error", func(t *testing.T) {
		logBuf := setupTest(t)
		connectMongo = func(context.Context, string) (*mongo.Client, error) {
			return nil, errors.New("bad uri")
		}
		var out bytes.Buffer
		if got := run(context.Background(), "mongodb://agent:27020", &out); got != 1 {
			t.Fatalf("exit = %d, want 1", got)
		}
		if !strings.Contains(logBuf.String(), "connect: bad uri") {
			t.Fatalf("log = %q", logBuf)
		}
	})
	t.Run("ping retries exhausted", func(t *testing.T) {
		logBuf := setupTest(t)
		stubClient(t, nil, nil)
		pingAttempts = 3
		pings := 0
		pingMongo = func(context.Context, *mongo.Client) error {
			pings++
			return errors.New("connection refused")
		}
		var sleeps []time.Duration
		sleep = func(d time.Duration) { sleeps = append(sleeps, d) }
		var out bytes.Buffer
		if got := run(context.Background(), "mongodb://agent:27020", &out); got != 1 {
			t.Fatalf("exit = %d, want 1", got)
		}
		if pings != 3 || len(sleeps) != 3 {
			t.Fatalf("pings=%d sleeps=%v, want 3 each", pings, sleeps)
		}
		if !strings.Contains(logBuf.String(), "ping through agent (after retries): connection refused") {
			t.Fatalf("log = %q", logBuf)
		}
	})
	t.Run("ping succeeds after retries", func(t *testing.T) {
		setupTest(t)
		stubClient(t, []bson.M{epochDoc("Alice Smith")}, nil)
		pings := 0
		pingMongo = func(context.Context, *mongo.Client) error {
			pings++
			if pings < 3 {
				return errors.New("not up yet")
			}
			return nil
		}
		var out bytes.Buffer
		if got := run(context.Background(), "mongodb://agent:27020", &out); got != 0 {
			t.Fatalf("exit = %d, out:\n%s", got, out.String())
		}
		if pings != 3 {
			t.Fatalf("pings = %d, want 3", pings)
		}
	})
	t.Run("query error", func(t *testing.T) {
		logBuf := setupTest(t)
		disconnects := stubClient(t, nil, errors.New("find boom"))
		var out bytes.Buffer
		if got := run(context.Background(), "mongodb://agent:27020", &out); got != 1 {
			t.Fatalf("exit = %d, want 1", got)
		}
		if !strings.Contains(logBuf.String(), "query through agent failed: find boom") {
			t.Fatalf("log = %q", logBuf)
		}
		if *disconnects != 1 {
			t.Fatalf("disconnects = %d, want 1 even on query failure", *disconnects)
		}
	})
	t.Run("timeout waiting for label", func(t *testing.T) {
		setupTest(t)
		stubClient(t, []bson.M{epochDoc("Alice Smith")}, nil)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		var out bytes.Buffer
		if got := run(ctx, "mongodb://agent:27020", &out); got != 1 {
			t.Fatalf("exit = %d, want 1", got)
		}
		if !strings.Contains(out.String(), "FAIL: timed out waiting for the confirmed label") {
			t.Fatalf("out = %q", out.String())
		}
	})
	t.Run("control field changed", func(t *testing.T) {
		setupTest(t)
		stubClient(t, []bson.M{epochDoc("Mallory")}, nil)
		var out bytes.Buffer
		if got := run(context.Background(), "mongodb://agent:27020", &out); got != 1 {
			t.Fatalf("exit = %d, want 1; out:\n%s", got, out.String())
		}
		if !strings.Contains(out.String(), `FAIL: expected control field name="Alice Smith" untouched, got "Mallory"`) {
			t.Fatalf("out = %q", out.String())
		}
	})
}

func TestCheckDocument(t *testing.T) {
	cases := []struct {
		name string
		doc  bson.M
		pass bool
		want string
	}{
		{"redacted", epochDoc("Alice Smith"), true, "PASS: typed field 'dob'"},
		{"dob not a datetime", bson.M{"name": "Alice Smith", "dob": "1990-05-14"}, false,
			"FAIL: expected 'dob' to still decode as a BSON datetime, got string"},
		{"dob still raw", bson.M{"name": "Alice Smith",
			"dob": primitive.NewDateTimeFromTime(time.Date(1990, 5, 14, 0, 0, 0, 0, time.UTC))}, false,
			"FAIL: expected 'dob' redacted to the zero-valued epoch datetime"},
		{"name missing", bson.M{"dob": primitive.NewDateTimeFromTime(time.Unix(0, 0).UTC())}, false,
			"FAIL: expected control field name="},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			if got := checkDocument(tc.doc, &out); got != tc.pass {
				t.Fatalf("checkDocument = %v, want %v; out:\n%s", got, tc.pass, out.String())
			}
			if !strings.Contains(out.String(), tc.want) {
				t.Fatalf("out missing %q:\n%s", tc.want, out.String())
			}
		})
	}
}

func TestURIFromEnvAndMain(t *testing.T) {
	setupTest(t)
	orig, had := os.LookupEnv("AGENT_MONGO_URI")
	os.Unsetenv("AGENT_MONGO_URI")
	t.Cleanup(func() {
		if had {
			os.Setenv("AGENT_MONGO_URI", orig)
		} else {
			os.Unsetenv("AGENT_MONGO_URI")
		}
	})
	if got := uriFromEnv(); got != "mongodb://agent:27020" {
		t.Fatalf("default uri = %q", got)
	}
	t.Setenv("AGENT_MONGO_URI", "mongodb://custom:27017")
	if got := uriFromEnv(); got != "mongodb://custom:27017" {
		t.Fatalf("env uri = %q", got)
	}

	stubClient(t, []bson.M{epochDoc("Alice Smith")}, nil)
	var out bytes.Buffer
	stdout = &out
	var codes []int
	exitProcess = func(code int) { codes = append(codes, code) }
	main()
	if len(codes) != 1 || codes[0] != 0 {
		t.Fatalf("main exit codes = %v, want [0]; out:\n%s", codes, out.String())
	}
}

// TestDefaultSeamsAgainstRealDriver exercises the production seam bodies:
// invalid URI, and ping/find against an unreachable address with a short
// deadline (no server needed).
func TestDefaultSeamsAgainstRealDriver(t *testing.T) {
	setupTest(t)
	if _, err := connectMongo(context.Background(), "://not-a-uri"); err == nil {
		t.Fatal("connectMongo with invalid URI must error")
	}
	client, err := connectMongo(context.Background(), "mongodb://127.0.0.1:1/?serverSelectionTimeoutMS=200")
	if err != nil {
		t.Fatalf("connectMongo unreachable: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := pingMongo(ctx, client); err == nil {
		t.Fatal("pingMongo to unreachable address must error")
	}
	if _, err := findUser(ctx, client); err == nil {
		t.Fatal("findUser to unreachable address must error")
	}
	if err := disconnectMongo(client); err != nil {
		t.Fatalf("disconnectMongo: %v", err)
	}
}
