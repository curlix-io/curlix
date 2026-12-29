package mongosampler

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"reflect"
	"sync"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
)

// fakeMongoServer is a minimal OP_MSG server: it answers hello, then replies
// to find/listCollections with a caller-supplied document. It lets the real
// mongo-driver cursor paths in Sample/ListColumns/ListTables run hermetically
// (mtest would need new go.mod test dependencies).
type fakeMongoServer struct {
	ln     net.Listener
	reply  bson.D // reply for non-hello commands
	mu     sync.Mutex
	cmds   []string
	closed chan struct{}
}

func startFakeMongo(t *testing.T, reply bson.D) (*mongo.Client, *fakeMongoServer) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	s := &fakeMongoServer{ln: ln, reply: reply, closed: make(chan struct{})}
	go func() {
		defer close(s.closed)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(conn)
		}
	}()
	client, err := mongo.Connect(context.Background(), options.Client().
		ApplyURI("mongodb://"+ln.Addr().String()+"/app").
		SetDirect(true).
		SetServerSelectionTimeout(5*time.Second).
		SetConnectTimeout(5*time.Second))
	if err != nil {
		t.Fatalf("mongo.Connect: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = client.Disconnect(ctx)
		_ = ln.Close()
	})
	return client, s
}

func (s *fakeMongoServer) serve(conn net.Conn) {
	defer conn.Close()
	for {
		hdr := make([]byte, 16)
		if _, err := io.ReadFull(conn, hdr); err != nil {
			return
		}
		total := int(binary.LittleEndian.Uint32(hdr[0:4]))
		if total < 16 || total > 1<<24 {
			return
		}
		rest := make([]byte, total-16)
		if _, err := io.ReadFull(conn, rest); err != nil {
			return
		}
		requestID := binary.LittleEndian.Uint32(hdr[4:8])
		opcode := binary.LittleEndian.Uint32(hdr[12:16])
		if opcode == 2004 { // OP_QUERY: initial handshake on admin.$cmd
			// flags(4) + namespace cstring + skip(4) + return(4) + query doc
			nul := -1
			for i := 4; i < len(rest); i++ {
				if rest[i] == 0 {
					nul = i
					break
				}
			}
			if nul < 0 || nul+9 > len(rest) {
				return
			}
			var cmd bson.D
			if err := bson.Unmarshal(rest[nul+9:], &cmd); err != nil || len(cmd) == 0 {
				return
			}
			s.mu.Lock()
			s.cmds = append(s.cmds, cmd[0].Key)
			s.mu.Unlock()
			body, err := bson.Marshal(helloDoc())
			if err != nil {
				return
			}
			// OP_REPLY: header + flags(4) + cursorID(8) + startingFrom(4) + numberReturned(4) + doc
			msg := make([]byte, 16+20+len(body))
			binary.LittleEndian.PutUint32(msg[0:4], uint32(len(msg)))
			binary.LittleEndian.PutUint32(msg[8:12], requestID)
			binary.LittleEndian.PutUint32(msg[12:16], 1) // OP_REPLY
			binary.LittleEndian.PutUint32(msg[32:36], 1)
			copy(msg[36:], body)
			if _, err := conn.Write(msg); err != nil {
				return
			}
			continue
		}
		// OP_MSG rest = flags(4) + section kind(1) + body document.
		if len(rest) < 5 || rest[4] != 0 {
			return
		}
		var cmd bson.D
		if err := bson.Unmarshal(rest[5:], &cmd); err != nil || len(cmd) == 0 {
			return
		}
		name := cmd[0].Key
		s.mu.Lock()
		s.cmds = append(s.cmds, name)
		s.mu.Unlock()

		var resp bson.D
		switch name {
		case "hello", "isMaster", "ismaster":
			resp = helloDoc()
		default:
			resp = s.reply
		}
		body, err := bson.Marshal(resp)
		if err != nil {
			return
		}
		msg := make([]byte, 16+4+1+len(body))
		binary.LittleEndian.PutUint32(msg[0:4], uint32(len(msg)))
		binary.LittleEndian.PutUint32(msg[8:12], requestID)
		binary.LittleEndian.PutUint32(msg[12:16], 2013) // OP_MSG
		msg[20] = 0                                     // body section
		copy(msg[21:], body)
		if _, err := conn.Write(msg); err != nil {
			return
		}
	}
}

func helloDoc() bson.D {
	return bson.D{
		{Key: "ismaster", Value: true},
		{Key: "isWritablePrimary", Value: true},
		{Key: "helloOk", Value: true},
		{Key: "maxBsonObjectSize", Value: int32(16777216)},
		{Key: "maxMessageSizeBytes", Value: int32(48000000)},
		{Key: "maxWriteBatchSize", Value: int32(100000)},
		{Key: "localTime", Value: time.Now()},
		{Key: "logicalSessionTimeoutMinutes", Value: int32(30)},
		{Key: "connectionId", Value: int32(1)},
		{Key: "minWireVersion", Value: int32(0)},
		{Key: "maxWireVersion", Value: int32(21)},
		{Key: "ok", Value: 1.0},
	}
}

func cursorReply(ns string, docs ...bson.D) bson.D {
	batch := bson.A{}
	for _, d := range docs {
		batch = append(batch, d)
	}
	return bson.D{
		{Key: "cursor", Value: bson.D{
			{Key: "id", Value: int64(0)},
			{Key: "ns", Value: ns},
			{Key: "firstBatch", Value: batch},
		}},
		{Key: "ok", Value: 1.0},
	}
}

func commandErrorReply() bson.D {
	return bson.D{
		{Key: "ok", Value: 0.0},
		{Key: "errmsg", Value: "not authorized"},
		{Key: "code", Value: int32(13)},
		{Key: "codeName", Value: "Unauthorized"},
	}
}

func TestSampleReturnsNestedLeafValues(t *testing.T) {
	client, _ := startFakeMongo(t, cursorReply("app.orders",
		bson.D{{Key: "profile", Value: bson.D{{Key: "email", Value: "a@example.com"}}}},
		bson.D{{Key: "profile", Value: bson.D{{Key: "email", Value: "b@example.com"}}}},
	))
	got, ok := New(client).Sample(context.Background(), "org1:mongo:app:orders", "profile.email", 5)
	if !ok || !reflect.DeepEqual(got, []string{"a@example.com", "b@example.com"}) {
		t.Fatalf("Sample = %v, %v", got, ok)
	}
}

func TestSampleArrayLeafAndLimitTruncation(t *testing.T) {
	client, _ := startFakeMongo(t, cursorReply("app.orders",
		bson.D{{Key: "tags", Value: bson.A{"red", "blue", "green"}}},
	))
	got, ok := New(client).Sample(context.Background(), "org1:mongo:app:orders", "tags[]", 2)
	if !ok || !reflect.DeepEqual(got, []string{"red", "blue"}) {
		t.Fatalf("Sample = %v, %v; want first 2 array leaves", got, ok)
	}
}

func TestSampleSkipsDocumentsWithoutMatchingLeaf(t *testing.T) {
	client, _ := startFakeMongo(t, cursorReply("app.orders",
		bson.D{{Key: "other", Value: "x"}},
		bson.D{{Key: "email", Value: int32(42)}},
		bson.D{{Key: "email", Value: "hit@example.com"}},
	))
	got, ok := New(client).Sample(context.Background(), "org1:mongo:app:orders", "email", 5)
	if !ok || !reflect.DeepEqual(got, []string{"hit@example.com"}) {
		t.Fatalf("Sample = %v, %v", got, ok)
	}
}

func TestSampleEmptyBatchNotOK(t *testing.T) {
	client, _ := startFakeMongo(t, cursorReply("app.orders"))
	if got, ok := New(client).Sample(context.Background(), "org1:mongo:app:orders", "email", 5); ok || got != nil {
		t.Fatalf("Sample = %v, %v; want nil, false", got, ok)
	}
}

func TestSampleCommandErrorNotOK(t *testing.T) {
	client, _ := startFakeMongo(t, commandErrorReply())
	if _, ok := New(client).Sample(context.Background(), "org1:mongo:app:orders", "email", 5); ok {
		t.Fatal("expected ok=false on command error")
	}
}

func TestListColumnsDiscoversDedupedSortedPaths(t *testing.T) {
	client, _ := startFakeMongo(t, cursorReply("app.orders",
		bson.D{
			{Key: "name", Value: "alice"},
			{Key: "profile", Value: bson.D{{Key: "email", Value: "a@example.com"}, {Key: "age", Value: int32(30)}}},
			{Key: "tags", Value: bson.A{"x", "y"}},
		},
		bson.D{
			{Key: "name", Value: "bob"},
			{Key: "profile", Value: bson.D{{Key: "city", Value: "SF"}}},
			{Key: "items", Value: bson.A{bson.D{{Key: "sku", Value: "s1"}}}},
		},
	))
	got, err := New(client).ListColumns(context.Background(), "app", "orders")
	if err != nil {
		t.Fatalf("ListColumns: %v", err)
	}
	want := []string{"items[].sku", "name", "profile.city", "profile.email", "tags[]"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ListColumns = %v, want %v (non-string age excluded, dupes removed)", got, want)
	}
}

func TestListColumnsEmptyCollection(t *testing.T) {
	client, _ := startFakeMongo(t, cursorReply("app.orders"))
	got, err := New(client).ListColumns(context.Background(), "app", "orders")
	if err != nil || len(got) != 0 {
		t.Fatalf("ListColumns = %v, %v; want empty, nil", got, err)
	}
}

func TestListColumnsCommandError(t *testing.T) {
	client, _ := startFakeMongo(t, commandErrorReply())
	if _, err := New(client).ListColumns(context.Background(), "app", "orders"); err == nil {
		t.Fatal("expected error on command error")
	}
}

func TestListTablesReturnsSortedNames(t *testing.T) {
	client, srv := startFakeMongo(t, cursorReply("app.$cmd.listCollections",
		bson.D{{Key: "name", Value: "orders"}, {Key: "type", Value: "collection"}},
		bson.D{{Key: "name", Value: "customers"}, {Key: "type", Value: "collection"}},
	))
	got, err := New(client).ListTables(context.Background(), "app")
	if err != nil || !reflect.DeepEqual(got, []string{"customers", "orders"}) {
		t.Fatalf("ListTables = %v, %v", got, err)
	}
	srv.mu.Lock()
	defer srv.mu.Unlock()
	found := false
	for _, c := range srv.cmds {
		if c == "listCollections" {
			found = true
		}
	}
	if !found {
		t.Fatalf("server never saw listCollections, saw %v", srv.cmds)
	}
}

func TestListTablesCommandError(t *testing.T) {
	client, _ := startFakeMongo(t, commandErrorReply())
	if _, err := New(client).ListTables(context.Background(), "app"); err == nil {
		t.Fatal("expected error on command error")
	}
}

func TestNormalizeValNestedAndScalars(t *testing.T) {
	in := bson.A{
		bson.M{"k": bson.A{int32(1), "s"}},
		[]any{map[string]any{"n": true}},
		nil, 3.5, "plain",
	}
	out, ok := normalizeVal(in).([]any)
	if !ok || len(out) != 5 {
		t.Fatalf("normalizeVal = %#v", out)
	}
	first, ok := out[0].(map[string]any)
	if !ok {
		t.Fatalf("bson.M element not normalized: %#v", out[0])
	}
	if inner, ok := first["k"].([]any); !ok || inner[1] != "s" {
		t.Fatalf("nested bson.A not normalized: %#v", first["k"])
	}
	if out[2] != nil || out[3] != 3.5 || out[4] != "plain" {
		t.Fatalf("scalars changed: %#v", out[2:])
	}
	if got := normalizeVal("x"); got != "x" {
		t.Fatalf("scalar normalizeVal = %v", got)
	}
}

func TestObjectIDPartsExtraSegmentsUseLastTwo(t *testing.T) {
	db, coll, ok := objectIDParts("org1:mongo:extra:app:orders")
	if !ok || db != "app" || coll != "orders" {
		t.Fatalf("objectIDParts = %q %q %v", db, coll, ok)
	}
	if _, _, ok := objectIDParts("a:b:c"); ok {
		t.Fatal("three segments must not parse")
	}
}
