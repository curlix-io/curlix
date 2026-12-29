package mongosampler

import (
	"context"
	"encoding/binary"
	"io"
	"math"
	"net"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
)

// The fake server in fake_server_test.go marshals its reply with bson.Marshal,
// which refuses to encode a malformed document. Exercising the cursor's
// Decode-error paths needs a reply written as raw BSON bytes: a firstBatch
// containing one document with an unknown element type, which the driver
// delivers to the cursor but cannot decode into a map. The small builders
// below assemble just enough BSON for that reply.
func bsonDocCoverage100(elems ...[]byte) []byte {
	b := []byte{}
	for _, e := range elems {
		b = append(b, e...)
	}
	b = append(b, 0)
	l := len(b) + 4
	return append([]byte{byte(l), byte(l >> 8), byte(l >> 16), byte(l >> 24)}, b...)
}

func elemStringCoverage100(key, value string) []byte {
	e := []byte{0x02}
	e = append(e, key...)
	e = append(e, 0)
	n := len(value) + 1
	e = append(e, byte(n), byte(n>>8), byte(n>>16), byte(n>>24))
	e = append(e, value...)
	return append(e, 0)
}

func elemInt64Coverage100(key string, value int64) []byte {
	e := []byte{0x12}
	e = append(e, key...)
	e = append(e, 0)
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], uint64(value))
	return append(e, b[:]...)
}

func elemDoubleCoverage100(key string, value float64) []byte {
	e := []byte{0x01}
	e = append(e, key...)
	e = append(e, 0)
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], math.Float64bits(value))
	return append(e, b[:]...)
}

func elemDocCoverage100(key string, doc []byte) []byte {
	e := []byte{0x03}
	e = append(e, key...)
	e = append(e, 0)
	return append(e, doc...)
}

func elemArrayCoverage100(key string, docs ...[]byte) []byte {
	elems := make([][]byte, len(docs))
	for i, d := range docs {
		elems[i] = elemDocCoverage100(string(rune('0'+i)), d)
	}
	e := []byte{0x04}
	e = append(e, key...)
	e = append(e, 0)
	return append(e, bsonDocCoverage100(elems...)...)
}

// malformedDocCoverage100 is a document whose single element has an element
// type (0x99) that does not exist, so decoding it into a map fails.
func malformedDocCoverage100() []byte {
	return bsonDocCoverage100([]byte{0x99, 'f', 0, 1, 2, 3, 4})
}

func cursorReplyRawCoverage100(cursorID int64, docs ...[]byte) []byte {
	return bsonDocCoverage100(
		elemDocCoverage100("cursor", bsonDocCoverage100(
			elemInt64Coverage100("id", cursorID),
			elemStringCoverage100("ns", "app.orders"),
			elemArrayCoverage100("firstBatch", docs...),
		)),
		elemDoubleCoverage100("ok", 1),
	)
}

// startRawMongoCoverage100 answers hello normally, find with the supplied raw
// reply bytes, and getMore with a command error (so a cursor left open by a
// non-zero cursor id fails on its next batch).
func startRawMongoCoverage100(t *testing.T, findReply []byte) *mongo.Client {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go serveRawMongoCoverage100(conn, findReply)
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
	return client
}

func serveRawMongoCoverage100(conn net.Conn, findReply []byte) {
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
		if opcode == 2004 { // OP_QUERY initial handshake
			body, err := bson.Marshal(helloDoc())
			if err != nil {
				return
			}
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
		var cmd bson.D
		if len(rest) < 5 || bson.Unmarshal(rest[5:], &cmd) != nil || len(cmd) == 0 {
			return
		}
		var body []byte
		switch cmd[0].Key {
		case "hello", "isMaster", "ismaster":
			body, _ = bson.Marshal(helloDoc())
		case "getMore":
			body, _ = bson.Marshal(commandErrorReply())
		default:
			body = findReply
		}
		msg := make([]byte, 16+4+1+len(body))
		binary.LittleEndian.PutUint32(msg[0:4], uint32(len(msg)))
		binary.LittleEndian.PutUint32(msg[8:12], requestID)
		binary.LittleEndian.PutUint32(msg[12:16], 2013) // OP_MSG
		copy(msg[21:], body)
		if _, err := conn.Write(msg); err != nil {
			return
		}
	}
}

// Sample skips a document it cannot decode and still returns the readable
// samples after it; ListColumns reports the decode failure as an error.
func TestDecodeErrorDocumentCoverage100(t *testing.T) {
	good := bsonDocCoverage100(elemStringCoverage100("email", "a@example.com"))
	client := startRawMongoCoverage100(t, cursorReplyRawCoverage100(0, malformedDocCoverage100(), good))

	got, ok := New(client).Sample(context.Background(), "org1:mongo:app:orders", "email", 5)
	if !ok || len(got) != 1 || got[0] != "a@example.com" {
		t.Fatalf("Sample = %v, %v, want the readable sample only", got, ok)
	}
	if _, err := New(client).ListColumns(context.Background(), "app", "orders"); err == nil {
		t.Fatal("ListColumns must report the undecodable document")
	}
}

// When fetching the next cursor batch fails, ListColumns surfaces the cursor
// error instead of returning the partial field list.
func TestListColumnsCursorErrorCoverage100(t *testing.T) {
	good := bsonDocCoverage100(elemStringCoverage100("email", "a@example.com"))
	// A non-zero cursor id leaves the cursor open, so exhausting the first
	// batch issues a getMore, which the fake server answers with an error.
	client := startRawMongoCoverage100(t, cursorReplyRawCoverage100(42, good))

	if cols, err := New(client).ListColumns(context.Background(), "app", "orders"); err == nil || cols != nil {
		t.Fatalf("ListColumns = %v, %v, want nil and the cursor error", cols, err)
	}
}
