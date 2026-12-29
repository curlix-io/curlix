package dispatch

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeRedis is a minimal in-process RESP server: records every command and
// replies from a handler, so RedisStore is exercised over a real socket
// without an external Redis.
type fakeRedis struct {
	ln      net.Listener
	mu      sync.Mutex
	cmds    [][]string
	handler func(cmd []string) string
}

func newFakeRedis(t *testing.T, handler func(cmd []string) string) *fakeRedis {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeRedis{ln: ln, handler: handler}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(c)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return f
}

func (f *fakeRedis) serve(c net.Conn) {
	defer c.Close()
	r := bufio.NewReader(c)
	for {
		cmd, err := readRESPCommand(r)
		if err != nil {
			return
		}
		f.mu.Lock()
		f.cmds = append(f.cmds, cmd)
		f.mu.Unlock()
		if _, err := c.Write([]byte(f.handler(cmd))); err != nil {
			return
		}
	}
}

func readRESPCommand(r *bufio.Reader) ([]string, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return nil, err
	}
	line = strings.TrimRight(line, "\r\n")
	if !strings.HasPrefix(line, "*") {
		return nil, fmt.Errorf("bad resp %q", line)
	}
	n, _ := strconv.Atoi(line[1:])
	cmd := make([]string, 0, n)
	for i := 0; i < n; i++ {
		hdr, err := r.ReadString('\n')
		if err != nil {
			return nil, err
		}
		sz, _ := strconv.Atoi(strings.TrimRight(hdr, "\r\n")[1:])
		buf := make([]byte, sz+2)
		total := 0
		for total < len(buf) {
			m, err := r.Read(buf[total:])
			if err != nil {
				return nil, err
			}
			total += m
		}
		cmd = append(cmd, string(buf[:sz]))
	}
	return cmd, nil
}

func (f *fakeRedis) url() string { return "redis://" + f.ln.Addr().String() }
func (f *fakeRedis) commands() [][]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([][]string(nil), f.cmds...)
}

func okHandler(cmd []string) string {
	switch cmd[0] {
	case "GET", "HGET":
		if cmd[len(cmd)-1] == "missing" {
			return "$-1\r\n"
		}
		return "$5\r\nvalue\r\n"
	case "SET":
		for _, a := range cmd {
			if a == "NX" && cmd[2] == "taken" {
				return "$-1\r\n"
			}
		}
		return "+OK\r\n"
	case "HSET", "HDEL", "PUBLISH":
		return ":1\r\n"
	case "SUBSCRIBE":
		return "*3\r\n$7\r\nmessage\r\n$" + strconv.Itoa(len(cmd[1])) + "\r\n" + cmd[1] + "\r\n$7\r\npayload\r\n"
	default:
		return "+OK\r\n"
	}
}

func TestNewRedisStoreURLParsing(t *testing.T) {
	s, err := NewRedisStore("redis://:secret@redis.internal:6380/3")
	if err != nil {
		t.Fatal(err)
	}
	if s.addr != "redis.internal:6380" || s.password != "secret" || s.db != 3 || s.useTLS {
		t.Fatalf("got %+v", s)
	}
	s, err = NewRedisStore("rediss://redis.internal")
	if err != nil {
		t.Fatal(err)
	}
	if s.addr != "redis.internal:6379" || !s.useTLS || s.serverName != "redis.internal" || s.db != 0 {
		t.Fatalf("got %+v", s)
	}
	s, err = NewRedisStore("redis://host/notanumber")
	if err != nil || s.db != 0 {
		t.Fatalf("bad db path: %+v %v", s, err)
	}
}

func TestNewRedisStoreRejectsBadScheme(t *testing.T) {
	for _, u := range []string{"http://host:6379", "postgres://host", "://broken"} {
		if _, err := NewRedisStore(u); err == nil {
			t.Errorf("%q should fail", u)
		}
	}
}

func TestRedisStoreGetHitAndMiss(t *testing.T) {
	f := newFakeRedis(t, okHandler)
	s, _ := NewRedisStore(f.url())
	v, ok, err := s.Get(context.Background(), "k1")
	if err != nil || !ok || v != "value" {
		t.Fatalf("get %q %v %v", v, ok, err)
	}
	_, ok, err = s.Get(context.Background(), "missing")
	if err != nil || ok {
		t.Fatalf("miss ok=%v err=%v", ok, err)
	}
}

func TestRedisStoreSetExFutureUsesEXATPastPlain(t *testing.T) {
	f := newFakeRedis(t, okHandler)
	s, _ := NewRedisStore(f.url())
	if err := s.SetEx(context.Background(), "k", "v", time.Now().Unix()+3600); err != nil {
		t.Fatal(err)
	}
	if err := s.SetEx(context.Background(), "k", "v", time.Now().Unix()-10); err != nil {
		t.Fatal(err)
	}
	cmds := f.commands()
	if len(cmds) != 2 || cmds[0][3] != "EXAT" {
		t.Fatalf("future cmd %v", cmds)
	}
	if len(cmds[1]) != 3 {
		t.Fatalf("past cmd should be plain SET: %v", cmds[1])
	}
}

func TestRedisStoreSetNXWinnerLoserAndTTL(t *testing.T) {
	f := newFakeRedis(t, okHandler)
	s, _ := NewRedisStore(f.url())
	won, err := s.SetNX(context.Background(), "claim", "mine", 60)
	if err != nil || !won {
		t.Fatalf("winner %v %v", won, err)
	}
	won, err = s.SetNX(context.Background(), "claim", "taken", 0)
	if err != nil || won {
		t.Fatalf("loser %v %v", won, err)
	}
	cmds := f.commands()
	if strings.Join(cmds[0], " ") != "SET claim mine NX EX 60" {
		t.Fatalf("cmd %v", cmds[0])
	}
	if strings.Join(cmds[1], " ") != "SET claim taken NX" {
		t.Fatalf("cmd %v", cmds[1])
	}
}

func TestRedisStoreHashAndPublish(t *testing.T) {
	f := newFakeRedis(t, okHandler)
	s, _ := NewRedisStore(f.url())
	ctx := context.Background()
	if err := s.HSet(ctx, "dir", "replica1", "addr"); err != nil {
		t.Fatal(err)
	}
	v, ok, err := s.HGet(ctx, "dir", "replica1")
	if err != nil || !ok || v != "value" {
		t.Fatalf("hget %q %v %v", v, ok, err)
	}
	if _, ok, _ := s.HGet(ctx, "dir", "missing"); ok {
		t.Fatal("hget miss")
	}
	if err := s.HDel(ctx, "dir", "replica1"); err != nil {
		t.Fatal(err)
	}
	if err := s.Publish(ctx, "work", "payload"); err != nil {
		t.Fatal(err)
	}
	want := []string{"HSET", "HGET", "HGET", "HDEL", "PUBLISH"}
	cmds := f.commands()
	if len(cmds) != len(want) {
		t.Fatalf("cmds %v", cmds)
	}
	for i, w := range want {
		if cmds[i][0] != w {
			t.Fatalf("cmd %d = %v want %s", i, cmds[i], w)
		}
	}
}

func TestRedisStoreAuthAndSelectOnDial(t *testing.T) {
	f := newFakeRedis(t, okHandler)
	host := f.ln.Addr().String()
	s, _ := NewRedisStore("redis://:pw@" + host + "/2")
	if _, _, err := s.Get(context.Background(), "k"); err != nil {
		t.Fatal(err)
	}
	cmds := f.commands()
	if len(cmds) < 3 || cmds[0][0] != "AUTH" || cmds[0][1] != "pw" || cmds[1][0] != "SELECT" || cmds[1][1] != "2" || cmds[2][0] != "GET" {
		t.Fatalf("cmds %v", cmds)
	}
}

func TestRedisStoreAuthFailureSurfaces(t *testing.T) {
	f := newFakeRedis(t, func(cmd []string) string {
		if cmd[0] == "AUTH" {
			return "-ERR invalid password\r\n"
		}
		return "+OK\r\n"
	})
	s, _ := NewRedisStore("redis://:wrong@" + f.ln.Addr().String())
	if _, _, err := s.Get(context.Background(), "k"); err == nil || !strings.Contains(err.Error(), "invalid password") {
		t.Fatalf("err=%v", err)
	}
}

func TestRedisStoreSubscribeDeliversPayloadAndClosesOnCancel(t *testing.T) {
	f := newFakeRedis(t, okHandler)
	s, _ := NewRedisStore(f.url())
	ctx, cancel := context.WithCancel(context.Background())
	ch, err := s.Subscribe(ctx, "work-chan")
	if err != nil {
		t.Fatal(err)
	}
	select {
	case payload := <-ch:
		if payload != "payload" {
			t.Fatalf("payload %q", payload)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no payload")
	}
	cancel()
	select {
	case _, open := <-ch:
		if open {
			// drain until closed
			for range ch {
			}
		}
	case <-time.After(5 * time.Second):
		t.Fatal("channel not closed after cancel")
	}
}

func TestRedisStoreUnreachableErrors(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	s, _ := NewRedisStore("redis://" + addr)
	if _, _, err := s.Get(context.Background(), "k"); err == nil {
		t.Fatal("expected dial error")
	}
	if _, err := s.Subscribe(context.Background(), "c"); err == nil {
		t.Fatal("expected subscribe dial error")
	}
}

func TestRespReadShapes(t *testing.T) {
	cases := []struct {
		in   string
		want any
	}{
		{"+OK\r\n", "OK"}, {":42\r\n", int64(42)}, {"$3\r\nabc\r\n", "abc"},
		{"$-1\r\n", nil}, {"*-1\r\n", nil},
	}
	for _, tc := range cases {
		v, err := respRead(bufio.NewReader(strings.NewReader(tc.in)))
		if err != nil || v != tc.want {
			t.Errorf("respRead(%q)=%v,%v want %v", tc.in, v, err, tc.want)
		}
	}
	v, err := respRead(bufio.NewReader(strings.NewReader("*2\r\n$1\r\na\r\n:7\r\n")))
	if err != nil {
		t.Fatal(err)
	}
	arr := v.([]any)
	if arr[0] != "a" || arr[1] != int64(7) {
		t.Fatalf("arr %v", arr)
	}
}

func TestRespReadErrors(t *testing.T) {
	for _, in := range []string{"-ERR boom\r\n", "!weird\r\n", "\r\n", "$x\r\n", "*x\r\n", "$5\r\nab"} {
		if _, err := respRead(bufio.NewReader(strings.NewReader(in))); err == nil {
			t.Errorf("respRead(%q) should error", in)
		}
	}
}
