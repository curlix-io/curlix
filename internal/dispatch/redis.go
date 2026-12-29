package dispatch

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// RedisStore is a minimal RESP client for the commands dispatch needs
// (GET/SET/SET NX/HSET/HGET/HDEL/PUBLISH/SUBSCRIBE, plus AUTH/SELECT).
// Hand-rolled on purpose: go-redis would be a new module dependency for a
// tiny, stable command set, and the gateway stays lightweight. One pooled
// command connection (mutex-serialized, reconnect on error) + one connection
// per subscription.
type RedisStore struct {
	addr       string
	password   string
	db         int
	useTLS     bool
	serverName string

	mu   sync.Mutex
	conn net.Conn
	r    *bufio.Reader
}

func NewRedisStore(rawURL string) (*RedisStore, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("parse CURLIX_GATEWAY_REDIS_URL: %w", err)
	}
	if u.Scheme != "redis" && u.Scheme != "rediss" {
		return nil, fmt.Errorf("unsupported redis url scheme %q", u.Scheme)
	}
	host := u.Host
	if u.Port() == "" {
		host = net.JoinHostPort(u.Hostname(), "6379")
	}
	s := &RedisStore{addr: host, useTLS: u.Scheme == "rediss", serverName: u.Hostname()}
	if u.User != nil {
		s.password, _ = u.User.Password()
	}
	if p := strings.TrimPrefix(u.Path, "/"); p != "" {
		if n, err := strconv.Atoi(p); err == nil {
			s.db = n
		}
	}
	return s, nil
}

func (s *RedisStore) dial(ctx context.Context) (net.Conn, *bufio.Reader, error) {
	d := net.Dialer{Timeout: 5 * time.Second}
	var conn net.Conn
	var err error
	if s.useTLS {
		conn, err = tls.DialWithDialer(&d, "tcp", s.addr, &tls.Config{ServerName: s.serverName, MinVersion: tls.VersionTLS12})
	} else {
		conn, err = d.DialContext(ctx, "tcp", s.addr)
	}
	if err != nil {
		return nil, nil, err
	}
	r := bufio.NewReader(conn)
	if s.password != "" {
		if _, err := respDo(conn, r, "AUTH", s.password); err != nil {
			conn.Close()
			return nil, nil, err
		}
	}
	if s.db != 0 {
		if _, err := respDo(conn, r, "SELECT", strconv.Itoa(s.db)); err != nil {
			conn.Close()
			return nil, nil, err
		}
	}
	return conn, r, nil
}

func (s *RedisStore) do(ctx context.Context, args ...string) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for attempt := 0; ; attempt++ { // at most two attempts; see below
		if s.conn == nil {
			conn, r, err := s.dial(ctx)
			if err != nil {
				return nil, err
			}
			s.conn, s.r = conn, r
		}
		_ = s.conn.SetDeadline(time.Now().Add(10 * time.Second))
		v, err := respDo(s.conn, s.r, args...)
		if err == nil {
			return v, nil
		}
		s.conn.Close()
		s.conn, s.r = nil, nil
		if attempt == 1 {
			return nil, err
		}
	}
}

func (s *RedisStore) Get(ctx context.Context, key string) (string, bool, error) {
	v, err := s.do(ctx, "GET", key)
	if err != nil || v == nil {
		return "", false, err
	}
	str, _ := v.(string)
	return str, true, nil
}
func (s *RedisStore) SetEx(ctx context.Context, key, value string, expireAtUnix int64) error {
	if expireAtUnix > time.Now().Unix() {
		_, err := s.do(ctx, "SET", key, value, "EXAT", strconv.FormatInt(expireAtUnix, 10))
		return err
	}
	_, err := s.do(ctx, "SET", key, value)
	return err
}

// SetNX is the atomic single-use claim: SET key value NX [EX ttl]. Redis
// replies +OK to the winner and nil bulk to everyone else.
func (s *RedisStore) SetNX(ctx context.Context, key, value string, ttlSeconds int64) (bool, error) {
	args := []string{"SET", key, value, "NX"}
	if ttlSeconds > 0 {
		args = append(args, "EX", strconv.FormatInt(ttlSeconds, 10))
	}
	v, err := s.do(ctx, args...)
	if err != nil {
		return false, err
	}
	return v != nil, nil
}
func (s *RedisStore) HSet(ctx context.Context, key, field, value string) error {
	_, err := s.do(ctx, "HSET", key, field, value)
	return err
}
func (s *RedisStore) HGet(ctx context.Context, key, field string) (string, bool, error) {
	v, err := s.do(ctx, "HGET", key, field)
	if err != nil || v == nil {
		return "", false, err
	}
	str, _ := v.(string)
	return str, true, nil
}
func (s *RedisStore) HDel(ctx context.Context, key, field string) error {
	_, err := s.do(ctx, "HDEL", key, field)
	return err
}
func (s *RedisStore) Publish(ctx context.Context, channel, payload string) error {
	_, err := s.do(ctx, "PUBLISH", channel, payload)
	return err
}

// subscribeWrite is a seam for tests: a SUBSCRIBE write failure against
// a resetting server is otherwise a race.
var subscribeWrite = respWrite

func (s *RedisStore) Subscribe(ctx context.Context, channel string) (<-chan string, error) {
	conn, r, err := s.dial(ctx)
	if err != nil {
		return nil, err
	}
	if err := subscribeWrite(conn, "SUBSCRIBE", channel); err != nil {
		conn.Close()
		return nil, err
	}
	out := make(chan string, 64)
	go func() {
		defer conn.Close()
		defer close(out)
		go func() { <-ctx.Done(); conn.Close() }()
		for {
			v, err := respRead(r)
			if err != nil {
				return
			}
			// Push message: ["message", channel, payload]
			arr, ok := v.([]any)
			if !ok || len(arr) != 3 {
				continue // subscribe confirmation etc.
			}
			if kind, _ := arr[0].(string); kind != "message" {
				continue
			}
			if payload, ok := arr[2].(string); ok {
				select {
				case out <- payload:
				case <-ctx.Done():
					return
				}
			}
		}
	}()
	return out, nil
}

// --- RESP wire codec ---

func respWrite(conn net.Conn, args ...string) error {
	var b strings.Builder
	fmt.Fprintf(&b, "*%d\r\n", len(args))
	for _, a := range args {
		fmt.Fprintf(&b, "$%d\r\n%s\r\n", len(a), a)
	}
	_, err := conn.Write([]byte(b.String()))
	return err
}

func respDo(conn net.Conn, r *bufio.Reader, args ...string) (any, error) {
	if err := respWrite(conn, args...); err != nil {
		return nil, err
	}
	return respRead(r)
}

func respRead(r *bufio.Reader) (any, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return nil, err
	}
	line = strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
	if line == "" {
		return nil, fmt.Errorf("empty redis reply")
	}
	switch line[0] {
	case '+':
		return line[1:], nil
	case '-':
		return nil, fmt.Errorf("redis error: %s", line[1:])
	case ':':
		return strconv.ParseInt(line[1:], 10, 64)
	case '$':
		n, err := strconv.Atoi(line[1:])
		if err != nil || n < 0 {
			return nil, err // nil bulk string
		}
		buf := make([]byte, n+2)
		if _, err := readFull(r, buf); err != nil {
			return nil, err
		}
		return string(buf[:n]), nil
	case '*':
		n, err := strconv.Atoi(line[1:])
		if err != nil || n < 0 {
			return nil, err
		}
		arr := make([]any, 0, n)
		for i := 0; i < n; i++ {
			v, err := respRead(r)
			if err != nil {
				return nil, err
			}
			arr = append(arr, v)
		}
		return arr, nil
	default:
		return nil, fmt.Errorf("unexpected redis reply %q", line)
	}
}

func readFull(r *bufio.Reader, buf []byte) (int, error) {
	n := 0
	for n < len(buf) {
		m, err := r.Read(buf[n:])
		n += m
		if err != nil {
			return n, err
		}
	}
	return n, nil
}
