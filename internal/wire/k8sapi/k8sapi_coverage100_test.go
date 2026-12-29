package k8sapi

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/curlix-io/curlix/internal/wire"
)

type errReader100 struct{ err error }

func (r errReader100) Read([]byte) (int, error) { return 0, r.err }

type errWriter100 struct{ err error }

func (w errWriter100) Write([]byte) (int, error) { return 0, w.err }

type deniedRecorder100 struct {
	captureRecorder
	denied []string
}

func (d *deniedRecorder100) RecordDenied(reason string) { d.denied = append(d.denied, reason) }

// tlsPair100 returns the client end of a loopback TLS connection whose server
// end is driven by handler; done closes when handler returns.
func tlsPair100(t *testing.T, handler func(*tls.Conn)) (*tls.Conn, chan struct{}) {
	t.Helper()
	cfg := selfSignedTLSConfig(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		tconn := tls.Server(conn, cfg)
		if err := tconn.Handshake(); err != nil {
			return
		}
		handler(tconn)
		_ = tconn.Close()
	}()
	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	client := tls.Client(raw, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // test loopback
	if err := client.Handshake(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return client, done
}

func readUpstreamRequest100(t *testing.T, conn *tls.Conn) *http.Request {
	t.Helper()
	req, err := http.ReadRequest(bufio.NewReader(conn))
	if err != nil {
		t.Errorf("upstream read request: %v", err)
		return nil
	}
	_, _ = io.Copy(io.Discard, req.Body)
	return req
}

func newReq100(t *testing.T, method, url string) *http.Request {
	t.Helper()
	req, err := http.NewRequest(method, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	return req
}

func TestForwardRequestWatchAcceptAndEncodedWithheld(t *testing.T) {
	var gotAccept string
	upstream, _ := tlsPair100(t, func(conn *tls.Conn) {
		req := readUpstreamRequest100(t, conn)
		if req != nil {
			gotAccept = req.Header.Get("Accept")
		}
		body := "encoded-bytes"
		_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
	})
	req := newReq100(t, http.MethodGet, "https://cluster/api/v1/namespaces/default/pods?watch=true")
	var client bytes.Buffer
	rec := &captureRecorder{}
	if err := forwardRequest(upstream, &client, req, UpstreamCredential{BearerToken: "tok"}, rec); err != nil {
		t.Fatal(err)
	}
	if gotAccept != "application/json;stream=watch" {
		t.Fatalf("Accept = %q, want watch stream accept", gotAccept)
	}
	if !strings.Contains(client.String(), "502") || !strings.Contains(client.String(), "encoded upstream body") {
		t.Fatalf("client response = %q, want withheld 502", client.String())
	}
	if len(rec.outputs) != 1 || rec.outputs[0] != 0 {
		t.Fatalf("outputs = %v, want [0]", rec.outputs)
	}
}

func TestForwardRequestUnmaskableBodyWithheld(t *testing.T) {
	upstream, _ := tlsPair100(t, func(conn *tls.Conn) {
		_ = readUpstreamRequest100(t, conn)
		body := "{not json"
		_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
	})
	req := newReq100(t, http.MethodGet, "https://cluster/api/v1/namespaces/default/secrets/x")
	var client bytes.Buffer
	rec := &captureRecorder{}
	if err := forwardRequest(upstream, &client, req, UpstreamCredential{BearerToken: "tok"}, rec); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(client.String(), "502") || strings.Contains(client.String(), "not json") {
		t.Fatalf("client response = %q, want withheld 502 without raw body", client.String())
	}
}

func TestForwardRequestUpstreamWriteFailure(t *testing.T) {
	upstream, _ := tlsPair100(t, func(conn *tls.Conn) { _, _ = io.Copy(io.Discard, conn) })
	_ = upstream.Close()
	req := newReq100(t, http.MethodGet, "https://cluster/api/v1/pods")
	err := forwardRequest(upstream, &bytes.Buffer{}, req, UpstreamCredential{BearerToken: "tok"}, &captureRecorder{})
	if err == nil || !strings.Contains(err.Error(), "forwarding request upstream") {
		t.Fatalf("err = %v, want forwarding failure", err)
	}
}

func TestForwardRequestBadUpstreamResponse(t *testing.T) {
	upstream, _ := tlsPair100(t, func(conn *tls.Conn) {
		_ = readUpstreamRequest100(t, conn)
		_, _ = conn.Write([]byte("this is not http\r\n\r\n"))
	})
	req := newReq100(t, http.MethodGet, "https://cluster/api/v1/pods")
	err := forwardRequest(upstream, &bytes.Buffer{}, req, UpstreamCredential{BearerToken: "tok"}, &captureRecorder{})
	if err == nil || !strings.Contains(err.Error(), "reading upstream response") {
		t.Fatalf("err = %v, want response read failure", err)
	}
}

func TestForwardRequestTruncatedUpstreamBody(t *testing.T) {
	upstream, _ := tlsPair100(t, func(conn *tls.Conn) {
		_ = readUpstreamRequest100(t, conn)
		_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 10\r\n\r\nabc"))
	})
	req := newReq100(t, http.MethodGet, "https://cluster/api/v1/pods")
	err := forwardRequest(upstream, &bytes.Buffer{}, req, UpstreamCredential{BearerToken: "tok"}, &captureRecorder{})
	if err == nil || !strings.Contains(err.Error(), "reading upstream response body") {
		t.Fatalf("err = %v, want body read failure", err)
	}
}

func TestForwardRequestOversizedUpstreamBody(t *testing.T) {
	upstream, _ := tlsPair100(t, func(conn *tls.Conn) {
		_ = readUpstreamRequest100(t, conn)
		_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n", maxBodyBytes+1)
		chunk := bytes.Repeat([]byte("x"), 1<<20)
		for sent := 0; sent < maxBodyBytes+1; {
			n := len(chunk)
			if rem := maxBodyBytes + 1 - sent; rem < n {
				n = rem
			}
			if _, err := conn.Write(chunk[:n]); err != nil {
				return
			}
			sent += n
		}
	})
	req := newReq100(t, http.MethodGet, "https://cluster/api/v1/pods")
	err := forwardRequest(upstream, &bytes.Buffer{}, req, UpstreamCredential{BearerToken: "tok"}, &captureRecorder{})
	if err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("err = %v, want oversized body error", err)
	}
}

func TestRelayInteractiveExecWriteFailure(t *testing.T) {
	upstream, _ := tlsPair100(t, func(conn *tls.Conn) { _, _ = io.Copy(io.Discard, conn) })
	_ = upstream.Close()
	req := newReq100(t, http.MethodPost, "https://cluster/api/v1/namespaces/default/pods/p/exec")
	err := relayInteractiveExec(context.Background(), upstream, &bytes.Buffer{}, bufio.NewReader(strings.NewReader("")), req, UpstreamCredential{BearerToken: "tok"}, &captureRecorder{})
	if err == nil || !strings.Contains(err.Error(), "forwarding exec request upstream") {
		t.Fatalf("err = %v, want exec forwarding failure", err)
	}
}

func TestRelayInteractiveExecUpgradeReadFailure(t *testing.T) {
	upstream, _ := tlsPair100(t, func(conn *tls.Conn) {
		_ = readUpstreamRequest100(t, conn)
		// Close without answering: reading the upgrade response must fail.
	})
	req := newReq100(t, http.MethodPost, "https://cluster/api/v1/namespaces/default/pods/p/exec")
	err := relayInteractiveExec(context.Background(), upstream, &bytes.Buffer{}, bufio.NewReader(strings.NewReader("")), req, UpstreamCredential{BearerToken: "tok"}, &captureRecorder{})
	if err == nil || !strings.Contains(err.Error(), "reading exec upgrade response") {
		t.Fatalf("err = %v, want upgrade read failure", err)
	}
}

func TestRelayInteractiveExecClientWriteFailure(t *testing.T) {
	upstream, _ := tlsPair100(t, func(conn *tls.Conn) {
		_ = readUpstreamRequest100(t, conn)
		_, _ = conn.Write([]byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: SPDY/3.1\r\n\r\n"))
		_, _ = io.Copy(io.Discard, conn)
	})
	req := newReq100(t, http.MethodPost, "https://cluster/api/v1/namespaces/default/pods/p/exec")
	err := relayInteractiveExec(context.Background(), upstream, errWriter100{errors.New("client gone")}, bufio.NewReader(strings.NewReader("")), req, UpstreamCredential{BearerToken: "tok"}, &captureRecorder{})
	if err == nil || !strings.Contains(err.Error(), "writing exec upgrade response") {
		t.Fatalf("err = %v, want upgrade write failure", err)
	}
}

func TestRelayInteractiveExecUpstreamDeclinesUpgrade(t *testing.T) {
	upstream, _ := tlsPair100(t, func(conn *tls.Conn) {
		_ = readUpstreamRequest100(t, conn)
		_, _ = conn.Write([]byte("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n"))
	})
	req := newReq100(t, http.MethodPost, "https://cluster/api/v1/namespaces/default/pods/p/exec")
	var client bytes.Buffer
	if err := relayInteractiveExec(context.Background(), upstream, &client, bufio.NewReader(strings.NewReader("")), req, UpstreamCredential{BearerToken: "tok"}, &captureRecorder{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(client.String(), "403 Forbidden") {
		t.Fatalf("client = %q, want relayed 403", client.String())
	}
}

func TestRelayInteractiveExecStreamError(t *testing.T) {
	upstream, _ := tlsPair100(t, func(conn *tls.Conn) {
		_ = readUpstreamRequest100(t, conn)
		_, _ = conn.Write([]byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: SPDY/3.1\r\n\r\n"))
		_, _ = io.Copy(io.Discard, conn)
	})
	req := newReq100(t, http.MethodPost, "https://cluster/api/v1/namespaces/default/pods/p/exec")
	clientReader := bufio.NewReader(errReader100{errors.New("stdin broke")})
	err := relayInteractiveExec(context.Background(), upstream, &bytes.Buffer{}, clientReader, req, UpstreamCredential{BearerToken: "tok"}, &captureRecorder{})
	if err == nil || !strings.Contains(err.Error(), "exec stream relay") {
		t.Fatalf("err = %v, want stream relay failure", err)
	}
}

func TestRelayInteractiveExecContextCancel(t *testing.T) {
	upstream, _ := tlsPair100(t, func(conn *tls.Conn) {
		_ = readUpstreamRequest100(t, conn)
		_, _ = conn.Write([]byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: SPDY/3.1\r\n\r\n"))
		_, _ = io.Copy(io.Discard, conn)
	})
	req := newReq100(t, http.MethodPost, "https://cluster/api/v1/namespaces/default/pods/p/exec")
	pipeR, pipeW := io.Pipe()
	defer pipeW.Close()
	defer pipeR.Close()
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(150*time.Millisecond, cancel)
	err := relayInteractiveExec(ctx, upstream, &bytes.Buffer{}, bufio.NewReader(pipeR), req, UpstreamCredential{BearerToken: "tok"}, &captureRecorder{})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context canceled", err)
	}
}

func TestReadRawHTTPHeaderFailures(t *testing.T) {
	if _, _, err := readRawHTTPHeader(bufio.NewReader(strings.NewReader(""))); err == nil {
		t.Fatal("empty stream should fail reading the status line")
	}
	if _, _, err := readRawHTTPHeader(bufio.NewReader(strings.NewReader("HTTP/1.1 101 Switching Protocols\r\n"))); err == nil {
		t.Fatal("stream ending inside headers should fail")
	}
}

func TestRecordRequestBodyReadFailure(t *testing.T) {
	req := newReq100(t, http.MethodPost, "https://cluster/api/v1/pods")
	req.Body = io.NopCloser(errReader100{errors.New("body broke")})
	if err := recordRequestBody(&captureRecorder{}, req); err == nil || !strings.Contains(err.Error(), "body broke") {
		t.Fatalf("err = %v, want body read failure", err)
	}
}

func TestNegotiateUpstreamTLSExplicitServerName(t *testing.T) {
	certPEM, tlsCert := selfSignedCertPEM(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		tconn := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{tlsCert}})
		_ = tconn.Handshake()
		_ = tconn.Close()
	}()
	upstream, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	tconn, err := negotiateUpstreamTLS(upstream, UpstreamCredential{CACertPEM: certPEM, ServerName: "localhost"})
	if err != nil {
		t.Fatalf("handshake with explicit server name: %v", err)
	}
	defer tconn.Close()
}

// startProxy100 wires a client TLS connection to ProxyInject and returns it
// plus the channel carrying ProxyInject's result.
func startProxy100(t *testing.T, upstream net.Conn, resolver CredentialResolver, recorder wire.Recorder) (*tls.Conn, chan error) {
	t.Helper()
	clientPlain, agentClientEnd := net.Pipe()
	t.Cleanup(func() { _ = clientPlain.Close() })
	engine := New(selfSignedTLSConfig(t))
	done := make(chan error, 1)
	go func() {
		done <- engine.ProxyInject(context.Background(), agentClientEnd, upstream, resolver, recorder)
	}()
	clientTLS := tls.Client(clientPlain, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // test
	if err := clientTLS.Handshake(); err != nil {
		t.Fatal(err)
	}
	return clientTLS, done
}

func waitProxy100(t *testing.T, done chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(5 * time.Second):
		t.Fatal("ProxyInject did not return")
		return nil
	}
}

func TestProxyInjectBlockedByPolicy(t *testing.T) {
	_, agentUpstreamEnd := net.Pipe()
	rec := &deniedRecorder100{}
	resolver := func(context.Context, string) (UpstreamCredential, error) {
		t.Error("resolver must not run for a policy-blocked request")
		return UpstreamCredential{}, nil
	}
	clientTLS, done := startProxy100(t, agentUpstreamEnd, resolver, rec)
	req := newReq100(t, http.MethodDelete, "https://cluster/api/v1/namespaces")
	if err := req.Write(clientTLS); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(clientTLS), req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "blocked by policy") {
		t.Fatalf("status %d body %s, want policy 403", resp.StatusCode, body)
	}
	if len(rec.denied) != 1 || !strings.Contains(rec.denied[0], "blocked by policy") {
		t.Fatalf("denied = %v, want one policy denial", rec.denied)
	}
	_ = clientTLS.Close()
	_ = waitProxy100(t, done)
}

func TestProxyInjectMalformedRequest(t *testing.T) {
	_, agentUpstreamEnd := net.Pipe()
	resolver := func(context.Context, string) (UpstreamCredential, error) {
		return UpstreamCredential{}, nil
	}
	clientTLS, done := startProxy100(t, agentUpstreamEnd, resolver, wire.NoopRecorder{})
	go func() { _, _ = io.Copy(io.Discard, clientTLS) }() // drain close_notify
	if _, err := clientTLS.Write([]byte("!!! not a request !!!\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	if err := waitProxy100(t, done); err == nil {
		t.Fatal("malformed request line should return an error")
	}
	_ = clientTLS.Close()
}

func TestProxyInjectTruncatedRequestBody(t *testing.T) {
	_, agentUpstreamEnd := net.Pipe()
	resolver := func(context.Context, string) (UpstreamCredential, error) {
		return UpstreamCredential{}, nil
	}
	clientTLS, done := startProxy100(t, agentUpstreamEnd, resolver, wire.NoopRecorder{})
	raw := "POST /api/v1/namespaces/default/pods HTTP/1.1\r\nHost: cluster\r\nContent-Length: 10\r\nAuthorization: Bearer session-token\r\n\r\nabc"
	if _, err := clientTLS.Write([]byte(raw)); err != nil {
		t.Fatal(err)
	}
	_ = clientTLS.Close()
	if err := waitProxy100(t, done); err == nil {
		t.Fatal("truncated request body should return an error")
	}
}

func TestProxyInjectForwardFailure(t *testing.T) {
	t.Setenv("CURLIX_AGENT_ENV", "local")
	t.Setenv("CURLIX_AGENT_ALLOW_INSECURE_K8S_TLS", "true")
	agentUpstreamEnd, upstreamPlain := net.Pipe()
	serverTLS := selfSignedTLSConfig(t)
	go func() {
		tconn := tls.Server(upstreamPlain, serverTLS)
		if err := tconn.Handshake(); err != nil {
			return
		}
		defer tconn.Close()
		req, err := http.ReadRequest(bufio.NewReader(tconn))
		if err != nil {
			return
		}
		_, _ = io.Copy(io.Discard, req.Body)
		_, _ = tconn.Write([]byte("garbage response\r\n\r\n"))
	}()
	resolver := func(context.Context, string) (UpstreamCredential, error) {
		return UpstreamCredential{BearerToken: "real-token", InsecureSkipVerify: true}, nil
	}
	clientTLS, done := startProxy100(t, agentUpstreamEnd, resolver, wire.NoopRecorder{})
	req := newReq100(t, http.MethodGet, "https://cluster/api/v1/namespaces/default/pods")
	req.Header.Set("Authorization", "Bearer session-token")
	if err := req.Write(clientTLS); err != nil {
		t.Fatal(err)
	}
	go func() { _, _ = io.Copy(io.Discard, clientTLS) }() // drain close_notify
	err := waitProxy100(t, done)
	if err == nil || !strings.Contains(err.Error(), "reading upstream response") {
		t.Fatalf("err = %v, want forwarded-response failure", err)
	}
	_ = clientTLS.Close()
}
