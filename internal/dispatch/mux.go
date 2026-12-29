package dispatch

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// NativeTunnelALPN is the TLS ALPN protocol the agent's native-proxy
// tunnel presents when it dials enroll.curlix.io:8010. It is how the mux
// tells the native tunnel apart from agent dispatch gRPC (ALPN h2) on
// the same canonical enroll host — there is no separate native/wire host.
const NativeTunnelALPN = "curlix-native-tunnel"

// SNIMux is the in-binary SNI-passthrough mux that lets one public listener
// (8010) front agent dispatch, gateway dispatch and the native tunnel
// agent — the port consolidation that makes one ECS service / one NLB with
// 5 listeners possible (ECS caps a service at 5 target groups).
//
// It peeks the TLS ClientHello SNI + ALPN without terminating TLS, dials
// the matching internal backend and splices bytes. mTLS client certs,
// bearer tokens and cert SANs stay end-to-end. Unknown or absent SNI is
// closed (fail-closed): clients must dial by hostname, not raw NLB DNS/IP.
//
// Canonical hosts are enroll.curlix.io:8010 and gateway.curlix.io:8010 only.
// Routing: exact host override first, then first label —
// enroll.* + ALPN curlix-native-tunnel -> native tunnel agent,
// enroll.* otherwise -> agent dispatch, gateway.* -> gateway dispatch
// (its Enroll RPC is token-gated on that same listener). Per-org native
// clients (<org>.gateway.curlix.io) never reach the mux: they connect to
// the protocol ports (15433/13306/27019/16443) on the same NLB.
type SNIMux struct {
	routes           map[string]string
	logger           *slog.Logger
	maxConns         int
	handshakeTimeout time.Duration
	dialTimeout      time.Duration

	sem     chan struct{}
	lnMu    sync.Mutex
	ln      net.Listener
	closed  atomic.Bool
	healthy atomic.Bool
	wg      sync.WaitGroup
}

func NewSNIMux(routes map[string]string, logger *slog.Logger, maxConns int) *SNIMux {
	if logger == nil {
		logger = slog.Default()
	}
	if maxConns <= 0 {
		maxConns = 1024
	}
	norm := make(map[string]string, len(routes))
	for k, v := range routes {
		if v = strings.TrimSpace(v); v != "" {
			norm[strings.ToLower(strings.TrimSpace(k))] = v
		}
	}
	return &SNIMux{routes: norm, logger: logger, maxConns: maxConns,
		handshakeTimeout: 10 * time.Second, dialTimeout: 5 * time.Second,
		sem: make(chan struct{}, maxConns)}
}

// Route resolves an SNI hostname (+ offered ALPN protocols) to a backend.
func (m *SNIMux) Route(host string, alpn ...string) (string, bool) {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" {
		return "", false
	}
	if addr, ok := m.routes[host]; ok {
		return addr, true
	}
	parts := strings.Split(host, ".")
	switch parts[0] {
	case "enroll":
		for _, proto := range alpn {
			if proto == NativeTunnelALPN {
				addr, ok := m.routes["native"]
				return addr, ok
			}
		}
		addr, ok := m.routes["enroll"]
		return addr, ok
	case "gateway":
		// Exact gateway.* only: <org>.gateway.* has the org as first label
		// and never matches here (native protocol ports, not the mux).
		// query.* / <org>.query.* likewise fail closed.
		addr, ok := m.routes["gateway"]
		return addr, ok
	}
	return "", false
}

func (m *SNIMux) Addr() net.Addr {
	m.lnMu.Lock()
	defer m.lnMu.Unlock()
	if m.ln == nil {
		return nil
	}
	return m.ln.Addr()
}

// Healthy reports whether the mux listener is accepting (ECS TCP health
// check target). Backend reachability is proven per-connection by dial.
func (m *SNIMux) Healthy() bool { return m.healthy.Load() && !m.closed.Load() }

// Serve accepts until Close. Blocks; run in a goroutine.
func (m *SNIMux) Serve(ln net.Listener) error {
	m.lnMu.Lock()
	m.ln = ln
	m.lnMu.Unlock()
	m.healthy.Store(true)
	defer m.healthy.Store(false)
	for {
		conn, err := ln.Accept()
		if err != nil {
			if m.closed.Load() {
				return nil
			}
			return err
		}
		select {
		case m.sem <- struct{}{}:
		default:
			m.logger.Warn("sni mux at connection limit, closing", "remote", conn.RemoteAddr().String(), "max", m.maxConns)
			conn.Close()
			continue
		}
		m.wg.Add(1)
		go func() {
			defer m.wg.Done()
			defer func() { <-m.sem }()
			m.handle(conn)
		}()
	}
}

func (m *SNIMux) Close() error {
	m.closed.Store(true)
	m.lnMu.Lock()
	defer m.lnMu.Unlock()
	if m.ln != nil {
		return m.ln.Close()
	}
	return nil
}

// muxDialBackend dials a mux backend (seam for fault-injection tests).
var muxDialBackend = func(addr string, timeout time.Duration) (net.Conn, error) {
	dialer := net.Dialer{Timeout: timeout}
	return dialer.Dial("tcp", addr)
}

func (m *SNIMux) handle(client net.Conn) {
	defer client.Close()
	_ = client.SetReadDeadline(time.Now().Add(m.handshakeTimeout))
	sni, alpn, buffered, err := peekClientHelloSNI(client)
	if err != nil {
		m.logger.Debug("sni mux: no usable ClientHello SNI, closing",
			"remote", client.RemoteAddr().String(), "err", err)
		return
	}
	backendAddr, ok := m.Route(sni, alpn...)
	if !ok {
		m.logger.Warn("sni mux: unknown SNI, closing (fail-closed)",
			"sni", sni, "remote", client.RemoteAddr().String())
		return
	}
	backend, err := muxDialBackend(backendAddr, m.dialTimeout)
	if err != nil {
		m.logger.Warn("sni mux: backend dial failed", "sni", sni, "backend", backendAddr, "err", err)
		return
	}
	defer backend.Close()
	_ = client.SetReadDeadline(time.Time{})
	if _, err := backend.Write(buffered); err != nil {
		return
	}
	splice(client, backend)
}

// splice copies both ways with half-close propagation. No idle timeout:
// dispatch/wire streams are long-lived; keepalive is the protocols' job.
func splice(a, b net.Conn) {
	done := make(chan struct{}, 2)
	copyHalf := func(dst, src net.Conn) {
		_, _ = io.Copy(dst, src)
		if tc, ok := dst.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}
	go copyHalf(a, b)
	go copyHalf(b, a)
	<-done
	// One side finished: closing both unblocks the other copy. For TLS
	// close_notify the peer has already seen EOF via CloseWrite above.
	a.Close()
	b.Close()
	<-done
}

// peekClientHelloSNI reads TLS records until the ClientHello handshake is
// complete (bounded), extracts server_name + ALPN, and returns every byte
// read for replay to the backend. No TLS termination.
func peekClientHelloSNI(conn net.Conn) (string, []string, []byte, error) {
	var buffered bytes.Buffer
	var handshake []byte
	for records := 0; records < 4; records++ {
		header := make([]byte, 5)
		if _, err := io.ReadFull(conn, header); err != nil {
			return "", nil, nil, err
		}
		if header[0] != 22 { // handshake record
			return "", nil, nil, fmt.Errorf("not a TLS handshake record (type %d)", header[0])
		}
		recLen := int(binary.BigEndian.Uint16(header[3:5]))
		if recLen <= 0 || recLen > 18432 {
			return "", nil, nil, fmt.Errorf("bad TLS record length %d", recLen)
		}
		payload := make([]byte, recLen)
		if _, err := io.ReadFull(conn, payload); err != nil {
			return "", nil, nil, err
		}
		buffered.Write(header)
		buffered.Write(payload)
		handshake = append(handshake, payload...)
		if len(handshake) > 65536 {
			return "", nil, nil, fmt.Errorf("ClientHello too large")
		}
		sni, alpn, complete, err := parseClientHelloSNI(handshake)
		if err != nil {
			return "", nil, nil, err
		}
		if complete {
			if sni == "" {
				return "", nil, nil, fmt.Errorf("absent SNI")
			}
			return sni, alpn, buffered.Bytes(), nil
		}
	}
	return "", nil, nil, fmt.Errorf("ClientHello fragmented beyond limit")
}

// parseClientHelloSNI parses a (possibly partial) handshake message.
// complete=false means more records are needed.
func parseClientHelloSNI(hs []byte) (sni string, alpn []string, complete bool, err error) {
	if len(hs) < 4 {
		return "", nil, false, nil
	}
	if hs[0] != 1 { // client_hello
		return "", nil, false, fmt.Errorf("not a ClientHello (type %d)", hs[0])
	}
	hsLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	if hsLen > 65536 {
		return "", nil, false, fmt.Errorf("ClientHello too large")
	}
	if len(hs) < 4+hsLen {
		return "", nil, false, nil
	}
	body := hs[4 : 4+hsLen]
	// version(2) + random(32) + session_id(len1+..) + cipher_suites(len2+..)
	// + compression(len1+..) + extensions(len2+..)
	r := &byteReader{b: body}
	if !r.skip(2 + 32) {
		return "", nil, true, fmt.Errorf("truncated ClientHello")
	}
	if n, ok := r.u8(); !ok || !r.skip(int(n)) {
		return "", nil, true, fmt.Errorf("truncated ClientHello session id")
	}
	if n, ok := r.u16(); !ok || !r.skip(int(n)) {
		return "", nil, true, fmt.Errorf("truncated ClientHello cipher suites")
	}
	if n, ok := r.u8(); !ok || !r.skip(int(n)) {
		return "", nil, true, fmt.Errorf("truncated ClientHello compression")
	}
	extLen, ok := r.u16()
	if !ok {
		return "", nil, true, nil // no extensions => no SNI
	}
	extEnd := r.off + int(extLen)
	if extEnd > len(body) {
		return "", nil, true, fmt.Errorf("truncated ClientHello extensions")
	}
	for r.off+4 <= extEnd {
		extType, _ := r.u16()
		extDataLen, _ := r.u16()
		if r.off+int(extDataLen) > extEnd {
			return "", nil, true, fmt.Errorf("truncated ClientHello extension")
		}
		data := body[r.off : r.off+int(extDataLen)]
		r.skip(int(extDataLen))
		switch extType {
		case 0: // server_name
			sni = parseServerNameExtension(data)
		case 16: // application_layer_protocol_negotiation
			alpn = parseALPNExtension(data)
		}
	}
	return sni, alpn, true, nil
}

func parseServerNameExtension(data []byte) string {
	r := &byteReader{b: data}
	listLen, ok := r.u16()
	if !ok || r.off+int(listLen) > len(data) {
		return ""
	}
	for r.off+3 <= len(data) {
		nameType, _ := r.u8()
		nameLen, _ := r.u16()
		if r.off+int(nameLen) > len(data) {
			return ""
		}
		name := string(data[r.off : r.off+int(nameLen)])
		r.skip(int(nameLen))
		if nameType == 0 && name != "" {
			return name
		}
	}
	return ""
}

// parseALPNExtension extracts offered protocol names from an ALPN extension.
func parseALPNExtension(data []byte) []string {
	r := &byteReader{b: data}
	listLen, ok := r.u16()
	if !ok || r.off+int(listLen) > len(data) {
		return nil
	}
	var out []string
	for r.off < len(data) {
		n, ok := r.u8()
		if !ok || n == 0 || r.off+int(n) > len(data) {
			return out
		}
		out = append(out, string(data[r.off:r.off+int(n)]))
		r.skip(int(n))
	}
	return out
}

type byteReader struct {
	b   []byte
	off int
}

func (r *byteReader) skip(n int) bool {
	if n < 0 || r.off+n > len(r.b) {
		return false
	}
	r.off += n
	return true
}
func (r *byteReader) u8() (int, bool) {
	if r.off+1 > len(r.b) {
		return 0, false
	}
	v := int(r.b[r.off])
	r.off++
	return v, true
}
func (r *byteReader) u16() (int, bool) {
	if r.off+2 > len(r.b) {
		return 0, false
	}
	v := int(binary.BigEndian.Uint16(r.b[r.off:]))
	r.off += 2
	return v, true
}

// defaultMuxRoutes builds label routes from configured internal ports.
// Explicit CURLIX_GATEWAY_MUX_ROUTES entries override/add.
func (c Config) defaultMuxRoutes() map[string]string {
	routes := map[string]string{}
	loopback := func(port int) string { return fmt.Sprintf("127.0.0.1:%d", port) }
	// enroll.* is the advertised agent host: bearer listener first
	// (Enroll RPC is token-gated there), then enroll, then mTLS data.
	switch {
	case c.AgentBearerPort > 0:
		routes["enroll"] = loopback(c.AgentBearerPort)
	case c.AgentEnrollPort > 0:
		routes["enroll"] = loopback(c.AgentEnrollPort)
	case c.AgentPort > 0:
		routes["enroll"] = loopback(c.AgentPort)
	}
	// gateway.* is the only dispatch host: dispatch + token-gated Enroll RPC
	// share it (bearer listener first, then mTLS data, then enroll-only).
	switch {
	case c.QueryBearerPort > 0:
		routes["gateway"] = loopback(c.QueryBearerPort)
	case c.QueryPort > 0:
		routes["gateway"] = loopback(c.QueryPort)
	case c.QueryEnrollPort > 0:
		routes["gateway"] = loopback(c.QueryEnrollPort)
	}
	if c.NativeAgentAddr != "" {
		routes["native"] = loopbackAddr(c.NativeAgentAddr)
	}
	for k, v := range c.MuxRoutes {
		routes[k] = v
	}
	return routes
}

// loopbackAddr turns a listen addr (":18010", "0.0.0.0:18010") into a dial
// addr on loopback, preserving an explicit host.
func loopbackAddr(addr string) string {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	if host == "" || host == "0.0.0.0" || host == "::" || host == "[::]" {
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, port)
}
