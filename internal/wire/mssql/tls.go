package mssql

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"time"
)

// WithClientTLS returns a copy that terminates client TDS encryption
// with cfg in strict mode. nil uses an ephemeral self-signed
// certificate per connection (clients must trust it explicitly, for
// example sqlcmd -C); configure a real certificate for production.
func (e *Engine) WithClientTLS(cfg *tls.Config) *Engine {
	c := *e
	c.clientTLS = cfg
	return &c
}

// WithUpstreamTLS returns a copy that originates upstream TDS
// encryption with cfg in strict mode. nil uses TLS with certificate
// verification disabled, matching a client that trusts the server
// certificate explicitly; configure verification for production.
func (e *Engine) WithUpstreamTLS(cfg *tls.Config) *Engine {
	c := *e
	c.upstreamTLS = cfg
	return &c
}

// preloginEncryption returns the ENCRYPTION option value of a
// well-formed prelogin payload.
func preloginEncryption(payload []byte) (byte, bool) {
	if !isPreloginPayload(payload) {
		return 0, false
	}
	for i := 0; ; i += 5 {
		if payload[i] == 0x01 {
			off := int(binary.BigEndian.Uint16(payload[i+1 : i+3]))
			return payload[off], true
		}
	}
}

// negotiateStrictPrelogin runs the strict-mode prelogin exchange
// synchronously, then returns the connections and buffered readers
// the pumps should use. When the client asks for encryption and the
// server supports it, both hops are TLS-terminated here so the
// session stays inspectable; otherwise the session stays plaintext
// with encryption advertised as unsupported/off.
func (e *Engine) negotiateStrictPrelogin(ctx context.Context, client, upstream net.Conn) (net.Conn, net.Conn, *bufio.Reader, *bufio.Reader, error) {
	cr := bufio.NewReaderSize(client, 1<<16)
	ur := bufio.NewReaderSize(upstream, 1<<16)
	cmsg, err := readMessage(cr)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	clientEnc, ok := preloginEncryption(cmsg.payload)
	if cmsg.typ != pktPreLogin || !ok {
		return nil, nil, nil, nil, errors.New("mssql: strict masking expects a prelogin packet first")
	}
	// OFF still encrypts the login packet in modern clients, so
	// every value except NOT_SUP is treated as TLS-capable and
	// negotiated up to full-session TLS when the server supports it.
	wantTLS := clientEnc != encryptNotSup
	upstreamEnc := byte(encryptNotSup)
	if wantTLS {
		upstreamEnc = encryptOn
	}
	if err := writeMessage(upstream, pktPreLogin, cmsg.spid, rewritePreloginEncryption(cmsg.payload, upstreamEnc)); err != nil {
		return nil, nil, nil, nil, err
	}
	smsg, err := readMessage(ur)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	serverEnc, ok := preloginEncryption(smsg.payload)
	if smsg.typ != pktResponse || !ok {
		return nil, nil, nil, nil, errors.New("mssql: strict masking expects a prelogin response from upstream")
	}
	if !wantTLS || (serverEnc != encryptOn && serverEnc != encryptReq) {
		if err := writeMessage(client, pktResponse, smsg.spid, rewritePreloginEncryption(smsg.payload, encryptOff)); err != nil {
			return nil, nil, nil, nil, err
		}
		return client, upstream, cr, ur, nil
	}
	if err := writeMessage(client, pktResponse, smsg.spid, rewritePreloginEncryption(smsg.payload, encryptOn)); err != nil {
		return nil, nil, nil, nil, err
	}
	upTLS, err := e.startUpstreamTLS(ctx, upstream, ur)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	cliTLS, err := e.startClientTLS(ctx, client, cr)
	if err != nil {
		_ = upTLS.Close()
		return nil, nil, nil, nil, err
	}
	return cliTLS, upTLS, bufio.NewReaderSize(cliTLS, 1<<16), bufio.NewReaderSize(upTLS, 1<<16), nil
}

func (e *Engine) startUpstreamTLS(ctx context.Context, upstream net.Conn, ur *bufio.Reader) (net.Conn, error) {
	cfg := e.upstreamTLS
	if cfg == nil {
		// The server certificate is self-signed in the common
		// deployment; verification is opt-in via WithUpstreamTLS.
		cfg = &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12} //nolint:gosec // documented opt-in verification
	} else {
		cfg = cfg.Clone()
	}
	adapter := &handshakeConn{Conn: upstream, r: ur}
	conn := tls.Client(adapter, cfg)
	if err := conn.HandshakeContext(ctx); err != nil {
		return nil, fmt.Errorf("mssql: upstream TLS handshake failed: %w", err)
	}
	adapter.raw = true
	return conn, nil
}

func (e *Engine) startClientTLS(ctx context.Context, client net.Conn, cr *bufio.Reader) (net.Conn, error) {
	cfg := e.clientTLS
	if cfg == nil {
		cert, err := generateEphemeralCert()
		if err != nil {
			return nil, fmt.Errorf("mssql: client TLS certificate: %w", err)
		}
		cfg = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	} else {
		cfg = cfg.Clone()
	}
	cfg.SessionTicketsDisabled = true
	adapter := &handshakeConn{Conn: client, r: cr}
	conn := tls.Server(adapter, cfg)
	if err := conn.HandshakeContext(ctx); err != nil {
		return nil, fmt.Errorf("mssql: client TLS handshake failed: %w", err)
	}
	adapter.raw = true
	return conn, nil
}

var (
	generateECKey     = ecdsa.GenerateKey
	randInt           = rand.Int
	createCertificate = x509.CreateCertificate
)

// generateEphemeralCert mints a short-lived self-signed certificate
// for client TLS termination when none is configured.
func generateEphemeralCert() (tls.Certificate, error) {
	key, err := generateECKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := randInt(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "curlix-agent"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost", "curlix-agent"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := createCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

// handshakeConn adapts a TDS connection for the TLS handshake: TLS
// handshake records travel encapsulated in prelogin packets, and
// raw TLS records flow directly once raw is set after the handshake.
type handshakeConn struct {
	net.Conn
	r        *bufio.Reader
	rbuf     []byte
	raw      bool
	packetID byte
}

func (c *handshakeConn) Read(p []byte) (int, error) {
	if len(c.rbuf) > 0 {
		n := copy(p, c.rbuf)
		c.rbuf = c.rbuf[n:]
		return n, nil
	}
	if c.raw {
		return c.r.Read(p)
	}
	// The peer switches to raw TLS records as soon as its handshake
	// completes, which can precede ours; a raw record starts with a
	// TLS content type, a framed handshake packet with pktPreLogin.
	first, err := c.r.ReadByte()
	if err != nil {
		return 0, err
	}
	if first >= 0x14 && first <= 0x17 {
		c.raw = true
		_ = c.r.UnreadByte()
		return c.r.Read(p)
	}
	_ = c.r.UnreadByte()
	hdr := make([]byte, headerBytes)
	if _, err := io.ReadFull(c.r, hdr); err != nil {
		return 0, err
	}
	length := int(binary.BigEndian.Uint16(hdr[2:4]))
	if hdr[0] != pktPreLogin || length < headerBytes || length > maxPacket {
		return 0, fmt.Errorf("mssql: bad TLS handshake packet type %d length %d", hdr[0], length)
	}
	body := make([]byte, length-headerBytes)
	if _, err := io.ReadFull(c.r, body); err != nil {
		return 0, err
	}
	c.rbuf = body
	n := copy(p, c.rbuf)
	c.rbuf = c.rbuf[n:]
	return n, nil
}

func (c *handshakeConn) Write(p []byte) (int, error) {
	if c.raw {
		return c.Conn.Write(p)
	}
	c.packetID++
	hdr := make([]byte, headerBytes)
	hdr[0] = pktPreLogin
	hdr[1] = statusEOM
	binary.BigEndian.PutUint16(hdr[2:4], uint16(headerBytes+len(p)))
	hdr[6] = c.packetID
	if _, err := c.Conn.Write(append(hdr, p...)); err != nil {
		return 0, err
	}
	return len(p), nil
}
