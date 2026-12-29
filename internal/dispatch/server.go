package dispatch

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"strings"
	"time"

	dispatchv1 "github.com/curlix-io/curlix/internal/genpb/curlix/connector/v1"
	queryv1 "github.com/curlix-io/curlix/internal/genpb/curlix/studiogateway/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
)

// keepalive: time 20s, timeout 10s, permit without calls,
// min ping interval without data 15s, max pings without data unlimited.
// Must stay in lockstep with the Go agent client ping cadence.
func serverOptions(tlsCfg *tls.Config) []grpc.ServerOption {
	opts := []grpc.ServerOption{
		grpc.KeepaliveParams(keepalive.ServerParameters{Time: 20 * time.Second, Timeout: 10 * time.Second}),
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{
			MinTime: 15 * time.Second, PermitWithoutStream: true}),
	}
	if tlsCfg != nil {
		opts = append(opts, grpc.Creds(credentials.NewTLS(tlsCfg)))
	}
	return opts
}

// serverTLS resolves explicit server cert, else auto-issues from the CA for
// the DNS SANs, else nil = plaintext bearer listener.
func serverTLS(certPEM, keyPEM, caCertPEM, caKeyPEM []byte, dns string) (*tls.Config, error) {
	if len(certPEM) > 0 && len(keyPEM) > 0 {
		cert, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			return nil, fmt.Errorf("dispatch server cert: %w", err)
		}
		return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12, NextProtos: []string{"h2"}}, nil
	}
	if len(caCertPEM) > 0 && len(caKeyPEM) > 0 {
		cert, err := issueServerCert(caCertPEM, caKeyPEM, dns)
		if err != nil {
			return nil, err
		}
		return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12, NextProtos: []string{"h2"}}, nil
	}
	return nil, nil
}

// generateServerKey creates the auto-issued server key (seam for tests;
// ecdsa.GenerateKey does not surface entropy failures via its reader).
var generateServerKey = func() (*ecdsa.PrivateKey, error) {
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}

func issueServerCert(caCertPEM, caKeyPEM []byte, dns string) (tls.Certificate, error) {
	caBlock, _ := pem.Decode(caCertPEM)
	if caBlock == nil {
		return tls.Certificate{}, fmt.Errorf("dispatch CA cert: no PEM block")
	}
	caCert, err := x509.ParseCertificate(caBlock.Bytes)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("dispatch CA cert: %w", err)
	}
	keyBlock, _ := pem.Decode(caKeyPEM)
	if keyBlock == nil {
		return tls.Certificate{}, fmt.Errorf("dispatch CA key: no PEM block")
	}
	var caKey any
	if k, err := x509.ParseECPrivateKey(keyBlock.Bytes); err == nil {
		caKey = k
	} else if k, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes); err == nil {
		caKey = k
	} else if k, err := x509.ParsePKCS1PrivateKey(keyBlock.Bytes); err == nil {
		caKey = k
	} else {
		return tls.Certificate{}, fmt.Errorf("dispatch CA key: unparseable")
	}
	sans := []string{"localhost"}
	for _, s := range strings.Split(dns, ",") {
		if s = strings.TrimSpace(s); s != "" {
			sans = append(sans, s)
		}
	}
	priv, err := generateServerKey()
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: sans[len(sans)-1]},
		DNSNames:     sans,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &priv.PublicKey, caKey)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("issue dispatch server cert: %w", err)
	}
	keyDER, _ := x509.MarshalECPrivateKey(priv) // freshly generated P-256 key
	return tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
	)
}

// Servers is the running dispatch surface inside `curlix gateway`.
type Servers struct {
	svc     *Service
	servers []*grpc.Server
	mux     *SNIMux
}

// MuxHealthy reports SNI mux health (false when mux is off).
func (s *Servers) MuxHealthy() bool { return s.mux != nil && s.mux.Healthy() }

// Start subscribes to both work channels BEFORE opening listeners (pub/sub
// is fire-and-forget; a work message before subscribe is lost), seeds
// enrollment tokens, then serves the enabled listeners:
//
//	agent: bearer 7102; mTLS data 7100 + enroll 7101 only when
//	           MTLS_DATA_PLANE_ENABLED and a CA is configured; no CA +
//	           data port = plaintext bearer.
//	query:    bearer 7202; data 7200 mTLS whenever a CA is configured
//	           (plaintext bearer with no CA); enroll 7201 server-TLS with CA.
//	mux:       public SNI listener when MuxListen set (routes to the above
//	           + wire agent internal addr).
//
// Blocks only on setup errors; on error, already-started listeners stop.
func Start(ctx context.Context, svc *Service) (*Servers, error) {
	cfg := svc.cfg
	if svc.agentCAErr != nil && cfg.AgentCAConfigured() {
		return nil, fmt.Errorf("agent CA: %w", svc.agentCAErr)
	}
	if svc.queryCAErr != nil && cfg.QueryCAConfigured() {
		return nil, fmt.Errorf("query CA: %w", svc.queryCAErr)
	}
	agentConnect := cfg.AgentBearerPort > 0 ||
		(cfg.AgentPort > 0 && (!cfg.AgentCAConfigured() || cfg.AgentMTLSEnabled))
	queryConnect := cfg.QueryBearerPort > 0 || cfg.QueryPort > 0

	if svc.store != nil {
		if agentConnect {
			ch, err := svc.store.Subscribe(ctx, agentWorkChannel(cfg.ReplicaID))
			if err != nil {
				return nil, fmt.Errorf("subscribe agent work: %w", err)
			}
			go func() {
				for raw := range ch {
					svc.handleAgentWork(ctx, raw)
				}
			}()
		}
		if queryConnect {
			ch, err := svc.store.Subscribe(ctx, queryWorkChannel(cfg.ReplicaID))
			if err != nil {
				return nil, fmt.Errorf("subscribe query work: %w", err)
			}
			go func() {
				for raw := range ch {
					svc.handleQueryWork(ctx, raw)
				}
			}()
		}
	} else {
		svc.logger.Warn("dispatch without Redis: directory/work routing is in-memory only")
	}
	if cfg.AgentCAConfigured() {
		svc.seedEnrollmentTokens(ctx, false, cfg.AgentEnrollmentTokens)
	}
	if cfg.QueryCAConfigured() {
		svc.seedEnrollmentTokens(ctx, true, cfg.QueryEnrollmentTokens)
	}

	out := &Servers{svc: svc}
	fail := func(err error) (*Servers, error) {
		out.Stop()
		return nil, err
	}
	serve := func(name string, port int, tlsCfg *tls.Config, register func(*grpc.Server)) error {
		ln, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
		if err != nil {
			return fmt.Errorf("%s listen: %w", name, err)
		}
		srv := grpc.NewServer(serverOptions(tlsCfg)...)
		register(srv)
		out.servers = append(out.servers, srv)
		svc.logger.Info(name+" listener", "addr", ln.Addr().String(), "tls", tlsCfg != nil, "replica", cfg.ReplicaID)
		go func() { _ = srv.Serve(ln) }()
		return nil
	}

	// Agent fleet.
	connTLS, err := serverTLS(cfg.AgentServerCertPEM, cfg.AgentServerKeyPEM,
		cfg.AgentCACertPEM, cfg.AgentCAKeyPEM, cfg.AgentGatewayDNS)
	if err != nil {
		return fail(err)
	}
	if cfg.AgentBearerPort > 0 {
		if err := serve("agent dispatch bearer", cfg.AgentBearerPort, connTLS,
			func(srv *grpc.Server) { dispatchv1.RegisterConnectorGatewayServer(srv, svc.AgentServer()) }); err != nil {
			return fail(err)
		}
	}
	if cfg.AgentPort > 0 {
		switch {
		case cfg.AgentCAConfigured() && cfg.AgentMTLSEnabled:
			mtlsCfg, err := mtlsConfigFor(connTLS, cfg.AgentCACertPEM)
			if err != nil {
				return fail(err)
			}
			if err := serve("agent dispatch mTLS", cfg.AgentPort, mtlsCfg,
				func(srv *grpc.Server) { dispatchv1.RegisterConnectorGatewayServer(srv, svc.AgentMTLSServer()) }); err != nil {
				return fail(err)
			}
			if cfg.AgentEnrollPort > 0 {
				if err := serve("agent enroll (server-TLS)", cfg.AgentEnrollPort, connTLS,
					func(srv *grpc.Server) { dispatchv1.RegisterConnectorGatewayServer(srv, svc.AgentMTLSServer()) }); err != nil {
					return fail(err)
				}
			}
		case cfg.AgentCAConfigured():
			svc.logger.Info("agent mTLS data-plane port not started (MTLS_DATA_PLANE_ENABLED off) — bearer-only deployment",
				"port", cfg.AgentPort, "enroll_port_ignored", cfg.AgentEnrollPort)
		default:
			// No CA: plaintext bearer data port (gateway TLS assumed).
			if err := serve("agent dispatch bearer (plaintext, no CA)", cfg.AgentPort, nil,
				func(srv *grpc.Server) { dispatchv1.RegisterConnectorGatewayServer(srv, svc.AgentServer()) }); err != nil {
				return fail(err)
			}
		}
	}

	// Query fleet.
	queryTLS, err := serverTLS(cfg.QueryServerCertPEM, cfg.QueryServerKeyPEM,
		cfg.QueryCACertPEM, cfg.QueryCAKeyPEM, cfg.QueryGatewayDNS)
	if err != nil {
		return fail(err)
	}
	if cfg.QueryBearerPort > 0 {
		if err := serve("query dispatch bearer", cfg.QueryBearerPort, queryTLS,
			func(srv *grpc.Server) { queryv1.RegisterStudioGatewayServer(srv, svc.QueryServer()) }); err != nil {
			return fail(err)
		}
	}
	if cfg.QueryPort > 0 {
		if cfg.QueryCAConfigured() {
			mtlsCfg, err := mtlsConfigFor(queryTLS, cfg.QueryCACertPEM)
			if err != nil {
				return fail(err)
			}
			if err := serve("query dispatch mTLS", cfg.QueryPort, mtlsCfg,
				func(srv *grpc.Server) { queryv1.RegisterStudioGatewayServer(srv, svc.QueryMTLSServer()) }); err != nil {
				return fail(err)
			}
		} else {
			if err := serve("query dispatch bearer (plaintext, no CA)", cfg.QueryPort, nil,
				func(srv *grpc.Server) { queryv1.RegisterStudioGatewayServer(srv, svc.QueryServer()) }); err != nil {
				return fail(err)
			}
		}
	}
	if cfg.QueryEnrollPort > 0 && !cfg.QueryCAConfigured() {
		svc.logger.Warn("query enroll port configured but no CA — enroll listener not started",
			"port", cfg.QueryEnrollPort)
	}
	if cfg.QueryEnrollPort > 0 && cfg.QueryCAConfigured() {
		if err := serve("query enroll (server-TLS)", cfg.QueryEnrollPort, queryTLS,
			func(srv *grpc.Server) { queryv1.RegisterStudioGatewayServer(srv, svc.QueryMTLSServer()) }); err != nil {
			return fail(err)
		}
	}

	// SNI mux (public 8010). Wire agent must be on its internal addr; cmd
	// gateway checks the mux/agent listen conflict before Start.
	if cfg.MuxListen != "" {
		routes := cfg.defaultMuxRoutes()
		if len(routes) == 0 {
			return fail(fmt.Errorf("sni mux enabled (%s) but no routes: configure dispatch ports / wire agent addr / CURLIX_GATEWAY_MUX_ROUTES", cfg.MuxListen))
		}
		ln, err := net.Listen("tcp", cfg.MuxListen)
		if err != nil {
			return fail(fmt.Errorf("sni mux listen: %w", err))
		}
		out.mux = NewSNIMux(routes, svc.logger, cfg.MuxMaxConns)
		svc.logger.Info("sni mux listener", "addr", ln.Addr().String(), "routes", routes)
		go func() {
			if err := out.mux.Serve(ln); err != nil {
				svc.logger.Warn("sni mux serve ended", "err", err)
			}
		}()
	}
	return out, nil
}

// stopDrainTimeout bounds GracefulStop in Stop (seam for tests).
var stopDrainTimeout = 10 * time.Second

// mtlsConfigFor builds mTLS listener configs (seam for fault injection;
// with a configured CA the real builder cannot fail in Start).
var mtlsConfigFor = mtlsTLSConfig

// Stop drains: PreConnect starts refusing, mux closes, then GracefulStop
// (bounded).
func (s *Servers) Stop() {
	s.svc.SetDraining()
	if s.mux != nil {
		_ = s.mux.Close()
	}
	done := make(chan struct{})
	go func() {
		for _, srv := range s.servers {
			srv.GracefulStop()
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(stopDrainTimeout):
		for _, srv := range s.servers {
			srv.Stop()
		}
	}
}

// NewStoreFromConfig builds the Redis store when configured, else in-memory.
// Redis is expected when dispatch listeners are enabled in production
// (backend dispatch depends on directory+pub/sub); in-memory is for
// tests/single-process only and is logged loudly by Start.
func NewStoreFromConfig(cfg Config) (Store, error) {
	if cfg.RedisURL == "" {
		return NewMemoryStore(), nil
	}
	return NewRedisStore(cfg.RedisURL)
}
