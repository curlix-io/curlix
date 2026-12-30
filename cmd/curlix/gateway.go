package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"syscall"

	"github.com/curlix-io/curlix/internal/config"
	"github.com/curlix-io/curlix/internal/dispatch"
	"github.com/curlix-io/curlix/internal/gateway"
	skylog "github.com/curlix-io/curlix/internal/log"
	"github.com/curlix-io/curlix/internal/wiremtls"
)

// gatewayHelpText covers the CURLIX_GATEWAY_* env vars most operators need. It is intentionally a
// curated subset, not the exhaustive list — see internal/config/config.go's Gateway struct for
// wire-mTLS, control-plane, and rate-limit options not covered here.
const gatewayHelpText = `curlix gateway — Curlix Gateway (cloud): Agent endpoint + client listeners.
The Cloud Control Plane is the separate SaaS service this role talks to for
session recording, admission, and target resolution.

Configuration: --config <yaml> [--validate to check and exit] (or CURLIX_GATEWAY_CONFIG), CURLIX_GATEWAY_* env vars,
or CLI flags (--agent-listen,
--control-plane-url, --mux-listen, --log-level). Precedence: CLI > env >
YAML > defaults. Common env vars:

  Agent endpoint (agents dial in here to register)
    CURLIX_GATEWAY_AGENT_LISTEN     agent listen address (default :8010)
    CURLIX_GATEWAY_MTLS_CA_BUNDLE_PEM   CA bundle for verifying agent client certs (required — the
                                      agent listener refuses to start without it; there is no
                                      bearer-token registration mode)

  Client listeners (native db clients connect here; relayed to a registered agent)
    CURLIX_GATEWAY_CLIENTS          JSON [{"addr":":15432","org_id":"...","target":"postgres"},...]
                                   — a "no agent registered for target" warning at relay time means
                                   nothing has dialed in and registered for this addr's org_id+target
                                   yet (see "curlix agent --help"'s CURLIX_AGENT_UPSTREAM)
    CURLIX_GATEWAY_SNI_ORG_RESOLUTION   (truthy) resolve org_id per connection from the client's TLS
                                       ClientHello SNI hostname's leading DNS label instead of each
                                       listener's static org_id — lets one shared listener serve
                                       every org connecting as <org-id>.<host>, not just the one
                                       org_id configured in CURLIX_GATEWAY_CLIENTS above. This makes
                                       the listener shared/multi-tenant and fail-closed: absent or
                                       unresolvable SNI is rejected, never routed to the static
                                       org_id. Leave it unset for an explicit single-tenant
                                       listener pinned to its static org_id.

  Control plane (session recording, wire-IP admission, live target resolution)
    CURLIX_GATEWAY_CONTROL_PLANE_URL    base URL; unset fails closed for all client connections
    CURLIX_GATEWAY_CONTROL_PLANE_TOKEN  bearer token for the above (required when the URL is
                                       set — the gateway refuses to start without it, so an
                                       unset secret can never become an unauthenticated
                                       control-plane channel)
    CURLIX_GATEWAY_REQUIRE_ORG_ID       require org_id on every agent registration (default: on when
                                       CURLIX_GATEWAY_CONTROL_PLANE_URL is set)

  Dispatch listeners + SNI mux
    CURLIX_AGENT_GATEWAY_BEARER_PORT / CURLIX_GATEWAY_DISPATCH_BEARER_PORT
                                      agent/gateway dispatch bearer listeners (7102/7202)
    CURLIX_AGENT_GATEWAY_PORT + CURLIX_AGENT_MTLS_DATA_PLANE_ENABLED=1
                                      agent mTLS data (7100) + enroll (7101, CURLIX_AGENT_ENROLL_PORT)
    CURLIX_GATEWAY_DISPATCH_PORT / CURLIX_GATEWAY_DISPATCH_ENROLL_PORT
                                      gateway mTLS data (7200, always mTLS with a CA) + enroll (7201)
    CURLIX_GATEWAY_MUX_LISTEN           public SNI mux listen (e.g. :8010): enroll.* -> agent,
                                      gateway.* -> gateway dispatch,
                                      enroll.* + ALPN curlix-native-tunnel -> native tunnel agent. No TLS termination;
                                      unknown/absent SNI closed. When set, move the wire agent
                                      internal (CURLIX_GATEWAY_AGENT_LISTEN=:18010). Off by default.
    CURLIX_GATEWAY_MUX_ROUTES           optional overrides: enroll=127.0.0.1:7102,gateway=...,native=...

  Rate limits
    CURLIX_GATEWAY_CLIENT_CONN_PER_MIN         per-client-IP new connections/min
    CURLIX_GATEWAY_ORG_CONN_PER_MIN            per-org new connections/min
    CURLIX_GATEWAY_ORG_MAX_CONCURRENT_CLIENTS  per-org standing connection ceiling (default: 1000
                                              when CURLIX_GATEWAY_CONTROL_PLANE_URL is set, else
                                              unlimited) — bounds the total, not just the rate
    CURLIX_GATEWAY_AGENT_CONN_PER_MIN          per-client-IP agent *registration* attempts/min
                                              (default: unlimited) — separate from the client
                                              limits above; throttles probing the bearer token

Exhaustive list, including wire-mTLS options: internal/config/config.go (Gateway struct).
`

// gatewayFail logs a fatal startup error and returns the exit code for it.
func gatewayFail(logger *slog.Logger, msg string) int {
	logger.Error(msg)
	return 1
}

// dispatchStopper is the Stop-only shape of the running dispatch surface.
type dispatchStopper interface {
	Stop()
}

// Seams for the blocking/external subsystems runGateway wires together.
// Production values are the real implementations; tests substitute fakes
// (or real listeners on ephemeral ports) so every startup-failure branch
// and the final select are exercised deterministically.
var (
	dispatchLoadConfig = dispatch.LoadConfig
	dispatchNewStore   = dispatch.NewStoreFromConfig
	startDispatch      = func(ctx context.Context, svc *dispatch.Service) (dispatchStopper, error) {
		return dispatch.Start(ctx, svc)
	}
	generateServerCert = wiremtls.GenerateSelfSignedServerCert
	serverTLSConfig    = wiremtls.ServerConfig
	listenAgents       = func(ctx context.Context, gw *gateway.Gateway, ln net.Listener) error {
		return gw.ListenAgents(ctx, ln)
	}
	listenClients = func(ctx context.Context, gw *gateway.Gateway, ln net.Listener, orgID, target string) error {
		return gw.ListenClients(ctx, ln, orgID, target)
	}
)

// revocationChecker adapts the shared dispatch revocation store to the
// native gateway's RevocationChecker.
func revocationChecker(store dispatch.Store) gateway.RevocationChecker {
	return gateway.RevocationCheckerFunc(func(ctx context.Context, orgID, agentID string) (bool, error) {
		return dispatch.IsRevoked(ctx, store, orgID, agentID)
	})
}

func runGateway(args []string) int {
	fs := flag.NewFlagSet("gateway", flag.ContinueOnError)
	fs.SetOutput(stderr)
	help := false
	fs.BoolVar(&help, "help", false, "print CURLIX_GATEWAY_* configuration options and exit")
	fs.BoolVar(&help, "h", false, "alias for -help")
	configPath := fs.String("config", "", "curlix.yaml config file (nested schema)")
	agentListen := fs.String("agent-listen", "", "Agent listen address (overrides env/YAML)")
	controlPlaneURL := fs.String("control-plane-url", "", "Cloud Control Plane base URL (overrides env/YAML)")
	muxListen := fs.String("mux-listen", "", "public SNI mux listen address (overrides env/YAML)")
	validate := fs.Bool("validate", false, "validate configuration and exit")
	logLevel := fs.String("log-level", "", "debug | info | warn | error (overrides env/YAML)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if help {
		fmt.Fprint(stdout, gatewayHelpText)
		return 0
	}
	if err := prepareConfig(*configPath,
		map[string]string{
			"CURLIX_GATEWAY_AGENT_LISTEN":      *agentListen,
			"CURLIX_GATEWAY_CONTROL_PLANE_URL": *controlPlaneURL,
			"CURLIX_GATEWAY_MUX_LISTEN":        *muxListen,
			"CURLIX_AGENT_LOG_LEVEL":           *logLevel,
		},
		map[string]string{
			"CURLIX_GATEWAY_AGENT_LISTEN":      "cli --agent-listen",
			"CURLIX_GATEWAY_CONTROL_PLANE_URL": "cli --control-plane-url",
			"CURLIX_GATEWAY_MUX_LISTEN":        "cli --mux-listen",
			"CURLIX_AGENT_LOG_LEVEL":           "cli --log-level",
		}); err != nil {
		printConfigError(err)
		return 2
	}
	if err := validateLiveConfig(); err != nil {
		fmt.Fprintf(stderr, "curlix gateway: %v\n", err)
		return 2
	}
	if *validate {
		return printChecks(config.RoleGateway)
	}
	cfg := config.LoadGateway()
	levelVar := &slog.LevelVar{}
	levelVar.Set(skylog.ParseLevel(cfg.LogLevel))
	logger := skylog.NewDynamic(stderr, "curlix", levelVar)

	gw := gateway.New(logger)
	gw.SetRequireOrgID(cfg.RequireOrgID)
	gw.SetSNIOrgResolution(cfg.SNIOrgResolution)
	gw.SetSNIOrgSuffix(cfg.SNIOrgSuffix)
	if cfg.SNIOrgResolution {
		logger.Info("per-connection org resolution from client SNI hostname enabled")
	}
	if lim := gateway.NewConnRateLimiter(cfg.ClientConnPerMin, cfg.OrgConnPerMin); lim != nil {
		gw.SetConnRateLimiter(lim)
		logger.Info(fmt.Sprintf("client conn limits ip=%d/min org=%d/min", cfg.ClientConnPerMin, cfg.OrgConnPerMin))
	}
	if lim := gateway.NewOrgConnLimiter(cfg.OrgMaxConcurrentClients); lim != nil {
		gw.SetOrgConnLimiter(lim)
		logger.Info(fmt.Sprintf("org concurrent connection ceiling=%d", cfg.OrgMaxConcurrentClients))
	}
	if lim := gateway.NewConnRateLimiter(cfg.AgentConnPerMin, 0); lim != nil {
		gw.SetAgentConnLimiter(lim)
		logger.Info(fmt.Sprintf("agent registration attempt limit=%d/min per client IP", cfg.AgentConnPerMin))
	}
	if cfg.ControlPlaneURL != "" && cfg.ControlPlaneToken == "" {
		return gatewayFail(logger, "CURLIX_GATEWAY_CONTROL_PLANE_TOKEN is required when CURLIX_GATEWAY_CONTROL_PLANE_URL is set")
	}
	if cfg.ControlPlaneURL != "" {
		gw.SetStore(gateway.NewHTTPStore(cfg.ControlPlaneURL, cfg.SessionPath, cfg.ControlPlaneToken))
		gw.SetWireAdmitter(gateway.NewHTTPWireAdmitter(cfg.ControlPlaneURL, cfg.NativeAdmitPath, cfg.ControlPlaneToken))
		gw.SetTargetResolver(gateway.NewHTTPTargetResolver(cfg.ControlPlaneURL, cfg.NativeTargetPath, cfg.ControlPlaneToken))
		gw.SetAgentAuthVerifier(gateway.NewHTTPAgentAuthVerifier(cfg.ControlPlaneURL, cfg.AgentAuthVerifyPath, cfg.ControlPlaneToken))
		logger.Info(fmt.Sprintf("session recording -> %s%s", cfg.ControlPlaneURL, cfg.SessionPath))
		logger.Info(fmt.Sprintf("wire IP admission -> %s%s", cfg.ControlPlaneURL, cfg.NativeAdmitPath))
		logger.Info(fmt.Sprintf("wire target resolution -> %s%s", cfg.ControlPlaneURL, cfg.NativeTargetPath))
		logger.Info(fmt.Sprintf("agent bearer-token verification -> %s%s", cfg.ControlPlaneURL, cfg.AgentAuthVerifyPath))
	} else {
		logger.Warn("no CURLIX_GATEWAY_CONTROL_PLANE_URL — target resolution will fail closed for all client connections")
	}

	ctx, stop := notifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := startLiveConfigFn(ctx, config.RoleGateway, logger, logger, levelVar); err != nil {
		return gatewayFail(logger, err.Error())
	}

	// Agent/query dispatch listeners (bearer, mTLS, enroll) + optional
	// SNI mux run in this same process, enabled only when their
	// CURLIX_*/CURLIX_GATEWAY_MUX_* env is set (default off; the wire agent
	// keeps its configured listen when the mux is off). The Redis contract
	// is shared with the Python backend.
	dispatchCfg := dispatchLoadConfig()
	// Native revocation shares the dispatch revocation store (Redis hash
	// curlix:agent:revoked:v2): a revoked agent identity must not
	// register a native tunnel either, and a live tunnel is torn down.
	// Only a real Redis store counts — an in-memory store would always
	// report "not revoked". Without CURLIX_GATEWAY_REDIS_URL there is no shared
	// revocation source, so say so loudly instead of implying coverage.
	var dispatchStore dispatch.Store
	if dispatchCfg.RedisURL != "" {
		store, err := dispatchNewStore(dispatchCfg)
		if err != nil {
			return gatewayFail(logger, err.Error())
		}
		dispatchStore = store
		gw.SetRevocationChecker(revocationChecker(dispatchStore))
		logger.Info("native agent revocation enforced from shared dispatch revocation store")
	} else {
		logger.Warn("CURLIX_GATEWAY_REDIS_URL unset — native agent revocation is NOT enforced (no shared revocation store); dispatch revocation does not cover the native tunnel in this configuration")
	}
	if dispatchCfg.Enabled() {
		if dispatchCfg.MuxListen != "" {
			// Mux owns the public port; the wire agent is its internal
			// wire.* backend. Refuse a same-port config instead of
			// failing later with a bare bind error.
			if sameListenPort(dispatchCfg.MuxListen, cfg.AgentListen) {
				return gatewayFail(logger, fmt.Sprintf(
					"CURLIX_GATEWAY_MUX_LISTEN %s conflicts with CURLIX_GATEWAY_AGENT_LISTEN %s: "+
						"move the wire agent internal (e.g. CURLIX_GATEWAY_AGENT_LISTEN=:18010)",
					dispatchCfg.MuxListen, cfg.AgentListen))
			}
			dispatchCfg.NativeAgentAddr = cfg.AgentListen
		}
		store := dispatchStore
		if store == nil {
			var err error
			store, err = dispatchNewStore(dispatchCfg)
			if err != nil {
				return gatewayFail(logger, err.Error())
			}
		}
		dispatchServers, err := startDispatch(ctx, dispatch.NewService(dispatchCfg, store, logger))
		if err != nil {
			return gatewayFail(logger, err.Error())
		}
		go func() {
			<-ctx.Done()
			dispatchServers.Stop() // draining PreConnect, then GracefulStop
		}()
	}

	errs := make(chan error, 1+len(cfg.Clients))

	// The agent listener's TLS config (wiremtls.ServerConfig) still needs a CA bundle to verify
	// against for agents that DO present an mTLS client cert, even though ServeAgent also accepts
	// a bearer token (CURLIX_AGENT_KEY) from agents that present no cert at all — refuse to
	// start rather than run a listener with no CA bundle to check certs against.
	if !cfg.WireMtlsConfigured() {
		return gatewayFail(logger, "CURLIX_GATEWAY_MTLS_CA_BUNDLE_PEM is required")
	}
	agentLn, err := net.Listen("tcp", cfg.AgentListen)
	if err != nil {
		return gatewayFail(logger, err.Error())
	}
	serverCert, serverKey := cfg.WireMtlsServerCert, cfg.WireMtlsServerKey
	if len(serverCert) == 0 || len(serverKey) == 0 {
		var genErr error
		serverCert, serverKey, genErr = generateServerCert()
		if genErr != nil {
			return gatewayFail(logger, fmt.Sprintf("generating self-signed wire mTLS server cert: %v", genErr))
		}
		logger.Warn("using an EPHEMERAL self-signed wire mTLS server cert " +
			"(no CURLIX_GATEWAY_MTLS_SERVER_CERT_PEM/_KEY_PEM). Client cert verification still authenticates " +
			"agents; provide a real server cert in production so agents can verify the gateway too.")
	}
	tlsCfg, tlsErr := serverTLSConfig(serverCert, serverKey, cfg.WireMtlsCABundlePEM)
	if tlsErr != nil {
		return gatewayFail(logger, fmt.Sprintf("wire mTLS server config: %v", tlsErr))
	}
	agentLn = tls.NewListener(agentLn, tlsCfg)
	logger.Info(fmt.Sprintf("agent endpoint %s (mTLS client cert or bearer token accepted)", cfg.AgentListen))
	go func(listen func(context.Context, *gateway.Gateway, net.Listener) error) {
		errs <- listen(ctx, gw, agentLn)
	}(listenAgents)

	for _, cl := range cfg.Clients {
		cl := cl
		if cl.Addr == "" || cl.Target == "" || cl.OrgID == "" {
			return gatewayFail(logger, fmt.Sprintf("client listener missing addr/org_id/target: %+v", cl))
		}
		ln, err := net.Listen("tcp", cl.Addr)
		if err != nil {
			return gatewayFail(logger, err.Error())
		}
		if cfg.ClientProxyProtocol {
			ln = gateway.WrapProxyProtocol(ln, 0)
			logger.Info(fmt.Sprintf("client listener %s expects PROXY protocol (NLB client-IP passthrough)", cl.Addr))
		}
		logger.Info(fmt.Sprintf("client listener %s -> org %q target %q", cl.Addr, cl.OrgID, cl.Target))
		go func(listen func(context.Context, *gateway.Gateway, net.Listener, string, string) error) {
			errs <- listen(ctx, gw, ln, cl.OrgID, cl.Target)
		}(listenClients)
	}

	if len(cfg.Clients) == 0 {
		logger.Warn("no CURLIX_GATEWAY_CLIENTS configured")
	}

	select {
	case <-ctx.Done():
	case err := <-errs:
		if err != nil && !errors.Is(err, net.ErrClosed) && ctx.Err() == nil {
			return gatewayFail(logger, err.Error())
		}
	}
	return 0
}

// sameListenPort reports whether two listen addrs claim the same port
// (host part ignored: the mux and wire agent must not share a port,
// whatever interface each binds).
func sameListenPort(a, b string) bool {
	port := func(addr string) string {
		if _, p, err := net.SplitHostPort(addr); err == nil {
			return p
		}
		return addr
	}
	return port(a) == port(b)
}
