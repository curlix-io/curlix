package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"syscall"

	"github.com/curlix-io/curlix/internal/accessgrant"
	"github.com/curlix-io/curlix/internal/adminaudit"
	"github.com/curlix-io/curlix/internal/agent"
	"github.com/curlix-io/curlix/internal/agent/dbexec"
	"github.com/curlix-io/curlix/internal/agent/dbquery"
	"github.com/curlix-io/curlix/internal/agent/k8sexec"
	"github.com/curlix-io/curlix/internal/agent/k8stoken"
	"github.com/curlix-io/curlix/internal/agent/nativeproxy"
	"github.com/curlix-io/curlix/internal/agent/querytransport"
	"github.com/curlix-io/curlix/internal/agent/transport"
	"github.com/curlix-io/curlix/internal/analyzer"
	"github.com/curlix-io/curlix/internal/approver"
	"github.com/curlix-io/curlix/internal/config"
	"github.com/curlix-io/curlix/internal/grpclistener"
	"github.com/curlix-io/curlix/internal/httplistener"
	"github.com/curlix-io/curlix/internal/identity"
	"github.com/curlix-io/curlix/internal/labeller"
	skylog "github.com/curlix-io/curlix/internal/log"
	"github.com/curlix-io/curlix/internal/mask"
	"github.com/curlix-io/curlix/internal/mcplistener"
	"github.com/curlix-io/curlix/internal/rdpproxy"
	"github.com/curlix-io/curlix/internal/recording"
	"github.com/curlix-io/curlix/internal/sqllistener"
	"github.com/curlix-io/curlix/internal/sshproxy"
	"github.com/curlix-io/curlix/internal/wasmplugin"
)

// agentHelpText covers the CURLIX_AGENT_* env vars most customers need. It is a curated
// subset — see internal/config/config.go (Agent, NativeProxy, Labeller structs) for the full set.
// Canonical CURLIX_AGENT_* names only.
const agentHelpText = `curlix agent — Curlix Agent: call-home to the Curlix Gateway,
local k8s tool exec, optional Query dispatch, optional native protocol proxy,
optional path labelling. One key: CURLIX_AGENT_KEY.

Configuration: --config <yaml> (or CURLIX_AGENT_CONFIG), CURLIX_AGENT_* env vars,
or CLI flags (--org-id, --agent-id, --gateway-addr,
--listen, --upstream, --db-type, --mode, --mask-mode, --log-level). Precedence:
CLI > env > YAML > defaults. Common env vars:

  CURLIX_AGENT_KEY               one DSN (curlix://org:token@host?agent_id=...)
  --config ./curlix.yaml              standalone curlix.yaml config (nested schema)
  --validate                          validate configuration and exit
  CURLIX_AGENT_GATEWAY           gateway host:port override (endpoint in key, port 8010)
  CURLIX_AGENT_ORG_ID            tenant id
  CURLIX_AGENT_ID                stable instance id
  CURLIX_AGENT_CA_BUNDLE_PEM     gateway CA public cert (mTLS)
  CURLIX_AGENT_K8S_KUBECONFIG    kubeconfig path (opt-in k8s tool exec)
  CURLIX_AGENT_GATEWAY_ADDR    Gateway dispatch host:port (gateway.curlix.io:8010)

  Native protocol proxy (same process; set upstream to enable listener mode)
    CURLIX_AGENT_UPSTREAM        upstream database host:port
    CURLIX_AGENT_DB_TYPE         postgres (default) | mysql | mongodb
    CURLIX_AGENT_LISTEN          local listen address (default varies by DB type)
    CURLIX_AGENT_MODE            listener (default) | tunnel
    CURLIX_AGENT_NATIVE_GATEWAY    gateway target in tunnel mode
    CURLIX_AGENT_MASK_MODE       strict (default) | best-effort | off
    CURLIX_AGENT_PII_OVERLAY     inline JSON column overlay map

  Managed-agent HTTP listener (YAML agent.httpListeners; see docs/http-listener.md)
    Agent REST proxy: caller token -> agent identity, safety rules
    (read-only / write hold / write block), JSON response masking,
    approval-id return for held writes (local approvals), audit to stdout.

  SQL listeners (YAML agent.sqlListeners; see docs/sql-listeners.md)
    Statement-gated listeners for clickhouse (HTTP interface), oracle
    (REST SQL endpoint), and spanner (REST executeSql): client token,
    writes blocked/held/allowed, statement-gate hold/block thresholds,
    response masking, payload-free audit to stdout.

  Generic gRPC proxy (YAML agent.grpcListeners; see docs/grpc-listener.md)
    Agent proxy for any gRPC service: caller token, method
    safety rules (read-only / write hold / write block), protobuf
    response masking, local approvals, audit to stdout.

  Governed MCP listener (YAML agent.mcpListeners; see docs/mcp-listener.md)
    MCP tool proxy: caller token -> agent identity, tool policy
    (allow / block / hold, default block), exact-call approvals (local
    approver or signed Slack buttons; approval arms one identical retry),
    response masking, audit to stdout with no payload.
  Governed SSH / RDP listeners + plugins (YAML
  agent.sshListeners / agent.rdpListeners, top-level plugins: or
  agent.plugins:; see docs/ssh-rdp-wasm.md)
    SSH proxy: caller key/password auth, command safety rules and
    approval holds, session recording. RDP proxy: connection-request
    policy and session metadata recording. Plugins: sandboxed wasm
    safety rule/masking/judge hooks (sha256-pinned) and http/grpc
    judge endpoints (redacted metadata only), fail-closed per
    on_error deny/hold.

  Session recording + access grants (YAML agent.recording /
  agent.accessGrants; see docs/recording-and-grants.md)
    Redacted hash-chained recording of governed calls with replay
    (curlix recording list|show|verify|prune) and time-bound access
    grants (curlix grants request|list|approve|reject|revoke).

  SAML login + SCIM provisioning (YAML agent.auth; see docs/identity.md)
    SP metadata / login redirect / signed-assertion ACS with group RBAC,
    SCIM user/group provisioning with an {env:}/{file:} bearer token.
    Audit records carry identity IDs only.

  Path labelling (optional; starts when DSN + LLM endpoint + label URL are set)
    CURLIX_AGENT_LABELLER_DSN, CURLIX_AGENT_LABELLER_TABLES,
    CURLIX_AGENT_LABELLER_LLM_ENDPOINT, CURLIX_AGENT_PATH_LABEL_URL

Exhaustive list: internal/config/config.go.
`

// logConnectivitySummary logs, once at startup, exactly which host each configured outbound
// channel resolved to and whether a CA bundle is set for it -- never the CA/token contents
// themselves, only presence and target. This process can dial up to three independent gateways
// (agent, Query, wire-proxy tunnel) that each need their OWN correct host+CA pairing; a
// misconfiguration where one channel's CA bundle is used to validate a DIFFERENT channel's host
// produces an identical-looking "x509: certificate signed by unknown authority" regardless of
// which channel is actually broken. Printing the resolved wiring up front turns "which of these
// three hosts is actually wrong" from a debugging session into a one-line read.
func logConnectivitySummary(cfg config.Agent, logger *slog.Logger) {
	logger.Info("agent call-home",
		"gateway_addr", orNotConfigured(cfg.GatewayAddr),
		"org_id", cfg.TenantID,
		"agent_id", cfg.AgentID,
		"bearer_mode", cfg.ReusableAgentKeyConfigured(),
		"ca_bundle_configured", len(cfg.CABundle) > 0,
	)
	if cfg.QueryEnabled() {
		logger.Info("query call-home",
			"gateway_addr", orNotConfigured(cfg.QueryGateway),
			"agent_id", cfg.QueryAgentID,
			"bearer_mode", cfg.ReusableAgentKeyConfigured(),
			"ca_bundle_configured", len(cfg.CABundle) > 0,
		)
	}
	if cfg.NativeProxyEnabled() {
		wp := cfg.NativeProxy
		logger.Info("wire-proxy tunnel",
			"mode", wp.Mode,
			"gateway_addr", orNotConfigured(wp.GatewayAddr),
			"bearer_mode", wp.ReusableAgentKeyConfigured(),
			"ca_bundle_configured", len(wp.CABundle) > 0,
			"wire_mtls_ca_bundle_configured", len(wp.WireMtlsCABundlePEM) > 0,
		)
	}
}

func orNotConfigured(s string) string {
	if s == "" {
		return "(not configured)"
	}
	return s
}

// runner is the blocking Run(ctx) shape shared by the call-home transports.
type runner interface {
	Run(context.Context) error
}

// Seams for the blocking subsystems runAgent wires together. Production
// values are the real implementations; tests substitute fakes that record
// their config and return a chosen error (or block on ctx) so wiring,
// goroutine error logging, and exit codes are exercised deterministically
// without dialing a gateway or binding a listener.
var (
	labellerRun     = labeller.Run
	nativeTunnelRun = func(ctx context.Context, cfg config.NativeProxy, logger *slog.Logger, plugins *wasmplugin.Set) error {
		return nativeproxy.RunTunnel(ctx, cfg, nativeproxy.Deps{Plugins: plugins}, logger)
	}
	nativeListenerRun = func(ctx context.Context, cfg config.NativeProxy, logger *slog.Logger, plugins *wasmplugin.Set) error {
		return nativeproxy.RunListener(ctx, cfg, logger, plugins)
	}
	k8sAPIListenerRun = nativeproxy.RunK8sAPIListener
	httpListenersRun  = func(ctx context.Context, cfgs []httplistener.Config, opts httplistener.Options) error {
		return httplistener.RunAllOpts(ctx, cfgs, opts)
	}
	grpcListenersRun  = grpclistener.RunAll
	sqlListenersRun   = sqllistener.RunAllOpts
	mcpListenersRun   = mcplistener.RunAll
	sshListenersRun   = sshproxy.RunAll
	rdpListenersRun   = rdpproxy.RunAll
	pluginsLoad       = wasmplugin.LoadSet
	grantsServe       = func(ctx context.Context, svc *accessgrant.Service) error { return svc.Serve(ctx) }
	authServerRun     = identity.RunAuthServer
	newQueryTransport = func(cfg querytransport.Config, logger *slog.Logger) runner {
		return querytransport.New(cfg, logger)
	}
	newAgentTransport = func(cfg transport.Config, reg *agent.Registry, logger *slog.Logger) runner {
		return transport.New(cfg, reg, logger)
	}
)

func runAgent(args []string) int { return runAgentMode(args, false) }

// runSidecar runs the default Sidecar role: the same local listener
// engine as the Agent's listener mode, with no Gateway call-home, no
// control plane, and no agent identity. Configuration that belongs to
// the Agent+Gateway fallback is rejected fail-closed (see
// config.Doctor RoleSidecar checks) instead of silently changing mode.
func runSidecar(args []string) int { return runAgentMode(args, true) }

func runAgentMode(args []string, sidecar bool) int {
	roleName := "agent"
	if sidecar {
		roleName = "sidecar"
	}
	fs := flag.NewFlagSet(roleName, flag.ContinueOnError)
	fs.SetOutput(stderr)
	help := false
	fs.BoolVar(&help, "help", false, "print CURLIX_AGENT_* configuration options and exit")
	fs.BoolVar(&help, "h", false, "alias for -help")
	configPath := fs.String("config", "", "curlix.yaml config file (nested schema)")
	orgID := fs.String("org-id", "", "organization id (overrides env/YAML)")
	agentID := fs.String("agent-id", "", "stable Agent id (overrides env/YAML)")
	gatewayAddr := fs.String("gateway-addr", "", "Gateway call-home host:port (overrides env/YAML)")
	listen := fs.String("listen", "", "native proxy listen address (overrides env/YAML)")
	upstream := fs.String("upstream", "", "upstream database host:port (overrides env/YAML)")
	dbType := fs.String("db-type", "", "postgres | mysql | mongodb (overrides env/YAML)")
	mode := fs.String("mode", "", "listener | tunnel (overrides env/YAML)")
	maskMode := fs.String("mask-mode", "", "strict | best-effort | off (overrides env/YAML)")
	validate := fs.Bool("validate", false, "validate configuration and exit")
	printEffective := fs.Bool("print-effective-config", false, "print local YAML vs central vs merged config (secrets redacted) and exit; Sidecar only")
	centralConfig := fs.String("central-config", "", "central config JSON file to preview with --print-effective-config")
	logLevel := fs.String("log-level", "", "debug | info | warn | error (overrides env/YAML)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *printEffective {
		return runPrintEffectiveConfig(sidecar, *configPath, *centralConfig)
	}
	if help {
		if sidecar {
			fmt.Fprint(stdout, sidecarHelpText)
		} else {
			fmt.Fprint(stdout, agentHelpText)
		}
		return 0
	}
	if err := prepareConfig(*configPath,
		map[string]string{
			"CURLIX_AGENT_ORG_ID": *orgID, "CURLIX_AGENT_ID": *agentID,
			"CURLIX_AGENT_AGENT_ID": *agentID, "CURLIX_AGENT_GATEWAY": *gatewayAddr,
			"CURLIX_AGENT_LISTEN": *listen, "CURLIX_AGENT_UPSTREAM": *upstream,
			"CURLIX_AGENT_DB_TYPE": *dbType, "CURLIX_AGENT_MODE": *mode,
			"CURLIX_AGENT_MASK_MODE": *maskMode, "CURLIX_AGENT_LOG_LEVEL": *logLevel,
		},
		map[string]string{
			"CURLIX_AGENT_ORG_ID": "cli --org-id", "CURLIX_AGENT_ID": "cli --agent-id",
			"CURLIX_AGENT_AGENT_ID": "cli --agent-id", "CURLIX_AGENT_GATEWAY": "cli --gateway-addr",
			"CURLIX_AGENT_LISTEN": "cli --listen", "CURLIX_AGENT_UPSTREAM": "cli --upstream",
			"CURLIX_AGENT_DB_TYPE": "cli --db-type", "CURLIX_AGENT_MODE": "cli --mode",
			"CURLIX_AGENT_MASK_MODE": "cli --mask-mode", "CURLIX_AGENT_LOG_LEVEL": "cli --log-level",
		}); err != nil {
		printConfigError(err)
		return 2
	}
	if sidecar {
		// Fail closed before binding any listener: gateway/control-plane
		// identity, tunnel/query dispatch, RDP, recording/replay,
		// access grants, and identity config belong to the
		// Agent+Gateway fallback (config.Doctor sidecar checks).
		failed := false
		for _, c := range config.Doctor(config.RoleSidecar) {
			if c.Status == "error" {
				fmt.Fprintf(stderr, "curlix sidecar: %s: %s\n", c.Name, c.Detail)
				failed = true
			}
		}
		if failed {
			return 2
		}
	}
	cfg := config.LoadAgent()
	config.NormalizeAgent(&cfg)
	levelVar := &slog.LevelVar{}
	levelVar.Set(skylog.ParseLevel(cfg.LogLevel))
	logger := skylog.NewDynamic(stderr, "curlix-"+roleName, levelVar)
	// Admin/audit knobs (admin:/audit: YAML, carried as
	// CURLIX_AGENT_ADMIN_AUDIT). Absent = existing stdout audit and
	// no admin surface. The sink is not opened for --validate.
	adminAuditCfg, err := adminaudit.ParseConfig(config.LookupEnv(config.AdminAuditEnvKey))
	if err != nil {
		fmt.Fprintf(stderr, "curlix %s: %v\n", roleName, err)
		return 2
	}
	var auditSink *adminaudit.Sink
	if adminAuditCfg.Enabled() && !*validate {
		auditSink, err = adminaudit.NewSink(adminAuditCfg, stdout)
		if err != nil {
			fmt.Fprintf(stderr, "curlix %s: %v\n", roleName, err)
			return 2
		}
		defer auditSink.Close()
		if adminAuditCfg.FailOpen {
			logger.Warn("audit.fail_open is true: audit write failures will drop records instead of blocking")
		}
	}
	auditLoggerFor := func(component string) *slog.Logger {
		if auditSink != nil {
			return auditSink.Logger(component, skylog.ParseLevel(cfg.LogLevel))
		}
		return slog.New(slog.NewJSONHandler(stdout, &slog.HandlerOptions{Level: levelVar})).With("component", component)
	}
	auditLogger := auditLoggerFor("curlix-access-grants")
	httpListeners, err := httplistener.ParseConfigs(config.LookupEnv("CURLIX_AGENT_HTTP_LISTENERS"))
	if err != nil {
		fmt.Fprintf(stderr, "curlix agent: %v\n", err)
		return 2
	}
	grpcListeners, err := grpclistener.ParseConfigs(config.LookupEnv("CURLIX_AGENT_GRPC_LISTENERS"))
	if err != nil {
		fmt.Fprintf(stderr, "curlix agent: %v\n", err)
		return 2
	}
	mcpListeners, err := mcplistener.ParseConfigs(config.LookupEnv("CURLIX_AGENT_MCP_LISTENERS"))
	if err != nil {
		fmt.Fprintf(stderr, "curlix agent: %v\n", err)
		return 2
	}
	sqlListeners, err := sqllistener.ParseConfigs(config.LookupEnv("CURLIX_AGENT_SQL_LISTENERS"))
	if err != nil {
		fmt.Fprintf(stderr, "curlix agent: %v\n", err)
		return 2
	}
	sshListeners, err := sshproxy.ParseConfigs(config.LookupEnv("CURLIX_AGENT_SSH_LISTENERS"))
	if err != nil {
		fmt.Fprintf(stderr, "curlix agent: %v\n", err)
		return 2
	}
	rdpListeners, err := rdpproxy.ParseConfigs(config.LookupEnv("CURLIX_AGENT_RDP_LISTENERS"))
	if err != nil {
		fmt.Fprintf(stderr, "curlix agent: %v\n", err)
		return 2
	}
	pluginCfgs, err := wasmplugin.ParseConfigs(config.LookupEnv("CURLIX_AGENT_PLUGINS"))
	if err != nil {
		fmt.Fprintf(stderr, "curlix agent: %v\n", err)
		return 2
	}
	// Model risk analyzer (analyzer:) + approver routing
	// (approvers:): parsed once, shared by MCP/SQL listeners; the
	// native gate parses the same resolved blocks itself. A bad
	// block is a startup error, never silently off.
	modelRuntime, err := analyzer.ParseRuntimeConfig(cfg.NativeProxy.AnalyzerJSON, cfg.NativeProxy.AnalyzerAPIKey)
	if err != nil {
		fmt.Fprintf(stderr, "curlix agent: %v\n", err)
		return 2
	}
	approverRouting, err := approver.ParseConfig(cfg.NativeProxy.ApproversJSON)
	if err != nil {
		fmt.Fprintf(stderr, "curlix agent: %v\n", err)
		return 2
	}
	recorder, grants, err := buildRecordingAndGrants(auditLogger)
	if err != nil {
		fmt.Fprintf(stderr, "curlix agent: %v\n", err)
		return 2
	}
	authConfig, err := identity.ParseAuthConfig(config.LookupEnv("CURLIX_AGENT_AUTH"))
	if err != nil {
		fmt.Fprintf(stderr, "curlix agent: %v\n", err)
		return 2
	}
	if err := validateLiveConfig(); err != nil {
		fmt.Fprintf(stderr, "curlix %s: %v\n", roleName, err)
		return 2
	}
	if *validate {
		role := config.RoleAgent
		if sidecar {
			role = config.RoleSidecar
		}
		if rc := printChecks(role); rc != 0 {
			return rc
		}
		fmt.Fprintf(stdout, "valid %s config: gateway=%s native_proxy=%t mask_mode=%s http_listeners=%d grpc_listeners=%d mcp_listeners=%d sql_listeners=%d ssh_listeners=%d rdp_listeners=%d plugins=%d recording=%t access_grants=%t auth=%t admin_audit=%t\n", roleName, orNotConfigured(cfg.GatewayAddr), cfg.NativeProxyEnabled(), cfg.NativeProxy.MaskMode, len(httpListeners), len(grpcListeners), len(mcpListeners), len(sqlListeners), len(sshListeners), len(rdpListeners), len(pluginCfgs), recorder != nil, grants != nil, authConfig != nil, adminAuditCfg.Enabled())
		return 0
	}
	ctx, stop := notifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := startLiveConfigFn(ctx, roleName, logger, auditLoggerFor("curlix-config"), levelVar); err != nil {
		fmt.Fprintf(stderr, "curlix %s: %v\n", roleName, err)
		return 2
	}
	if auditSink != nil && !adminAuditCfg.FailOpen {
		// Fail closed: an audit write failure stops serving
		// instead of running unaudited (audit.fail_open: false).
		auditSink.OnFailure = func(err error) {
			logger.Error("audit write failed; stopping (audit.fail_open is false)", "error", err)
			stop()
		}
	}
	if adminAuditCfg != nil && adminAuditCfg.AdminEnabled {
		adminSrv := adminaudit.NewServer(adminAuditCfg, auditSink, func() any {
			fields := config.ResolvedFields()
			rows := make([]map[string]string, 0, len(fields))
			for _, f := range fields {
				rows = append(rows, map[string]string{"name": f.Name, "value": f.Value, "source": f.Source})
			}
			return rows
		})
		go func() {
			if err := adminSrv.Serve(ctx); err != nil && ctx.Err() == nil {
				logger.Error("admin surface ended", "error", err)
				stop()
			}
		}()
	}
	// Optional fleet enrollment (control_plane block, Sidecar and Agent):
	// outbound enroll/heartbeat/config pull in the background. The
	// listeners below never wait on it and keep serving standalone
	// if the control plane is unreachable.
	{
		names := func(n int, name func(int) string) []string {
			out := make([]string, 0, n)
			for i := 0; i < n; i++ {
				out = append(out, name(i))
			}
			return out
		}
		startFleet(ctx, sidecar, cfg,
			names(len(httpListeners), func(i int) string { return httpListeners[i].Name }),
			names(len(mcpListeners), func(i int) string { return mcpListeners[i].Name }),
			names(len(sshListeners), func(i int) string { return sshListeners[i].Name }),
			logger)
	}
	// Plugins (plugins:/agent.plugins:): loaded at startup, before
	// any governed listener starts, so a broken or hash-mismatched
	// plugin is a startup error — never a silent policy gap on the
	// SSH, native database, or SQL listener paths that judge with
	// them.
	var plugins *wasmplugin.Set
	if len(pluginCfgs) > 0 {
		plugins, err = pluginsLoad(ctx, pluginCfgs)
		if err != nil {
			fmt.Fprintf(stderr, "curlix agent: %v\n", err)
			return 2
		}
		defer plugins.Close(ctx)
	}
	logConnectivitySummary(cfg, logger)
	if recorder != nil {
		if removed, err := recorder.Prune(); err != nil {
			logger.Error("session recording retention prune failed", "error", err)
		} else if removed > 0 {
			logger.Info("session recording retention pruned", "sessions_removed", removed)
		}
	}
	if grants != nil {
		go func(serve func(context.Context, *accessgrant.Service) error) {
			if err := serve(ctx, grants); err != nil && ctx.Err() == nil {
				logger.Error("access grant admin api ended", "error", err)
				stop()
			}
		}(grantsServe)
	}
	masker := nativeproxy.BuildMasker(cfg.NativeProxy)
	if lc := config.LoadLabeller(); lc.DSN != "" && lc.LLMEndpoint != "" && lc.PathLabelURL != "" {
		go func(run func(context.Context, config.Labeller, *slog.Logger) error) {
			if err := run(ctx, lc, logger); err != nil && ctx.Err() == nil {
				logger.Error("path labelling ended", "error", err)
			}
		}(labellerRun)
	}

	if cfg.NativeProxyEnabled() {
		wp := cfg.NativeProxy
		go func(tunnel, listener func(context.Context, config.NativeProxy, *slog.Logger, *wasmplugin.Set) error) {
			var err error
			switch wp.Mode {
			case config.ModeTunnel:
				err = tunnel(ctx, wp, logger, plugins)
			default:
				err = listener(ctx, wp, logger, plugins)
			}
			if err != nil && ctx.Err() == nil {
				// Fail closed: a dead listener must not leave a
				// partial surface serving the other resources.
				logger.Error("wire proxy ended", "error", err)
				stop()
			}
		}(nativeTunnelRun, nativeListenerRun)
	}

	// Standalone in-cluster K8s API proxy listener — independent of NativeProxy.Mode above (can run
	// alongside a DB wire tunnel, or on its own with no NativeProxy config at all). See
	// docs/design/kubernetes-access-broker.md §11.1.
	if cfg.NativeProxy.K8sAPIListenAddr != "" {
		go func(run func(context.Context, config.NativeProxy, *slog.Logger) error) {
			if err := run(ctx, cfg.NativeProxy, logger); err != nil && ctx.Err() == nil {
				logger.Error("k8s API listener ended", "error", err)
				stop()
			}
		}(k8sAPIListenerRun)
	}

	// Managed-agent HTTP listeners (agent.httpListeners): agent REST proxy
	// with caller identity, safety rules, response masking, local approvals.
	// Audit records go to stdout (one JSON record per decision, no payloads).
	if len(httpListeners) > 0 {
		auditLogger := auditLoggerFor("curlix-http-listener")
		go func(run func(context.Context, []httplistener.Config, httplistener.Options) error) {
			opts := httplistener.Options{Audit: auditLogger, Recorder: recorder, Grants: grants}
			if err := run(ctx, httpListeners, opts); err != nil && ctx.Err() == nil {
				logger.Error("http listener ended", "error", err)
				stop()
			}
		}(httpListenersRun)
	}

	// Generic gRPC proxy listeners (agent.grpcListeners): caller
	// identity, method safety rules, response masking, local approvals.
	if len(grpcListeners) > 0 {
		auditLogger := auditLoggerFor("curlix-grpc-listener")
		go func(run func(context.Context, []grpclistener.Config, grpclistener.Options) error) {
			opts := grpclistener.Options{Audit: auditLogger, Recorder: recorder, Grants: grants}
			if err := run(ctx, grpcListeners, opts); err != nil && ctx.Err() == nil {
				logger.Error("grpc listener ended", "error", err)
				stop()
			}
		}(grpcListenersRun)
	}

	// Governed MCP listeners (agent.mcpListeners): tool policy, exact-call
	// approvals (local, Slack, or Teams), response masking. Audit records go to
	// stdout (one JSON record per decision, no payload).
	if len(mcpListeners) > 0 {
		auditLogger := auditLoggerFor("curlix-mcp-listener")
		go func(run func(context.Context, []mcplistener.Config, mcplistener.Options) error) {
			opts := mcplistener.Options{Audit: auditLogger, Recorder: recorder, Grants: grants, Model: modelRuntime, ApproverRouting: approverRouting}
			if err := run(ctx, mcpListeners, opts); err != nil && ctx.Err() == nil {
				logger.Error("mcp listener ended", "error", err)
				stop()
			}
		}(mcpListenersRun)
	}

	// SQL listeners (agent.sqlListeners): statement-gated clickhouse /
	// oracle / spanner HTTP-REST interfaces. Audit records go to
	// stdout (one JSON record per decision, hash + score only);
	// statement-gate decisions also land in the session recording.
	if len(sqlListeners) > 0 {
		auditLogger := auditLoggerFor("curlix-sql-listener")
		go func(run func(context.Context, []sqllistener.Config, sqllistener.Options) error) {
			opts := sqllistener.Options{Audit: auditLogger, Recorder: recorder, Plugins: plugins, Model: modelRuntime, ApproverRouting: approverRouting}
			if err := run(ctx, sqlListeners, opts); err != nil && ctx.Err() == nil {
				logger.Error("sql listener ended", "error", err)
				stop()
			}
		}(sqlListenersRun)
	}

	// Governed SSH listeners (agent.sshListeners): caller auth,
	// command safety rules/holds, plugin hooks, session recording.
	if len(sshListeners) > 0 {
		auditLogger := auditLoggerFor("curlix-ssh-listener")
		go func(run func(context.Context, []sshproxy.Config, sshproxy.Options) error) {
			opts := sshproxy.Options{Audit: auditLogger, Recorder: recorder, Plugins: plugins}
			if err := run(ctx, sshListeners, opts); err != nil && ctx.Err() == nil {
				logger.Error("ssh listener ended", "error", err)
				stop()
			}
		}(sshListenersRun)
	}

	// Governed RDP listeners (agent.rdpListeners): connection-request
	// policy plus session metadata audit/recording.
	if len(rdpListeners) > 0 {
		auditLogger := auditLoggerFor("curlix-rdp-listener")
		go func(run func(context.Context, []rdpproxy.Config, rdpproxy.Options) error) {
			opts := rdpproxy.Options{Audit: auditLogger, Recorder: recorder}
			if err := run(ctx, rdpListeners, opts); err != nil && ctx.Err() == nil {
				logger.Error("rdp listener ended", "error", err)
				stop()
			}
		}(rdpListenersRun)
	}

	// SAML login + SCIM provisioning (agent.auth): identity audit
	// records (IDs only) go to stdout, like HTTP listener audit.
	if authConfig != nil {
		auditLogger := auditLoggerFor("curlix-identity")
		go func(run func(context.Context, identity.AuthConfig, *slog.Logger) error) {
			if err := run(ctx, *authConfig, auditLogger); err != nil && ctx.Err() == nil {
				logger.Error("identity auth ended", "error", err)
				stop()
			}
		}(authServerRun)
	}

	reg := agent.NewRegistry()
	execTargets := dbquery.MergeWireTargets(dbquery.ParseTargets(cfg.QueryTargetsJSON), cfg.NativeProxy.Targets)
	registerQuery(ctx, cfg, execTargets, reg, masker, logger)

	if cfg.GatewayAddr == "" {
		if cfg.NativeProxyEnabled() || cfg.QueryEnabled() || cfg.NativeProxy.K8sAPIListenAddr != "" || len(httpListeners) > 0 || len(grpcListeners) > 0 || len(mcpListeners) > 0 || len(sqlListeners) > 0 || len(sshListeners) > 0 || len(rdpListeners) > 0 || grants != nil || authConfig != nil || (adminAuditCfg != nil && adminAuditCfg.AdminEnabled) {
			<-ctx.Done()
			return 0
		}
		// Sidecar never reaches here: the Doctor gate above requires a
		// listener, and a listener keeps the process waiting above.
		logger.Error("set CURLIX_AGENT_KEY (or CURLIX_AGENT_GATEWAY) to the Curlix Gateway address")
		return 1
	}

	// Kubernetes access is opt-in: only registered when a kubeconfig/context is configured
	// (external-agent mode — see docs/design/kubernetes-access-broker.md §8.2. In-cluster
	// deployment with a bound ServiceAccount needs no kubeconfig and can enable this the same way
	// once that story is scoped).
	if cfg.K8sKubeconfig != "" || cfg.K8sContext != "" {
		k8sexec.Register(reg, k8sexec.Options{
			Kubeconfig: cfg.K8sKubeconfig,
			Context:    cfg.K8sContext,
			KubectlBin: cfg.K8sBinary,
		})
		// Phase 2 (docs/design/kubernetes-access-broker.md §4/§7): per-session TokenRequest
		// minting, same opt-in gate as k8sexec above — reuses the same kubeconfig/context/binary,
		// no new config surface.
		k8stoken.Register(reg, k8stoken.Options{
			Kubeconfig: cfg.K8sKubeconfig,
			Context:    cfg.K8sContext,
			KubectlBin: cfg.K8sBinary,
		})
	}

	client := newAgentTransport(transport.Config{
		Target:            cfg.GatewayAddr,
		TenantID:          cfg.TenantID,
		AgentID:           cfg.AgentID,
		Token:             cfg.Token,
		Insecure:          cfg.Insecure,
		Reconnect:         true,
		ForceBearer:       cfg.ReusableAgentKeyConfigured(),
		CABundlePEM:       cfg.CABundle,
		TLSDir:            cfg.TLSDir,
		IdentitySecretARN: cfg.IdentitySecretARN,
		EnrollTarget:      cfg.EnrollTarget,
		EnrollToken:       cfg.EnrollToken,
		TrustDomain:       cfg.TrustDomain,
		Targets:           execTargets,
		IamAuthEnabled:    cfg.IamAuthEnabled,
		IamEnrollURL:      cfg.IamEnrollURL,
		SpireSocketPath:   cfg.NativeProxy.SpireSocketPath,
	}, reg, logger)

	if err := client.Run(ctx); err != nil && ctx.Err() == nil {
		logger.Error(err.Error())
		return 1
	}
	return 0
}

// registerQuery wires up the Query subsystems: the db_query_* one-shot exec tools
// (registered on reg, dispatched over the agent-gateway transport already running above) and
// the second, independent Query Gateway dial for Query's own dispatch. Always compiled in;
// dormant unless cfg.QueryEnabled() (CURLIX_AGENT_GATEWAY_ADDR set).
func registerQuery(ctx context.Context, cfg config.Agent, execTargets []dbquery.Target, reg *agent.Registry, masker mask.Masker, logger *slog.Logger) {
	dbexec.Register(reg, dbexec.Options{
		Targets:          execTargets,
		FallbackUser:     cfg.QueryDBUser,
		FallbackPassword: cfg.QueryDBPassword,
		Masker:           masker,
		OrgID:            cfg.TenantID,
	})
	dbexec.RegisterMigration(reg, dbexec.MigrationOptions{
		Targets:          execTargets,
		FallbackUser:     cfg.QueryDBUser,
		FallbackPassword: cfg.QueryDBPassword,
	})

	if !cfg.QueryEnabled() {
		return
	}
	queryCfg := querytransport.Config{
		Target:            cfg.QueryGateway,
		TenantID:          cfg.TenantID,
		AgentID:           cfg.QueryAgentID,
		Token:             cfg.Token,
		Insecure:          cfg.Insecure,
		Reconnect:         true,
		ForceBearer:       cfg.ReusableAgentKeyConfigured(),
		MaxSessions:       cfg.QueryMaxSessions,
		Targets:           querytransport.ParseTargets(cfg.QueryTargetsJSON),
		DBUser:            cfg.QueryDBUser,
		DBPassword:        cfg.QueryDBPassword,
		Masker:            masker,
		CABundlePEM:       cfg.CABundle,
		TLSDir:            cfg.QueryTLSDir,
		IdentitySecretARN: cfg.QueryIdentitySecretARN,
		EnrollTarget:      cfg.QueryEnrollGateway,
		EnrollToken:       cfg.QueryEnrollmentToken,
		TrustDomain:       cfg.QueryTrustDomain,
		IamAuthEnabled:    cfg.IamAuthEnabled,
		IamEnrollURL:      cfg.IamEnrollURL,
	}
	if queryCfg.TLSDir == "" {
		queryCfg.TLSDir = cfg.TLSDir
	}
	if queryCfg.EnrollToken == "" {
		queryCfg.EnrollToken = cfg.EnrollToken
	}
	go func(newTransport func(querytransport.Config, *slog.Logger) runner) {
		if err := newTransport(queryCfg, logger).Run(ctx); err != nil && ctx.Err() == nil {
			logger.Error("query gateway ended", "error", err)
		}
	}(newQueryTransport)
}

// buildRecordingAndGrants parses agent.recording / agent.accessGrants
// (carried as JSON env values) and builds the shared services. Nil
// recorder/grants mean the feature is disabled. A malformed config
// is a startup error (fail closed rather than running unrecorded or
// ungranted when the operator asked for either).
func buildRecordingAndGrants(audit *slog.Logger) (*recording.Store, *accessgrant.Service, error) {
	recordingCfg, err := recording.ParseConfig(config.LookupEnv("CURLIX_AGENT_RECORDING"))
	if err != nil {
		return nil, nil, err
	}
	var recorder *recording.Store
	if recordingCfg != nil {
		recorder, err = recording.NewStore(*recordingCfg, nil)
		if err != nil {
			return nil, nil, err
		}
	}
	grantsCfg, err := accessgrant.ParseConfig(config.LookupEnv("CURLIX_AGENT_ACCESS_GRANTS"))
	if err != nil {
		return nil, nil, err
	}
	var grants *accessgrant.Service
	if grantsCfg != nil {
		grants, err = accessgrant.New(*grantsCfg, accessgrant.Options{Audit: audit, Recorder: recorder})
		if err != nil {
			return nil, nil, err
		}
	}
	return recorder, grants, nil
}
