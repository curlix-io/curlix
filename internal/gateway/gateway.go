// Package gateway is the relay-side Curlix Gateway control plane. Agents dial in (egress-only) and
// register the database targets they can reach; native clients connect to gateway listeners and the
// gateway relays their bytes over the registered agent's tunnel. The gateway does not inspect or
// mask payloads: client requests are relayed as supplied, and the agent applies configured masking
// only to supported, successfully parsed database result values. Unsupported or unparseable
// best-effort response paths may still traverse the gateway unchanged.
//
// State that must outlive a process (sessions, audit, leases) belongs in an external control plane,
// which the gateway reports to as the single writer — see CONTRACT.md. This package owns the
// in-memory agent registry and the relay; durable session/lease recording plugs in behind the
// Store interface.
package gateway

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/curlix-io/curlix/internal/tunnel"
	"github.com/curlix-io/curlix/internal/wiremtls"
)

// ErrNoAgent is returned when no registered agent can serve a requested target.
var ErrNoAgent = errors.New("gateway: no agent registered for target")

// ErrMissingOrgID is returned when an agent or relay path lacks organization_id.
var ErrMissingOrgID = errors.New("gateway: missing organization_id")

const storeTimeout = 5 * time.Second

// heartbeatEvery is the gateway->agent heartbeat interval. A const,
// passed explicitly to agentHeartbeatLoop: tests use a short interval
// without mutating shared state a live heartbeat goroutine may read.
const heartbeatEvery = tunnel.IdleTimeout / 3

// Seams for otherwise-unreachable error branches in tests.
var (
	marshalJSON    = json.Marshal
	newHTTPRequest = http.NewRequestWithContext
	randRead       = rand.Read
)

// replayQueueSize bounds buffered replay events awaiting the control
// plane. Emission policy (documented in store.go ReplayStore): fail-soft
// buffered FIFO — enqueue never blocks governed traffic; a full queue or
// a rejected/failed ingest drops the event, increments ReplayDropped,
// and logs. One worker preserves enqueue order per session.
const replayQueueSize = 1024

// Gateway holds the live agent registry and relays client connections over agent tunnels.
type Gateway struct {
	log               *slog.Logger
	store             Store
	admitter          WireAdmitter
	resolver          TargetResolver
	agentAuthVerifier AgentAuthVerifier
	requireOrgID      bool
	connLimiter       ConnRateLimiter
	orgConnLimiter    OrgConnLimiter
	agentConnLimiter  ConnRateLimiter
	sniOrgResolution  bool
	sniOrgSuffix      string
	sniPeekTimeout    time.Duration

	revocationChecker       RevocationChecker
	revocationCheckInterval time.Duration

	mu        sync.RWMutex
	agents    map[string]*agentConn // agent id -> connection
	orgAgents map[string]*agentConn // org id -> serving agent (one agent process per org)

	replayQueue   chan replayJob
	replayOnce    sync.Once
	replayDropped atomic.Int64
}

type replayJob struct {
	sessionID string
	ev        ReplayEvent
}

type agentConn struct {
	id    string
	orgID string
	sess  *tunnel.Session
}

// New creates a Gateway. Agents must present either a verified mTLS client certificate or (when
// no cert is presented) a bearer token verified via AgentAuthVerifier — see ServeAgent. The
// verifier defaults to NoopAgentAuthVerifier, which fails closed (no bearer fallback until one is
// installed).
func New(logger *slog.Logger) *Gateway {
	if logger == nil {
		logger = slog.Default()
	}
	return &Gateway{
		log:                     logger,
		store:                   NoopStore{},
		admitter:                NoopWireAdmitter{},
		resolver:                NoopTargetResolver{},
		agentAuthVerifier:       NoopAgentAuthVerifier{},
		connLimiter:             NoopConnRateLimiter{},
		orgConnLimiter:          NoopOrgConnLimiter{},
		agentConnLimiter:        NoopConnRateLimiter{},
		agents:                  make(map[string]*agentConn),
		orgAgents:               make(map[string]*agentConn),
		replayQueue:             make(chan replayJob, replayQueueSize),
		sniPeekTimeout:          3 * time.Second,
		revocationCheckInterval: 30 * time.Second,
	}
}

// SetSNIOrgResolution enables per-connection org resolution from the TLS ClientHello's SNI
// hostname's leading DNS label (docs/design/kubernetes-access-broker.md §11.5): a client
// connecting to `<org-id>.gateway.curlix.io` gets routed to that org's agent, instead of every client
// on a given listener port always going to one statically configured org
// (`ListenClients`/`ServeClient`'s `orgID` parameter). Off by default: that is the explicit
// single-tenant configuration, where the static `orgID` is authoritative for every connection.
// Enabling it makes the listener shared/multi-tenant and fail-closed: a client whose SNI is
// absent or does not resolve to an org is rejected (ErrSNIOrgRequired) instead of falling back
// to the static org, so its credentials are never presented to the wrong tenant's agent.
func (g *Gateway) SetSNIOrgResolution(enabled bool) {
	g.sniOrgResolution = enabled
}

// SetSNIOrgSuffix restricts per-org SNI to <org-id>.<suffix> (canonical
// gateway.curlix.io; self-hosted gateways set their own gateway domain).
// SNI under any other suffix — including deleted *.query.curlix.io —
// does not resolve an org and, on a shared (SNI-resolution) listener, is
// rejected rather than falling back to the listener's static org.
func (g *Gateway) SetSNIOrgSuffix(suffix string) {
	g.sniOrgSuffix = strings.ToLower(strings.Trim(strings.TrimSpace(suffix), "."))
}

// SetStore installs a session-recording store (defaults to NoopStore).
func (g *Gateway) SetStore(s Store) {
	if s == nil {
		s = NoopStore{}
	}
	g.store = s
}

// SetWireAdmitter installs the per-org client IP gate (defaults to NoopWireAdmitter).
func (g *Gateway) SetWireAdmitter(a WireAdmitter) {
	if a == nil {
		a = NoopWireAdmitter{}
	}
	g.admitter = a
}

// SetAgentAuthVerifier installs the bearer-token verifier used as a registration fallback when an
// agent connection has no verified mTLS client certificate (defaults to NoopAgentAuthVerifier,
// which fails closed — no bearer fallback until a real verifier is installed).
func (g *Gateway) SetAgentAuthVerifier(v AgentAuthVerifier) {
	if v == nil {
		v = NoopAgentAuthVerifier{}
	}
	g.agentAuthVerifier = v
}

// SetTargetResolver installs the per-connection target resolver (defaults to NoopTargetResolver,
// which fails closed — there is no safe default target to relay to without a control plane).
func (g *Gateway) SetTargetResolver(r TargetResolver) {
	if r == nil {
		r = NoopTargetResolver{}
	}
	g.resolver = r
}

// SetRequireOrgID requires agents to register with a non-empty organization_id and rejects client
// relays when the serving agent omitted it (production default when a control plane is configured).
func (g *Gateway) SetRequireOrgID(v bool) {
	g.requireOrgID = v
}

// SetConnRateLimiter installs per-IP / per-org new-connection limits (defaults to unlimited).
func (g *Gateway) SetConnRateLimiter(l ConnRateLimiter) {
	if l == nil {
		l = NoopConnRateLimiter{}
	}
	g.connLimiter = l
}

// SetOrgConnLimiter installs a per-org concurrent-connection ceiling (defaults to unlimited) — see
// OrgConnLimiter's doc comment for why this is a distinct control from SetConnRateLimiter.
func (g *Gateway) SetOrgConnLimiter(l OrgConnLimiter) {
	if l == nil {
		l = NoopOrgConnLimiter{}
	}
	g.orgConnLimiter = l
}

// SetAgentConnLimiter installs a per-client-IP rate limit on agent *registration* attempts
// (defaults to unlimited) — distinct from SetConnRateLimiter, which only gates native-client
// connections. Without this, the agent listener's bearer-token check (ServeAgent) can be probed at
// whatever rate TCP handshakes allow, with nothing in this package slowing repeated failed
// attempts down. Reuses ConnRateLimiter's shape (keyed by IP; call with orgID="" since the org
// isn't known/verified yet at registration time).
func (g *Gateway) SetAgentConnLimiter(l ConnRateLimiter) {
	if l == nil {
		l = NoopConnRateLimiter{}
	}
	g.agentConnLimiter = l
}

// ListenAgents accepts agent (egress) connections until ctx is cancelled. Pass a tls.Config-wrapped
// listener for mTLS in production.
func (g *Gateway) ListenAgents(ctx context.Context, ln net.Listener) error {
	go closeOnDone(ctx, ln)
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go func() {
			if err := g.ServeAgent(conn); err != nil {
				g.log.Warn(fmt.Sprintf("agent session ended: %v", err))
			}
		}()
	}
}

// ServeAgent handles one agent connection: register, then track liveness until it disconnects.
// conn is typically a *tls.Conn (the gateway's agent listener wraps ln in a
// wiremtls.ServerConfig-based tls.Config); when it presents a verified client cert, the cert's
// SPIFFE identity is the registration credential. When it doesn't, reg.Token is verified via
// AgentAuthVerifier as a bearer-credential fallback (CURLIX_AGENT_KEY — see
// internal/agent/nativeproxy/agent.go's RunTunnel) — installed via SetAgentAuthVerifier; the default
// NoopAgentAuthVerifier fails closed, so this fallback is a no-op until a real verifier is
// configured.
func (g *Gateway) ServeAgent(conn net.Conn) error {
	sess := tunnel.Server(conn)
	defer sess.Close()

	// The tunnel protocol has the client speak first (send Register) on every path below — the
	// rate-limit check must not jump ahead of that by writing a rejection before the client has
	// sent anything: on a real TCP connection the kernel's socket buffers can mask the resulting
	// out-of-turn write, but it's still a protocol-ordering violation, and net.Pipe-backed tests
	// (fully synchronous, no buffering) deadlock/error on it immediately.
	reg, err := sess.NextControl()
	if err != nil {
		return err
	}
	if g.agentConnLimiter != nil {
		if err := g.agentConnLimiter.Allow(conn.RemoteAddr().String(), ""); err != nil {
			_ = sess.SendControl(tunnel.Control{Kind: tunnel.KindRegisterAck, OK: false, Error: "rate limited"})
			return err
		}
	}
	if reg.Kind != tunnel.KindRegister {
		_ = sess.SendControl(tunnel.Control{Kind: tunnel.KindRegisterAck, OK: false, Error: "expected register"})
		return errors.New("gateway: first control was not register")
	}

	certTenant, certAgentID, mtlsVerified := peerWireIdentity(conn)
	if mtlsVerified {
		if reg.OrgID != "" && reg.OrgID != certTenant {
			_ = sess.SendControl(tunnel.Control{Kind: tunnel.KindRegisterAck, OK: false, Error: "org_id does not match client certificate"})
			return errors.New("gateway: agent org_id does not match client certificate")
		}
		if reg.AgentID != "" && reg.AgentID != certAgentID {
			_ = sess.SendControl(tunnel.Control{Kind: tunnel.KindRegisterAck, OK: false, Error: "agent_id does not match client certificate"})
			return errors.New("gateway: agent_id does not match client certificate")
		}
		reg.OrgID = certTenant
		reg.AgentID = certAgentID
	} else {
		bearerTenant, bearerAgentID, ok := g.agentAuthVerifier.Verify(context.Background(), reg.Token)
		if !ok {
			_ = sess.SendControl(tunnel.Control{Kind: tunnel.KindRegisterAck, OK: false, Error: "unauthorized: mTLS client certificate or a valid bearer token is required"})
			return errors.New("gateway: agent connection has no verified mTLS client certificate or valid bearer token")
		}
		if reg.OrgID != "" && reg.OrgID != bearerTenant {
			_ = sess.SendControl(tunnel.Control{Kind: tunnel.KindRegisterAck, OK: false, Error: "org_id does not match bearer token"})
			return errors.New("gateway: agent org_id does not match bearer token")
		}
		if reg.AgentID != "" && bearerAgentID != "" && reg.AgentID != bearerAgentID {
			_ = sess.SendControl(tunnel.Control{Kind: tunnel.KindRegisterAck, OK: false, Error: "agent_id does not match bearer token"})
			return errors.New("gateway: agent_id does not match bearer token")
		}
		reg.OrgID = bearerTenant
		if bearerAgentID != "" {
			reg.AgentID = bearerAgentID
		}
	}
	if reg.AgentID == "" {
		_ = sess.SendControl(tunnel.Control{Kind: tunnel.KindRegisterAck, OK: false, Error: "missing agent_id"})
		return errors.New("gateway: agent missing id")
	}
	if (g.requireOrgID || g.resolverIsLive()) && strings.TrimSpace(reg.OrgID) == "" {
		_ = sess.SendControl(tunnel.Control{Kind: tunnel.KindRegisterAck, OK: false, Error: "missing organization_id"})
		return ErrMissingOrgID
	}

	// Revocation is enforced on the native path too, not just dispatch:
	// a revoked identity must not register (fail closed on checker error).
	rctx, rcancel := context.WithTimeout(context.Background(), storeTimeout)
	rerr := g.checkRevoked(rctx, reg.OrgID, reg.AgentID)
	rcancel()
	if rerr != nil {
		msg := "revocation check failed"
		if errors.Is(rerr, ErrAgentRevoked) {
			msg = "agent identity is revoked"
		}
		_ = sess.SendControl(tunnel.Control{Kind: tunnel.KindRegisterAck, OK: false, Error: msg})
		return rerr
	}

	ac := &agentConn{id: reg.AgentID, orgID: reg.OrgID, sess: sess}
	replaced, err := g.register(ac)
	if err != nil {
		g.log.Warn(fmt.Sprintf("agent %q (org=%q) registration rejected: %v", ac.id, ac.orgID, err))
		_ = sess.SendControl(tunnel.Control{Kind: tunnel.KindRegisterAck, OK: false, Error: "another agent is already registered for this organization"})
		return err
	}
	defer g.deregister(ac)
	if replaced != nil {
		// Same identity reconnecting (e.g. agent restart): the new
		// tunnel takes over and the old one is drained/torn down, never
		// silently overwritten and left serving.
		g.log.Warn(fmt.Sprintf("agent %q (org=%q) re-registered; closing previous tunnel", ac.id, ac.orgID))
		replaced.sess.Close()
	}
	go g.watchRevocation(ac)

	if err := sess.SendControl(tunnel.Control{Kind: tunnel.KindRegisterAck, OK: true}); err != nil {
		return err
	}
	g.log.Info(fmt.Sprintf("agent %q registered (org=%q)", ac.id, ac.orgID))

	// The agent's readLoop enforces tunnel.IdleTimeout waiting for ANY frame; without a gateway-side
	// heartbeat, an agent with no active client relays would see nothing but its own outbound
	// heartbeats and could sit fine — but a truly idle gateway->agent direction (no client streams
	// opened) still needs a periodic frame so the agent's deadline never starves. Mirrors agent.go's
	// heartbeatLoop so both directions detect an ungracefully-killed peer within IdleTimeout.
	go agentHeartbeatLoop(sess, heartbeatEvery)

	for {
		ctrl, err := sess.NextControl()
		if err != nil {
			return err
		}
		if ctrl.Kind == tunnel.KindTranscript {
			g.handleTranscript(ac, ctrl)
		}
		if ctrl.Kind == tunnel.KindReplayEvents {
			g.handleReplayEvents(ac, ctrl)
		}
		// heartbeats (and other control messages) otherwise just keep the loop alive; the registry
		// stays valid until the session closes and NextControl returns an error.
	}
}

// handleTranscript relays one agent-flushed session-replay transcript batch to the control plane
// (best-effort, same posture as storeStarted/storeEnded — a recording failure must never affect
// the live relay, which has already completed by the time a transcript arrives).
func (g *Gateway) handleTranscript(ac *agentConn, ctrl tunnel.Control) {
	if strings.TrimSpace(ctrl.SessionID) == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), storeTimeout)
	defer cancel()
	// Defense in depth: never forward transcript text to the control plane, even from an older
	// or incompatible agent. Accept only known directions and non-negative byte counts.
	metadata := make([]tunnel.TranscriptChunk, 0, len(ctrl.TranscriptChunks))
	for _, chunk := range ctrl.TranscriptChunks {
		if (chunk.Direction != "input" && chunk.Direction != "output") || chunk.Bytes < 0 {
			continue
		}
		chunk.Text = ""
		metadata = append(metadata, chunk)
	}
	chunks := TranscriptChunks{OrgID: ac.orgID, Chunks: metadata, Truncated: ctrl.Truncated}
	if err := g.store.SessionTranscript(ctx, ctrl.SessionID, chunks); err != nil {
		g.log.Warn(fmt.Sprintf("session transcript recording failed session=%q: %v", ctrl.SessionID, err))
	}
}

// ReplayDropped counts replay events dropped by the fail-soft buffered
// emission policy (queue full). Ingest failures are logged by the worker.
func (g *Gateway) ReplayDropped() int64 { return g.replayDropped.Load() }

// emitReplay enqueues one event for the control plane. It never blocks:
// no ReplayStore, no session id, or a full queue means drop-and-log.
func (g *Gateway) emitReplay(sessionID string, ev ReplayEvent) {
	if strings.TrimSpace(sessionID) == "" || strings.TrimSpace(ev.OrganizationID) == "" {
		return
	}
	if _, ok := g.store.(ReplayStore); !ok {
		return
	}
	if ev.ActorID == "" {
		ev.ActorID = "curlix"
		ev.ActorType = "service"
	}
	if ev.ActorType == "" {
		ev.ActorType = "service"
	}
	ev.Masked = true // content-free by construction; no text fields exist
	if len(ev.Error) > 512 {
		ev.Error = ev.Error[:512]
	}
	g.replayOnce.Do(func() { go g.replayWorker() })
	select {
	case g.replayQueue <- replayJob{sessionID: sessionID, ev: ev}:
	default:
		g.replayDropped.Add(1)
		g.log.Warn(fmt.Sprintf("session replay event dropped (queue full) session=%q kind=%q", sessionID, ev.Kind))
	}
}

func (g *Gateway) replayWorker() {
	for job := range g.replayQueue {
		rs, ok := g.store.(ReplayStore)
		if !ok {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), storeTimeout)
		err := rs.ReplayEvent(ctx, job.sessionID, job.ev)
		cancel()
		if err != nil {
			g.replayDropped.Add(1)
			g.log.Warn(fmt.Sprintf("session replay ingest failed session=%q kind=%q: %v", job.sessionID, job.ev.Kind, err))
		}
	}
}

var replayKinds = map[string]bool{
	"session_start": true, "statement": true, "tool_call": true, "held": true,
	"approved": true, "denied": true, "permit_issued": true, "permit_used": true,
	"masked": true, "result": true, "output_chunk": true, "error": true,
	"session_end": true,
}

var replayForbiddenDetailKeys = map[string]bool{
	"raw": true, "raw_rows": true, "rows": true, "unmasked": true,
	"password": true, "secret": true, "token": true,
}

// handleReplayEvents forwards Agent-emitted replay events. Org and
// path are forced from the authenticated agent connection (never the
// payload); kinds/counts/detail are validated, and any event that could
// carry raw material is dropped and logged. Content-free struct shape
// (tunnel.ReplayEvent has no text fields) is the first line of defense.
func (g *Gateway) handleReplayEvents(ac *agentConn, ctrl tunnel.Control) {
	if strings.TrimSpace(ctrl.SessionID) == "" || strings.TrimSpace(ac.orgID) == "" {
		return
	}
	for _, in := range ctrl.ReplayEvents {
		if !replayKinds[in.Kind] {
			g.log.Warn(fmt.Sprintf("session replay event dropped (bad kind %q) session=%q", in.Kind, ctrl.SessionID))
			continue
		}
		for _, n := range []*int64{in.RowCount, in.ColumnCount, in.MaskedCellCount} {
			if n != nil && *n < 0 {
				in.RowCount, in.ColumnCount, in.MaskedCellCount = nil, nil, nil
				break
			}
		}
		detail := map[string]any{}
		bad := false
		for k, v := range in.Detail {
			if replayForbiddenDetailKeys[strings.ToLower(k)] {
				bad = true
				break
			}
			switch v.(type) {
			case string, float64, bool, nil:
				detail[k] = v
			default:
				bad = true
			}
			if bad {
				break
			}
		}
		if bad {
			g.log.Warn(fmt.Sprintf("session replay event dropped (bad detail) session=%q kind=%q", ctrl.SessionID, in.Kind))
			continue
		}
		if raw, err := json.Marshal(detail); err != nil || len(raw) > 8192 {
			g.log.Warn(fmt.Sprintf("session replay event dropped (detail too large) session=%q kind=%q", ctrl.SessionID, in.Kind))
			continue
		}
		actorID, actorType := in.ActorID, "service"
		if actorID == "" {
			actorID = ac.id
		} else if strings.Contains(actorID, "@") {
			actorType = "human"
		}
		g.emitReplay(ctrl.SessionID, ReplayEvent{
			OrganizationID: ac.orgID, Kind: in.Kind, Path: "agent",
			ActorID: actorID, ActorType: actorType,
			ResourceID: in.ResourceID, Protocol: in.Protocol,
			RowCount: in.RowCount, ColumnCount: in.ColumnCount,
			MaskedCellCount: in.MaskedCellCount, Error: in.Error, Detail: detail,
		})
	}
}

func newReplaySessionID(prefix string) string {
	buf := make([]byte, 16)
	if _, err := randRead(buf); err != nil {
		return fmt.Sprintf("%s-%d", prefix, time.Now().UnixNano())
	}
	return prefix + "-" + hex.EncodeToString(buf)
}

func agentHeartbeatLoop(sess *tunnel.Session, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-sess.Closed():
			return
		case <-t.C:
			if err := sess.SendControl(tunnel.Control{Kind: tunnel.KindHeartbeat}); err != nil {
				return
			}
		}
	}
}

// register installs ac as its org's serving agent. One agent process per
// org is the model, so a *different* agent registering for an org that
// already has a serving agent is rejected (ErrAgentAlreadyRegistered)
// and the existing registration kept — never a silent overwrite/hijack.
// The same agent id re-registering for the same org (restart/reconnect,
// mirroring the dispatch registry's last-writer-wins per tenant+agent)
// replaces the old connection, which is returned so the caller can drain
// and close it. An agent id already serving a different org is rejected.
func (g *Gateway) register(ac *agentConn) (replaced *agentConn, err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if existing := g.agents[ac.id]; existing != nil && existing != ac && existing.orgID != ac.orgID {
		return nil, ErrAgentAlreadyRegistered
	}
	if ac.orgID != "" {
		if existing := g.orgAgents[ac.orgID]; existing != nil && existing != ac {
			if existing.id != ac.id {
				return nil, ErrAgentAlreadyRegistered
			}
			replaced = existing
		}
	}
	if existing := g.agents[ac.id]; existing != nil && existing != ac && replaced == nil {
		replaced = existing
	}
	g.agents[ac.id] = ac
	if ac.orgID != "" {
		g.orgAgents[ac.orgID] = ac
	}
	return replaced, nil
}

func (g *Gateway) deregister(ac *agentConn) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.agents[ac.id] == ac {
		delete(g.agents, ac.id)
	}
	if ac.orgID != "" && g.orgAgents[ac.orgID] == ac {
		delete(g.orgAgents, ac.orgID)
	}
}

// resolverIsLive reports whether a real (non-Noop) TargetResolver is installed — once it is, org id
// becomes load-bearing for routing (see ServeAgent/ServeClient), not just an optional attribution
// field.
func (g *Gateway) resolverIsLive() bool {
	_, noop := g.resolver.(NoopTargetResolver)
	return !noop
}

// RegisteredOrgs returns the currently connected agents' org ids (for diagnostics / readiness).
func (g *Gateway) RegisteredOrgs() []string {
	g.mu.RLock()
	defer g.mu.RUnlock()
	out := make([]string, 0, len(g.orgAgents))
	for orgID := range g.orgAgents {
		out = append(out, orgID)
	}
	return out
}

// Open resolves a target for orgID through its agent, returning a net.Conn-backed logical stream.
func (g *Gateway) Open(ctx context.Context, orgID, target string) (net.Conn, error) {
	g.mu.RLock()
	ac := g.orgAgents[orgID]
	g.mu.RUnlock()
	if ac == nil {
		return nil, ErrNoAgent
	}
	binding, err := g.resolver.Resolve(ctx, orgID, target)
	if err != nil {
		return nil, err
	}
	return ac.sess.Open(tunnel.OpenMeta{
		Target:         target,
		Addr:           binding.Addr,
		DBType:         binding.DBType,
		ResourceRoleID: binding.ResourceRoleID,
		ActorEmail:     binding.ActorEmail,
	}.Encode())
}

// ListenClients accepts native-client connections and relays each to target over orgID's agent
// tunnel.
func (g *Gateway) ListenClients(ctx context.Context, ln net.Listener, orgID, target string) error {
	go closeOnDone(ctx, ln)
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go func() {
			effectiveOrgID, err := g.serveClientResolved(conn, orgID, target)
			if err != nil {
				// effectiveOrgID (not the listener's static orgID) so this log line matches
				// logRejectedClient's SNI-resolved org — before this fix, a connection rejected
				// under its SNI-resolved org (dynamic per-org routing overriding a shared
				// listener's static org) logged "ended" under the stale static org instead,
				// making the two paired log lines for the same connection disagree.
				g.log.Warn(fmt.Sprintf("client relay for org=%q target=%q ended: %v", effectiveOrgID, target, err))
			}
		}()
	}
}

// resolveOrgFromSNI peeks the client's TLS ClientHello (see PeekClientHelloSNI) and, if it carries
// an SNI hostname, treats that hostname's leading DNS label as an org id candidate. Always returns
// whatever replay conn the peek produced (even on failure/absence) so the caller relays the exact
// same bytes a client that was never peeked would have sent — only `ok` decides whether the caller
// should use the returned orgID; on a shared listener ok=false means reject, not fall back.
func (g *Gateway) resolveOrgFromSNI(client net.Conn, target string) (orgID string, peeked net.Conn, ok bool) {
	sni, replay, err := PeekClientHelloSNI(client, g.sniPeekTimeout)
	if replay != nil {
		peeked = replay
	}
	if err != nil {
		g.log.Warn(fmt.Sprintf("SNI peek failed for target=%q: %v", target, err))
		return "", peeked, false
	}
	if sni == "" {
		return "", peeked, false
	}
	suffix := g.sniOrgSuffix
	if suffix == "" {
		suffix = "gateway.curlix.io"
	}
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(sni), "."))
	if !strings.HasSuffix(host, "."+suffix) {
		return "", peeked, false
	}
	label := strings.TrimSuffix(host, "."+suffix)
	if strings.Contains(label, ".") {
		return "", peeked, false
	}
	label = strings.TrimSpace(label)
	if label == "" {
		return "", peeked, false
	}
	return label, peeked, true
}

// ServeClient relays a single native-client connection to orgID's agent tunnel, resolving the
// target's addr/db_type live for this connection and recording the session lifecycle (best-effort)
// via the configured Store. orgID is the listener's statically configured org (from
// CURLIX_GATEWAY_CLIENTS). With SNI org resolution disabled that static org is authoritative —
// the explicit single-tenant listener configuration. With it enabled the listener is shared:
// the client's TLS ClientHello SNI (`<org-id>.<host>`, docs/design/kubernetes-access-broker.md
// §11.5) must resolve to an org, and absent/unresolvable SNI is rejected fail-closed
// (ErrSNIOrgRequired) with no fallback to the static org.
//
// Public signature kept single-return (error only) for existing callers/tests; serveClientResolved
// below is the same logic exposing the SNI-resolved effective org id too, for ListenClients' own
// "ended" log line to agree with logRejectedClient's.
func (g *Gateway) ServeClient(client net.Conn, orgID, target string) error {
	_, err := g.serveClientResolved(client, orgID, target)
	return err
}

func (g *Gateway) serveClientResolved(client net.Conn, orgID, target string) (effectiveOrgID string, err error) {
	if g.sniOrgResolution {
		resolved, peeked, ok := g.resolveOrgFromSNI(client, target)
		if peeked != nil {
			client = peeked
		}
		if !ok {
			// Shared listener: never fall back to the static org. The
			// client may belong to any tenant; relaying it to the static
			// org's agent would present its token/password to the
			// wrong tenant. Close before any bytes are relayed.
			defer client.Close()
			g.logRejectedClient(target, client.RemoteAddr().String(), "", ErrSNIOrgRequired)
			return "", ErrSNIOrgRequired
		}
		orgID = resolved
	}
	effectiveOrgID = orgID
	defer client.Close()

	clientAddr := client.RemoteAddr().String()

	if (g.requireOrgID || g.resolverIsLive()) && strings.TrimSpace(orgID) == "" {
		g.logRejectedClient(target, clientAddr, orgID, ErrMissingOrgID)
		return effectiveOrgID, ErrMissingOrgID
	}
	g.mu.RLock()
	ac := g.orgAgents[orgID]
	g.mu.RUnlock()
	if ac == nil {
		g.logRejectedClient(target, clientAddr, orgID, ErrNoAgent)
		return effectiveOrgID, ErrNoAgent
	}
	if g.connLimiter != nil {
		if err := g.connLimiter.Allow(clientAddr, orgID); err != nil {
			g.logRejectedClient(target, clientAddr, orgID, err)
			return effectiveOrgID, err
		}
	}
	if g.orgConnLimiter != nil {
		if !g.orgConnLimiter.Acquire(orgID) {
			g.logRejectedClient(target, clientAddr, orgID, ErrOrgConnLimitReached)
			return effectiveOrgID, ErrOrgConnLimitReached
		}
		defer g.orgConnLimiter.Release(orgID)
	}
	if g.admitter != nil {
		actx, cancel := context.WithTimeout(context.Background(), storeTimeout)
		aerr := g.admitter.Admit(actx, orgID, clientAddr, target)
		cancel()
		if aerr != nil {
			g.logRejectedClient(target, clientAddr, orgID, aerr)
			// Replay: admission denial is a governed-path denied event. No
			// control-plane session exists yet, so mint a replay-only id.
			g.emitReplay(newReplaySessionID("gw-denied"), ReplayEvent{
				OrganizationID: orgID, Kind: "denied", Path: "gateway",
				ActorID: ac.id, ActorType: "service", ResourceID: target,
				Error: "admission denied", Detail: map[string]any{"target": target},
			})
			return effectiveOrgID, aerr
		}
	}

	rctx, rcancel := context.WithTimeout(context.Background(), storeTimeout)
	binding, err := g.resolver.Resolve(rctx, orgID, target)
	rcancel()
	if err != nil {
		g.logRejectedClient(target, clientAddr, orgID, err)
		return effectiveOrgID, err
	}

	rec := SessionRecord{
		AgentID:        ac.id,
		OrgID:          orgID,
		Target:         target,
		DBType:         binding.DBType,
		ClientAddr:     client.RemoteAddr().String(),
		ResourceRoleID: binding.ResourceRoleID,
		ActorEmail:     binding.ActorEmail,
		StartedAt:      time.Now().UTC(),
	}
	// Open the control-plane session BEFORE the tunnel stream so its id
	// can ride OpenMeta to the Agent (session_id propagation
	// Gateway -> Agent). Recording failure is fail-soft: relay
	// proceeds with no session id.
	sessionID := ""
	if id, serr := g.storeStarted(rec); serr != nil {
		g.log.Warn(fmt.Sprintf("session recording (start) failed: %v", serr))
	} else {
		sessionID = id
	}
	actorID, actorType := binding.ActorEmail, "human"
	if actorID == "" {
		actorID, actorType = ac.id, "service"
	}
	resourceID := binding.ResourceRoleID
	if resourceID == "" {
		resourceID = target
	}
	g.emitReplay(sessionID, ReplayEvent{
		OrganizationID: orgID, Kind: "session_start", Path: "gateway",
		ActorID: actorID, ActorType: actorType, ResourceID: resourceID,
		Protocol: binding.DBType,
		Detail:   map[string]any{"target": target, "agent_id": ac.id},
	})

	stream, err := ac.sess.Open(tunnel.OpenMeta{
		Target:         target,
		Addr:           binding.Addr,
		DBType:         binding.DBType,
		ResourceRoleID: binding.ResourceRoleID,
		ActorEmail:     binding.ActorEmail,
		SessionID:      sessionID,
	}.Encode())
	if err != nil {
		g.logRejectedClient(target, clientAddr, orgID, err)
		g.emitReplay(sessionID, ReplayEvent{
			OrganizationID: orgID, Kind: "error", Path: "gateway",
			ActorID: actorID, ActorType: actorType, ResourceID: resourceID,
			Protocol: binding.DBType, Error: "tunnel open failed",
			Detail: map[string]any{"target": target},
		})
		g.emitReplay(sessionID, ReplayEvent{
			OrganizationID: orgID, Kind: "session_end", Path: "gateway",
			ActorID: actorID, ActorType: actorType, ResourceID: resourceID,
			Protocol: binding.DBType, Detail: map[string]any{"status": "cancelled"},
		})
		if serr := g.storeEnded(sessionID, SessionResult{
			OrgID: orgID, EndedAt: time.Now().UTC(), Status: "cancelled", Error: err.Error(),
		}); serr != nil {
			g.log.Warn(fmt.Sprintf("session recording (end) failed: %v", serr))
		}
		return effectiveOrgID, err
	}
	defer stream.Close()

	// Sniff the DB login username off the (unmasked) client->upstream auth handshake so the control
	// plane can attribute the session to its owner via the matching credential lease.
	sniffer := newLoginUserSniffer(binding.DBType)
	up, down, rerr := relayCounted(client, stream, sniffer)

	res := SessionResult{
		OrgID:      orgID,
		EndedAt:    time.Now().UTC(),
		BytesUp:    up,
		BytesDown:  down,
		Status:     "executed",
		DBUsername: sniffer.username(),
	}
	if rerr != nil {
		res.Status = "cancelled"
		res.Error = rerr.Error()
	}
	if serr := g.storeEnded(sessionID, res); serr != nil {
		g.log.Warn(fmt.Sprintf("session recording (end) failed: %v", serr))
	}
	if rerr != nil {
		g.emitReplay(sessionID, ReplayEvent{
			OrganizationID: orgID, Kind: "error", Path: "gateway",
			ActorID: actorID, ActorType: actorType, ResourceID: resourceID,
			Protocol: binding.DBType, Error: "relay ended with error",
			Detail: map[string]any{"target": target},
		})
	}
	g.emitReplay(sessionID, ReplayEvent{
		OrganizationID: orgID, Kind: "session_end", Path: "gateway",
		ActorID: actorID, ActorType: actorType, ResourceID: resourceID,
		Protocol: binding.DBType,
		Detail: map[string]any{
			"target": target, "status": res.Status,
			"bytes_up": up, "bytes_down": down,
		},
	})
	return effectiveOrgID, rerr
}

// logRejectedClient records why a native-client connection was torn down before any bytes were
// relayed. The gateway is a protocol-agnostic raw-TCP relay (it never speaks Postgres/MySQL/Mongo
// wire), so it cannot safely write a driver-specific error response onto the client socket without
// risking corrupting the client's handshake — the client just sees the TCP connection close. This
// at least makes the reason (no agent / missing org / rate limit / admit-denied / tunnel-open
// failure) visible server-side instead of every rejection looking identical.
func (g *Gateway) logRejectedClient(target, clientAddr, orgID string, err error) {
	g.log.Warn(fmt.Sprintf("client relay rejected: target=%q client=%q org=%q reason=%v", target, clientAddr, orgID, err))
}

func (g *Gateway) storeStarted(rec SessionRecord) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), storeTimeout)
	defer cancel()
	return g.store.SessionStarted(ctx, rec)
}

func (g *Gateway) storeEnded(sessionID string, res SessionResult) error {
	ctx, cancel := context.WithTimeout(context.Background(), storeTimeout)
	defer cancel()
	return g.store.SessionEnded(ctx, sessionID, res)
}

// relayCounted copies bytes both ways until either side ends, returning the byte volume per
// direction. up = client->stream (queries), down = stream->client (masked results). clientTap, when
// non-nil, receives a copy of the client->stream bytes (used to sniff the login username); it must
// never block or error.
func relayCounted(client, stream net.Conn, clientTap io.Writer) (up, down int64, err error) {
	var u, d int64
	errc := make(chan error, 2)
	go func() { n, e := io.Copy(stream, tapReader(client, clientTap)); atomic.StoreInt64(&u, n); errc <- e }()
	go func() { n, e := io.Copy(client, stream); atomic.StoreInt64(&d, n); errc <- e }()
	e := <-errc
	_ = client.Close()
	_ = stream.Close()
	<-errc
	if errors.Is(e, io.EOF) || errors.Is(e, net.ErrClosed) {
		e = nil
	}
	return atomic.LoadInt64(&u), atomic.LoadInt64(&d), e
}

func closeOnDone(ctx context.Context, ln net.Listener) {
	<-ctx.Done()
	_ = ln.Close()
}

// peerWireIdentity extracts (tenant_id, agent_id) from conn's verified TLS client certificate, when
// conn is a *tls.Conn that completed a handshake with a peer cert (ServerConfig requires and
// verifies one against the wire mTLS CA — a connection reaching here with a peer cert is already
// CA-verified, only the SPIFFE SAN needs parsing). Returns ok=false for plain (non-TLS) connections,
// i.e. the bearer-token tunnel.
func peerWireIdentity(conn net.Conn) (tenant, agentID string, ok bool) {
	tconn, isTLS := conn.(*tls.Conn)
	if !isTLS {
		return "", "", false
	}
	state := tconn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return "", "", false
	}
	return wiremtls.IdentityFromCert(state.PeerCertificates[0])
}
