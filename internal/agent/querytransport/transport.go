package querytransport

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/curlix-io/curlix/internal/agent/dbquery"
	queryv1 "github.com/curlix-io/curlix/internal/genpb/curlix/studiogateway/v1"
	"github.com/curlix-io/curlix/internal/mask"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// jitteredBackoff returns a random duration in [d/2, d) so many agents losing the same Query
// Gateway at once don't all reconnect in lockstep (thundering herd).
func jitteredBackoff(d time.Duration) time.Duration {
	if d <= 0 {
		return 0
	}
	half := d / 2
	return half + time.Duration(rand.Int64N(int64(half+1)))
}

// Mirrors internal/agent/transport's equivalent constants -- see that package's comments and
// docs/design/curlix-masking-architecture.md §10.3 in curlix/curlix.
var backoffResetAfter = 60 * time.Second

// heartbeatInterval is a var so tests can shrink it; marshalJSON is a seam for
// the encode-error branch (executeLocally results are plain JSON values).
var heartbeatInterval = 15 * time.Second
var marshalJSON = json.Marshal

// grpcNewClient is a seam for dial-construction error branches in tests.
var grpcNewClient = grpc.NewClient

// reconnectBackoffStart is the initial reconnect backoff (a var so tests can shrink it).
var reconnectBackoffStart = time.Second
var authFailureBackoffFloor = 120 * time.Second
var preConnectTimeout = 10 * time.Second

// registerTimeout/gatewaySilenceTimeout/preConnectWaitCap mirror
// internal/agent/transport's watchdog bounds -- see that package for the rationale
// (a stream that is accepted but never registers, or goes silent while keepalive is acked,
// must become a logged reconnect, not a silent permanent hang).
var registerTimeout = 30 * time.Second
var gatewaySilenceTimeout = 90 * time.Second
var preConnectWaitCap = 60 * time.Second

// certVerificationErrorHint mirrors internal/agent/transport's equivalent function -- see that
// package's doc comment for the full rationale (a wrong-gateway-host failure and a wrong/missing
// CA failure produce byte-for-byte identical error text, making this the hardest failure mode to
// self-diagnose without a hint).
func certVerificationErrorHint(err error) string {
	if err == nil || !strings.Contains(err.Error(), "x509:") {
		return ""
	}
	return "hint: this looks like a TLS certificate verification failure, not a network-" +
		"reachability problem. Double check (1) the Query Gateway host this client actually " +
		"resolved (CURLIX_AGENT_GATEWAY_ADDR) is the Query gateway, not a different gateway this " +
		"same process also dials (e.g. the agent-gateway's CURLIX_AGENT_GATEWAY, or the " +
		"wire-proxy tunnel's CURLIX_AGENT_GATEWAY), and (2) the configured CA bundle " +
		"(CURLIX_AGENT_CA_BUNDLE_PEM/_FILE) actually matches THAT host's certificate -- a CA that " +
		"correctly validates a different gateway looks identical to a missing/wrong CA in this error"
}

// logCertHintOnce logs certVerificationErrorHint(err) at Error level, but only the first time
// this Client ever sees a cert-shaped failure -- Run()'s own goroutine is the only caller, so no
// locking is needed for certHintLogged.
func (c *Client) logCertHintOnce(err error) {
	if c.certHintLogged {
		return
	}
	if hint := certVerificationErrorHint(err); hint != "" {
		c.certHintLogged = true
		c.logger.Error(hint)
	}
}

const Version = "0.3.0"

type tlsMaterial struct {
	caBundlePEM   []byte
	clientCertPEM []byte
	clientKeyPEM  []byte
}

// Config is the Query Gateway call-home client configuration.
type Config struct {
	Target     string
	TenantID   string
	AgentID    string
	Token      string
	Insecure   bool
	Reconnect  bool
	MaxBackoff time.Duration

	// gRPC keepalive: detects a dead/killed Query Gateway (crash, task replacement) without
	// waiting on OS TCP keepalive or an incidental LB idle-timeout reset. Mirrors
	// internal/agent/transport.Config's fields — keep both in sync with the gateway's server-side
	// keepalive policy.
	KeepaliveTime    time.Duration // ping interval when the stream is idle (default 20s)
	KeepaliveTimeout time.Duration // time to wait for a ping ack before declaring the peer dead (default 10s)

	MaxSessions int
	Targets     []Target
	DBUser      string // fallback when target.user empty
	DBPassword  string // fallback when target.password empty
	Masker      mask.Masker
	// ForceBearer mirrors internal/agent/transport.Config's equivalent field (CURLIX_AGENT_KEY
	// configured) — skips mTLS/certstore entirely, even if CABundlePEM/TLSDir are also set.
	ForceBearer bool
	CABundlePEM []byte
	TLSDir      string
	// IdentitySecretARN, when set, mirrors the issued cert to this AWS Secrets Manager secret so a
	// replaced task (fresh disk) recovers its identity instead of re-enrolling with an already-used
	// one-time token. See CURLIX_AGENT_GATEWAY_IDENTITY_SECRET_ARN.
	IdentitySecretARN string
	EnrollTarget      string
	EnrollToken       string
	TrustDomain       string

	// IamAuthEnabled/IamEnrollURL mirror internal/agent/transport.Config's equivalent fields — mint
	// a fresh enroll token from the agent's ambient AWS identity instead of relying on a static,
	// single-use EnrollToken. See CURLIX_AGENT_IAM_AUTH / CURLIX_AGENT_IAM_ENROLL_URL.
	IamAuthEnabled bool
	IamEnrollURL   string
}

// Client maintains the Query Gateway Connect stream.
type Client struct {
	cfg    Config
	logger *slog.Logger
	mu     sync.Mutex
	runs   map[string]context.CancelFunc

	// certHintLogged gates certVerificationErrorHint to once per Client lifetime -- see
	// internal/agent/transport's equivalent field and comment.
	certHintLogged bool
}

func New(cfg Config, logger *slog.Logger) *Client {
	if logger == nil {
		logger = slog.Default()
	}
	if cfg.MaxBackoff <= 0 {
		cfg.MaxBackoff = 30 * time.Second
	}
	if cfg.KeepaliveTime <= 0 {
		cfg.KeepaliveTime = 20 * time.Second
	}
	if cfg.KeepaliveTimeout <= 0 {
		cfg.KeepaliveTimeout = 10 * time.Second
	}
	if cfg.AgentID == "" {
		cfg.AgentID = "query-agent"
	}
	if cfg.MaxSessions <= 0 {
		cfg.MaxSessions = 8
	}
	return &Client{cfg: cfg, logger: logger, runs: map[string]context.CancelFunc{}}
}

// Mirrors internal/agent/transport's equivalent renewal constants/loop -- see that package's
// comments and docs/design/curlix-masking-architecture.md §10.8 in curlix/curlix.
var proactiveRenewalSkew = 24 * time.Hour
var proactiveRenewalCheckInterval = time.Hour

func (c *Client) renewalLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(jitteredBackoff(proactiveRenewalCheckInterval)):
		}
		material, err := c.ensureTLSMaterial(ctx)
		if err != nil || material == nil {
			continue
		}
		if certValid(material.clientCertPEM, proactiveRenewalSkew) {
			continue
		}
		if _, err := c.renewCert(ctx, material); err != nil {
			c.logger.Warn(fmt.Sprintf("query proactive cert renewal failed: %v", err))
			continue
		}
		c.logger.Info("query cert proactively renewed")
	}
}

func (c *Client) Run(ctx context.Context) error {
	go c.renewalLoop(ctx)
	backoff := reconnectBackoffStart
	for {
		material, err := c.ensureTLSMaterial(ctx)
		if err != nil {
			if !c.cfg.Reconnect {
				return err
			}
			// This loop runs in a goroutine: returning here ends Query registration for
			// the life of the process while the task stays green. Retry with backoff.
			c.logger.Error(fmt.Sprintf("query call-home identity material unavailable, retrying: %v", err))
			c.logCertHintOnce(err)
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(jitteredBackoff(backoff)):
			}
			if backoff *= 2; backoff > c.cfg.MaxBackoff {
				backoff = c.cfg.MaxBackoff
			}
			continue
		}
		conn, derr := c.dial(material)
		authFailure := false
		if derr == nil {
			client := queryv1.NewStudioGatewayClient(conn)
			useBearer := material == nil
			ok, retryAfter, reason := c.preConnect(ctx, client, useBearer)
			if !ok {
				_ = conn.Close()
				c.logger.Info(fmt.Sprintf("query pre-connect: gateway says wait (%s), retrying in ~%s", reason, retryAfter))
				if !c.cfg.Reconnect {
					return nil
				}
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-time.After(jitteredBackoff(retryAfter)):
				}
				continue // don't touch the reconnect backoff state -- this wasn't a failure
			}

			c.logger.Info("query call-home connecting",
				"target", c.cfg.Target, "tenant", c.cfg.TenantID, "agent", c.cfg.AgentID)
			started := time.Now()
			serveErr := c.serve(ctx, client, useBearer)
			_ = conn.Close()
			authFailure = status.Code(serveErr) == codes.Unauthenticated
			switch {
			case authFailure:
				c.logger.Error(fmt.Sprintf(
					"query call-home authentication rejected (credential expired or revoked?) -- "+
						"this agent needs a fresh enrollment/bearer credential; will keep retrying "+
						"at a reduced rate: %v", serveErr))
			case serveErr != nil:
				c.logger.Warn(fmt.Sprintf("query call-home ended: %v", serveErr))
				c.logCertHintOnce(serveErr)
			case time.Since(started) >= backoffResetAfter:
				backoff = time.Second // clean close of a connection that was actually stable
			}
		} else {
			c.logger.Warn(fmt.Sprintf("query dial %s failed: %v", c.cfg.Target, derr))
			c.logCertHintOnce(derr)
		}
		if !c.cfg.Reconnect {
			return derr
		}
		sleepFor := backoff
		if authFailure && sleepFor < authFailureBackoffFloor {
			sleepFor = authFailureBackoffFloor
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(jitteredBackoff(sleepFor)):
		}
		if backoff *= 2; backoff > c.cfg.MaxBackoff {
			backoff = c.cfg.MaxBackoff
		}
	}
}

// preConnect mirrors internal/agent/transport.Client.preConnect -- see that method's comment.
func (c *Client) preConnect(ctx context.Context, client queryv1.StudioGatewayClient, useBearer bool) (ok bool, retryAfter time.Duration, reason string) {
	callCtx, cancel := context.WithTimeout(ctx, preConnectTimeout)
	defer cancel()
	if useBearer && c.cfg.Token != "" {
		callCtx = metadata.NewOutgoingContext(callCtx, metadata.Pairs("authorization", "Bearer "+c.cfg.Token))
	}
	resp, err := client.PreConnect(callCtx, &queryv1.PreConnectRequest{
		TenantId: c.cfg.TenantID,
		AgentId:  c.cfg.AgentID,
	})
	if err != nil {
		c.logger.Debug(fmt.Sprintf("query pre-connect check skipped: %v", err))
		return true, 0, ""
	}
	if resp.GetOk() {
		return true, 0, ""
	}
	wait := time.Duration(resp.GetRetryAfterSeconds()) * time.Second
	if wait < time.Second {
		wait = time.Second
	}
	if wait > preConnectWaitCap {
		wait = preConnectWaitCap
	}
	return false, wait, resp.GetReason()
}

func (c *Client) dial(material *tlsMaterial) (*grpc.ClientConn, error) {
	var creds credentials.TransportCredentials
	switch {
	case material != nil:
		tlsCfg, err := mtlsTLSConfig(material)
		if err != nil {
			return nil, err
		}
		creds = credentials.NewTLS(tlsCfg)
	case c.cfg.Insecure:
		creds = insecure.NewCredentials()
	case len(c.cfg.CABundlePEM) > 0:
		// Bearer mode (ForceBearer) never acquires mTLS material, but the gateway's cert may
		// still be issued by the private CA embedded in the agent key rather than a public
		// CA — trust it explicitly instead of falling through to system roots below, which
		// fails every dial with "x509: certificate signed by unknown authority".
		tlsCfg, err := serverTLSConfig(c.cfg.CABundlePEM)
		if err != nil {
			return nil, err
		}
		creds = credentials.NewTLS(tlsCfg)
	default:
		creds = credentials.NewTLS(nil)
	}
	return grpcNewClient(c.cfg.Target,
		grpc.WithTransportCredentials(creds),
		grpc.WithKeepaliveParams(keepalive.ClientParameters{
			Time:                c.cfg.KeepaliveTime,
			Timeout:             c.cfg.KeepaliveTimeout,
			PermitWithoutStream: true, // Connect is a single long-lived, often-idle stream
		}),
	)
}

func (c *Client) serve(ctx context.Context, client queryv1.StudioGatewayClient, useBearer bool) error {
	// Watchdog mirrors internal/agent/transport.Client.serve: cancel the stream if
	// registration (then gateway messages) stop arriving. Assignments keep the parent ctx.
	parentCtx := ctx
	streamCtx, cancelStream := context.WithCancel(ctx)
	defer cancelStream()
	var watchdogReason atomic.Value // string, set only when the watchdog actually fires
	registeredFlag := &atomic.Bool{}
	watchdog := time.AfterFunc(registerTimeout, func() {
		if registeredFlag.Load() {
			watchdogReason.Store(fmt.Sprintf(
				"no message from query gateway %s for %s; reconnecting", c.cfg.Target, gatewaySilenceTimeout))
		} else {
			watchdogReason.Store(fmt.Sprintf(
				"no registration from query gateway %s within %s; reconnecting", c.cfg.Target, registerTimeout))
		}
		cancelStream()
	})
	defer watchdog.Stop()
	ctx = streamCtx
	if useBearer && c.cfg.Token != "" {
		ctx = metadata.NewOutgoingContext(ctx, metadata.Pairs("authorization", "Bearer "+c.cfg.Token))
	}
	stream, err := client.Connect(ctx)
	if err != nil {
		if reason, ok := watchdogReason.Load().(string); ok {
			return errors.New(reason)
		}
		return err
	}
	ss := &safeStream{stream: stream}

	bindings := make([]*queryv1.TargetBinding, 0, len(c.cfg.Targets))
	for _, t := range c.cfg.Targets {
		bindings = append(bindings, &queryv1.TargetBinding{
			DbType:       t.DBType,
			AwsAccountId: t.AWSAccountID,
			DatabaseName: t.DatabaseName,
		})
	}
	if err := ss.send(&queryv1.AgentMessage{
		Msg: &queryv1.AgentMessage_Register{Register: &queryv1.Register{
			TenantId:     c.cfg.TenantID,
			AgentId:      c.cfg.AgentID,
			Version:      Version,
			Targets:      bindings,
			MaxSessions:  int32(c.cfg.MaxSessions),
			Capabilities: []string{dbquery.MaskingPlanCapability, dbquery.MaskingPlanCapabilityV2},
		}},
	}); err != nil {
		if reason, ok := watchdogReason.Load().(string); ok {
			return errors.New(reason)
		}
		return err
	}

	go c.heartbeatLoop(ctx, ss)

	registered := false
	for {
		gmsg, err := stream.Recv()
		if err != nil {
			if reason, ok := watchdogReason.Load().(string); ok {
				return errors.New(reason)
			}
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		if registered {
			watchdog.Reset(gatewaySilenceTimeout)
		}
		switch m := gmsg.Msg.(type) {
		case *queryv1.GatewayMessage_Registered:
			registered = true
			registeredFlag.Store(true)
			watchdog.Reset(gatewaySilenceTimeout)
			c.logger.Info(fmt.Sprintf("query registered lease=%s tenant=%s", m.Registered.GetLeaseId(), c.cfg.TenantID))
		case *queryv1.GatewayMessage_ExecuteAssignment:
			c.startAssignment(parentCtx, ss, m.ExecuteAssignment)
		case *queryv1.GatewayMessage_CancelSession:
			c.cancelSession(m.CancelSession.GetSessionId())
		case *queryv1.GatewayMessage_Ping:
			_ = ss.send(&queryv1.AgentMessage{
				Msg: &queryv1.AgentMessage_Heartbeat{Heartbeat: &queryv1.Heartbeat{
					UnixMillis:     time.Now().UnixMilli(),
					ActiveSessions: int32(c.activeSessions()),
				}},
			})
		}
	}
}

func (c *Client) heartbeatLoop(ctx context.Context, ss *safeStream) {
	ticker := time.NewTicker(heartbeatInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_ = ss.send(&queryv1.AgentMessage{
				Msg: &queryv1.AgentMessage_Heartbeat{Heartbeat: &queryv1.Heartbeat{
					UnixMillis:     time.Now().UnixMilli(),
					ActiveSessions: int32(c.activeSessions()),
				}},
			})
		}
	}
}

func (c *Client) activeSessions() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.runs)
}

func (c *Client) startAssignment(parent context.Context, ss *safeStream, assign *queryv1.ExecuteAssignment) {
	sessionID := assign.GetSessionId()
	if sessionID == "" {
		return
	}
	if c.activeSessions() >= c.cfg.MaxSessions {
		_ = ss.send(&queryv1.AgentMessage{
			Msg: &queryv1.AgentMessage_SessionAck{SessionAck: &queryv1.SessionAck{
				SessionId: sessionID, Accepted: false, Reason: "agent_at_capacity",
			}},
		})
		return
	}
	runCtx, cancel := context.WithCancel(parent)
	c.mu.Lock()
	if _, exists := c.runs[sessionID]; exists {
		c.mu.Unlock()
		cancel()
		return
	}
	c.runs[sessionID] = cancel
	c.mu.Unlock()

	go func() {
		defer c.finishSession(sessionID)
		c.handleAssignment(runCtx, ss, assign)
	}()
}

func (c *Client) finishSession(sessionID string) {
	c.mu.Lock()
	if cancel, ok := c.runs[sessionID]; ok {
		cancel()
		delete(c.runs, sessionID)
	}
	c.mu.Unlock()
}

func (c *Client) cancelSession(sessionID string) {
	c.mu.Lock()
	cancel := c.runs[sessionID]
	c.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (c *Client) handleAssignment(ctx context.Context, ss *safeStream, assign *queryv1.ExecuteAssignment) {
	sessionID := assign.GetSessionId()
	req := assign.GetRequest()
	_ = ss.send(&queryv1.AgentMessage{
		Msg: &queryv1.AgentMessage_SessionAck{SessionAck: &queryv1.SessionAck{
			SessionId: sessionID, Accepted: true,
		}},
	})
	c.emitEvent(ss, sessionID, &queryv1.ExecuteEvent{
		Event: &queryv1.ExecuteEvent_Started{Started: &queryv1.SessionStarted{StartedUnixMillis: time.Now().UnixMilli()}},
	})

	if req.GetDryRun() {
		payload, _ := json.Marshal(map[string]any{"status": "dry_run", "message": "validated locally"})
		c.emitEvent(ss, sessionID, &queryv1.ExecuteEvent{
			Event: &queryv1.ExecuteEvent_Finished{Finished: &queryv1.ResultFinished{ResponseJson: string(payload)}},
		})
		return
	}

	result, err := executeLocallyFn(c, ctx, req)
	if err != nil {
		c.emitEvent(ss, sessionID, &queryv1.ExecuteEvent{
			Event: &queryv1.ExecuteEvent_Error{Error: &queryv1.ExecuteError{
				Code: "execute_error", Message: err.Error(),
			}},
		})
		return
	}
	payload, err := marshalJSON(result)
	if err != nil {
		c.emitEvent(ss, sessionID, &queryv1.ExecuteEvent{
			Event: &queryv1.ExecuteEvent_Error{Error: &queryv1.ExecuteError{
				Code: "encode_error", Message: err.Error(),
			}},
		})
		return
	}
	c.emitEvent(ss, sessionID, &queryv1.ExecuteEvent{
		Event: &queryv1.ExecuteEvent_Finished{Finished: &queryv1.ResultFinished{ResponseJson: string(payload)}},
	})
}

func (c *Client) emitEvent(ss *safeStream, sessionID string, ev *queryv1.ExecuteEvent) {
	_ = ss.send(&queryv1.AgentMessage{
		Msg: &queryv1.AgentMessage_SessionEvent{SessionEvent: &queryv1.SessionEvent{
			SessionId: sessionID,
			Event:     ev,
		}},
	})
}

// executeLocallyFn is a seam so handleAssignment's success/encode paths can be
// tested without a live database target.
var executeLocallyFn = func(c *Client, ctx context.Context, req *queryv1.ExecuteRequest) (map[string]any, error) {
	return c.executeLocally(ctx, req)
}

func (c *Client) executeLocally(ctx context.Context, req *queryv1.ExecuteRequest) (map[string]any, error) {
	dbType := strings.ToLower(strings.TrimSpace(req.GetDbType()))
	if dbType == "" {
		dbType = "postgres"
	}
	target, ok := dbquery.Resolve(c.cfg.Targets, dbType, req.GetAwsAccountId(), req.GetDatabaseName())
	if !ok {
		return nil, fmt.Errorf("no local target binding for %s/%s/%s", dbType, req.GetAwsAccountId(), req.GetDatabaseName())
	}
	plan, err := dbquery.ParseMaskingPlan(req.GetMaskingPlanJson())
	if err != nil {
		return nil, err
	}
	return dbquery.Execute(ctx, target, dbType, req.GetDatabaseName(), req.GetQueryContent(), dbquery.Options{
		FallbackUser:     c.cfg.DBUser,
		FallbackPassword: c.cfg.DBPassword,
		Masker:           c.cfg.Masker,
		ApplyPII:         req.GetApplyPiiRedaction(),
		MaskingPlan:      plan,
		MaxRows:          1000,
		EnforceReadOnly:  true,
		OrgID:            c.cfg.TenantID,
	})
}

type safeStream struct {
	mu     sync.Mutex
	stream grpc.BidiStreamingClient[queryv1.AgentMessage, queryv1.GatewayMessage]
}

func (s *safeStream) send(m *queryv1.AgentMessage) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stream.Send(m)
}
