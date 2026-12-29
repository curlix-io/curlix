package dispatch

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"sync"
	"time"

	queryv1 "github.com/curlix-io/curlix/internal/genpb/curlix/studiogateway/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

// --- query session + registry (last-writer-wins per tenant+agent) ---
//
// Keyed by (tenant, agent), mirroring agentRegistry: a shared gateway
// serves many orgs and one org may run several agents. Tenant-only
// keying made the last agent to register receive every Query assignment
// for the org, including work pinned to a different agent. An explicit
// agent never falls back to another agent; an unspecified agent resolves
// only when the tenant has exactly one session.

type targetBinding struct {
	DBType       string `json:"db_type"`
	AWSAccountID string `json:"aws_account_id"`
	DatabaseName string `json:"database_name"`
}

type querySession struct {
	tenantID, agentID, sessionID, version, replicaID string
	connectedUnix, lastSeenUnix                      int64
	maxSessions                                      int32
	targets                                          []targetBinding
	capabilities                                     []string
	outbound                                         chan *queryv1.GatewayMessage
	mu                                               sync.Mutex
	sessions                                         map[string]chan *queryv1.ExecuteEvent
}

func (s *querySession) activeSessions() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.sessions)
}
func (s *querySession) covers(dbType, account, dbName string) bool {
	if len(s.targets) == 0 {
		return true // no declared bindings = serves anything for its tenant
	}
	for _, t := range s.targets {
		if t.DBType != "" && t.DBType != dbType {
			continue
		}
		if t.AWSAccountID != "" && t.AWSAccountID != account {
			continue
		}
		if t.DatabaseName != "" && t.DatabaseName != dbName {
			continue
		}
		return true
	}
	return false
}
func (s *querySession) hasCapacity() bool {
	return s.maxSessions <= 0 || int32(s.activeSessions()) < s.maxSessions
}
func (s *querySession) hasCapability(capability string) bool {
	for _, c := range s.capabilities {
		if c == capability {
			return true
		}
	}
	return false
}

func (s *querySession) directoryJSON() string {
	s.mu.Lock()
	lastSeen := s.lastSeenUnix
	s.mu.Unlock()
	targets := s.targets
	if targets == nil {
		targets = []targetBinding{}
	}
	capabilities := s.capabilities
	if capabilities == nil {
		capabilities = []string{}
	}
	b, _ := json.Marshal(struct {
		TenantID       string          `json:"tenant_id"`
		AgentID        string          `json:"agent_id"`
		SessionID      string          `json:"session_id"`
		Version        string          `json:"version"`
		ConnectedUnix  int64           `json:"connected_unix"`
		LastSeenUnix   int64           `json:"last_seen_unix"`
		ActiveSessions int             `json:"active_sessions"`
		MaxSessions    int32           `json:"max_sessions"`
		Targets        []targetBinding `json:"targets"`
		Capabilities   []string        `json:"capabilities"`
		ReplicaID      string          `json:"replica_id"`
	}{s.tenantID, s.agentID, s.sessionID, s.version, s.connectedUnix, lastSeen,
		s.activeSessions(), s.maxSessions, targets, capabilities, s.replicaID})
	return string(b)
}
func (s *querySession) openSession(id string) chan *queryv1.ExecuteEvent {
	ch := make(chan *queryv1.ExecuteEvent, 64)
	s.mu.Lock()
	s.sessions[id] = ch
	s.mu.Unlock()
	return ch
}
func (s *querySession) closeSession(id string) {
	s.mu.Lock()
	delete(s.sessions, id)
	s.mu.Unlock()
}
func (s *querySession) routeEvent(id string, ev *queryv1.ExecuteEvent) {
	s.mu.Lock()
	ch := s.sessions[id]
	s.mu.Unlock()
	if ch != nil {
		select {
		case ch <- ev:
		default:
		}
	}
}

type queryRegistry struct {
	mu    sync.Mutex
	byKey map[[2]string]*querySession
}

func newQueryRegistry() *queryRegistry {
	return &queryRegistry{byKey: map[[2]string]*querySession{}}
}
func (r *queryRegistry) register(s *querySession) {
	r.mu.Lock()
	r.byKey[[2]string{s.tenantID, s.agentID}] = s
	r.mu.Unlock()
}
func (r *queryRegistry) unregister(s *querySession) {
	r.mu.Lock()
	if r.byKey[[2]string{s.tenantID, s.agentID}] == s {
		delete(r.byKey, [2]string{s.tenantID, s.agentID})
	}
	r.mu.Unlock()
}

// get mirrors agentRegistry.get: exact agent, else sole-session default
// when agent unspecified; explicit agent never falls back to another, and an
// unspecified agent with several sessions for the tenant is ambiguous (nil)
// rather than an arbitrary pick.
func (r *queryRegistry) get(tenant, agent string) *querySession {
	tenant, agent = strings.TrimSpace(tenant), strings.TrimSpace(agent)
	r.mu.Lock()
	defer r.mu.Unlock()
	if s := r.byKey[[2]string{tenant, agent}]; s != nil || agent != "" {
		return s
	}
	var sole *querySession
	n := 0
	for k, s := range r.byKey {
		if k[0] == tenant {
			sole, n = s, n+1
		}
	}
	if n == 1 {
		return sole
	}
	return nil
}

// --- QueryGateway servicer ---
// Bearer + mTLS listener instances sharing the registry (see AgentServer).

type QueryServer struct {
	queryv1.UnimplementedStudioGatewayServer
	svc  *Service
	mtls bool
}

func (s *Service) QueryServer() *QueryServer { return &QueryServer{svc: s} }
func (s *Service) QueryMTLSServer() *QueryServer {
	return &QueryServer{svc: s, mtls: true}
}

func (c *QueryServer) PreConnect(ctx context.Context, req *queryv1.PreConnectRequest) (*queryv1.PreConnectResponse, error) {
	ok, retry, reason, err := c.svc.preConnectMode(ctx, true, c.mtls, req.GetTenantId(), req.GetAgentId())
	if err != nil {
		return nil, err
	}
	return &queryv1.PreConnectResponse{Ok: ok, RetryAfterSeconds: retry, Reason: reason}, nil
}
func (c *QueryServer) Enroll(ctx context.Context, req *queryv1.EnrollRequest) (*queryv1.EnrollResponse, error) {
	certPEM, caPEM, notAfter, err := c.svc.enroll(ctx, true, req.GetEnrollmentToken(),
		req.GetTenantId(), req.GetAgentId(), "", req.GetCsrPem())
	if err != nil {
		return nil, err
	}
	return &queryv1.EnrollResponse{ClientCertPem: certPEM, CaBundlePem: caPEM, NotAfterUnix: notAfter}, nil
}
func (c *QueryServer) Renew(ctx context.Context, req *queryv1.RenewRequest) (*queryv1.RenewResponse, error) {
	certPEM, caPEM, notAfter, err := c.svc.renew(ctx, true, req.GetCsrPem())
	if err != nil {
		return nil, err
	}
	return &queryv1.RenewResponse{ClientCertPem: certPEM, CaBundlePem: caPEM, NotAfterUnix: notAfter}, nil
}

func (c *QueryServer) Connect(stream grpc.BidiStreamingServer[queryv1.AgentMessage, queryv1.GatewayMessage]) error {
	ctx := stream.Context()
	first, err := stream.Recv()
	if err != nil {
		return err
	}
	reg := first.GetRegister()
	if reg == nil {
		return status.Error(codes.InvalidArgument, "first message must be register")
	}
	id, err := c.svc.resolveIdentity(ctx, true, c.mtls, reg.GetTenantId(), reg.GetAgentId())
	if err != nil {
		return err
	}
	if strings.TrimSpace(id.TenantID) == "" {
		return status.Error(codes.InvalidArgument, "missing tenant_id")
	}
	agentID := id.ID // resolveIdentity always yields an id (see agent)
	revoked, err := isRevoked(ctx, c.svc.store, id.TenantID, agentID)
	if err != nil {
		return status.Error(codes.Unavailable, "revocation check unavailable")
	}
	if revoked {
		return status.Error(codes.PermissionDenied, "revoked")
	}
	now := time.Now().Unix()
	sess := &querySession{
		tenantID: id.TenantID, agentID: agentID, sessionID: newSessionID(),
		version: reg.GetVersion(), replicaID: c.svc.cfg.ReplicaID,
		connectedUnix: now, lastSeenUnix: now, maxSessions: reg.GetMaxSessions(),
		capabilities: append([]string(nil), reg.GetCapabilities()...),
		outbound:     make(chan *queryv1.GatewayMessage, 64),
		sessions:     map[string]chan *queryv1.ExecuteEvent{},
	}
	for _, t := range reg.GetTargets() {
		sess.targets = append(sess.targets, targetBinding{t.GetDbType(), t.GetAwsAccountId(), t.GetDatabaseName()})
	}
	c.svc.query.register(sess)
	c.touchDirectory(ctx, sess)
	defer func() {
		c.svc.query.unregister(sess)
		c.clearDirectory(context.Background(), sess)
	}()
	c.svc.logger.Info("query agent registered", "tenant", sess.tenantID, "agent", sess.agentID, "session", sess.sessionID, "replica", sess.replicaID)

	if err := stream.Send(&queryv1.GatewayMessage{Msg: &queryv1.GatewayMessage_Registered{
		Registered: &queryv1.Registered{LeaseId: sess.sessionID}}}); err != nil {
		return err
	}
	errCh := make(chan error, 2)
	go func() {
		for {
			msg, err := stream.Recv()
			if err != nil {
				errCh <- err
				return
			}
			switch m := msg.GetMsg().(type) {
			case *queryv1.AgentMessage_SessionEvent:
				sess.routeEvent(m.SessionEvent.GetSessionId(), m.SessionEvent.GetEvent())
			case *queryv1.AgentMessage_Heartbeat:
				sess.mu.Lock()
				sess.lastSeenUnix = time.Now().Unix()
				sess.mu.Unlock()
			default: // session_ack: advisory
			}
		}
	}()
	go func() {
		ticker := time.NewTicker(c.svc.cfg.TouchInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				errCh <- ctx.Err()
				return
			case msg := <-sess.outbound:
				if err := stream.Send(msg); err != nil {
					errCh <- err
					return
				}
			case <-ticker.C:
				sess.mu.Lock()
				sess.lastSeenUnix = time.Now().Unix()
				sess.mu.Unlock()
				c.touchDirectory(ctx, sess)
				if err := stream.Send(&queryv1.GatewayMessage{Msg: &queryv1.GatewayMessage_Ping{
					Ping: &queryv1.Ping{UnixMillis: time.Now().UnixMilli()}}}); err != nil {
					errCh <- err
					return
				}
			}
		}
	}()
	return <-errCh
}

// directoryField is the composite (tenant, agent) directory hash field,
// mirroring the agent directory. The bare-tenant field is also written
// alongside it for backend readers that key on tenant alone; readers prefer
// the composite field.
func (c *QueryServer) directoryField(sess *querySession) string {
	return sess.tenantID + ":" + sess.agentID
}
func (c *QueryServer) touchDirectory(ctx context.Context, sess *querySession) {
	if c.svc.store == nil {
		return
	}
	if err := c.svc.store.HSet(ctx, QueryDirectoryKey, c.directoryField(sess), sess.directoryJSON()); err != nil {
		c.svc.logger.Warn("query directory hset failed", "err", err)
	}
	if err := c.svc.store.HSet(ctx, QueryDirectoryKey, sess.tenantID, sess.directoryJSON()); err != nil {
		c.svc.logger.Warn("query directory hset failed", "err", err)
	}
}
func (c *QueryServer) clearDirectory(ctx context.Context, sess *querySession) {
	if c.svc.store == nil {
		return
	}
	for _, field := range []string{c.directoryField(sess), sess.tenantID} {
		raw, ok, err := c.svc.store.HGet(ctx, QueryDirectoryKey, field)
		if err != nil || !ok {
			continue
		}
		var entry struct {
			SessionID string `json:"session_id"`
		}
		if json.Unmarshal([]byte(raw), &entry) == nil && entry.SessionID == sess.sessionID {
			_ = c.svc.store.HDel(ctx, QueryDirectoryKey, field)
		}
	}
}

// --- work channel ---

// queryParams mirrors QueryExecuteParams JSON on the work channel;
// paramsToRequest mirrors codec.py:params_to_request.
type queryParams struct {
	DBType                  string          `json:"db_type"`
	AWSAccountID            string          `json:"aws_account_id"`
	DatabaseName            string          `json:"database_name"`
	QueryContent            string          `json:"query_content"`
	MongoConnectionRole     string          `json:"mongo_connection_role"`
	SnowflakeConnectionRole string          `json:"snowflake_connection_role"`
	ApplyPIIRedaction       *bool           `json:"apply_pii_redaction"`
	CatalogTemplateName     string          `json:"catalog_template_name"`
	DryRun                  bool            `json:"dry_run"`
	MaskingPlanJSON         string          `json:"masking_plan_json"`
	MaskingPlan             json.RawMessage `json:"masking_plan"`
}

func (p queryParams) toRequest() *queryv1.ExecuteRequest {
	planJSON := p.MaskingPlanJSON
	if planJSON == "" && len(p.MaskingPlan) > 0 {
		planJSON = string(p.MaskingPlan)
	}
	redact := false
	if p.ApplyPIIRedaction != nil {
		redact = *p.ApplyPIIRedaction
	}
	if maskingPlanJSONRequiresCapability(planJSON) {
		// Masking is always-on: a classified plan with redaction off
		// would fail closed Agent-side; never send that shape.
		redact = true
	}
	return &queryv1.ExecuteRequest{
		DbType: p.DBType, AwsAccountId: p.AWSAccountID, DatabaseName: p.DatabaseName,
		QueryContent: p.QueryContent, MongoConnectionRole: p.MongoConnectionRole,
		SnowflakeConnectionRole: p.SnowflakeConnectionRole, ApplyPiiRedaction: redact,
		CatalogTemplateName: p.CatalogTemplateName, DryRun: p.DryRun, MaskingPlanJson: planJSON,
	}
}

type queryWork struct {
	Action         string         `json:"action"`
	SessionID      string         `json:"session_id"`
	IdempotencyKey string         `json:"idempotency_key"`
	User           map[string]any `json:"user"`
	Params         queryParams    `json:"params"`
}

func encodeQueryEvent(sessionID string, ev *queryv1.ExecuteEvent) string {
	raw, _ := proto.Marshal(ev)
	b, _ := json.Marshal(struct {
		SessionID string `json:"session_id"`
		ProtoB64  string `json:"proto_b64"`
	}{sessionID, base64.StdEncoding.EncodeToString(raw)})
	return string(b)
}

func terminalQueryEvent(code, message string) *queryv1.ExecuteEvent {
	return &queryv1.ExecuteEvent{Event: &queryv1.ExecuteEvent_Error{
		Error: &queryv1.ExecuteError{Code: code, Message: message}}}
}

func (s *Service) handleQueryWork(ctx context.Context, raw string) {
	payload := s.verifyEnvelope(raw, "query-work")
	if payload == "" {
		s.logger.Warn("query work rejected: unsigned/forged/expired envelope")
		return
	}
	var work queryWork
	if json.Unmarshal([]byte(payload), &work) != nil || work.SessionID == "" {
		return
	}
	if work.Action == "cancel" {
		s.cancels.cancel("query:" + work.SessionID)
		return
	}
	if work.Action != "start" {
		return
	}
	go s.runQueryWork(ctx, work)
}

func (s *Service) runQueryWork(ctx context.Context, work queryWork) {
	publish := func(ev *queryv1.ExecuteEvent) {
		if s.store != nil {
			_ = s.store.Publish(ctx, queryEventsChannel(work.SessionID), s.signEnvelope("query-events", encodeQueryEvent(work.SessionID, ev)))
		}
	}
	tenant := userTenant(work.User)
	// Agent pin from the backend work message: exact (tenant, agent)
	// resolution, never another agent of the same or a different org.
	sess := s.query.get(tenant, userString(work.User, "agent_id"))
	// No in-process fallback: terminal error; the backend dispatch decides.
	if sess == nil || !sess.covers(work.Params.DBType, work.Params.AWSAccountID, work.Params.DatabaseName) || !sess.hasCapacity() {
		publish(terminalQueryEvent("agent_unavailable", "Query agent not connected."))
		return
	}
	// Capability gate: a masking plan only dispatches to an agent
	// advertising the required masking_plan capability at Register
	// (v2 for unknown-output plans). Fail closed with a terminal
	// error; never lease the assignment unmasked.
	if required := maskingPlanJSONRequiredCapability(work.Params.toRequest().GetMaskingPlanJson()); required != "" &&
		!hasMaskingCapability(sess.capabilities, required) {
		publish(terminalQueryEvent("masking_capability_missing",
			"Connected Curlix Agent does not advertise the required masking_plan capability; classified query withheld."))
		return
	}
	runCtx, cancel := context.WithCancel(ctx)
	s.cancels.add("query:"+work.SessionID, cancel)
	defer s.cancels.remove("query:" + work.SessionID)
	defer cancel()

	events := sess.openSession(work.SessionID)
	defer sess.closeSession(work.SessionID)
	assignment := &queryv1.GatewayMessage{Msg: &queryv1.GatewayMessage_ExecuteAssignment{
		ExecuteAssignment: &queryv1.ExecuteAssignment{
			SessionId: work.SessionID, Request: work.Params.toRequest(),
			IdempotencyKey: work.IdempotencyKey,
			Identity: &queryv1.ExecuteIdentity{
				Username:       userString(work.User, "username"),
				Email:          userString(work.User, "email"),
				OrganizationId: tenant,
				AwsAccountId:   userString(work.User, "aws_account_id", "curlix_aws_account_id"),
				CorrelationId:  userString(work.User, "correlation_id"),
			},
		}}}
	select {
	case sess.outbound <- assignment:
	case <-runCtx.Done():
		return
	}
	for {
		timer := time.NewTimer(s.cfg.QueryEventTimeout)
		select {
		case <-runCtx.Done():
			timer.Stop()
			select {
			case sess.outbound <- &queryv1.GatewayMessage{Msg: &queryv1.GatewayMessage_CancelSession{
				CancelSession: &queryv1.CancelSession{SessionId: work.SessionID, Reason: "cancelled"}}}:
			default:
			}
			return
		case ev := <-events:
			timer.Stop()
			if ev == nil {
				continue
			}
			publish(ev)
			if ev.GetFinished() != nil || ev.GetError() != nil {
				return
			}
		case <-timer.C:
			publish(terminalQueryEvent("agent_timeout", "Agent did not respond in time."))
			return
		}
	}
}
