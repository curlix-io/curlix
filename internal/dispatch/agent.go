package dispatch

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"sort"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc/metadata"

	agentv1 "github.com/curlix-io/curlix/internal/genpb/curlix/agent/v1"
	dispatchv1 "github.com/curlix-io/curlix/internal/genpb/curlix/connector/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

// --- agent session + registry (last-writer-wins per tenant,agent) ---

const maskingPlanCapability = "masking_plan_v1"
const maskingPlanCapabilityV2 = "masking_plan_v2"

// maskingPlanRequiredCapability returns the Register capability a plan
// needs, or "" when it names nothing to enforce. Unknown outputs/paths
// (unproven free-text/container contents) require v2: a v1-only
// agent would silently ignore those fields.
func maskingPlanRequiredCapability(plan map[string]any) string {
	for _, key := range []string{"unknown_outputs", "unknown_paths"} {
		if list, ok := plan[key].([]any); ok && len(list) > 0 {
			return maskingPlanCapabilityV2
		}
	}
	for _, key := range []string{"outputs", "paths", "classified_sources"} {
		if list, ok := plan[key].([]any); ok && len(list) > 0 {
			return maskingPlanCapability
		}
	}
	return ""
}

func maskingPlanRequiresCapability(plan map[string]any) bool {
	return maskingPlanRequiredCapability(plan) != ""
}

func maskingPlanJSONRequiredCapability(planJSON string) string {
	if strings.TrimSpace(planJSON) == "" {
		return ""
	}
	var plan map[string]any
	if json.Unmarshal([]byte(planJSON), &plan) != nil {
		// Unparseable plan: treat as classified so gating fails closed
		// rather than dispatching a plan nobody can enforce.
		return maskingPlanCapabilityV2
	}
	return maskingPlanRequiredCapability(plan)
}

func maskingPlanJSONRequiresCapability(planJSON string) bool {
	return maskingPlanJSONRequiredCapability(planJSON) != ""
}

// goalRequiredMaskingCapability scans a tool-call envelope goal for a
// masking_plan argument (backend dispatch attaches it) and returns the
// strongest capability any plan in it requires.
func goalRequiredMaskingCapability(goal string) string {
	var decoded any
	if json.Unmarshal([]byte(goal), &decoded) != nil {
		return ""
	}
	required := ""
	var walk func(v any)
	walk = func(v any) {
		switch node := v.(type) {
		case map[string]any:
			if raw, ok := node["masking_plan"]; ok {
				if plan, ok := raw.(map[string]any); ok {
					if cap := maskingPlanRequiredCapability(plan); cap == maskingPlanCapabilityV2 {
						required = cap
					} else if cap != "" && required == "" {
						required = cap
					}
				}
			}
			for _, child := range node {
				walk(child)
			}
		case []any:
			for _, child := range node {
				walk(child)
			}
		}
	}
	walk(decoded)
	return required
}

func goalRequiresMaskingPlan(goal string) bool {
	return goalRequiredMaskingCapability(goal) != ""
}

// hasMaskingCapability: v2 satisfies a v1 requirement, never vice versa.
func hasMaskingCapability(capabilities []string, required string) bool {
	for _, c := range capabilities {
		if c == required || (required == maskingPlanCapability && c == maskingPlanCapabilityV2) {
			return true
		}
	}
	return false
}

type agentSession struct {
	tenantID, agentID, sessionID, version, replicaID string
	capabilities                                     []string
	connectedUnix, lastSeenUnix                      int64
	outbound                                         chan *dispatchv1.GatewayMessage
	mu                                               sync.Mutex
	runs                                             map[string]chan *agentv1.AgentEvent
	metadata                                         map[string]chan *dispatchv1.MetadataDiscoveryResponse
}

func (s *agentSession) hasCapability(capability string) bool {
	for _, c := range s.capabilities {
		if c == capability {
			return true
		}
	}
	return false
}

func (s *agentSession) directoryJSON() string {
	s.mu.Lock()
	lastSeen := s.lastSeenUnix
	s.mu.Unlock()
	capabilities := s.capabilities
	if capabilities == nil {
		capabilities = []string{}
	}
	// Field order matches the backend directory_value() shape exactly.
	b, _ := json.Marshal(struct {
		TenantID      string   `json:"tenant_id"`
		AgentID       string   `json:"agent_id"`
		SessionID     string   `json:"session_id"`
		Version       string   `json:"version"`
		Capabilities  []string `json:"capabilities"`
		ConnectedUnix int64    `json:"connected_unix"`
		LastSeenUnix  int64    `json:"last_seen_unix"`
		ReplicaID     string   `json:"replica_id"`
	}{s.tenantID, s.agentID, s.sessionID, s.version, capabilities, s.connectedUnix, lastSeen, s.replicaID})
	return string(b)
}
func (s *agentSession) openRun(id string) chan *agentv1.AgentEvent {
	ch := make(chan *agentv1.AgentEvent, 64)
	s.mu.Lock()
	s.runs[id] = ch
	s.mu.Unlock()
	return ch
}
func (s *agentSession) closeRun(id string) {
	s.mu.Lock()
	delete(s.runs, id)
	s.mu.Unlock()
}
func (s *agentSession) openMetadata(id string) chan *dispatchv1.MetadataDiscoveryResponse {
	ch := make(chan *dispatchv1.MetadataDiscoveryResponse, 1)
	s.mu.Lock()
	if s.metadata == nil {
		s.metadata = map[string]chan *dispatchv1.MetadataDiscoveryResponse{}
	}
	s.metadata[id] = ch
	s.mu.Unlock()
	return ch
}
func (s *agentSession) closeMetadata(id string) {
	s.mu.Lock()
	delete(s.metadata, id)
	s.mu.Unlock()
}
func (s *agentSession) routeMetadata(resp *dispatchv1.MetadataDiscoveryResponse) {
	s.mu.Lock()
	ch := s.metadata[resp.GetRequestId()]
	s.mu.Unlock()
	if ch != nil {
		select {
		case ch <- resp:
		default:
		}
	}
}
func (s *agentSession) routeEvent(id string, ev *agentv1.AgentEvent) {
	s.mu.Lock()
	ch := s.runs[id]
	s.mu.Unlock()
	if ch != nil {
		select {
		case ch <- ev:
		default:
		}
	}
}

type agentRegistry struct {
	mu    sync.Mutex
	byKey map[[2]string]*agentSession
}

func newAgentRegistry() *agentRegistry {
	return &agentRegistry{byKey: map[[2]string]*agentSession{}}
}
func (r *agentRegistry) register(s *agentSession) {
	r.mu.Lock()
	r.byKey[[2]string{s.tenantID, s.agentID}] = s
	r.mu.Unlock()
}
func (r *agentRegistry) unregister(s *agentSession) {
	r.mu.Lock()
	if r.byKey[[2]string{s.tenantID, s.agentID}] == s {
		delete(r.byKey, [2]string{s.tenantID, s.agentID})
	}
	r.mu.Unlock()
}

// get: exact agent, else sole-session default
// when agent unspecified; explicit agent never falls back to another.
func (r *agentRegistry) get(tenant, agent string) *agentSession {
	tenant, agent = strings.TrimSpace(tenant), strings.TrimSpace(agent)
	r.mu.Lock()
	defer r.mu.Unlock()
	if s := r.byKey[[2]string{tenant, agent}]; s != nil || agent != "" {
		return s
	}
	var sole *agentSession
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

func (r *agentRegistry) ambiguousAgentIDs(tenant string) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var ids []string
	for k := range r.byKey {
		if k[0] == tenant {
			ids = append(ids, k[1])
		}
	}
	if len(ids) <= 1 {
		return nil
	}
	sort.Strings(ids)
	return ids
}

// --- AgentGateway servicer ---
//
// One servicer type, two listener modes sharing the registry:
// bearer instance (ca-less auth) and mTLS instance (cert SAN identity).
// Enroll is token-gated and works on any server-TLS listener when a CA is
// configured — that is what lets the SNI mux route enroll.* to the agent
// listener without a separate public enroll port. Renew requires a peer
// cert, so it only succeeds on the mTLS listener.

type AgentServer struct {
	dispatchv1.UnimplementedConnectorGatewayServer
	svc  *Service
	mtls bool
}

func (s *Service) AgentServer() *AgentServer { return &AgentServer{svc: s} }
func (s *Service) AgentMTLSServer() *AgentServer {
	return &AgentServer{svc: s, mtls: true}
}

func (c *AgentServer) PreConnect(ctx context.Context, req *dispatchv1.PreConnectRequest) (*dispatchv1.PreConnectResponse, error) {
	ok, retry, reason, err := c.svc.preConnectMode(ctx, false, c.mtls, req.GetTenantId(), req.GetConnectorId())
	if err != nil {
		return nil, err
	}
	return &dispatchv1.PreConnectResponse{Ok: ok, RetryAfterSeconds: retry, Reason: reason}, nil
}

func (c *AgentServer) Enroll(ctx context.Context, req *dispatchv1.EnrollRequest) (*dispatchv1.EnrollResponse, error) {
	certPEM, caPEM, notAfter, err := c.svc.enroll(ctx, false, req.GetEnrollmentToken(),
		req.GetTenantId(), req.GetConnectorId(), req.GetConnectorId(), req.GetCsrPem())
	if err != nil {
		return nil, err
	}
	return &dispatchv1.EnrollResponse{ClientCertPem: certPEM, CaBundlePem: caPEM, NotAfterUnix: notAfter}, nil
}

func (c *AgentServer) Renew(ctx context.Context, req *dispatchv1.RenewRequest) (*dispatchv1.RenewResponse, error) {
	certPEM, caPEM, notAfter, err := c.svc.renew(ctx, false, req.GetCsrPem())
	if err != nil {
		return nil, err
	}
	return &dispatchv1.RenewResponse{ClientCertPem: certPEM, CaBundlePem: caPEM, NotAfterUnix: notAfter}, nil
}

// DescribeDatabaseConnection implements metadata discovery. Tenant comes from
// the verified identity when present (mTLS cert / bound bearer token) and/or
// the x-curlix-organization-id metadata the SaaS backend sends; they must
// agree. The request rides the agent's Connect stream as a
// MetadataDiscoveryRequest and the response is correlated by request_id.
// Note: the stream-level MetadataDiscoveryResponse proto carries objects
// only — there is no table_detail on the wire — so TableDetail stays nil
// until the proto grows one; objects/success/error map through exactly.
func (c *AgentServer) DescribeDatabaseConnection(ctx context.Context, req *dispatchv1.DescribeDatabaseConnectionRequest) (*dispatchv1.DescribeDatabaseConnectionResponse, error) {
	accountKey := strings.TrimSpace(req.GetAccountKey())
	driver := strings.TrimSpace(req.GetDriver())
	databaseName := strings.TrimSpace(req.GetDatabaseName())
	if accountKey == "" || driver == "" || databaseName == "" {
		return nil, status.Error(codes.InvalidArgument, "account_key, driver, and database_name are required")
	}
	md, _ := metadata.FromIncomingContext(ctx)
	metaTenant := firstMetadata(md, "x-curlix-organization-id")
	metaAgent := firstMetadata(md, "x-curlix-agent-id", "x-curlix-agent-id")

	var tenant, agentID string
	if c.mtls {
		id, err := c.svc.resolveIdentity(ctx, false, true, metaTenant, metaAgent)
		if err != nil {
			return nil, err
		}
		tenant, agentID = id.TenantID, id.ID
	} else if certID, ok := certIdentityFromContext(ctx); ok && !certID.Query {
		if metaTenant != "" && metaTenant != certID.TenantID {
			return nil, status.Error(codes.PermissionDenied, "tenant does not match client certificate")
		}
		tenant, agentID = certID.TenantID, certID.AgentID
	} else {
		// Bearer caller (SaaS backend): bound token / flat secret checked
		// against the metadata tenant claim.
		id, err := c.svc.resolveBearer(ctx, false, metaTenant, metaAgent)
		if err != nil {
			return nil, err
		}
		tenant, agentID = id.TenantID, id.ID
		if tenant == "" {
			tenant = metaTenant
		}
		if agentID == "" {
			agentID = metaAgent
		}
	}
	if tenant == "" {
		return nil, status.Error(codes.PermissionDenied, "x-curlix-organization-id header required")
	}
	revoked, err := isRevoked(ctx, c.svc.store, tenant, agentID)
	if err != nil {
		return nil, status.Error(codes.Unavailable, "revocation check unavailable")
	}
	if revoked {
		return nil, status.Error(codes.PermissionDenied, "agent identity is revoked")
	}
	sess := c.svc.agents.get(tenant, agentID)
	if sess == nil {
		if agentID == "" {
			if ids := c.svc.agents.ambiguousAgentIDs(tenant); len(ids) > 1 {
				return nil, status.Errorf(codes.Unavailable,
					"multiple agents connected for this organization (%s); specify x-curlix-agent-id",
					strings.Join(ids, ", "))
			}
		}
		return nil, status.Error(codes.Unavailable, "no agent connected for this organization")
	}

	requestID := newSessionID()
	responses := sess.openMetadata(requestID)
	defer sess.closeMetadata(requestID)
	msg := &dispatchv1.GatewayMessage{Msg: &dispatchv1.GatewayMessage_MetadataDiscoveryRequest{
		MetadataDiscoveryRequest: &dispatchv1.MetadataDiscoveryRequest{
			RequestId: requestID, AccountKey: accountKey, Driver: driver,
			DatabaseName: databaseName, ObjectType: strings.TrimSpace(req.GetObjectType()),
		}}}
	callCtx, cancel := context.WithTimeout(ctx, c.svc.cfg.DescribeTimeout)
	defer cancel()
	select {
	case sess.outbound <- msg:
	case <-callCtx.Done():
		return nil, status.Error(codes.DeadlineExceeded, "metadata discovery timed out (agent not responding)")
	}
	select {
	case resp := <-responses:
		return &dispatchv1.DescribeDatabaseConnectionResponse{
			Success: resp.GetSuccess(),
			Error:   resp.GetError(),
			Objects: resp.GetObjects(),
			// TableDetail: not carried by MetadataDiscoveryResponse (see above).
		}, nil
	case <-callCtx.Done():
		return nil, status.Error(codes.DeadlineExceeded, "metadata discovery timed out (agent not responding)")
	}
}

func firstMetadata(md metadata.MD, keys ...string) string {
	for _, k := range keys {
		for _, v := range md.Get(k) {
			if v = strings.TrimSpace(v); v != "" {
				return v
			}
		}
	}
	return ""
}

func (c *AgentServer) Connect(stream grpc.BidiStreamingServer[dispatchv1.ConnectorMessage, dispatchv1.GatewayMessage]) error {
	ctx := stream.Context()
	first, err := stream.Recv()
	if err != nil {
		return err
	}
	reg := first.GetRegister()
	if reg == nil {
		return status.Error(codes.InvalidArgument, "first message must be register")
	}
	id, err := c.svc.resolveIdentity(ctx, false, c.mtls, reg.GetTenantId(), reg.GetConnectorId())
	if err != nil {
		return err
	}
	if strings.TrimSpace(id.TenantID) == "" {
		return status.Error(codes.InvalidArgument, "missing tenant_id")
	}
	// Register.agent_id is the claimed id resolveIdentity already used;
	// an empty resolved id means the claim itself was empty.
	agentID := id.ID
	revoked, err := isRevoked(ctx, c.svc.store, id.TenantID, agentID)
	if err != nil {
		return status.Error(codes.Unavailable, "revocation check unavailable")
	}
	if revoked {
		return status.Error(codes.PermissionDenied, "revoked")
	}
	now := time.Now().Unix()
	sess := &agentSession{
		tenantID: id.TenantID, agentID: agentID, sessionID: newSessionID(),
		version: reg.GetVersion(), replicaID: c.svc.cfg.ReplicaID,
		capabilities:  append([]string(nil), reg.GetCapabilities()...),
		connectedUnix: now, lastSeenUnix: now,
		outbound: make(chan *dispatchv1.GatewayMessage, 64),
		runs:     map[string]chan *agentv1.AgentEvent{},
	}
	c.svc.agents.register(sess)
	c.touchDirectory(ctx, sess)
	defer func() {
		c.svc.agents.unregister(sess)
		c.clearDirectory(context.Background(), sess)
	}()
	c.svc.logger.Info("agent registered", "tenant", sess.tenantID, "agent", sess.agentID, "session", sess.sessionID, "replica", sess.replicaID)

	if err := stream.Send(&dispatchv1.GatewayMessage{Msg: &dispatchv1.GatewayMessage_Registered{
		Registered: &dispatchv1.Registered{SessionId: sess.sessionID}}}); err != nil {
		return err
	}

	errCh := make(chan error, 2)
	go func() { // inbound
		for {
			msg, err := stream.Recv()
			if err != nil {
				errCh <- err
				return
			}
			switch m := msg.GetMsg().(type) {
			case *dispatchv1.ConnectorMessage_WorkEvent:
				sess.routeEvent(m.WorkEvent.GetRunId(), m.WorkEvent.GetEvent())
			case *dispatchv1.ConnectorMessage_Heartbeat:
				sess.mu.Lock()
				sess.lastSeenUnix = time.Now().Unix()
				sess.mu.Unlock()
			case *dispatchv1.ConnectorMessage_MetadataDiscoveryResponse:
				sess.routeMetadata(m.MetadataDiscoveryResponse)
			default:
			}
		}
	}()
	go func() { // outbound + 20s touch/Ping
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
				if err := stream.Send(&dispatchv1.GatewayMessage{Msg: &dispatchv1.GatewayMessage_Ping{
					Ping: &dispatchv1.Ping{UnixMillis: time.Now().UnixMilli()}}}); err != nil {
					errCh <- err
					return
				}
			}
		}
	}()
	return <-errCh
}

func (c *AgentServer) directoryField(sess *agentSession) string {
	return sess.tenantID + ":" + sess.agentID
}
func (c *AgentServer) touchDirectory(ctx context.Context, sess *agentSession) {
	if c.svc.store == nil {
		return
	}
	if err := c.svc.store.HSet(ctx, AgentDirectoryKey, c.directoryField(sess), sess.directoryJSON()); err != nil {
		c.svc.logger.Warn("agent directory hset failed", "err", err)
	}
}
func (c *AgentServer) clearDirectory(ctx context.Context, sess *agentSession) {
	if c.svc.store == nil {
		return
	}
	raw, ok, err := c.svc.store.HGet(ctx, AgentDirectoryKey, c.directoryField(sess))
	if err != nil || !ok {
		return
	}
	var entry struct {
		SessionID string `json:"session_id"`
	}
	if json.Unmarshal([]byte(raw), &entry) == nil && entry.SessionID == sess.sessionID {
		_ = c.svc.store.HDel(ctx, AgentDirectoryKey, c.directoryField(sess))
	}
}

// --- work channel: backend dispatch -> owner gateway -> agent ---

type agentWork struct {
	Action       string         `json:"action"`
	RunID        string         `json:"run_id"`
	Goal         string         `json:"goal"`
	MaxSteps     int32          `json:"max_steps"`
	StreamTokens bool           `json:"stream_tokens"`
	User         map[string]any `json:"user"`
}

func encodeAgentEvent(runID string, ev *agentv1.AgentEvent) string {
	raw, _ := proto.Marshal(ev)
	b, _ := json.Marshal(struct {
		RunID    string `json:"run_id"`
		ProtoB64 string `json:"proto_b64"`
	}{runID, base64.StdEncoding.EncodeToString(raw)})
	return string(b)
}

func terminalRunEvent(detail string) *agentv1.AgentEvent {
	resp, _ := json.Marshal(map[string]any{
		"final_answer": "", "source": "", "steps": []any{},
		"stopped_reason": "error", "error_detail": detail,
	})
	return &agentv1.AgentEvent{Event: &agentv1.AgentEvent_Finished{
		Finished: &agentv1.RunFinished{ResponseJson: string(resp)}}}
}

// handleAgentWork drives one work message. No in-process fallback (the
// gateway cannot run the LLM loop): a missing agent publishes a
// terminal error event and the backend dispatch decides what to do.
func (s *Service) handleAgentWork(ctx context.Context, raw string) {
	payload := s.verifyEnvelope(raw, "agent-work")
	if payload == "" {
		s.logger.Warn("agent work rejected: unsigned/forged/expired envelope")
		return
	}
	var work agentWork
	if json.Unmarshal([]byte(payload), &work) != nil || work.RunID == "" {
		return
	}
	if work.Action == "cancel" {
		s.cancels.cancel("agent:" + work.RunID)
		return
	}
	if work.Action != "start" {
		return
	}
	go s.runAgentWork(ctx, work)
}

func (s *Service) runAgentWork(ctx context.Context, work agentWork) {
	publish := func(ev *agentv1.AgentEvent) {
		if s.store != nil {
			_ = s.store.Publish(ctx, agentEventsChannel(work.RunID), s.signEnvelope("agent-events", encodeAgentEvent(work.RunID, ev)))
		}
	}
	tenant := userTenant(work.User)
	agentID := userString(work.User, "agent_id")
	sess := s.agents.get(tenant, agentID)
	s.logger.Info("agent work received", "run_id", work.RunID, "tenant", tenant, "agent_id", agentID, "session_found", sess != nil)
	if sess == nil {
		publish(terminalRunEvent("Agent not connected."))
		return
	}
	// Capability gate: classified masking plan only to a Agent
	// advertising masking_plan_v1; fail closed, never lease unmasked.
	if required := goalRequiredMaskingCapability(work.Goal); required != "" &&
		!hasMaskingCapability(sess.capabilities, required) {
		s.logger.Warn("agent work withheld: masking_plan_v1 capability missing", "run_id", work.RunID, "tenant", tenant)
		publish(terminalRunEvent(
			"Connected Curlix Agent does not advertise the required masking_plan capability; classified query withheld."))
		return
	}
	runCtx, cancel := context.WithCancel(ctx)
	s.cancels.add("agent:"+work.RunID, cancel)
	defer s.cancels.remove("agent:" + work.RunID)
	defer cancel()

	events := sess.openRun(work.RunID)
	defer sess.closeRun(work.RunID)
	maxSteps := work.MaxSteps
	if maxSteps == 0 {
		maxSteps = 6
	}
	assignment := &dispatchv1.GatewayMessage{Msg: &dispatchv1.GatewayMessage_WorkAssignment{
		WorkAssignment: &dispatchv1.WorkAssignment{RunId: work.RunID, Start: &agentv1.StartRun{
			Goal: work.Goal, MaxSteps: maxSteps, StreamTokens: work.StreamTokens,
			Identity: &agentv1.AgentIdentity{
				Username:       userString(work.User, "username"),
				Email:          userString(work.User, "email"),
				OrganizationId: tenant,
				AwsAccountId:   userString(work.User, "aws_account_id", "curlix_aws_account_id"),
				CorrelationId:  userString(work.User, "correlation_id"),
			},
		}}}}
	select {
	case sess.outbound <- assignment:
	case <-runCtx.Done():
		return
	}
	for {
		timer := time.NewTimer(s.cfg.RunEventTimeout)
		select {
		case <-runCtx.Done():
			timer.Stop()
			select {
			case sess.outbound <- &dispatchv1.GatewayMessage{Msg: &dispatchv1.GatewayMessage_CancelWork{
				CancelWork: &dispatchv1.CancelWork{RunId: work.RunID, Reason: "cancelled"}}}:
			default:
			}
			return
		case ev := <-events:
			timer.Stop()
			if ev == nil {
				continue
			}
			publish(ev)
			if ev.GetFinished() != nil {
				return
			}
		case <-timer.C:
			publish(terminalRunEvent("Agent did not respond in time."))
			return
		}
	}
}
