package tunnel

import "encoding/json"

// Control messages ride the control channel (connID 0). They are versioned JSON so the contract can
// add fields without breaking older peers.

// ControlKind enumerates the control message kinds.
const (
	KindRegister    = "register"     // agent -> gateway: announce identity (org-scoped; no target list)
	KindRegisterAck = "register_ack" // gateway -> agent: accept/reject the registration
	KindHeartbeat   = "heartbeat"    // both directions: liveness
	// KindTranscript is agent -> gateway: a content-free session activity metadata flush. Transcript
	// chunks contain direction and byte counts only, never query or result content.
	KindTranscript = "transcript"
	// KindReplayEvents is agent -> gateway: a batch of content-free session-replay
	// events (counts and kinds only; see ReplayEvent). The gateway stamps org/actor
	// from the authenticated agent connection and forwards each event to the
	// control plane's replay ingest over its existing session-reporting channel.
	KindReplayEvents = "replay_events"
)

// Control is a control-channel message. There is no target list here: the gateway resolves a
// target's addr/db_type live, per client connection, and pushes it on the stream-open payload (see
// OpenMeta) instead of caching what the agent announces at registration.
type Control struct {
	Kind    string `json:"kind"`
	AgentID string `json:"agent_id,omitempty"`
	OrgID   string `json:"org_id,omitempty"` // tenant the agent belongs to; the gateway routes client
	// connections to an agent by this org id (one agent process serves one org). Registration is
	// authenticated by the connection's verified mTLS client certificate when present; Token is an
	// alternative (CURLIX_AGENT_KEY, a reusable bearer credential) the gateway falls back to
	// verifying via AgentAuthVerifier only when there is no verified mTLS client certificate — see
	// internal/gateway/gateway.go's ServeAgent.
	Token string `json:"token,omitempty"`
	OK    bool   `json:"ok,omitempty"`
	Error string `json:"error,omitempty"`

	// KindTranscript / KindReplayEvents fields.
	SessionID        string            `json:"session_id,omitempty"`
	TranscriptChunks []TranscriptChunk `json:"chunks,omitempty"`
	Truncated        bool              `json:"truncated,omitempty"`
	ReplayEvents     []ReplayEvent     `json:"replay_events,omitempty"`
}

// ReplayEvent is one content-free session-replay event from the Agent
// (path is always "agent" on this channel; the gateway forces it).
// Masked-only by construction: there is deliberately no call-text, output
// sample, row, or credential field — only kinds, protocol/resource
// attribution, and counts. Detail carries small scalar metadata only
// (byte/chunk counts, truncated flag); the gateway rejects forbidden keys
// and oversized detail before forwarding. Kinds mirror the control
// plane's session_events kinds.
type ReplayEvent struct {
	Kind            string         `json:"kind"`
	Protocol        string         `json:"protocol,omitempty"`
	ResourceID      string         `json:"resource_id,omitempty"`
	ActorID         string         `json:"actor_id,omitempty"`
	RowCount        *int64         `json:"row_count,omitempty"`
	ColumnCount     *int64         `json:"column_count,omitempty"`
	MaskedCellCount *int64         `json:"masked_cell_count,omitempty"`
	Error           string         `json:"error,omitempty"`
	Detail          map[string]any `json:"detail,omitempty"`
}

// TranscriptChunk is one content-free input/output activity record. Text is intentionally empty;
// only direction and byte count are retained and relayed to the control plane.
type TranscriptChunk struct {
	Seq       int    `json:"seq"`
	Direction string `json:"direction"` // "input" | "output"
	Text      string `json:"text,omitempty"`
	Bytes     int    `json:"bytes"`
}

// Target describes a database, either from static listener-mode config (CURLIX_AGENT_TARGETS) or as
// the shape a gateway TargetResolver returns for one tunnel-mode connection.
type Target struct {
	Name   string `json:"name"`    // logical name clients select (e.g. "prod-users")
	Addr   string `json:"addr"`    // upstream host:port the agent dials
	DBType string `json:"db_type"` // postgres | mysql | mongodb
	// Listen is the local address native clients connect to in
	// listener (Sidecar) mode; empty in tunnel mode, where the
	// gateway routes streams instead of a local socket.
	Listen string `json:"listen,omitempty"`

	// Attribution (optional). A target usually fronts a single Query resource role; declaring it
	// here lets the gateway attribute relayed sessions to that role (and, via the role's native-client
	// credential lease, to the owning actor) instead of recording them unattributed. ActorEmail is
	// only meaningful for a target dedicated to one user; leave it empty otherwise.
	ResourceRoleID string `json:"resource_role_id,omitempty"`
	ActorEmail     string `json:"actor_email,omitempty"`
}

func (c Control) encode() []byte {
	b, _ := json.Marshal(c)
	return b
}

func decodeControl(b []byte) (Control, error) {
	var c Control
	err := json.Unmarshal(b, &c)
	return c, err
}

// OpenMeta is the payload of an OPEN frame: which target the new stream is proxied to, plus (when
// the gateway resolved it live via a TargetResolver) the addr/db_type/attribution the agent needs —
// the agent dials Addr directly, without a local target cache.
type OpenMeta struct {
	Target         string `json:"target"`
	Addr           string `json:"addr,omitempty"`
	DBType         string `json:"db_type,omitempty"`
	ResourceRoleID string `json:"resource_role_id,omitempty"`
	ActorEmail     string `json:"actor_email,omitempty"`

	// SessionID is the control-plane session id the gateway already opened (via SessionStarted)
	// before calling Open. The agent uses it to tag content-free activity metadata when flushing
	// direction/byte-count chunks over the tunnel. Empty when session recording is disabled.
	SessionID string `json:"session_id,omitempty"`
}

// Encode serializes the open metadata for Session.Open.
func (m OpenMeta) Encode() []byte {
	b, _ := json.Marshal(m)
	return b
}

// DecodeOpenMeta parses an OPEN frame payload (use it on Stream.Meta()).
func DecodeOpenMeta(b []byte) (OpenMeta, error) {
	var m OpenMeta
	err := json.Unmarshal(b, &m)
	return m, err
}
