package mcplistener

// Teams approvals: a held exact call is posted to a configured Teams
// conversation as an Adaptive Card with Approve/Reject submit actions,
// and the resulting bot activity callback is authenticated before it
// may decide anything.
//
// Authentication is the Bot Framework channel contract: callbacks
// carry a JWT issued for this bot (issuer https://api.botframework.com,
// audience = app id, keys from the Bot Framework JWKS), verified with
// the same fail-closed verifier as OIDC caller identity. The approver
// is the activity's from.id, checked against an explicit allowlist.
// Posting uses an OAuth2 client-credentials token for the bot app and
// the connector API for the configured conversation.
//
// The card carries no tool arguments and no payload: listener, caller,
// tool, approval id, call fingerprint, and expiry only. Approval arms
// one identical retry; it never executes the call. Secrets (app
// password) come from {env:}/{file:} references in YAML and are never
// logged or returned.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/curlix-io/curlix/internal/identity"
)

// Seam for fault-injection tests.
var newTeamsVerifier = identity.NewVerifier

const (
	teamsDefaultTokenURL = "https://login.microsoftonline.com/botframework.com/oauth2/v2.0/token" //nolint:gosec // public endpoint, not a credential
	teamsDefaultIssuer   = "https://api.botframework.com"
	teamsDefaultJWKSURL  = "https://login.botframework.com/v1/.well-known/keys"
	teamsScope           = "https://api.botframework.com/.default"
	maxTeamsCallbackBody = 64 << 10
)

// Teams configures approval requests posted to a Teams conversation
// through a registered bot app. AppPassword is a secret and must
// arrive through a {env:}/{file:} reference in YAML, never inline.
// ApproverIDs is required: only those Teams user ids (activity
// from.id values) may decide, even though every callback JWT is also
// verified. ServiceURL and ConversationID identify the conversation
// the bot was installed in (from a prior activity in that channel).
// TokenURL/Issuer/JWKSURL override the Bot Framework endpoints
// (tests, sovereign clouds); they must be https, or http on loopback.
type Teams struct {
	AppID          string   `json:"appId"`
	AppPassword    string   `json:"appPassword"`
	ServiceURL     string   `json:"serviceUrl"`
	ConversationID string   `json:"conversationId"`
	ApproverIDs    []string `json:"approverIds"`
	TokenURL       string   `json:"tokenUrl,omitempty"`
	Issuer         string   `json:"issuer,omitempty"`
	JWKSURL        string   `json:"jwksUrl,omitempty"`
}

func teamsURL(field, raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "https" && !(u.Scheme == "http" && isLoopbackHost(u.Hostname()))) {
		return fmt.Errorf("teams.%s %q must be https (http only on loopback)", field, raw)
	}
	if u.User != nil {
		return fmt.Errorf("teams.%s must not embed credentials", field)
	}
	return nil
}

func (t *Teams) validate() error {
	if strings.TrimSpace(t.AppID) == "" {
		return errors.New("teams.appId is required")
	}
	if len(t.AppPassword) < 16 {
		return errors.New("teams.appPassword must be at least 16 characters (use a secret ref)")
	}
	if err := teamsURL("serviceUrl", t.ServiceURL); err != nil {
		return err
	}
	if strings.TrimSpace(t.ConversationID) == "" {
		return errors.New("teams.conversationId is required")
	}
	if len(t.ApproverIDs) == 0 {
		return errors.New("teams.approverIds must list at least one Teams user id")
	}
	for _, id := range t.ApproverIDs {
		if strings.TrimSpace(id) == "" {
			return errors.New("teams.approverIds must not contain empty ids")
		}
	}
	for field, raw := range map[string]string{
		"tokenUrl": t.TokenURL, "issuer": t.Issuer, "jwksUrl": t.JWKSURL,
	} {
		if raw != "" {
			if err := teamsURL(field, raw); err != nil {
				return err
			}
		}
	}
	return nil
}

func (t *Teams) tokenURL() string {
	if t.TokenURL != "" {
		return t.TokenURL
	}
	return teamsDefaultTokenURL
}

func (t *Teams) issuer() string {
	if t.Issuer != "" {
		return t.Issuer
	}
	return teamsDefaultIssuer
}

func (t *Teams) jwksURL() string {
	if t.JWKSURL != "" {
		return t.JWKSURL
	}
	return teamsDefaultJWKSURL
}

// verifierConfig trusts only Bot Framework-issued tokens for this bot:
// issuer and audience are pinned, keys come from the pinned JWKS URL
// (Bot Framework discovery does not live under the issuer). Plain http
// is accepted only for a loopback issuer override (local tests).
func (t *Teams) verifierConfig() identity.Config {
	issuer := t.issuer()
	u, _ := url.Parse(issuer)
	return identity.Config{
		Issuer:            issuer,
		Audience:          t.AppID,
		JWKSURL:           t.jwksURL(),
		AllowInsecureHTTP: u != nil && u.Scheme == "http" && isLoopbackHost(u.Hostname()),
	}
}

// teamsAccessToken returns a cached client-credentials token for the
// bot app, refreshing it shortly before expiry.
func (s *Server) teamsAccessToken(ctx context.Context) (string, error) {
	s.teamsMu.Lock()
	defer s.teamsMu.Unlock()
	if s.teamsToken != "" && s.now().Before(s.teamsTokenExp) {
		return s.teamsToken, nil
	}
	form := url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {s.cfg.Teams.AppID},
		"client_secret": {s.cfg.Teams.AppPassword},
		"scope":         {teamsScope},
	}
	reqCtx, cancel := context.WithTimeout(ctx, s.cfg.upstreamTimeout())
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost,
		s.cfg.Teams.tokenURL(), strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := s.teamsDo(req)
	if err != nil {
		return "", errors.New("teams token request failed")
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return "", errors.New("teams token response unreadable")
	}
	var result struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	if resp.StatusCode != http.StatusOK || json.Unmarshal(body, &result) != nil || result.AccessToken == "" {
		return "", fmt.Errorf("teams token request refused (status %d)", resp.StatusCode)
	}
	ttl := time.Duration(result.ExpiresIn) * time.Second
	if ttl > time.Minute {
		ttl -= time.Minute
	}
	s.teamsToken = result.AccessToken
	s.teamsTokenExp = s.now().Add(ttl)
	return s.teamsToken, nil
}

// postTeamsApproval posts the approval card to the configured
// conversation. Any failure is returned so the caller can fail the
// hold closed: a held call nobody was asked about must not sit
// pending as if it were asked.
func (s *Server) postTeamsApproval(ctx context.Context, p *pending) error {
	token, err := s.teamsAccessToken(ctx)
	if err != nil {
		return err
	}
	text := fmt.Sprintf("Approval requested: tool %q for caller %q on listener %q. "+
		"Approval authorizes one identical retry of the exact call (fingerprint %s); "+
		"it expires at %s. Tool arguments are not shown.",
		p.tool, p.caller, s.cfg.Name, p.fingerprint, p.expiresAt.UTC().Format(time.RFC3339))
	payload := map[string]any{
		"type": "message",
		"attachments": []any{
			map[string]any{
				"contentType": "application/vnd.microsoft.card.adaptive",
				"content": map[string]any{
					"type":    "AdaptiveCard",
					"version": "1.5",
					"body": []any{
						map[string]any{"type": "TextBlock", "text": text, "wrap": true},
					},
					"actions": []any{
						map[string]any{
							"type":  "Action.Submit",
							"title": "Approve exact call",
							"data":  map[string]any{"curlix_action": "approve", "approval_id": p.id},
						},
						map[string]any{
							"type":  "Action.Submit",
							"title": "Reject",
							"data":  map[string]any{"curlix_action": "reject", "approval_id": p.id},
						},
					},
				},
			},
		},
	}
	body, err := marshalJSON(payload)
	if err != nil {
		return err
	}
	reqCtx, cancel := context.WithTimeout(ctx, s.cfg.upstreamTimeout())
	defer cancel()
	endpoint := strings.TrimSuffix(s.cfg.Teams.ServiceURL, "/") +
		"/v3/conversations/" + url.PathEscape(s.cfg.Teams.ConversationID) + "/activities"
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := s.teamsDo(req)
	if err != nil {
		return errors.New("teams request failed")
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		// The connector error body is not echoed: it can carry tenant
		// or conversation detail, and the audit record stays
		// payload-free.
		return fmt.Errorf("teams activity post refused (status %d)", resp.StatusCode)
	}
	return nil
}

// teamsActivity is the subset of a Bot Framework activity we act on:
// an Action.Submit from the approval card arrives as a message
// activity whose value carries the action and approval id.
type teamsActivity struct {
	Type      string `json:"type"`
	ChannelID string `json:"channelId"`
	From      struct {
		ID string `json:"id"`
	} `json:"from"`
	Value struct {
		Action     string `json:"curlix_action"`
		ApprovalID string `json:"approval_id"`
	} `json:"value"`
}

// serveTeamsCallback handles POST /_curlix/teams/callback. Order
// matters: JWT first, then activity shape, then the approver
// allowlist, then the decision. Every refusal is audited without
// payload.
func (s *Server) serveTeamsCallback(w http.ResponseWriter, r *http.Request, start time.Time) {
	if s.cfg.Teams == nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "not_found"})
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method_not_allowed"})
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxTeamsCallbackBody+1))
	if err != nil || len(body) > maxTeamsCallbackBody {
		s.auditEvent(start, "", "teams/callback", "", "deny_teams_callback", http.StatusBadRequest, nil)
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "bad_request"})
		return
	}
	if _, err := s.teamsVerify.Verify(r.Context(), bearerToken(r)); err != nil {
		s.auditEvent(start, "", "teams/callback", "", "deny_teams_auth", http.StatusUnauthorized, nil)
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "invalid_token"})
		return
	}
	var activity teamsActivity
	if err := json.Unmarshal(body, &activity); err != nil ||
		activity.Type != "message" || activity.ChannelID != "msteams" {
		s.auditEvent(start, "", "teams/callback", "", "deny_teams_callback", http.StatusBadRequest, nil)
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "bad_request"})
		return
	}
	action := activity.Value.Action
	if action != "approve" && action != "reject" {
		s.auditEvent(start, "", "teams/callback", "", "deny_teams_callback", http.StatusBadRequest, nil)
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "unknown_action"})
		return
	}
	id := activity.Value.ApprovalID
	snapshot, ok := s.approvalSnapshot(id)
	if !ok {
		s.auditEvent(start, "", "teams/callback", "", "deny_teams_callback", http.StatusNotFound,
			map[string]any{"approval_id": id})
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "approval_not_found"})
		return
	}
	if !s.teamsApproverAllowed(activity.From.ID) {
		s.auditEvent(start, snapshot.caller, "tools/call", snapshot.tool, "deny_teams_approver", http.StatusForbidden,
			map[string]any{"approval_id": id, "decided_by": activity.From.ID})
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "approver_not_allowed"})
		return
	}
	status, decided := s.decideApproval(id, action, "teams:"+activity.From.ID)
	if !decided {
		s.auditEvent(start, snapshot.caller, "tools/call", snapshot.tool, "deny_teams_not_pending", http.StatusConflict,
			map[string]any{"approval_id": id, "decided_by": activity.From.ID, "status": status})
		writeJSON(w, http.StatusConflict, map[string]any{"error": "approval_not_pending", "status": status})
		return
	}
	_ = s.record(snapshot.caller, "tools/call", snapshot.tool, action, http.StatusOK, snapshot.risk.Score, "approval_id="+id+" call_fingerprint="+snapshot.fingerprint)
	s.auditEvent(start, snapshot.caller, "tools/call", snapshot.tool, action, http.StatusOK,
		map[string]any{"approval_id": id, "call_fingerprint": snapshot.fingerprint,
			"decided_by": "teams:" + activity.From.ID, "channel": "teams"})
	writeJSON(w, http.StatusOK, map[string]any{
		"status": status,
		"text": fmt.Sprintf("Recorded: %s for tool %q (approval %s). "+
			"Approval authorizes one identical retry; it does not run the call.",
			status, snapshot.tool, id),
	})
}

func (s *Server) teamsApproverAllowed(userID string) bool {
	if userID == "" {
		return false
	}
	for _, allowed := range s.cfg.Teams.ApproverIDs {
		if userID == allowed {
			return true
		}
	}
	return false
}
