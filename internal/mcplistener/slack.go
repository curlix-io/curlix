package mcplistener

// Slack approvals: a held exact call is posted to a configured channel
// with Approve/Reject buttons, and the button callback is verified with
// the Slack signing secret before it may decide anything.
//
// The message carries no tool arguments and no payload: listener, caller,
// tool, approval id, call fingerprint, and expiry only. The approver is
// judging the exact call the fingerprint binds; a changed retry is a new
// call that needs its own approval.
//
// Secrets (bot token, signing secret) come from {env:}/{file:} references
// in YAML and are never logged or returned.

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	slackActionApprove = "curlix_approve"
	slackActionReject  = "curlix_reject"
	// Slack rejects signatures older than five minutes; so do we.
	slackSignatureWindow = 5 * time.Minute
	maxSlackCallbackBody = 64 << 10
)

func (s *Server) slackBase() string {
	if s.cfg.Slack.APIBaseURL != "" {
		return strings.TrimSuffix(s.cfg.Slack.APIBaseURL, "/")
	}
	return slackAPIBase
}

// postSlackApproval posts the approval request with interactive buttons.
// Any failure is returned so the caller can fail the hold closed: a held
// call nobody was asked about must not sit pending as if it were asked.
func (s *Server) postSlackApproval(ctx context.Context, p *pending) error {
	text := fmt.Sprintf("Approval requested: tool %q for caller %q on listener %q. "+
		"Risk %d/100 (%s: %s). Approval authorizes one identical retry of the exact call (fingerprint %s); "+
		"it expires at %s. Tool arguments are not shown.",
		p.tool, p.caller, s.cfg.Name, p.risk.Score, p.risk.Level,
		strings.Join(p.risk.Rules(), ", "), p.fingerprint, p.expiresAt.UTC().Format(time.RFC3339))
	payload := map[string]any{
		"channel": s.cfg.Slack.Channel,
		"text":    text,
		"blocks": []any{
			map[string]any{
				"type": "section",
				"text": map[string]any{"type": "mrkdwn", "text": text},
			},
			map[string]any{
				"type": "actions",
				"elements": []any{
					map[string]any{
						"type":      "button",
						"text":      map[string]any{"type": "plain_text", "text": "Approve exact call"},
						"style":     "primary",
						"action_id": slackActionApprove,
						"value":     p.id,
					},
					map[string]any{
						"type":      "button",
						"text":      map[string]any{"type": "plain_text", "text": "Reject"},
						"style":     "danger",
						"action_id": slackActionReject,
						"value":     p.id,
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
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost,
		s.slackBase()+"/chat.postMessage", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("Authorization", "Bearer "+s.cfg.Slack.BotToken)
	resp, err := s.slackDo(req)
	if err != nil {
		return errors.New("slack request failed")
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return errors.New("slack response unreadable")
	}
	var result struct {
		OK bool `json:"ok"`
	}
	if resp.StatusCode != http.StatusOK || json.Unmarshal(respBody, &result) != nil || !result.OK {
		// The Slack error string is not echoed: it can carry channel or
		// workspace detail, and the audit record stays payload-free.
		return fmt.Errorf("slack chat.postMessage refused (status %d)", resp.StatusCode)
	}
	return nil
}

// verifySlackSignature checks the v0 HMAC signature Slack sends on every
// callback: hex(HMAC-SHA256(signingSecret, "v0:"+timestamp+":"+body)),
// with a fresh timestamp.
func (s *Server) verifySlackSignature(timestamp, signature string, body []byte) bool {
	ts, err := parseSlackTimestamp(timestamp)
	if err != nil {
		return false
	}
	skew := s.now().Sub(time.Unix(ts, 0))
	if skew < 0 {
		skew = -skew
	}
	if skew > slackSignatureWindow {
		return false
	}
	mac := hmac.New(sha256.New, []byte(s.cfg.Slack.SigningSecret))
	mac.Write([]byte("v0:" + timestamp + ":"))
	mac.Write(body)
	expected := "v0=" + hex.EncodeToString(mac.Sum(nil))
	return hmac.Equal([]byte(expected), []byte(signature))
}

// slackCallback is the subset of a Slack block_actions payload we act on.
type slackCallback struct {
	Type string `json:"type"`
	User struct {
		ID string `json:"id"`
	} `json:"user"`
	Actions []struct {
		ActionID string `json:"action_id"`
		Value    string `json:"value"`
	} `json:"actions"`
}

// serveSlackCallback handles POST /_curlix/slack/callback. Order matters:
// signature first, then payload shape, then the approver allowlist, then
// the decision. Every refusal is audited without payload.
func (s *Server) serveSlackCallback(w http.ResponseWriter, r *http.Request, start time.Time) {
	if s.cfg.Slack == nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "not_found"})
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method_not_allowed"})
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxSlackCallbackBody+1))
	if err != nil || len(body) > maxSlackCallbackBody {
		s.auditEvent(start, "", "slack/callback", "", "deny_slack_callback", http.StatusBadRequest, nil)
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "bad_request"})
		return
	}
	if !s.verifySlackSignature(r.Header.Get("X-Slack-Request-Timestamp"),
		r.Header.Get("X-Slack-Signature"), body) {
		s.auditEvent(start, "", "slack/callback", "", "deny_slack_signature", http.StatusUnauthorized, nil)
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "invalid_signature"})
		return
	}
	form, err := url.ParseQuery(string(body))
	if err != nil || form.Get("payload") == "" {
		s.auditEvent(start, "", "slack/callback", "", "deny_slack_callback", http.StatusBadRequest, nil)
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "bad_request"})
		return
	}
	var callback slackCallback
	if err := json.Unmarshal([]byte(form.Get("payload")), &callback); err != nil ||
		callback.Type != "block_actions" || len(callback.Actions) != 1 {
		s.auditEvent(start, "", "slack/callback", "", "deny_slack_callback", http.StatusBadRequest, nil)
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "bad_request"})
		return
	}
	action := ""
	switch callback.Actions[0].ActionID {
	case slackActionApprove:
		action = "approve"
	case slackActionReject:
		action = "reject"
	default:
		s.auditEvent(start, "", "slack/callback", "", "deny_slack_callback", http.StatusBadRequest, nil)
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "unknown_action"})
		return
	}
	id := callback.Actions[0].Value
	snapshot, ok := s.approvalSnapshot(id)
	if !ok {
		s.auditEvent(start, "", "slack/callback", "", "deny_slack_callback", http.StatusNotFound,
			map[string]any{"approval_id": id})
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "approval_not_found"})
		return
	}
	if !s.slackApproverAllowed(callback.User.ID) {
		s.auditEvent(start, snapshot.caller, "tools/call", snapshot.tool, "deny_slack_approver", http.StatusForbidden,
			map[string]any{"approval_id": id, "decided_by": callback.User.ID})
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "approver_not_allowed"})
		return
	}
	status, decided := s.decideApproval(id, action, "slack:"+callback.User.ID)
	decision := "approve"
	if action == "reject" {
		decision = "reject"
	}
	if !decided {
		s.auditEvent(start, snapshot.caller, "tools/call", snapshot.tool, "deny_slack_not_pending", http.StatusConflict,
			map[string]any{"approval_id": id, "decided_by": callback.User.ID, "status": status})
		writeJSON(w, http.StatusConflict, map[string]any{"error": "approval_not_pending", "status": status})
		return
	}
	_ = s.record(snapshot.caller, "tools/call", snapshot.tool, decision, http.StatusOK, snapshot.risk.Score, "approval_id="+id+" call_fingerprint="+snapshot.fingerprint)
	s.auditEvent(start, snapshot.caller, "tools/call", snapshot.tool, decision, http.StatusOK,
		map[string]any{"approval_id": id, "call_fingerprint": snapshot.fingerprint,
			"decided_by": "slack:" + callback.User.ID, "channel": "slack"})
	writeJSON(w, http.StatusOK, map[string]any{
		"response_type": "ephemeral",
		"text": fmt.Sprintf("Recorded: %s for tool %q (approval %s). "+
			"Approval authorizes one identical retry; it does not run the call.",
			status, snapshot.tool, id),
	})
}

func (s *Server) slackApproverAllowed(userID string) bool {
	if userID == "" {
		return false
	}
	for _, allowed := range s.cfg.Slack.ApproverUserIDs {
		if userID == allowed {
			return true
		}
	}
	return false
}
