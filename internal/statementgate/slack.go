package statementgate

// Slack approvals for held statements: the request is posted to a
// configured channel with Approve/Reject buttons, and the button
// callback is verified with the Slack signing secret plus an approver
// user-id allowlist before it may decide anything.
//
// The Slack message never carries the statement or summary (either can
// contain private literals): protocol, risk score/level/rules,
// statement hash, approval id, and expiry only. The exact statement
// stays visible through the local approver API when a token is set.
// Approval releases the one held statement; rejection, expiry, a
// failed Slack post, or a bad callback all fail closed.
//
// Secrets (bot token, signing secret) arrive through {env:}/{file:}
// references in YAML and are never logged or returned.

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
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	slackAPIBase         = "https://slack.com/api"
	slackActionApprove   = "curlix_approve"
	slackActionReject    = "curlix_reject"
	slackSignatureWindow = 5 * time.Minute
	maxSlackCallbackBody = 64 << 10
	maxSlackResponseBody = 64 << 10
	slackCallbackPath    = "/_curlix/slack/callback"
)

// SlackConfig configures Slack approval requests for held statements.
type SlackConfig struct {
	BotToken        string   `json:"botToken"`
	SigningSecret   string   `json:"signingSecret"`
	Channel         string   `json:"channel"`
	ApproverUserIDs []string `json:"approverUserIds"`
	// APIBaseURL overrides the Slack Web API base (tests, proxies).
	// It must be https, or http on a loopback host.
	APIBaseURL string `json:"apiBaseUrl,omitempty"`
}

func (s *SlackConfig) validate() error {
	if len(s.BotToken) < 10 {
		return errors.New("statementGate slack.botToken is required (use a secret ref)")
	}
	if len(s.SigningSecret) < 16 {
		return errors.New("statementGate slack.signingSecret must be at least 16 characters (use a secret ref)")
	}
	if strings.TrimSpace(s.Channel) == "" {
		return errors.New("statementGate slack.channel is required")
	}
	if len(s.ApproverUserIDs) == 0 {
		return errors.New("statementGate slack.approverUserIds must list at least one Slack user id")
	}
	for _, id := range s.ApproverUserIDs {
		if strings.TrimSpace(id) == "" {
			return errors.New("statementGate slack.approverUserIds must not contain empty ids")
		}
	}
	if s.APIBaseURL != "" {
		u, err := url.Parse(s.APIBaseURL)
		if err != nil || u.Host == "" ||
			(u.Scheme != "https" && !(u.Scheme == "http" && isLoopbackHost(u.Hostname()))) {
			return fmt.Errorf("statementGate slack.apiBaseUrl %q must be https (http only on loopback)", s.APIBaseURL)
		}
		if u.User != nil {
			return errors.New("statementGate slack.apiBaseUrl must not embed credentials")
		}
	}
	return nil
}

func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (g *Gate) slackBase() string {
	if g.cfg.Slack.APIBaseURL != "" {
		return strings.TrimSuffix(g.cfg.Slack.APIBaseURL, "/")
	}
	return slackAPIBase
}

// marshalSlackPayload is a seam for tests: encoding this fixed shape
// cannot fail in production, and the failure path must fail closed.
var marshalSlackPayload = json.Marshal

// postSlackApproval posts the approval request with interactive
// buttons. Any failure is returned so the caller fails the hold
// closed: a held statement nobody was asked about must not sit
// pending as if it were asked.
func (g *Gate) postSlackApproval(ctx context.Context, p *pending) error {
	text := fmt.Sprintf("Approval requested: held %s statement. "+
		"Risk %d/100 (%s: %s). Statement hash %s, approval %s, expires %s. "+
		"Approve releases this exact held statement; the statement itself is not shown in Slack.",
		p.protocol, p.risk.Score, p.risk.Level,
		strings.Join(p.risk.Rules(), ", "), p.hash, p.id,
		p.expiresAt.UTC().Format(time.RFC3339))
	payload := map[string]any{
		"channel": g.cfg.Slack.Channel,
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
						"text":      map[string]any{"type": "plain_text", "text": "Approve held statement"},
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
	body, err := marshalSlackPayload(payload)
	if err != nil {
		return err
	}
	reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost,
		g.slackBase()+"/chat.postMessage", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("Authorization", "Bearer "+g.cfg.Slack.BotToken)
	resp, err := g.slackDo(req)
	if err != nil {
		return errors.New("slack request failed")
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxSlackResponseBody))
	if err != nil {
		return errors.New("slack response unreadable")
	}
	var result struct {
		OK bool `json:"ok"`
	}
	if resp.StatusCode != http.StatusOK || json.Unmarshal(respBody, &result) != nil || !result.OK {
		// The Slack error string is not echoed: it can carry channel
		// or workspace detail, and audit stays payload-free.
		return fmt.Errorf("slack chat.postMessage refused (status %d)", resp.StatusCode)
	}
	return nil
}

// verifySlackSignature checks the v0 HMAC signature Slack sends on
// every callback, with a fresh timestamp.
func (g *Gate) verifySlackSignature(timestamp, signature string, body []byte) bool {
	ts, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil {
		return false
	}
	skew := g.now().Sub(time.Unix(ts, 0))
	if skew < 0 {
		skew = -skew
	}
	if skew > slackSignatureWindow {
		return false
	}
	mac := hmac.New(sha256.New, []byte(g.cfg.Slack.SigningSecret))
	mac.Write([]byte("v0:" + timestamp + ":"))
	mac.Write(body)
	expected := "v0=" + hex.EncodeToString(mac.Sum(nil))
	return hmac.Equal([]byte(expected), []byte(signature))
}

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

func (g *Gate) slackAudit(decision, approvalID, userID string) {
	g.audit.Info("statement gate slack callback",
		"event", "statement_gate", "decision", decision,
		"approval_id", approvalID, "decided_by", "slack:"+userID,
		"channel", "slack")
}

// serveSlackCallback handles POST /_curlix/slack/callback on the
// approver listener. Order matters: signature first, then payload
// shape, then the approver allowlist, then the decision. Every
// refusal is audited without payload.
func (g *Gate) serveSlackCallback(w http.ResponseWriter, r *http.Request) {
	if g.cfg.Slack == nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "not_found"})
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method_not_allowed"})
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxSlackCallbackBody+1))
	if err != nil || len(body) > maxSlackCallbackBody {
		g.slackAudit("deny_slack_callback", "", "")
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "bad_request"})
		return
	}
	if !g.verifySlackSignature(r.Header.Get("X-Slack-Request-Timestamp"),
		r.Header.Get("X-Slack-Signature"), body) {
		g.slackAudit("deny_slack_signature", "", "")
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "invalid_signature"})
		return
	}
	form, err := url.ParseQuery(string(body))
	if err != nil || form.Get("payload") == "" {
		g.slackAudit("deny_slack_callback", "", "")
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "bad_request"})
		return
	}
	var callback slackCallback
	if err := json.Unmarshal([]byte(form.Get("payload")), &callback); err != nil ||
		callback.Type != "block_actions" || len(callback.Actions) != 1 {
		g.slackAudit("deny_slack_callback", "", callback.User.ID)
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "bad_request"})
		return
	}
	status := ""
	switch callback.Actions[0].ActionID {
	case slackActionApprove:
		status = "approved"
	case slackActionReject:
		status = "rejected"
	default:
		g.slackAudit("deny_slack_callback", callback.Actions[0].Value, callback.User.ID)
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "unknown_action"})
		return
	}
	if !g.slackApproverAllowed(callback.User.ID) {
		g.slackAudit("deny_slack_approver", callback.Actions[0].Value, callback.User.ID)
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "approver_not_allowed"})
		return
	}
	id := callback.Actions[0].Value
	if !g.decide(id, status) {
		g.slackAudit("deny_slack_not_pending", id, callback.User.ID)
		writeJSON(w, http.StatusConflict, map[string]any{"error": "approval_not_pending"})
		return
	}
	g.slackAudit(status, id, callback.User.ID)
	writeJSON(w, http.StatusOK, map[string]any{
		"response_type": "ephemeral",
		"text":          fmt.Sprintf("Recorded: %s (approval %s).", status, id),
	})
}

func (g *Gate) slackApproverAllowed(userID string) bool {
	if userID == "" {
		return false
	}
	for _, allowed := range g.cfg.Slack.ApproverUserIDs {
		if userID == allowed {
			return true
		}
	}
	return false
}
