package mcplistener

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	slackBotToken      = "xoxb-test-token-0123456789"
	slackSigningSecret = "signing-secret-0123456789"
)

type fakeSlack struct {
	mu      sync.Mutex
	posts   []map[string]any
	auth    string
	handler func(w http.ResponseWriter, r *http.Request)
}

func (f *fakeSlack) serveHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	var payload map[string]any
	_ = json.Unmarshal(body, &payload)
	f.posts = append(f.posts, payload)
	f.auth = r.Header.Get("Authorization")
	handler := f.handler
	f.mu.Unlock()
	if handler != nil {
		handler(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"ok":true,"ts":"1.2"}`))
}

func (f *fakeSlack) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.posts)
}

func slackConfig(base string) *Slack {
	return &Slack{
		BotToken: slackBotToken, SigningSecret: slackSigningSecret,
		Channel: "C123", ApproverUserIDs: []string{"U-approver"},
		APIBaseURL: base,
	}
}

func newSlackServer(t *testing.T) (*testServer, *fakeSlack) {
	t.Helper()
	slack := &fakeSlack{}
	slackSrv := httptest.NewServer(http.HandlerFunc(slack.serveHTTP))
	t.Cleanup(slackSrv.Close)
	ts := newTestServer(t, func(c *Config) { c.Slack = slackConfig(slackSrv.URL) })
	return ts, slack
}

func signSlack(secret string, ts time.Time, body string) (string, string) {
	timestamp := strconv.FormatInt(ts.Unix(), 10)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("v0:" + timestamp + ":" + body))
	return timestamp, "v0=" + hex.EncodeToString(mac.Sum(nil))
}

func (ts *testServer) slackCallback(actionID, approvalID, userID string) *httptest.ResponseRecorder {
	payload, _ := json.Marshal(map[string]any{
		"type": "block_actions",
		"user": map[string]any{"id": userID},
		"actions": []any{map[string]any{
			"action_id": actionID, "value": approvalID,
		}},
	})
	body := url.Values{"payload": {string(payload)}}.Encode()
	return ts.slackCallbackRaw(body, slackSigningSecret, ts.now)
}

func (ts *testServer) slackCallbackRaw(body, secret string, at time.Time) *httptest.ResponseRecorder {
	timestamp, signature := signSlack(secret, at, body)
	req := httptest.NewRequest(http.MethodPost, "/_curlix/slack/callback", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Slack-Request-Timestamp", timestamp)
	req.Header.Set("X-Slack-Signature", signature)
	rec := httptest.NewRecorder()
	ts.srv.Handler().ServeHTTP(rec, req)
	return rec
}

func TestSlackApprovalFlow(t *testing.T) {
	ts, slack := newSlackServer(t)
	rec := ts.do(http.MethodPost, "/mcp", callerToken,
		toolCall("export_customer", `{"id":42,"note":"secret-note-value"}`))
	held := structured(t, rec)
	id := held["approval_id"].(string)
	if slack.count() != 1 {
		t.Fatalf("slack posts %d, want 1", slack.count())
	}
	post := slack.posts[0]
	if post["channel"] != "C123" || slack.auth != "Bearer "+slackBotToken {
		t.Fatalf("slack post channel/auth: %v %q", post["channel"], slack.auth)
	}
	encoded, _ := json.Marshal(post)
	for _, leaked := range []string{"secret-note-value", callerToken, slackBotToken, slackSigningSecret} {
		if strings.Contains(string(encoded), leaked) {
			t.Fatalf("slack message leaked %q: %s", leaked, encoded)
		}
	}
	if !strings.Contains(string(encoded), slackActionApprove) ||
		!strings.Contains(string(encoded), slackActionReject) ||
		!strings.Contains(string(encoded), id) {
		t.Fatalf("slack buttons missing: %s", encoded)
	}
	// Pending retry does not post a second message.
	ts.do(http.MethodPost, "/mcp", callerToken, toolCall("export_customer", `{"id":42,"note":"secret-note-value"}`))
	if slack.count() != 1 {
		t.Fatalf("duplicate slack post: %d", slack.count())
	}
	// A non-allowlisted user cannot decide, even with a valid signature.
	rec = ts.slackCallback(slackActionApprove, id, "U-intruder")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("intruder callback: %d %s", rec.Code, rec.Body.String())
	}
	// Allowlisted approver approves; the call still does not run until
	// the identical retry.
	rec = ts.slackCallback(slackActionApprove, id, "U-approver")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "approved") {
		t.Fatalf("approve callback: %d %s", rec.Code, rec.Body.String())
	}
	if ts.upstream.count() != 0 {
		t.Fatal("slack approval executed the call")
	}
	// Second click conflicts (already decided).
	rec = ts.slackCallback(slackActionApprove, id, "U-approver")
	if rec.Code != http.StatusConflict {
		t.Fatalf("second click: %d %s", rec.Code, rec.Body.String())
	}
	rec = ts.do(http.MethodPost, "/mcp", callerToken,
		toolCall("export_customer", `{"note":"secret-note-value","id":42}`))
	if rec.Code != http.StatusOK || ts.upstream.count() != 1 {
		t.Fatalf("identical retry after slack approval: %d calls=%d", rec.Code, ts.upstream.count())
	}
	if strings.Contains(ts.audit.String(), "secret-note-value") ||
		strings.Contains(ts.audit.String(), slackBotToken) {
		t.Fatalf("audit leaked payload/secret: %s", ts.audit.String())
	}
	if !strings.Contains(ts.audit.String(), `"decided_by":"slack:U-approver"`) {
		t.Fatalf("audit missing slack decider: %s", ts.audit.String())
	}
}

func TestSlackRejectAndExpiry(t *testing.T) {
	ts, _ := newSlackServer(t)
	rec := ts.do(http.MethodPost, "/mcp", callerToken, toolCall("export_customer", `{"id":1}`))
	id := structured(t, rec)["approval_id"].(string)
	rec = ts.slackCallback(slackActionReject, id, "U-approver")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "rejected") {
		t.Fatalf("reject callback: %d %s", rec.Code, rec.Body.String())
	}
	rec = ts.do(http.MethodPost, "/mcp", callerToken, toolCall("export_customer", `{"id":1}`))
	if structured(t, rec)["status"] != "rejected_by_approver" || ts.upstream.count() != 0 {
		t.Fatalf("rejected retry: %s", rec.Body.String())
	}
	// Expired approval: a late click conflicts and never arms a retry.
	rec = ts.do(http.MethodPost, "/mcp", callerToken, toolCall("export_customer", `{"id":2}`))
	id = structured(t, rec)["approval_id"].(string)
	ts.now = ts.now.Add(16 * time.Minute)
	rec = ts.slackCallback(slackActionApprove, id, "U-approver")
	if rec.Code != http.StatusConflict {
		t.Fatalf("late click: %d %s", rec.Code, rec.Body.String())
	}
	rec = ts.do(http.MethodPost, "/mcp", callerToken, toolCall("export_customer", `{"id":2}`))
	if structured(t, rec)["status"] != "pending_approval" || ts.upstream.count() != 0 {
		t.Fatalf("expired approval executed: %s", rec.Body.String())
	}
}

func TestSlackCallbackVerification(t *testing.T) {
	ts, _ := newSlackServer(t)
	rec := ts.do(http.MethodPost, "/mcp", callerToken, toolCall("export_customer", `{}`))
	id := structured(t, rec)["approval_id"].(string)
	payload, _ := json.Marshal(map[string]any{
		"type": "block_actions", "user": map[string]any{"id": "U-approver"},
		"actions": []any{map[string]any{"action_id": slackActionApprove, "value": id}},
	})
	body := url.Values{"payload": {string(payload)}}.Encode()

	// Wrong secret, stale timestamp, future timestamp, garbage timestamp.
	if rec := ts.slackCallbackRaw(body, "wrong-secret-0123456789", ts.now); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong secret: %d", rec.Code)
	}
	if rec := ts.slackCallbackRaw(body, slackSigningSecret, ts.now.Add(-6*time.Minute)); rec.Code != http.StatusUnauthorized {
		t.Fatalf("stale timestamp: %d", rec.Code)
	}
	if rec := ts.slackCallbackRaw(body, slackSigningSecret, ts.now.Add(6*time.Minute)); rec.Code != http.StatusUnauthorized {
		t.Fatalf("future timestamp: %d", rec.Code)
	}
	req := httptest.NewRequest(http.MethodPost, "/_curlix/slack/callback", strings.NewReader(body))
	req.Header.Set("X-Slack-Request-Timestamp", "not-a-number")
	req.Header.Set("X-Slack-Signature", "v0=00")
	rec2 := httptest.NewRecorder()
	ts.srv.Handler().ServeHTTP(rec2, req)
	if rec2.Code != http.StatusUnauthorized {
		t.Fatalf("garbage timestamp: %d", rec2.Code)
	}
	// Tampered body after signing.
	timestamp, signature := signSlack(slackSigningSecret, ts.now, body)
	req = httptest.NewRequest(http.MethodPost, "/_curlix/slack/callback",
		strings.NewReader(body+"&extra=1"))
	req.Header.Set("X-Slack-Request-Timestamp", timestamp)
	req.Header.Set("X-Slack-Signature", signature)
	rec2 = httptest.NewRecorder()
	ts.srv.Handler().ServeHTTP(rec2, req)
	if rec2.Code != http.StatusUnauthorized {
		t.Fatalf("tampered body: %d", rec2.Code)
	}
	// Signed but malformed payloads.
	for _, bad := range []string{
		"payload=%7Bnope",
		"other=1",
		"payload=" + url.QueryEscape(`{"type":"view_submission","actions":[]}`),
		"payload=" + url.QueryEscape(`{"type":"block_actions","user":{"id":"U-approver"},"actions":[]}`),
		"payload=" + url.QueryEscape(`{"type":"block_actions","user":{"id":"U-approver"},"actions":[{"action_id":"other","value":"`+id+`"}]}`),
		"%zz",
	} {
		if rec := ts.slackCallbackRaw(bad, slackSigningSecret, ts.now); rec.Code != http.StatusBadRequest {
			t.Fatalf("malformed %q: %d %s", bad, rec.Code, rec.Body.String())
		}
	}
	// Unknown approval id.
	if rec := ts.slackCallback(slackActionApprove, "appr_nope", "U-approver"); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown approval: %d", rec.Code)
	}
	// Empty user id is never an approver.
	if rec := ts.slackCallback(slackActionApprove, id, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("empty user: %d", rec.Code)
	}
	// GET is refused; no-Slack listener 404s the callback.
	if rec := ts.do(http.MethodGet, "/_curlix/slack/callback", "", ""); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("get callback: %d", rec.Code)
	}
	plain := newTestServer(t, nil)
	if rec := plain.do(http.MethodPost, "/_curlix/slack/callback", "", body); rec.Code != http.StatusNotFound {
		t.Fatalf("callback without slack: %d", rec.Code)
	}
	// Oversized callback body.
	big := strings.Repeat("x", maxSlackCallbackBody+1)
	if rec := ts.slackCallbackRaw(big, slackSigningSecret, ts.now); rec.Code != http.StatusBadRequest {
		t.Fatalf("oversized callback: %d", rec.Code)
	}
	req = httptest.NewRequest(http.MethodPost, "/_curlix/slack/callback", errReader{})
	rec2 = httptest.NewRecorder()
	ts.srv.Handler().ServeHTTP(rec2, req)
	if rec2.Code != http.StatusBadRequest {
		t.Fatalf("callback read error: %d", rec2.Code)
	}
	// The held call is untouched by all of the above.
	rec = ts.do(http.MethodGet, "/_curlix/approvals/"+id, approverToken, "")
	if !strings.Contains(rec.Body.String(), `"status":"pending"`) {
		t.Fatalf("approval disturbed: %s", rec.Body.String())
	}
}

func TestSlackPostFailureFailsHoldClosed(t *testing.T) {
	// Slack API refuses (ok:false), HTTP error, malformed body, and a
	// transport failure each fail the hold instead of leaving it pending.
	handlers := []func(w http.ResponseWriter, r *http.Request){
		func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"ok":false,"error":"channel_not_found"}`))
		},
		func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusInternalServerError) },
		func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("nope")) },
	}
	for i, handler := range handlers {
		ts, slack := newSlackServer(t)
		slack.handler = handler
		rec := ts.do(http.MethodPost, "/mcp", callerToken, toolCall("export_customer", `{}`))
		if rec.Code != http.StatusServiceUnavailable || ts.upstream.count() != 0 {
			t.Fatalf("handler %d: %d %s", i, rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), "channel_not_found") {
			t.Fatalf("slack error echoed: %s", rec.Body.String())
		}
	}
	// Transport failure via injected client.
	ts, _ := newSlackServer(t)
	ts.srv.slackDo = func(*http.Request) (*http.Response, error) {
		return nil, errors.New("dial boom")
	}
	rec := ts.do(http.MethodPost, "/mcp", callerToken, toolCall("export_customer", `{}`))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("transport failure: %d %s", rec.Code, rec.Body.String())
	}
	// Unreadable Slack response.
	ts.srv.slackDo = func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{},
			Body: io.NopCloser(errReader{}), Request: r}, nil
	}
	rec = ts.do(http.MethodPost, "/mcp", callerToken, toolCall("export_customer", `{"id":9}`))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("unreadable slack response: %d", rec.Code)
	}
	// Marshal failure and request-build failure inside postSlackApproval.
	p := &pending{id: "appr_x", caller: "agent-1", tool: "export_customer",
		fingerprint: "abc", expiresAt: ts.now}
	origMarshal := marshalJSON
	marshalJSON = func(any) ([]byte, error) { return nil, errors.New("marshal boom") }
	if err := ts.srv.postSlackApproval(context.Background(), p); err == nil {
		t.Fatal("marshal failure accepted")
	}
	marshalJSON = origMarshal
	ts.srv.cfg.Slack.APIBaseURL = "http://exa mple.invalid"
	if err := ts.srv.postSlackApproval(context.Background(), p); err == nil {
		t.Fatal("bad slack base accepted")
	}
	// Default API base.
	ts.srv.cfg.Slack.APIBaseURL = ""
	if ts.srv.slackBase() != slackAPIBase {
		t.Fatalf("slackBase = %q", ts.srv.slackBase())
	}
	ts.srv.cfg.Slack.APIBaseURL = "https://slack.example/api/"
	if ts.srv.slackBase() != "https://slack.example/api" {
		t.Fatalf("slackBase trim = %q", ts.srv.slackBase())
	}
}

func TestSlackConfigValidation(t *testing.T) {
	valid := slackConfig("https://slack.example/api")
	if err := valid.validate(); err != nil {
		t.Fatal(err)
	}
	mutate := func(fn func(*Slack)) *Slack {
		s := slackConfig("https://slack.example/api")
		fn(s)
		return s
	}
	bad := []*Slack{
		mutate(func(s *Slack) { s.BotToken = "short" }),
		mutate(func(s *Slack) { s.SigningSecret = "short" }),
		mutate(func(s *Slack) { s.Channel = " " }),
		mutate(func(s *Slack) { s.ApproverUserIDs = nil }),
		mutate(func(s *Slack) { s.ApproverUserIDs = []string{" "} }),
		mutate(func(s *Slack) { s.APIBaseURL = "http://slack.example/api" }),
		mutate(func(s *Slack) { s.APIBaseURL = "https://user:pass@slack.example/api" }),
		mutate(func(s *Slack) { s.APIBaseURL = "://nope" }),
	}
	for i, s := range bad {
		if err := s.validate(); err == nil {
			t.Errorf("bad slack[%d] validated", i)
		}
	}
	for _, base := range []string{"", "https://slack.com/api", "http://127.0.0.1:9999", "http://localhost:9999", "http://[::1]:9999"} {
		if err := slackConfig(base).validate(); err != nil {
			t.Errorf("base %q rejected: %v", base, err)
		}
	}
	if fmt.Sprint(isLoopbackHost("example.com")) != "false" || isLoopbackHost("256.0.0.1") {
		t.Fatal("isLoopbackHost wrong")
	}
}
