package statementgate

import (
	"context"

	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/curlix-io/curlix/internal/analyzer"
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

func analyzerResult(score int) analyzer.Result {
	return analyzer.Result{Score: score, Level: "high"}
}

const (
	testSlackBotToken      = "xoxb-test-token-0123456789"
	testSlackSigningSecret = "slack-signing-secret-0123456789"
)

type mockSlackAPI struct {
	mu     sync.Mutex
	posts  []map[string]any
	auth   string
	status int
	body   string
}

func (m *mockSlackAPI) handler(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	var post map[string]any
	_ = json.Unmarshal(body, &post)
	m.mu.Lock()
	m.posts = append(m.posts, post)
	m.auth = r.Header.Get("Authorization")
	status, respBody := m.status, m.body
	m.mu.Unlock()
	if status == 0 {
		status = http.StatusOK
	}
	if respBody == "" {
		respBody = `{"ok":true}`
	}
	w.WriteHeader(status)
	_, _ = w.Write([]byte(respBody))
}

func (m *mockSlackAPI) lastPost(t *testing.T) map[string]any {
	t.Helper()
	// The pending entry is visible before the Slack post lands;
	// poll briefly instead of racing the posting goroutine.
	deadline := time.Now().Add(2 * time.Second)
	for {
		m.mu.Lock()
		if len(m.posts) > 0 {
			post := m.posts[len(m.posts)-1]
			m.mu.Unlock()
			return post
		}
		m.mu.Unlock()
		if time.Now().After(deadline) {
			t.Fatal("no Slack post recorded")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func slackGateConfig(apiURL string) Config {
	return Config{
		HoldAt: 25, BlockAt: 90, ApproverListen: "127.0.0.1:0", ApprovalTTL: "5s",
		Slack: &SlackConfig{
			BotToken: testSlackBotToken, SigningSecret: testSlackSigningSecret,
			Channel: "C0123", ApproverUserIDs: []string{"U000APPROVER"},
			APIBaseURL: apiURL,
		},
	}
}

func signSlack(secret, body string, ts time.Time) (string, string) {
	stamp := strconv.FormatInt(ts.Unix(), 10)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("v0:" + stamp + ":"))
	mac.Write([]byte(body))
	return stamp, "v0=" + hex.EncodeToString(mac.Sum(nil))
}

func slackCallbackRequest(secret, userID, actionID, approvalID string, ts time.Time) *http.Request {
	payload, _ := json.Marshal(map[string]any{
		"type": "block_actions",
		"user": map[string]any{"id": userID},
		"actions": []any{map[string]any{
			"action_id": actionID, "value": approvalID,
		}},
	})
	body := url.Values{"payload": {string(payload)}}.Encode()
	stamp, sig := signSlack(secret, body, ts)
	req := httptest.NewRequest(http.MethodPost, slackCallbackPath, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Slack-Request-Timestamp", stamp)
	req.Header.Set("X-Slack-Signature", sig)
	return req
}

func waitPending(t *testing.T, g *Gate) string {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		g.mu.Lock()
		for id, p := range g.pending {
			if p.status == "pending" {
				g.mu.Unlock()
				return id
			}
		}
		g.mu.Unlock()
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("statement was not held")
	return ""
}

// Slack-only approval (no approver token): held DELETE posts buttons
// with no statement text, allowlisted signed callback approves and
// the held statement is released; second click conflicts.
func TestSlackApprovalReleasesHeldStatement(t *testing.T) {
	mock := &mockSlackAPI{}
	srv := httptest.NewServer(http.HandlerFunc(mock.handler))
	defer srv.Close()
	g, err := New(slackGateConfig(srv.URL), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !g.HasApprover() {
		t.Fatal("Slack-only gate must report an approver")
	}
	done := make(chan error, 1)
	go func() {
		// Forced hold with a literal in the summary: the Slack post
		// must carry neither the statement nor the literal.
		done <- g.CheckRequest(context.Background(), Request{
			Protocol: "postgres",
			Summary:  "DELETE FROM customers WHERE email = 'maya@example.com'",
			Hash:     HashBytes([]byte("delete-customers")),
			Risk:     analyzerResult(65),
			Force:    analyzer.ActionHold,
		})
	}()
	id := waitPending(t, g)
	post := mock.lastPost(t)
	raw, _ := json.Marshal(post)
	for _, forbidden := range []string{"DELETE FROM", "maya@example.com", testSlackBotToken, testSlackSigningSecret} {
		if strings.Contains(string(raw), forbidden) {
			t.Fatalf("Slack post leaks %q: %s", forbidden, raw)
		}
	}
	if post["channel"] != "C0123" || !strings.Contains(string(raw), slackActionApprove) ||
		!strings.Contains(string(raw), slackActionReject) || !strings.Contains(string(raw), id) {
		t.Fatalf("Slack post shape: %s", raw)
	}
	mock.mu.Lock()
	auth := mock.auth
	mock.mu.Unlock()
	if auth != "Bearer "+testSlackBotToken {
		t.Fatalf("Slack auth header = %q", auth)
	}
	// Non-allowlisted approver refused; statement stays held.
	rec := httptest.NewRecorder()
	g.Handler().ServeHTTP(rec, slackCallbackRequest(testSlackSigningSecret, "U000INTRUDER", slackActionApprove, id, time.Now()))
	if rec.Code != http.StatusForbidden || g.PendingCount() != 1 {
		t.Fatalf("intruder callback = %d pending=%d", rec.Code, g.PendingCount())
	}
	// Bad signature refused.
	rec = httptest.NewRecorder()
	g.Handler().ServeHTTP(rec, slackCallbackRequest("wrong-signing-secret-012345", "U000APPROVER", slackActionApprove, id, time.Now()))
	if rec.Code != http.StatusUnauthorized || g.PendingCount() != 1 {
		t.Fatalf("bad signature = %d pending=%d", rec.Code, g.PendingCount())
	}
	// Allowlisted approval releases the held statement.
	rec = httptest.NewRecorder()
	g.Handler().ServeHTTP(rec, slackCallbackRequest(testSlackSigningSecret, "U000APPROVER", slackActionApprove, id, time.Now()))
	if rec.Code != http.StatusOK {
		t.Fatalf("approve callback = %d %s", rec.Code, rec.Body.String())
	}
	if err := <-done; err != nil {
		t.Fatalf("approved statement must run: %v", err)
	}
	// Second click conflicts.
	rec = httptest.NewRecorder()
	g.Handler().ServeHTTP(rec, slackCallbackRequest(testSlackSigningSecret, "U000APPROVER", slackActionApprove, id, time.Now()))
	if rec.Code != http.StatusConflict {
		t.Fatalf("second click = %d", rec.Code)
	}
}

func TestSlackRejectBlocksHeldStatement(t *testing.T) {
	mock := &mockSlackAPI{}
	srv := httptest.NewServer(http.HandlerFunc(mock.handler))
	defer srv.Close()
	g, err := New(slackGateConfig(srv.URL), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- g.Check(context.Background(), "mysql", "DELETE FROM orders") }()
	id := waitPending(t, g)
	rec := httptest.NewRecorder()
	g.Handler().ServeHTTP(rec, slackCallbackRequest(testSlackSigningSecret, "U000APPROVER", slackActionReject, id, time.Now()))
	if rec.Code != http.StatusOK {
		t.Fatalf("reject callback = %d", rec.Code)
	}
	if err := <-done; !errors.Is(err, ErrBlocked) {
		t.Fatalf("rejected statement must block, got %v", err)
	}
}

// A failed Slack post fails the hold closed immediately.
func TestSlackPostFailureFailsClosed(t *testing.T) {
	for name, mock := range map[string]*mockSlackAPI{
		"api refuses": {status: http.StatusOK, body: `{"ok":false,"error":"channel_not_found"}`},
		"http error":  {status: http.StatusInternalServerError, body: `nope`},
		"unreadable":  {status: http.StatusOK, body: `not json`},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(mock.handler))
			defer srv.Close()
			g, err := New(slackGateConfig(srv.URL), nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := g.Check(context.Background(), "postgres", "DELETE FROM orders"); !errors.Is(err, ErrBlocked) {
				t.Fatalf("failed Slack post must block, got %v", err)
			}
			if g.PendingCount() != 0 {
				t.Fatal("failed Slack post must not leave a pending approval")
			}
		})
	}
	// Transport failure and payload-encode failure also fail closed.
	g, err := New(slackGateConfig("https://slack.example/api"), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	g.slackDo = func(req *http.Request) (*http.Response, error) {
		return nil, errors.New("dial failed")
	}
	if err := g.Check(context.Background(), "postgres", "DELETE FROM orders"); !errors.Is(err, ErrBlocked) {
		t.Fatalf("Slack transport failure must block, got %v", err)
	}
	orig := marshalSlackPayload
	marshalSlackPayload = func(v any) ([]byte, error) { return nil, errors.New("encode failed") }
	defer func() { marshalSlackPayload = orig }()
	if err := g.Check(context.Background(), "postgres", "DELETE FROM orders"); !errors.Is(err, ErrBlocked) {
		t.Fatalf("Slack encode failure must block, got %v", err)
	}
}

func TestSlackCallbackRefusals(t *testing.T) {
	mock := &mockSlackAPI{}
	srv := httptest.NewServer(http.HandlerFunc(mock.handler))
	defer srv.Close()
	g, err := New(slackGateConfig(srv.URL), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		req  func() *http.Request
		want int
	}{
		{"get method", func() *http.Request {
			return httptest.NewRequest(http.MethodGet, slackCallbackPath, nil)
		}, http.StatusMethodNotAllowed},
		{"oversized body", func() *http.Request {
			body := strings.Repeat("x", maxSlackCallbackBody+1)
			stamp, sig := signSlack(testSlackSigningSecret, body, time.Now())
			req := httptest.NewRequest(http.MethodPost, slackCallbackPath, strings.NewReader(body))
			req.Header.Set("X-Slack-Request-Timestamp", stamp)
			req.Header.Set("X-Slack-Signature", sig)
			return req
		}, http.StatusBadRequest},
		{"stale timestamp", func() *http.Request {
			return slackCallbackRequest(testSlackSigningSecret, "U000APPROVER", slackActionApprove, "stmt_x", time.Now().Add(-time.Hour))
		}, http.StatusUnauthorized},
		{"bad timestamp", func() *http.Request {
			req := slackCallbackRequest(testSlackSigningSecret, "U000APPROVER", slackActionApprove, "stmt_x", time.Now())
			req.Header.Set("X-Slack-Request-Timestamp", "not-a-number")
			return req
		}, http.StatusUnauthorized},
		{"no payload", func() *http.Request {
			body := "other=1"
			stamp, sig := signSlack(testSlackSigningSecret, body, time.Now())
			req := httptest.NewRequest(http.MethodPost, slackCallbackPath, strings.NewReader(body))
			req.Header.Set("X-Slack-Request-Timestamp", stamp)
			req.Header.Set("X-Slack-Signature", sig)
			return req
		}, http.StatusBadRequest},
		{"bad payload json", func() *http.Request {
			body := url.Values{"payload": {"{not json"}}.Encode()
			stamp, sig := signSlack(testSlackSigningSecret, body, time.Now())
			req := httptest.NewRequest(http.MethodPost, slackCallbackPath, strings.NewReader(body))
			req.Header.Set("X-Slack-Request-Timestamp", stamp)
			req.Header.Set("X-Slack-Signature", sig)
			return req
		}, http.StatusBadRequest},
		{"unknown action", func() *http.Request {
			return slackCallbackRequest(testSlackSigningSecret, "U000APPROVER", "curlix_dance", "stmt_x", time.Now())
		}, http.StatusBadRequest},
		{"empty user", func() *http.Request {
			return slackCallbackRequest(testSlackSigningSecret, "", slackActionApprove, "stmt_x", time.Now())
		}, http.StatusForbidden},
		{"future timestamp in window", func() *http.Request {
			return slackCallbackRequest(testSlackSigningSecret, "U000APPROVER", slackActionApprove, "stmt_missing", time.Now().Add(time.Minute))
		}, http.StatusConflict},
		{"unknown approval", func() *http.Request {
			return slackCallbackRequest(testSlackSigningSecret, "U000APPROVER", slackActionApprove, "stmt_missing", time.Now())
		}, http.StatusConflict},
	}
	for _, tc := range cases {
		rec := httptest.NewRecorder()
		g.Handler().ServeHTTP(rec, tc.req())
		if rec.Code != tc.want {
			t.Errorf("%s = %d, want %d (%s)", tc.name, rec.Code, tc.want, rec.Body.String())
		}
	}
	// Callback route is 404 when Slack is not configured, and the
	// local approver API still requires its token either way.
	plain := testGate(t)
	rec := httptest.NewRecorder()
	plain.Handler().ServeHTTP(rec, slackCallbackRequest(testSlackSigningSecret, "U000APPROVER", slackActionApprove, "stmt_x", time.Now()))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("callback without Slack = %d", rec.Code)
	}
}

func TestSlackConfigValidation(t *testing.T) {
	valid := slackGateConfig("")
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid Slack config: %v", err)
	}
	if got := (&Gate{cfg: valid}).slackBase(); got != slackAPIBase {
		t.Fatalf("default slack base = %q", got)
	}
	mutate := func(fn func(*SlackConfig)) Config {
		c := slackGateConfig("")
		fn(c.Slack)
		return c
	}
	for name, cfg := range map[string]Config{
		"short bot token":      mutate(func(s *SlackConfig) { s.BotToken = "xoxb" }),
		"short signing secret": mutate(func(s *SlackConfig) { s.SigningSecret = "short" }),
		"no channel":           mutate(func(s *SlackConfig) { s.Channel = " " }),
		"no approvers":         mutate(func(s *SlackConfig) { s.ApproverUserIDs = nil }),
		"empty approver":       mutate(func(s *SlackConfig) { s.ApproverUserIDs = []string{""} }),
		"http api base":        mutate(func(s *SlackConfig) { s.APIBaseURL = "http://slack.example/api" }),
		"api base credentials": mutate(func(s *SlackConfig) { s.APIBaseURL = "https://user:pass@slack.example/api" }),
		"short approver token": func() Config { c := slackGateConfig(""); c.ApproverToken = "short"; return c }(),
	} {
		if err := cfg.Validate(); err == nil {
			t.Errorf("%s must fail validation", name)
		}
	}
	// Loopback http api base is allowed (tests/proxies).
	if err := slackGateConfig("http://127.0.0.1:9999/api").Validate(); err != nil {
		t.Fatalf("loopback api base: %v", err)
	}
	if err := slackGateConfig("http://localhost:9999/api").Validate(); err != nil {
		t.Fatalf("localhost api base: %v", err)
	}
	// Gate JSON round-trips the slack block.
	raw := `{"holdAt":25,"blockAt":90,"approverListen":"127.0.0.1:18091","slack":{"botToken":"` +
		testSlackBotToken + `","signingSecret":"` + testSlackSigningSecret +
		`","channel":"C0123","approverUserIds":["U000APPROVER"]}}`
	parsed, err := ParseConfig(raw)
	if err != nil || parsed.Slack == nil || parsed.Slack.Channel != "C0123" {
		t.Fatalf("parse slack gate config: %+v %v", parsed, err)
	}
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("read failed") }
func (errReader) Close() error             { return nil }

// Direct post/callback error branches: unbuildable request, unreadable
// Slack response, unreadable callback body, unparseable callback form.
func TestSlackErrorBranches(t *testing.T) {
	g, err := New(slackGateConfig("https://slack.example/api"), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	p := &pending{id: "stmt_x", protocol: "postgres", hash: "abc", expiresAt: time.Now().Add(time.Minute)}
	g.cfg.Slack.APIBaseURL = "://not-a-url"
	if err := g.postSlackApproval(context.Background(), p); err == nil {
		t.Fatal("unbuildable Slack request must fail")
	}
	g.cfg.Slack.APIBaseURL = "https://slack.example/api"
	g.slackDo = func(req *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: errReader{}}, nil
	}
	if err := g.postSlackApproval(context.Background(), p); err == nil {
		t.Fatal("unreadable Slack response must fail")
	}
	// Unreadable callback body.
	req := httptest.NewRequest(http.MethodPost, slackCallbackPath, errReader{})
	rec := httptest.NewRecorder()
	g.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("unreadable callback = %d", rec.Code)
	}
	// Signed but unparseable form body.
	body := "payload=%zz"
	stamp, sig := signSlack(testSlackSigningSecret, body, time.Now())
	req = httptest.NewRequest(http.MethodPost, slackCallbackPath, strings.NewReader(body))
	req.Header.Set("X-Slack-Request-Timestamp", stamp)
	req.Header.Set("X-Slack-Signature", sig)
	rec = httptest.NewRecorder()
	g.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("unparseable callback form = %d", rec.Code)
	}
}
