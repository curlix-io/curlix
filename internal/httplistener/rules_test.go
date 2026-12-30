package httplistener

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/curlix-io/curlix/internal/safetyrules"
)

func doHeaders(t *testing.T, method, url, token, body string, headers map[string]string) (int, map[string]any, string) {
	t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, url, reader)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var decoded map[string]any
	_ = json.Unmarshal(raw, &decoded)
	return resp.StatusCode, decoded, string(raw)
}

func TestTypedRulesRequestDeny(t *testing.T) {
	ts, _, audit := testServer(t, func(cfg *Config) {
		cfg.RulePolicy = safetyrules.Policy{Rules: []safetyrules.Rule{
			{Name: "no-export", Type: safetyrules.TypeHTTPResource, Resource: "/customers/*/export", Message: "exports are off"},
			{Name: "no-debug", Type: safetyrules.TypeHTTPHeader, Header: "X-Debug", Phase: "request"},
			{Name: "no-ssn", Type: safetyrules.TypePII, Entities: []string{"US_SSN"}},
			{Name: "no-prod", Type: safetyrules.TypeMetadata, Key: "environment", Value: "prod*"},
		}}
	})
	if code, _, _ := do(t, http.MethodGet, ts.URL+"/customers", readerToken, ""); code != http.StatusOK {
		t.Fatalf("clean read = %d", code)
	}
	code, body, _ := do(t, http.MethodGet, ts.URL+"/customers/1/export", readerToken, "")
	if code != http.StatusForbidden || body["safety_rule"] != "no-export" || body["detail"] != "exports are off" {
		t.Fatalf("resource deny = %d %+v", code, body)
	}
	code, body, _ = doHeaders(t, http.MethodGet, ts.URL+"/customers", readerToken, "", map[string]string{"X-Debug": "1"})
	if code != http.StatusForbidden || body["safety_rule"] != "no-debug" {
		t.Fatalf("header deny = %d %+v", code, body)
	}
	code, body, _ = do(t, http.MethodPost, ts.URL+"/customers", writerToken, `{"ssn":"123-45-6789"}`)
	if code != http.StatusForbidden || body["safety_rule"] != "no-ssn" {
		t.Fatalf("pii deny = %d %+v", code, body)
	}
	code, body, _ = doHeaders(t, http.MethodGet, ts.URL+"/customers", readerToken, "",
		map[string]string{"X-Curlix-Metadata-Environment": "prod-eu"})
	if code != http.StatusForbidden || body["safety_rule"] != "no-prod" {
		t.Fatalf("metadata deny = %d %+v", code, body)
	}
	if strings.Contains(audit.String(), "123-45-6789") {
		t.Errorf("audit leaks entity value: %s", audit.String())
	}
	if !strings.Contains(audit.String(), `"safety_rule":"no-ssn"`) {
		t.Errorf("audit missing rule: %s", audit.String())
	}
}

func TestTypedRulesObserveForwards(t *testing.T) {
	ts, _, audit := testServer(t, func(cfg *Config) {
		cfg.RulePolicy = safetyrules.Policy{Mode: safetyrules.ModeObserve, Rules: []safetyrules.Rule{
			{Name: "no-customers", Type: safetyrules.TypeHTTPResource, Resource: "/customers"},
			{Name: "hold-customers", Type: safetyrules.TypeHTTPResource, Resource: "/customers", Access: safetyrules.AccessRead, Action: safetyrules.ActionHold},
		}}
	})
	code, _, _ := do(t, http.MethodGet, ts.URL+"/customers", readerToken, "")
	if code != http.StatusOK {
		t.Fatalf("observe must forward, got %d", code)
	}
	if !strings.Contains(audit.String(), `"decision":"would_deny"`) {
		t.Errorf("audit missing would_deny: %s", audit.String())
	}
	// Caller safety rules still enforce in observe mode: reader
	// writes stay blocked.
	code, _, _ = do(t, http.MethodPost, ts.URL+"/customers", readerToken, `{}`)
	if code != http.StatusForbidden {
		t.Fatalf("caller rules must still enforce in observe, got %d", code)
	}
}

func TestTypedRulesHoldRequest(t *testing.T) {
	ts, _, _ := testServer(t, func(cfg *Config) {
		cfg.RulePolicy = safetyrules.Policy{Rules: []safetyrules.Rule{
			{Name: "hold-customers-read", Type: safetyrules.TypeHTTPResource, Resource: "/customers", Access: safetyrules.AccessRead, Action: safetyrules.ActionHold},
		}}
	})
	code, body, _ := do(t, http.MethodGet, ts.URL+"/customers", readerToken, "")
	if code != http.StatusAccepted || body["status"] != "pending_approval" {
		t.Fatalf("hold = %d %+v", code, body)
	}
	id, _ := body["approval_id"].(string)
	code, _, raw := do(t, http.MethodPost, ts.URL+"/_curlix/approvals/"+id+"/approve", approverToken, "")
	if code != http.StatusOK || !strings.Contains(raw, "customers") {
		t.Fatalf("approve executes = %d %s", code, raw)
	}
}

// rulesUpstream returns a 500, an internal header, and a clean 200.
func rulesServer(t *testing.T, pol safetyrules.Policy) (*httptest.Server, *bytes.Buffer) {
	ts, audit, _ := rulesServerCfg(t, pol, nil)
	return ts, audit
}

func rulesServerCfg(t *testing.T, pol safetyrules.Policy, mutate func(*Config)) (*httptest.Server, *bytes.Buffer, *Server) {
	t.Helper()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/boom":
			writeTestJSON(w, http.StatusInternalServerError, map[string]any{"error": "upstream detail"})
		case "/internal":
			w.Header().Set("X-Internal", "true")
			writeTestJSON(w, http.StatusOK, map[string]any{"ok": true})
		default:
			writeTestJSON(w, http.StatusOK, map[string]any{"ok": true})
		}
	}))
	t.Cleanup(upstream.Close)
	cfg := Config{
		Name: "rules-api", Listen: "127.0.0.1:0", Upstream: upstream.URL,
		ApproverToken: approverToken,
		Callers: []Caller{
			{Name: "reader-agent", Token: readerToken, SafetyRules: SafetyRules{ReadOnly: true}},
		},
		RulePolicy: pol,
	}
	if mutate != nil {
		mutate(&cfg)
	}
	var audit bytes.Buffer
	srv, err := New(cfg, Options{Audit: slog.New(slog.NewJSONHandler(&audit, nil))})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, &audit, srv
}

func TestHTTPStatusAndResponseHeaderDeny(t *testing.T) {
	ts, _ := rulesServer(t, safetyrules.Policy{Rules: []safetyrules.Rule{
		{Name: "no-500", Type: safetyrules.TypeHTTPStatus, Status: 500},
		{Name: "no-internal", Type: safetyrules.TypeHTTPHeader, Header: "X-Internal", Phase: "response"},
	}})
	code, body, raw := do(t, http.MethodGet, ts.URL+"/boom", readerToken, "")
	if code != http.StatusForbidden || body["safety_rule"] != "no-500" || strings.Contains(raw, "upstream detail") {
		t.Fatalf("status deny must withhold body = %d %s", code, raw)
	}
	code, body, _ = do(t, http.MethodGet, ts.URL+"/internal", readerToken, "")
	if code != http.StatusForbidden || body["safety_rule"] != "no-internal" {
		t.Fatalf("response header deny = %d %+v", code, body)
	}
	if code, _, _ := do(t, http.MethodGet, ts.URL+"/ok", readerToken, ""); code != http.StatusOK {
		t.Fatalf("clean response = %d", code)
	}
}

func TestHTTPStatusHoldResponseReleaseAndReject(t *testing.T) {
	ts, audit := rulesServer(t, safetyrules.Policy{Rules: []safetyrules.Rule{
		{Name: "hold-500", Type: safetyrules.TypeHTTPStatus, Status: 500, Action: safetyrules.ActionHold},
	}})
	// Approve: approver receives the held 500 response exactly once.
	code, body, raw := do(t, http.MethodGet, ts.URL+"/boom", readerToken, "")
	if code != http.StatusAccepted || body["kind"] != "response" || strings.Contains(raw, "upstream detail") {
		t.Fatalf("status hold = %d %s", code, raw)
	}
	id, _ := body["approval_id"].(string)
	code, _, raw = do(t, http.MethodPost, ts.URL+"/_curlix/approvals/"+id+"/approve", approverToken, "")
	if code != http.StatusInternalServerError || !strings.Contains(raw, "upstream detail") {
		t.Fatalf("approve releases held response = %d %s", code, raw)
	}
	code, body, _ = do(t, http.MethodGet, ts.URL+"/_curlix/approvals/"+id, readerToken, "")
	if code != http.StatusOK || body["status"] != "executed" || body["kind"] != "response" {
		t.Fatalf("status after release = %d %+v", code, body)
	}
	// Reject: held response is dropped, never released.
	code, body, _ = do(t, http.MethodGet, ts.URL+"/boom", readerToken, "")
	if code != http.StatusAccepted {
		t.Fatalf("second hold = %d %+v", code, body)
	}
	id, _ = body["approval_id"].(string)
	code, _, raw = do(t, http.MethodPost, ts.URL+"/_curlix/approvals/"+id+"/reject", approverToken, "")
	if code != http.StatusOK || strings.Contains(raw, "upstream detail") {
		t.Fatalf("reject = %d %s", code, raw)
	}
	if !strings.Contains(audit.String(), `"safety_rule":"hold-500"`) {
		t.Errorf("audit missing hold rule: %s", audit.String())
	}
}

func TestHTTPStatusObserveForwards(t *testing.T) {
	ts, audit := rulesServer(t, safetyrules.Policy{Mode: safetyrules.ModeObserve, Rules: []safetyrules.Rule{
		{Name: "no-500", Type: safetyrules.TypeHTTPStatus, Status: 500},
	}})
	code, _, raw := do(t, http.MethodGet, ts.URL+"/boom", readerToken, "")
	if code != http.StatusInternalServerError || !strings.Contains(raw, "upstream detail") {
		t.Fatalf("observe must forward response = %d %s", code, raw)
	}
	if !strings.Contains(audit.String(), `"decision":"would_deny"`) {
		t.Errorf("audit missing would_deny: %s", audit.String())
	}
}

func TestTypedRulesConfigValidation(t *testing.T) {
	base := Config{
		Name: "x", Listen: "127.0.0.1:0", Upstream: "https://api.internal",
		Callers: []Caller{{Name: "c", Token: readerToken}},
	}
	bad := base
	bad.RulePolicy = safetyrules.Policy{Rules: []safetyrules.Rule{{Name: "a", Type: "query"}}}
	if _, err := New(bad, Options{}); err == nil {
		t.Error("invalid rule must fail startup")
	}
	hold := base
	hold.RulePolicy = safetyrules.Policy{Rules: []safetyrules.Rule{
		{Name: "a", Type: safetyrules.TypeHTTPStatus, Status: 500, Action: safetyrules.ActionHold},
	}}
	if _, err := New(hold, Options{}); err == nil {
		t.Error("hold rule without approver must fail startup")
	}
	hold.RulePolicy.Mode = safetyrules.ModeObserve
	if _, err := New(hold, Options{}); err != nil {
		t.Errorf("observe hold needs no approver: %v", err)
	}
}

func TestTypedRulesObserveHoldForwards(t *testing.T) {
	ts, _, audit := testServer(t, func(cfg *Config) {
		cfg.RulePolicy = safetyrules.Policy{Mode: safetyrules.ModeObserve, Rules: []safetyrules.Rule{
			{Name: "hold-customers", Type: safetyrules.TypeHTTPResource, Resource: "/customers", Access: safetyrules.AccessRead, Action: safetyrules.ActionHold},
		}}
	})
	code, _, _ := do(t, http.MethodGet, ts.URL+"/customers", readerToken, "")
	if code != http.StatusOK {
		t.Fatalf("observe hold must forward, got %d", code)
	}
	if !strings.Contains(audit.String(), `"decision":"would_hold"`) {
		t.Errorf("audit missing would_hold: %s", audit.String())
	}
}

// A typed hold rule matching a call the caller rules already block
// stays blocked, and the audit record still names the rule.
func TestTypedRulesHoldWithCallerBlock(t *testing.T) {
	ts, _, audit := testServer(t, func(cfg *Config) {
		cfg.RulePolicy = safetyrules.Policy{Rules: []safetyrules.Rule{
			{Name: "hold-customers", Type: safetyrules.TypeHTTPResource, Resource: "/customers", Action: safetyrules.ActionHold},
		}}
	})
	code, body, _ := do(t, http.MethodPost, ts.URL+"/customers", readerToken, `{}`)
	if code != http.StatusForbidden || body["error"] != "blocked_by_safety_rules" {
		t.Fatalf("caller block must stay final = %d %+v", code, body)
	}
	if !strings.Contains(audit.String(), `"safety_rule":"hold-customers"`) {
		t.Errorf("audit missing typed rule on caller block: %s", audit.String())
	}
}

// A pii rule that cannot be evaluated (here: an entity that slipped
// past startup validation, injected directly) refuses the call
// instead of forwarding it unscanned.
func TestTypedRulesScanUnavailableFailsClosed(t *testing.T) {
	ts, audit, srv := rulesServerCfg(t, safetyrules.Policy{Rules: []safetyrules.Rule{
		{Name: "no-ssn", Type: safetyrules.TypePII, Entities: []string{"US_SSN"}},
	}}, nil)
	srv.cfg.RulePolicy.Rules[0].Entities = []string{"DNA"}
	srv.policy.Rules[0].Entities = []string{"DNA"}
	code, body, _ := do(t, http.MethodGet, ts.URL+"/ok", readerToken, "")
	if code != http.StatusServiceUnavailable || body["error"] != "safety_rule_unavailable" {
		t.Fatalf("scan unavailable must fail closed = %d %+v", code, body)
	}
	if !strings.Contains(audit.String(), `"decision":"deny_safety_rule_unavailable"`) {
		t.Errorf("audit missing scan-unavailable decision: %s", audit.String())
	}
}

func TestHTTPStatusObserveHoldForwards(t *testing.T) {
	ts, audit := rulesServer(t, safetyrules.Policy{Mode: safetyrules.ModeObserve, Rules: []safetyrules.Rule{
		{Name: "hold-500", Type: safetyrules.TypeHTTPStatus, Status: 500, Action: safetyrules.ActionHold},
	}})
	code, _, raw := do(t, http.MethodGet, ts.URL+"/boom", readerToken, "")
	if code != http.StatusInternalServerError || !strings.Contains(raw, "upstream detail") {
		t.Fatalf("observe hold must forward response = %d %s", code, raw)
	}
	if !strings.Contains(audit.String(), `"decision":"would_hold"`) {
		t.Errorf("audit missing would_hold: %s", audit.String())
	}
}

// Response holds share the pending cap: past it, and on approval-id
// entropy failure, the held response is withheld with 503, never
// released to make room.
func TestHTTPStatusHoldCapAndEntropy(t *testing.T) {
	ts, _, _ := rulesServerCfg(t, safetyrules.Policy{Rules: []safetyrules.Rule{
		{Name: "hold-500", Type: safetyrules.TypeHTTPStatus, Status: 500, Action: safetyrules.ActionHold},
	}}, func(cfg *Config) { cfg.MaxPending = 1 })
	if code, _, _ := do(t, http.MethodGet, ts.URL+"/boom", readerToken, ""); code != http.StatusAccepted {
		t.Fatalf("first response hold = %d", code)
	}
	code, body, raw := do(t, http.MethodGet, ts.URL+"/boom", readerToken, "")
	if code != http.StatusServiceUnavailable || body["error"] != "approval_unavailable" ||
		strings.Contains(raw, "upstream detail") {
		t.Fatalf("response hold cap must withhold = %d %s", code, raw)
	}

	orig := approvalRandRead
	approvalRandRead = func([]byte) (int, error) { return 0, errors.New("entropy unavailable") }
	defer func() { approvalRandRead = orig }()
	ts2, _ := rulesServer(t, safetyrules.Policy{Rules: []safetyrules.Rule{
		{Name: "hold-500", Type: safetyrules.TypeHTTPStatus, Status: 500, Action: safetyrules.ActionHold},
	}})
	code, body, raw = do(t, http.MethodGet, ts2.URL+"/boom", readerToken, "")
	if code != http.StatusServiceUnavailable || body["error"] != "approval_unavailable" ||
		strings.Contains(raw, "upstream detail") {
		t.Fatalf("response hold entropy must withhold = %d %s", code, raw)
	}
}
