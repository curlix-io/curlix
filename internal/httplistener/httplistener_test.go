package httplistener

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	readerToken   = "reader-token-0123456789abcdef"
	writerToken   = "writer-token-0123456789abcdef"
	approverToken = "approver-token-0123456789abcd"
	upstreamToken = "upstream-token-0123456789abcde"
)

// demoAPI is the fixture upstream: a tiny customers REST API returning PII.
type demoAPI struct {
	mu        sync.Mutex
	created   []map[string]any
	lastAuth  string
	lastIdent string
	deletes   int
}

func (d *demoAPI) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/customers", func(w http.ResponseWriter, r *http.Request) {
		d.mu.Lock()
		d.lastAuth = r.Header.Get("Authorization")
		d.lastIdent = r.Header.Get("X-Curlix-Agent-Identity")
		d.mu.Unlock()
		switch r.Method {
		case http.MethodGet:
			writeTestJSON(w, http.StatusOK, map[string]any{"customers": []any{
				map[string]any{"id": 1, "name": "Ada Lovelace", "email": "ada@example.com",
					"ssn": "123-45-6789", "phone": "415-555-0132", "note": "reach ada@example.com"},
			}})
		case http.MethodPost:
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			d.mu.Lock()
			d.created = append(d.created, body)
			d.mu.Unlock()
			writeTestJSON(w, http.StatusCreated, map[string]any{"id": 2, "email": body["email"]})
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	})
	mux.HandleFunc("/customers/1", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			d.mu.Lock()
			d.deletes++
			d.mu.Unlock()
		}
		writeTestJSON(w, http.StatusOK, map[string]any{"ok": true})
	})
	mux.HandleFunc("/plain", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("contact ada@example.com"))
	})
	mux.HandleFunc("/admin/keys", func(w http.ResponseWriter, r *http.Request) {
		writeTestJSON(w, http.StatusOK, map[string]any{"keys": []string{"secret"}})
	})
	return mux
}

func writeTestJSON(w http.ResponseWriter, status int, v map[string]any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func testServer(t *testing.T, mutate func(*Config)) (*httptest.Server, *demoAPI, *bytes.Buffer) {
	t.Helper()
	demo := &demoAPI{}
	upstream := httptest.NewServer(demo.handler())
	t.Cleanup(upstream.Close)
	cfg := Config{
		Name: "demo-api", Listen: "127.0.0.1:0", Upstream: upstream.URL,
		UpstreamToken: upstreamToken,
		ApproverToken: approverToken,
		Callers: []Caller{
			{Name: "reader-agent", Token: readerToken, SafetyRules: SafetyRules{
				ReadOnly: true, BlockedPaths: []string{"/admin/*"}}},
			{Name: "writer-agent", Token: writerToken, SafetyRules: SafetyRules{
				WriteAction: WriteHold, BlockedPaths: []string{"/admin/*"}}},
		},
		Masking: Masking{
			Entities: []string{"EMAIL_ADDRESS", "US_SSN", "PHONE_NUMBER"},
			Fields:   []string{"ssn"},
		},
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
	return ts, demo, &audit
}

func do(t *testing.T, method, url, token, body string) (int, map[string]any, string) {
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
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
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

func TestReadMaskedAndIdentityInjected(t *testing.T) {
	ts, demo, audit := testServer(t, nil)
	status, _, raw := do(t, http.MethodGet, ts.URL+"/customers", readerToken, "")
	if status != http.StatusOK {
		t.Fatalf("status %d body %s", status, raw)
	}
	for _, leak := range []string{"ada@example.com", "123-45-6789", "415-555-0132"} {
		if strings.Contains(raw, leak) {
			t.Fatalf("response leaked %q: %s", leak, raw)
		}
	}
	if !strings.Contains(raw, "[REDACTED:EMAIL_ADDRESS]") || !strings.Contains(raw, "[REDACTED:ssn]") {
		t.Fatalf("expected entity + field redactions: %s", raw)
	}
	if demo.lastAuth != "Bearer "+upstreamToken {
		t.Fatalf("upstream auth = %q, want upstream token (caller token must not forward)", demo.lastAuth)
	}
	if demo.lastIdent != "reader-agent" {
		t.Fatalf("identity header = %q", demo.lastIdent)
	}
	if strings.Contains(audit.String(), "ada@example.com") || strings.Contains(audit.String(), readerToken) {
		t.Fatalf("audit leaked PII/token: %s", audit.String())
	}
	if !strings.Contains(audit.String(), `"decision":"allow"`) || !strings.Contains(audit.String(), `"caller":"reader-agent"`) {
		t.Fatalf("audit missing allow record: %s", audit.String())
	}
}

func TestUnauthenticatedAndBlockedPaths(t *testing.T) {
	ts, _, _ := testServer(t, nil)
	if status, _, _ := do(t, http.MethodGet, ts.URL+"/customers", "", ""); status != http.StatusUnauthorized {
		t.Fatalf("no token: status %d", status)
	}
	if status, _, _ := do(t, http.MethodGet, ts.URL+"/customers", "wrong-token-0123456789abcdef", ""); status != http.StatusUnauthorized {
		t.Fatalf("wrong token: status %d", status)
	}
	if status, body, _ := do(t, http.MethodGet, ts.URL+"/admin/keys", readerToken, ""); status != http.StatusForbidden || body["error"] != "blocked_by_safety_rules" {
		t.Fatalf("blocked path: status %d body %v", status, body)
	}
}

func TestReadOnlyBlocksWrites(t *testing.T) {
	ts, demo, _ := testServer(t, nil)
	status, _, _ := do(t, http.MethodPost, ts.URL+"/customers", readerToken, `{"email":"x@example.com"}`)
	if status != http.StatusForbidden {
		t.Fatalf("read-only POST: status %d", status)
	}
	if len(demo.created) != 0 {
		t.Fatal("blocked write reached upstream")
	}
}

func TestWriteHoldApproveExecutesOnce(t *testing.T) {
	ts, demo, audit := testServer(t, nil)
	status, body, raw := do(t, http.MethodPost, ts.URL+"/customers", writerToken, `{"email":"new@example.com"}`)
	if status != http.StatusAccepted || body["status"] != "pending_approval" {
		t.Fatalf("hold: status %d body %s", status, raw)
	}
	id, _ := body["approval_id"].(string)
	if !strings.HasPrefix(id, "appr_") {
		t.Fatalf("approval_id %q", id)
	}
	if len(demo.created) != 0 {
		t.Fatal("held write executed before approval")
	}
	// Caller can poll status but cannot approve.
	if status, body, _ := do(t, http.MethodGet, ts.URL+"/_curlix/approvals/"+id, writerToken, ""); status != http.StatusOK || body["status"] != "pending" {
		t.Fatalf("poll: status %d body %v", status, body)
	}
	if status, _, _ := do(t, http.MethodPost, ts.URL+"/_curlix/approvals/"+id+"/approve", writerToken, ""); status != http.StatusUnauthorized {
		t.Fatalf("caller approve: status %d", status)
	}
	// Approver approves: executes once, response masked.
	status, _, raw = do(t, http.MethodPost, ts.URL+"/_curlix/approvals/"+id+"/approve", approverToken, "")
	if status != http.StatusCreated {
		t.Fatalf("approve: status %d body %s", status, raw)
	}
	if strings.Contains(raw, "new@example.com") {
		t.Fatalf("approved response leaked email: %s", raw)
	}
	if len(demo.created) != 1 {
		t.Fatalf("created %d, want 1", len(demo.created))
	}
	if status, body, _ := do(t, http.MethodGet, ts.URL+"/_curlix/approvals/"+id, writerToken, ""); status != http.StatusOK || body["status"] != "executed" {
		t.Fatalf("post-approve poll: status %d body %v", status, body)
	}
	// Second approve conflicts; no double execution.
	if status, _, _ := do(t, http.MethodPost, ts.URL+"/_curlix/approvals/"+id+"/approve", approverToken, ""); status != http.StatusConflict {
		t.Fatalf("double approve: status %d", status)
	}
	if len(demo.created) != 1 {
		t.Fatal("write executed twice")
	}
	for _, want := range []string{`"decision":"hold"`, `"decision":"approve"`, id} {
		if !strings.Contains(audit.String(), want) {
			t.Fatalf("audit missing %s: %s", want, audit.String())
		}
	}
	if strings.Contains(audit.String(), "new@example.com") {
		t.Fatalf("audit leaked payload: %s", audit.String())
	}
}

func TestWriteHoldRejectAndExpire(t *testing.T) {
	ts, demo, _ := testServer(t, nil)
	_, body, _ := do(t, http.MethodDelete, ts.URL+"/customers/1", writerToken, "")
	id, _ := body["approval_id"].(string)
	if status, body, _ := do(t, http.MethodPost, ts.URL+"/_curlix/approvals/"+id+"/reject", approverToken, ""); status != http.StatusOK || body["status"] != "rejected" {
		t.Fatalf("reject: status %d body %v", status, body)
	}
	if demo.deletes != 0 {
		t.Fatal("rejected write executed")
	}

	// Expiry: short TTL via injected clock is covered by config TTL parse;
	// here use a 1ns TTL listener.
	ts2, demo2, _ := testServer(t, func(c *Config) { c.ApprovalTTL = "1ns" })
	_, body, _ = do(t, http.MethodDelete, ts2.URL+"/customers/1", writerToken, "")
	id, _ = body["approval_id"].(string)
	time.Sleep(2 * time.Millisecond)
	if status, body, _ := do(t, http.MethodGet, ts2.URL+"/_curlix/approvals/"+id, writerToken, ""); status != http.StatusOK || body["status"] != "expired" {
		t.Fatalf("expired poll: status %d body %v", status, body)
	}
	if status, _, _ := do(t, http.MethodPost, ts2.URL+"/_curlix/approvals/"+id+"/approve", approverToken, ""); status != http.StatusConflict {
		t.Fatalf("approve expired: status %d", status)
	}
	if demo2.deletes != 0 {
		t.Fatal("expired write executed")
	}
}

func TestDefaultWriteBlockAndAllowOptIn(t *testing.T) {
	// Zero-value safetyRules: writes blocked (fail-closed default).
	ts, demo, _ := testServer(t, func(c *Config) {
		c.Callers = []Caller{{Name: "plain-agent", Token: readerToken}}
	})
	if status, _, _ := do(t, http.MethodPost, ts.URL+"/customers", readerToken, `{}`); status != http.StatusForbidden {
		t.Fatalf("default POST: status %d", status)
	}
	if status, _, _ := do(t, http.MethodGet, ts.URL+"/customers", readerToken, ""); status != http.StatusOK {
		t.Fatalf("default GET: status %d", status)
	}
	if len(demo.created) != 0 {
		t.Fatal("default-blocked write reached upstream")
	}

	ts2, demo2, _ := testServer(t, func(c *Config) {
		c.Callers[1].SafetyRules.WriteAction = WriteAllow
	})
	if status, _, raw := do(t, http.MethodPost, ts2.URL+"/customers", writerToken, `{"email":"a@example.com"}`); status != http.StatusCreated {
		t.Fatalf("allow POST: status %d body %s", status, raw)
	}
	if len(demo2.created) != 1 {
		t.Fatal("allowed write did not execute")
	}
}

func TestUnmaskableResponseFailsClosed(t *testing.T) {
	ts, _, _ := testServer(t, nil)
	status, body, raw := do(t, http.MethodGet, ts.URL+"/plain", readerToken, "")
	if status != http.StatusBadGateway || body["error"] != "response_masking_failed" {
		t.Fatalf("plain text with masking on: status %d body %s", status, raw)
	}
	if strings.Contains(raw, "ada@example.com") {
		t.Fatal("unmaskable body leaked")
	}
	// Masking explicitly off: passthrough.
	ts2, _, _ := testServer(t, func(c *Config) {
		off := false
		c.Masking.Enabled = &off
	})
	if status, _, raw := do(t, http.MethodGet, ts2.URL+"/plain", readerToken, ""); status != http.StatusOK || !strings.Contains(raw, "ada@example.com") {
		t.Fatalf("masking off passthrough: status %d body %s", status, raw)
	}
}

func TestHealthAndUnknownCurlixPath(t *testing.T) {
	ts, _, _ := testServer(t, nil)
	if status, body, _ := do(t, http.MethodGet, ts.URL+"/_curlix/healthz", "", ""); status != http.StatusOK || body["status"] != "ok" {
		t.Fatalf("healthz: status %d body %v", status, body)
	}
	if status, _, _ := do(t, http.MethodGet, ts.URL+"/_curlix/nope", readerToken, ""); status != http.StatusNotFound {
		t.Fatalf("unknown _curlix: status %d", status)
	}
}

func TestValidateFailClosed(t *testing.T) {
	base := Config{Name: "x", Listen: "127.0.0.1:0", Upstream: "https://api.internal",
		Callers: []Caller{{Name: "a", Token: readerToken}}}
	if err := base.Validate(); err != nil {
		t.Fatalf("base config invalid: %v", err)
	}
	cases := map[string]func(*Config){
		"no callers":      func(c *Config) { c.Callers = nil },
		"short token":     func(c *Config) { c.Callers[0].Token = "short" },
		"bad writeAction": func(c *Config) { c.Callers[0].SafetyRules.WriteAction = "maybe" },
		"bad upstream":    func(c *Config) { c.Upstream = "ftp://x" },
		"upstream creds":  func(c *Config) { c.Upstream = "https://user:pass@api.internal" },
		"bad entity":      func(c *Config) { c.Masking.Entities = []string{"NRP"} }, // remote-only: local listener cannot mask it
		"bad listen":      func(c *Config) { c.Listen = "nope" },
		"dup caller": func(c *Config) {
			c.Callers = append(c.Callers, Caller{Name: "a", Token: writerToken})
		},
	}
	for name, mutate := range cases {
		cfg := base
		cfg.Callers = append([]Caller(nil), base.Callers...)
		mutate(&cfg)
		if err := cfg.Validate(); err == nil {
			t.Errorf("%s: expected validation error", name)
		}
	}
	if _, err := ParseConfigs(`[{"name":"x","listen":":1","upstream":"https://a","callers":[{"name":"a","token":"` + readerToken + `"}],"bogus":1}]`); err == nil {
		t.Error("unknown field must fail")
	}
	if cfgs, err := ParseConfigs(""); err != nil || cfgs != nil {
		t.Errorf("empty config: %v %v", cfgs, err)
	}
}

func TestDecidePathsAndMethods(t *testing.T) {
	g := SafetyRules{AllowedPaths: []string{"/customers", "/orders/*"}, AllowedMethods: []string{"GET"}}
	if d, _ := decide(g, "GET", "/customers"); d != decisionAllow {
		t.Fatal("allowed exact path")
	}
	if d, _ := decide(g, "GET", "/orders/42"); d != decisionAllow {
		t.Fatal("allowed prefix path")
	}
	if d, _ := decide(g, "GET", "/admin"); d != decisionBlock {
		t.Fatal("unlisted path must block")
	}
	if d, _ := decide(g, "POST", "/customers"); d != decisionBlock {
		t.Fatal("unlisted method must block")
	}
	if d, _ := decide(SafetyRules{}, "PATCH", "/x"); d != decisionBlock {
		t.Fatal("unknown-ish write must block by default")
	}
}

func TestAnalyzerAuditOnlyByDefault(t *testing.T) {
	ts, demo, audit := testServer(t, func(cfg *Config) {
		cfg.Callers[1].SafetyRules.WriteAction = WriteAllow
	})
	// DELETE /customers/1 scores 65 (delete + sensitive path) but with no
	// thresholds configured it still runs; the score lands in audit only.
	status, _, raw := do(t, http.MethodDelete, ts.URL+"/customers/1", writerToken, "")
	if status != http.StatusOK {
		t.Fatalf("status %d body %s", status, raw)
	}
	if demo.deletes != 1 {
		t.Fatalf("upstream deletes = %d, want 1", demo.deletes)
	}
	for _, want := range []string{`"risk_score":65`, `"risk_level":"high"`, `"delete_method"`} {
		if !strings.Contains(audit.String(), want) {
			t.Fatalf("audit missing %s: %s", want, audit.String())
		}
	}
}

func TestAnalyzerHoldAndBlockThresholds(t *testing.T) {
	ts, demo, audit := testServer(t, func(cfg *Config) {
		cfg.Callers[1].SafetyRules.WriteAction = WriteAllow
		cfg.Analyzer = Analyzer{HoldAt: 50, BlockAt: 80}
	})
	// Score 65: held for approval even though safety rules allow the write.
	status, body, raw := do(t, http.MethodDelete, ts.URL+"/customers/1", writerToken, "")
	if status != http.StatusAccepted {
		t.Fatalf("hold status %d body %s", status, raw)
	}
	if body["risk_score"] != float64(65) || demo.deletes != 0 {
		t.Fatalf("held body %v deletes %d", body, demo.deletes)
	}
	id, _ := body["approval_id"].(string)
	// Approver sees the score on the pending approval, then approves.
	status, body, raw = do(t, http.MethodGet, ts.URL+"/_curlix/approvals/"+id, approverToken, "")
	if status != http.StatusOK || body["risk_score"] != float64(65) {
		t.Fatalf("approval status %d body %s", status, raw)
	}
	status, _, raw = do(t, http.MethodPost, ts.URL+"/_curlix/approvals/"+id+"/approve", approverToken, "")
	if status != http.StatusOK || demo.deletes != 1 {
		t.Fatalf("approve status %d deletes %d body %s", status, demo.deletes, raw)
	}
	// Score 100 (delete + admin + credential path): blocked outright.
	// Reader is read-only, so use the writer; /admin is safety-rule-blocked
	// for both, which must stay the floor decision.
	status, body, raw = do(t, http.MethodDelete, ts.URL+"/admin/keys/1", writerToken, "")
	if status != http.StatusForbidden || body["error"] != "blocked_by_safety_rules" {
		t.Fatalf("safety rule floor status %d body %s", status, raw)
	}
	if !strings.Contains(audit.String(), `"decision":"hold"`) || !strings.Contains(audit.String(), `"risk_score":65`) {
		t.Fatalf("audit missing hold risk record: %s", audit.String())
	}
}

func TestAnalyzerBlockThreshold(t *testing.T) {
	ts, demo, audit := testServer(t, func(cfg *Config) {
		cfg.Callers[1].SafetyRules.WriteAction = WriteAllow
		cfg.Callers[1].SafetyRules.BlockedPaths = nil
		cfg.Analyzer = Analyzer{BlockAt: 80}
	})
	status, body, raw := do(t, http.MethodDelete, ts.URL+"/admin/keys/1", writerToken, "")
	if status != http.StatusForbidden || body["error"] != "blocked_by_analyzer" {
		t.Fatalf("status %d body %s", status, raw)
	}
	if body["risk_score"] != float64(100) || demo.deletes != 0 {
		t.Fatalf("body %v deletes %d", body, demo.deletes)
	}
	if !strings.Contains(audit.String(), `"decision":"block_analyzer"`) {
		t.Fatalf("audit missing block_analyzer: %s", audit.String())
	}
}

func TestAnalyzerConfigValidation(t *testing.T) {
	for _, a := range []Analyzer{{HoldAt: -1}, {BlockAt: 101}, {HoldAt: 80, BlockAt: 80}} {
		cfg := Config{Name: "x", Listen: "127.0.0.1:0", Upstream: "https://api.internal",
			Callers: []Caller{{Name: "c", Token: readerToken}}, Analyzer: a}
		if err := cfg.Validate(); err == nil {
			t.Fatalf("analyzer %+v should fail validation", a)
		}
	}
	// JSON config round-trip through ParseConfigs.
	cfgs, err := ParseConfigs(`[{"name":"x","listen":"127.0.0.1:0","upstream":"https://api.internal","callers":[{"name":"c","token":"` + readerToken + `"}],"analyzer":{"holdAt":50,"blockAt":80}}]`)
	if err != nil || len(cfgs) != 1 || cfgs[0].Analyzer.HoldAt != 50 || cfgs[0].Analyzer.BlockAt != 80 {
		t.Fatalf("ParseConfigs analyzer: %v %+v", err, cfgs)
	}
}

// A malformed masking strategy op fails listener validation at
// startup; the same config with a valid partial op passes.
func TestConfigValidateAnonymizers(t *testing.T) {
	cfg := Config{
		Name: "x", Listen: "127.0.0.1:18080", Upstream: "https://api.internal",
		Callers: []Caller{{Name: "c", Token: readerToken}},
		Masking: Masking{
			Entities: []string{"US_SSN"},
			Anonymizers: map[string]any{"US_SSN": map[string]any{
				"type": "partial", "curlix_strategy": true, "keep_last": float64(99),
			}},
		},
	}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "masking anonymizer") {
		t.Fatalf("invalid anonymizer: err = %v", err)
	}
	cfg.Masking.Anonymizers["US_SSN"].(map[string]any)["keep_last"] = float64(4)
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid anonymizer: %v", err)
	}
}

func TestUpstreamCAPEMValidation(t *testing.T) {
	cfg := Config{Name: "a", Listen: "127.0.0.1:18080", Upstream: "https://api.internal",
		Callers: []Caller{{Name: "r", Token: readerToken}}}
	cfg.UpstreamCAPEM = "not pem"
	if err := cfg.Validate(); err == nil {
		t.Fatal("bad upstreamCaPem accepted")
	}
	cfg.UpstreamCAPEM = ""
	cfg.UpstreamInsecureSkipVerify = true
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	// Client transport carries a TLS config (system roots default).
	tr, ok := defaultClient(cfg).Transport.(*http.Transport)
	if !ok || tr.TLSClientConfig == nil || !tr.TLSClientConfig.InsecureSkipVerify {
		t.Fatalf("transport=%+v", tr)
	}
}

// Trust roots actually verify: a TLS upstream with a private CA is
// reachable with upstreamCaPem and rejected without it.
func TestUpstreamTrustCAVerifiesTLS(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	certPEM := pemEncodeCert(srv.Certificate().Raw)
	cfg := Config{Name: "a", Listen: "127.0.0.1:18080", Upstream: srv.URL,
		Callers: []Caller{{Name: "r", Token: readerToken}}, UpstreamCAPEM: certPEM}
	resp, err := defaultClient(cfg).Get(srv.URL)
	if err != nil {
		t.Fatalf("with trust CA: %v", err)
	}
	resp.Body.Close()
	cfg.UpstreamCAPEM = ""
	if _, err := defaultClient(cfg).Get(srv.URL); err == nil {
		t.Fatal("private-CA upstream verified against system roots")
	}
}

func pemEncodeCert(der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}
