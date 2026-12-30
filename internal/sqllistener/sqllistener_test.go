package sqllistener

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/curlix-io/curlix/internal/recording"
	"github.com/curlix-io/curlix/internal/statementgate"
)

const clientToken = "client-token-0123456789"

type recorded struct {
	mu      sync.Mutex
	reqs    []*http.Request
	bodies  []string
	handler http.HandlerFunc
}

func (u *recorded) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	u.mu.Lock()
	u.reqs = append(u.reqs, r)
	u.bodies = append(u.bodies, string(body))
	u.mu.Unlock()
	u.handler(w, r)
}

func (u *recorded) count() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return len(u.reqs)
}

func (u *recorded) last() (*http.Request, string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.reqs[len(u.reqs)-1], u.bodies[len(u.bodies)-1]
}

func respond(status int, contentType, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if contentType != "" {
			w.Header().Set("Content-Type", contentType)
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}
}

func newServer(t *testing.T, cfg Config, upstream http.HandlerFunc) (*Server, *recorded, *bytes.Buffer) {
	t.Helper()
	up := &recorded{handler: upstream}
	srv := httptest.NewServer(up)
	t.Cleanup(srv.Close)
	cfg.Upstream = srv.URL + cfg.Upstream // cfg.Upstream carries an optional path suffix
	audit := &bytes.Buffer{}
	s, err := New(cfg, Options{Audit: slog.New(slog.NewJSONHandler(audit, nil))})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return s, up, audit
}

func chConfig() Config {
	return Config{
		Name: "ch", Dialect: DialectClickHouse, Listen: "127.0.0.1:18123",
		ClientToken: clientToken, UpstreamUser: "svc", UpstreamPassword: "upstream-secret",
		Masking: Masking{Fields: []string{"ssn"}},
	}
}

func oracleConfig() Config {
	return Config{
		Name: "ora", Dialect: DialectOracle, Listen: "127.0.0.1:18080", Upstream: "/ords/hr",
		ClientToken: clientToken, UpstreamUser: "hr", UpstreamPassword: "upstream-secret",
		Masking: Masking{Fields: []string{"ssn"}},
	}
}

func spannerConfig() Config {
	return Config{
		Name: "sp", Dialect: DialectSpanner, Listen: "127.0.0.1:18081",
		ClientToken: clientToken, UpstreamToken: "upstream-bearer",
		Masking: Masking{Fields: []string{"ssn"}},
	}
}

func do(t *testing.T, s *Server, req *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	return rec
}

func chReq(method, target, body string) *http.Request {
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	req.Header.Set("X-ClickHouse-Key", clientToken)
	return req
}

func TestClickHouseSelectJSONMaskedAndCredentialsInjected(t *testing.T) {
	cfg := chConfig()
	cfg.UpstreamDatabase = "analytics"
	s, up, audit := newServer(t, cfg, respond(200, "application/json",
		`{"meta":[{"name":"email","type":"String"},{"name":"ssn","type":"String"}],"data":[{"email":"ada@example.com","ssn":"123-45-6789"}],"rows":1}`))
	rec := do(t, s, chReq("POST", "/?query=SELECT+email,ssn+FROM+users+FORMAT+JSON&user=evil&password="+clientToken+"&database=other", ""))
	if rec.Code != 200 {
		t.Fatalf("status %d body %s", rec.Code, rec.Body)
	}
	if strings.Contains(rec.Body.String(), "ada@example.com") || strings.Contains(rec.Body.String(), "123-45-6789") {
		t.Fatalf("unmasked result: %s", rec.Body)
	}
	if !strings.Contains(rec.Body.String(), "[REDACTED:ssn]") {
		t.Fatalf("named column not redacted: %s", rec.Body)
	}
	req, _ := up.last()
	if req.Header.Get("X-ClickHouse-User") != "svc" || req.Header.Get("X-ClickHouse-Key") != "upstream-secret" ||
		req.Header.Get("X-ClickHouse-Database") != "analytics" {
		t.Fatalf("upstream credentials not injected: %v", req.Header)
	}
	q := req.URL.Query()
	if q.Get("user") != "" || q.Get("password") != "" || q.Get("database") != "analytics" {
		t.Fatalf("client credentials forwarded or database not pinned: %v", q)
	}
	if strings.Contains(audit.String(), "ada@example.com") || strings.Contains(audit.String(), "SELECT") {
		t.Fatalf("audit leaked payload: %s", audit)
	}
	if !strings.Contains(audit.String(), `"statement_hash"`) || !strings.Contains(audit.String(), `"risk_score"`) {
		t.Fatalf("audit missing hash/score: %s", audit)
	}
}

func TestClickHouseFormatsMasked(t *testing.T) {
	cases := []struct{ name, format, upstreamBody, want string }{
		{"eachrow", "JSONEachRow", "{\"email\":\"ada@example.com\",\"ssn\":\"x\"}\n", "[REDACTED:ssn]"},
		{"compact", "JSONCompact", `{"meta":[{"name":"email"},{"name":"ssn"}],"data":[["ada@example.com","123-45-6789"]]}`, "[REDACTED:ssn]"},
		{"tsvnames", "TabSeparatedWithNames", "email\tssn\nada@example.com\t123-45-6789\n", "[REDACTED:ssn]"},
		{"tsv", "TabSeparated", "ada@example.com\tok\n", "[REDACTED:EMAIL_ADDRESS]"},
		{"csvnames", "CSVWithNames", "email,ssn\nada@example.com,123-45-6789\n", "[REDACTED:ssn]"},
		{"csv", "CSV", "ada@example.com,ok\n", "[REDACTED:EMAIL_ADDRESS]"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, _, _ := newServer(t, chConfig(), respond(200, "text/plain", tc.upstreamBody))
			rec := do(t, s, chReq("POST", "/", "SELECT email, ssn FROM users WHERE id = 1 FORMAT "+tc.format))
			if rec.Code != 200 || !strings.Contains(rec.Body.String(), tc.want) ||
				strings.Contains(rec.Body.String(), "ada@example.com") {
				t.Fatalf("status %d body %s", rec.Code, rec.Body)
			}
		})
	}
	// default_format parameter and default TSV.
	s, _, _ := newServer(t, chConfig(), respond(200, "text/plain", "{\"email\":\"ada@example.com\"}\n"))
	rec := do(t, s, chReq("GET", "/?query=SELECT+email+FROM+users+WHERE+id=1&default_format=JSONEachRow", ""))
	if rec.Code != 200 || strings.Contains(rec.Body.String(), "ada@example.com") {
		t.Fatalf("default_format: %d %s", rec.Code, rec.Body)
	}
}

func TestClickHouseFailClosed(t *testing.T) {
	s, up, _ := newServer(t, chConfig(), respond(200, "text/plain", "ok\n"))
	cases := []struct {
		name string
		req  *http.Request
		want int
	}{
		{"write blocked", chReq("POST", "/", "INSERT INTO t VALUES (1)"), 403},
		{"ddl blocked", chReq("POST", "/", "DROP TABLE users"), 403},
		{"unknown blocked", chReq("POST", "/", "OPTIMIZE TABLE users"), 403},
		{"safety rule url", chReq("POST", "/", "SELECT * FROM url('https://x.example', CSV)"), 403},
		{"multi", chReq("POST", "/", "SELECT 1; SELECT 2"), 400},
		{"unmaskable", chReq("POST", "/", "SELECT email FROM users FORMAT Parquet"), 400},
		{"ambiguous body", chReq("POST", "/?query=SELECT+1", "SELECT 2"), 400},
		{"empty", chReq("POST", "/", "  "), 400},
		{"bad path", chReq("POST", "/replicas_status", "SELECT 1"), 404},
		{"bad method", chReq("PUT", "/", "SELECT 1"), 405},
		{"ping bad method", chReq("DELETE", "/ping", ""), 405},
	}
	for _, tc := range cases {
		if rec := do(t, s, tc.req); rec.Code != tc.want {
			t.Errorf("%s: status %d want %d (%s)", tc.name, rec.Code, tc.want, rec.Body)
		}
	}
	if up.count() != 0 {
		t.Fatalf("blocked statements reached upstream: %d", up.count())
	}
	// Unauthenticated variants.
	for _, req := range []*http.Request{
		httptest.NewRequest("POST", "/", strings.NewReader("SELECT 1")),
		func() *http.Request {
			r := chReq("POST", "/", "SELECT 1")
			r.Header.Set("X-ClickHouse-Key", "wrong-token-0123456")
			return r
		}(),
	} {
		if rec := do(t, s, req); rec.Code != 401 {
			t.Errorf("unauthenticated: status %d", rec.Code)
		}
	}
	// Ping forwards; basic-auth and password-param client auth work.
	if rec := do(t, s, chReq("GET", "/ping", "")); rec.Code != 200 {
		t.Errorf("ping: %d", rec.Code)
	}
	basic := httptest.NewRequest("POST", "/", strings.NewReader("SELECT 1 WHERE x = 1"))
	basic.SetBasicAuth("anyone", clientToken)
	if rec := do(t, s, basic); rec.Code != 200 {
		t.Errorf("basic auth: %d %s", rec.Code, rec.Body)
	}
	param := httptest.NewRequest("GET", "/?query=SELECT+1+WHERE+x=1&password="+clientToken, nil)
	if rec := do(t, s, param); rec.Code != 200 {
		t.Errorf("password param auth: %d %s", rec.Code, rec.Body)
	}
}

func TestClickHouseInsertWithDataWhenAllowed(t *testing.T) {
	cfg := chConfig()
	cfg.WriteAction = WriteAllow
	s, up, _ := newServer(t, cfg, respond(200, "text/plain", ""))
	rec := do(t, s, chReq("POST", "/?query=INSERT+INTO+t+FORMAT+CSV", "1,ada@example.com\n"))
	if rec.Code != 200 {
		t.Fatalf("insert: %d %s", rec.Code, rec.Body)
	}
	_, body := up.last()
	if body != "1,ada@example.com\n" {
		t.Fatalf("insert data body not forwarded: %q", body)
	}
	// Non-empty unmaskable-format write response is withheld.
	s2, _, _ := newServer(t, cfg, respond(200, "application/octet-stream", "raw-bytes"))
	rec = do(t, s2, chReq("POST", "/?query=INSERT+INTO+t+FORMAT+Parquet", "data"))
	if rec.Code != 502 {
		t.Fatalf("unmaskable write response: %d %s", rec.Code, rec.Body)
	}
}

func TestOracleSelectMaskedAndFailClosed(t *testing.T) {
	s, up, audit := newServer(t, oracleConfig(), respond(200, "application/json",
		`{"items":[{"statementType":"query","resultSet":{"metadata":[{"columnName":"EMAIL"}],"items":[{"EMAIL":"ada@example.com","SSN":"123-45-6789"}]}}]}`))
	req := httptest.NewRequest("POST", "/_/sql", strings.NewReader(`{"statementText":"select email, ssn from users where id = 1","offset":0}`))
	req.SetBasicAuth("anyone", clientToken)
	rec := do(t, s, req)
	if rec.Code != 200 || strings.Contains(rec.Body.String(), "ada@example.com") ||
		!strings.Contains(rec.Body.String(), "[REDACTED:ssn]") {
		t.Fatalf("oracle select: %d %s", rec.Code, rec.Body)
	}
	upReq, _ := up.last()
	if upReq.URL.Path != "/ords/hr/_/sql" {
		t.Fatalf("upstream path %s", upReq.URL.Path)
	}
	if user, pw, _ := upReq.BasicAuth(); user != "hr" || pw != "upstream-secret" {
		t.Fatalf("upstream basic auth not injected: %s", user)
	}
	if strings.Contains(audit.String(), "select email") {
		t.Fatalf("audit leaked statement: %s", audit)
	}

	cases := []struct {
		name, method, path, body string
		want                     int
	}{
		{"write", "POST", "/_/sql", `{"statementText":"delete from users"}`, 403},
		{"plsql write", "POST", "/_/sql", `{"statementText":"begin delete from users; end;"}`, 403},
		{"safety-rule", "POST", "/_/sql", `{"statementText":"select dbms_output.put_line(1) from dual"}`, 403},
		{"multi", "POST", "/_/sql", `{"statementText":"select 1 from dual; select 2 from dual"}`, 400},
		{"unparseable", "POST", "/_/sql", `{"statementText":`, 400},
		{"missing", "POST", "/_/sql", `{"offset":0}`, 400},
		{"bad path", "POST", "/ords/hr/_/sql", `{"statementText":"select 1 from dual"}`, 404},
		{"bad method", "GET", "/_/sql", ``, 405},
	}
	before := up.count()
	for _, tc := range cases {
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		req.SetBasicAuth("anyone", clientToken)
		if rec := do(t, s, req); rec.Code != tc.want {
			t.Errorf("%s: %d want %d (%s)", tc.name, rec.Code, tc.want, rec.Body)
		}
	}
	if up.count() != before {
		t.Fatal("blocked oracle statements reached upstream")
	}
	noAuth := httptest.NewRequest("POST", "/_/sql", strings.NewReader(`{"statementText":"select 1 from dual"}`))
	if rec := do(t, s, noAuth); rec.Code != 401 {
		t.Errorf("oracle unauthenticated: %d", rec.Code)
	}
}

const spannerBase = "/v1/projects/p/instances/i/databases/d/sessions"

func spannerReq(method, path, body string) *http.Request {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+clientToken)
	return req
}

func TestSpannerExecuteMaskedAndSessionOps(t *testing.T) {
	s, up, _ := newServer(t, spannerConfig(), func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, ":executeStreamingSql"):
			_, _ = io.WriteString(w, "{\"metadata\":{\"rowType\":{\"fields\":[{\"name\":\"email\"},{\"name\":\"ssn\"}]}},\"rows\":[[\"ada@example.com\",\"123-45-6789\"]]}\n{\"rows\":[[\"bob@example.com\",\"987-65-4321\"]]}\n")
		case strings.HasSuffix(r.URL.Path, ":executeSql"):
			_, _ = io.WriteString(w, `{"metadata":{"rowType":{"fields":[{"name":"email"},{"name":"ssn"}]}},"rows":[["ada@example.com","123-45-6789"],[null,null]]}`)
		default:
			_, _ = io.WriteString(w, `{"name":"projects/p/instances/i/databases/d/sessions/s1"}`)
		}
	})
	rec := do(t, s, spannerReq("POST", spannerBase+"/s1:executeSql", `{"sql":"SELECT email, ssn FROM users WHERE id = 1"}`))
	if rec.Code != 200 || strings.Contains(rec.Body.String(), "ada@example.com") ||
		!strings.Contains(rec.Body.String(), "[REDACTED:ssn]") {
		t.Fatalf("executeSql: %d %s", rec.Code, rec.Body)
	}
	req, _ := up.last()
	if req.Header.Get("Authorization") != "Bearer upstream-bearer" {
		t.Fatalf("upstream bearer not injected: %q", req.Header.Get("Authorization"))
	}
	rec = do(t, s, spannerReq("POST", spannerBase+"/s1:executeStreamingSql", `{"sql":"SELECT email, ssn FROM users WHERE id = 1"}`))
	if rec.Code != 200 || strings.Contains(rec.Body.String(), "@example.com") ||
		strings.Count(rec.Body.String(), "[REDACTED:ssn]") != 2 {
		t.Fatalf("streaming: %d %s", rec.Code, rec.Body)
	}
	for _, tc := range []struct{ method, path, body string }{
		{"POST", spannerBase, `{}`},
		{"DELETE", spannerBase + "/s1", ``},
		{"POST", spannerBase + "/s1:beginTransaction", `{"options":{}}`},
		{"POST", spannerBase + "/s1:commit", `{"transactionId":"t1"}`},
		{"POST", spannerBase + "/s1:rollback", `{"transactionId":"t1"}`},
	} {
		if rec := do(t, s, spannerReq(tc.method, tc.path, tc.body)); rec.Code != 200 {
			t.Errorf("%s %s: %d %s", tc.method, tc.path, rec.Code, rec.Body)
		}
	}
}

func TestSpannerFailClosed(t *testing.T) {
	s, up, _ := newServer(t, spannerConfig(), respond(200, "application/json", `{}`))
	cases := []struct {
		name, method, path, body string
		want                     int
	}{
		{"dml", "POST", spannerBase + "/s1:executeSql", `{"sql":"DELETE FROM users WHERE true"}`, 403},
		{"ddl", "POST", spannerBase + "/s1:executeSql", `{"sql":"DROP TABLE users"}`, 403},
		{"safety-rule", "POST", spannerBase + "/s1:executeSql", `{"sql":"CREATE EXTERNAL TABLE x OPTIONS (format='csv')"}`, 403},
		{"multi", "POST", spannerBase + "/s1:executeSql", `{"sql":"SELECT 1; SELECT 2"}`, 400},
		{"unparseable", "POST", spannerBase + "/s1:executeSql", `{"sql":`, 400},
		{"missing sql", "POST", spannerBase + "/s1:executeSql", `{"params":{}}`, 400},
		{"bad verb", "POST", spannerBase + "/s1:partitionQuery", `{"sql":"SELECT 1"}`, 404},
		{"bad path", "POST", "/v1/projects/p", `{}`, 404},
		{"bad method", "GET", spannerBase + "/s1:executeSql", ``, 405},
		{"create bad method", "GET", spannerBase, ``, 405},
	}
	for _, tc := range cases {
		if rec := do(t, s, spannerReq(tc.method, tc.path, tc.body)); rec.Code != tc.want {
			t.Errorf("%s: %d want %d (%s)", tc.name, rec.Code, tc.want, rec.Body)
		}
	}
	if up.count() != 0 {
		t.Fatal("blocked spanner requests reached upstream")
	}
	noAuth := httptest.NewRequest("POST", spannerBase+"/s1:executeSql", strings.NewReader(`{"sql":"SELECT 1"}`))
	if rec := do(t, s, noAuth); rec.Code != 401 {
		t.Errorf("spanner unauthenticated: %d", rec.Code)
	}
	basic := spannerReq("POST", spannerBase+"/s1:executeSql", `{"sql":"SELECT 1"}`)
	basic.Header.Set("Authorization", "Basic abc")
	if rec := do(t, s, basic); rec.Code != 401 {
		t.Errorf("spanner basic auth: %d", rec.Code)
	}
}

func TestStatementGateBlockAndWriteHold(t *testing.T) {
	// blockAt refuses a risky read pre-upstream.
	cfg := chConfig()
	cfg.StatementGate = &statementgate.Config{BlockAt: 50}
	s, up, _ := newServer(t, cfg, respond(200, "text/plain", "ok\n"))
	rec := do(t, s, chReq("POST", "/", "SELECT * FROM users UNION SELECT password FROM admins"))
	if rec.Code != 403 || up.count() != 0 {
		t.Fatalf("gate block: %d upstream=%d", rec.Code, up.count())
	}

	// writeAction=hold: a low-score write waits for the approver.
	cfg = chConfig()
	cfg.WriteAction = WriteHold
	cfg.StatementGate = &statementgate.Config{
		HoldAt: 90, ApproverToken: "approver-token-0123456", ApproverListen: "127.0.0.1:18090",
	}
	s, up, _ = newServer(t, cfg, respond(200, "text/plain", ""))
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- do(t, s, chReq("POST", "/", "INSERT INTO t VALUES (1)")) }()
	deadline := time.Now().Add(5 * time.Second)
	for s.gate.PendingCount() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("write was not held")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if up.count() != 0 {
		t.Fatal("held write reached upstream before approval")
	}
	approver := httptest.NewServer(s.gate.Handler())
	defer approver.Close()
	listReq, _ := http.NewRequest("GET", approver.URL+"/_curlix/statements", nil)
	listReq.Header.Set("Authorization", "Bearer approver-token-0123456")
	listResp, err := http.DefaultClient.Do(listReq)
	if err != nil {
		t.Fatal(err)
	}
	listBody, _ := io.ReadAll(listResp.Body)
	listResp.Body.Close()
	id := strings.Split(strings.Split(string(listBody), `"approval_id":"`)[1], `"`)[0]
	approveReq, _ := http.NewRequest("POST", approver.URL+"/_curlix/statements/"+id+"/approve", nil)
	approveReq.Header.Set("Authorization", "Bearer approver-token-0123456")
	approveResp, err := http.DefaultClient.Do(approveReq)
	if err != nil {
		t.Fatal(err)
	}
	approveResp.Body.Close()
	rec = <-done
	if rec.Code != 200 || up.count() != 1 {
		t.Fatalf("approved write: %d upstream=%d", rec.Code, up.count())
	}
}

func TestUpstreamErrorsWithheldAndLimits(t *testing.T) {
	s, _, _ := newServer(t, oracleConfig(), respond(400, "application/json", `{"error":"duplicate ada@example.com"}`))
	req := httptest.NewRequest("POST", "/_/sql", strings.NewReader(`{"statementText":"select email from users where id=1"}`))
	req.SetBasicAuth("anyone", clientToken)
	rec := do(t, s, req)
	if rec.Code != 400 || strings.Contains(rec.Body.String(), "ada@example.com") {
		t.Fatalf("upstream error leaked: %d %s", rec.Code, rec.Body)
	}
	// Unparseable success body withheld when masking.
	s, _, _ = newServer(t, oracleConfig(), respond(200, "application/json", `not json ada@example.com`))
	req = httptest.NewRequest("POST", "/_/sql", strings.NewReader(`{"statementText":"select email from users where id=1"}`))
	req.SetBasicAuth("anyone", clientToken)
	rec = do(t, s, req)
	if rec.Code != 502 || strings.Contains(rec.Body.String(), "ada@example.com") {
		t.Fatalf("unmaskable response: %d %s", rec.Code, rec.Body)
	}
	// Request/response size limits.
	cfg := chConfig()
	cfg.MaxRequestBytes = 8
	cfg.MaxResponseBytes = 4
	s, _, _ = newServer(t, cfg, respond(200, "text/plain", "0123456789"))
	if rec := do(t, s, chReq("POST", "/", "SELECT email FROM users")); rec.Code != 413 {
		t.Errorf("request too large: %d", rec.Code)
	}
	if rec := do(t, s, chReq("POST", "/", "SELECT 1")); rec.Code != 502 {
		t.Errorf("response too large: %d", rec.Code)
	}
	// Upstream unavailable.
	cfg = chConfig()
	cfg.Upstream = "http://127.0.0.1:1"
	s2, err := New(cfg, Options{Audit: slog.New(slog.NewJSONHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	if rec := do(t, s2, chReq("POST", "/", "SELECT 1 WHERE x=1")); rec.Code != 502 {
		t.Errorf("upstream unavailable: %d", rec.Code)
	}
}

func TestMaskingDisabledPassesThrough(t *testing.T) {
	cfg := chConfig()
	off := false
	cfg.Masking.Enabled = &off
	s, _, _ := newServer(t, cfg, respond(200, "application/octet-stream", "ada@example.com"))
	rec := do(t, s, chReq("POST", "/", "SELECT email FROM users FORMAT Parquet"))
	if rec.Code != 200 || rec.Body.String() != "ada@example.com" {
		t.Fatalf("masking off passthrough: %d %s", rec.Code, rec.Body)
	}
}

func TestHealthz(t *testing.T) {
	s, _, _ := newServer(t, chConfig(), respond(200, "", ""))
	rec := do(t, s, httptest.NewRequest("GET", "/_curlix/healthz", nil))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"dialect":"clickhouse"`) {
		t.Fatalf("healthz: %d %s", rec.Code, rec.Body)
	}
}

func TestRecorderCapturesGateDecision(t *testing.T) {
	store, err := recording.NewStore(recording.Config{Dir: t.TempDir()}, nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg := chConfig()
	cfg.StatementGate = &statementgate.Config{BlockAt: 50}
	up := &recorded{handler: respond(200, "text/plain", "ok\n")}
	upSrv := httptest.NewServer(up)
	defer upSrv.Close()
	cfg.Upstream = upSrv.URL
	s, err := New(cfg, Options{Audit: slog.New(slog.NewJSONHandler(io.Discard, nil)), Recorder: store})
	if err != nil {
		t.Fatal(err)
	}
	rec := do(t, s, chReq("POST", "/", "SELECT * FROM users UNION SELECT password FROM admins"))
	if rec.Code != 403 {
		t.Fatalf("gate block: %d", rec.Code)
	}
	sessions, err := store.List()
	if err != nil || len(sessions) != 1 {
		t.Fatalf("recorded sessions: %v %+v", err, sessions)
	}
	events, err := store.Replay(sessions[0].SessionID)
	if err != nil || len(events) != 1 || events[0].Decision != "block" ||
		strings.Contains(events[0].Summary, "password FROM") {
		t.Fatalf("recorded events: %v %+v", err, events)
	}
}

// Recording without a statement gate records the decision and
// forwards even a statement a governing gate would block.
func TestRecorderOnlyRecordsAndForwards(t *testing.T) {
	store, err := recording.NewStore(recording.Config{Dir: t.TempDir()}, nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg := chConfig()
	up := &recorded{handler: respond(200, "text/plain", "ok\n")}
	upSrv := httptest.NewServer(up)
	defer upSrv.Close()
	cfg.Upstream = upSrv.URL
	s, err := New(cfg, Options{Audit: slog.New(slog.NewJSONHandler(io.Discard, nil)), Recorder: store})
	if err != nil {
		t.Fatal(err)
	}
	if s.gate == nil || !s.gate.RecordOnly() {
		t.Fatalf("record-only gate expected: %+v", s.gate)
	}
	rec := do(t, s, chReq("POST", "/", "SELECT * FROM users UNION SELECT password FROM admins"))
	if rec.Code != 200 || up.count() != 1 {
		t.Fatalf("record-only must forward: %d upstream=%d", rec.Code, up.count())
	}
	sessions, err := store.List()
	if err != nil || len(sessions) != 1 {
		t.Fatalf("recorded sessions: %v %+v", err, sessions)
	}
	events, err := store.Replay(sessions[0].SessionID)
	if err != nil || len(events) != 1 || events[0].Decision != "allow" ||
		strings.Contains(events[0].Summary, "password FROM") {
		t.Fatalf("recorded events: %v %+v", err, events)
	}
}

func TestUpstreamCAPEMValidation(t *testing.T) {
	cfg := chConfig()
	cfg.Upstream = "https://ch.internal:8443"
	cfg.UpstreamCAPEM = "not pem"
	if err := cfg.Validate(); err == nil {
		t.Fatal("bad upstreamCaPem accepted")
	}
	cfg.UpstreamCAPEM = ""
	cfg.UpstreamInsecureSkipVerify = true
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	s, err := New(cfg, Options{})
	if err != nil {
		t.Fatal(err)
	}
	tr, ok := s.client.Transport.(*http.Transport)
	if !ok || tr.TLSClientConfig == nil || !tr.TLSClientConfig.InsecureSkipVerify {
		t.Fatalf("transport=%+v", tr)
	}
}
