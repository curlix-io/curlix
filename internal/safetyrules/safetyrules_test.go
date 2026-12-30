package safetyrules

import (
	"errors"
	"net/http"
	"strings"
	"testing"
)

func mustPolicy(t *testing.T, p Policy) Policy {
	t.Helper()
	if err := p.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	return p.Normalized()
}

func TestPolicyValidation(t *testing.T) {
	valid := []Policy{
		{},
		{Mode: ModeObserve, Rules: []Rule{{Name: "a", Type: TypeTable, Table: "payments*", Access: AccessWrite}}},
		{Rules: []Rule{{Name: "a", Type: TypeHTTPStatus, Statuses: []int{500, 502}, Action: ActionHold}}},
		{Rules: []Rule{{Name: "a", Type: TypePII, Entities: []string{"email_address"}}}},
	}
	for i, p := range valid {
		if err := p.Validate(); err != nil {
			t.Errorf("valid[%d]: %v", i, err)
		}
	}
	invalid := map[string]Policy{
		"bad mode":          {Mode: "audit"},
		"bad type":          {Rules: []Rule{{Name: "a", Type: "query"}}},
		"bad action":        {Rules: []Rule{{Name: "a", Type: TypeTable, Table: "t", Action: "allow"}}},
		"missing name":      {Rules: []Rule{{Type: TypeTable, Table: "t"}}},
		"duplicate name":    {Rules: []Rule{{Name: "a", Type: TypeTable, Table: "t"}, {Name: "a", Type: TypeTable, Table: "u"}}},
		"foreign field":     {Rules: []Rule{{Name: "a", Type: TypeTable, Table: "t", Resource: "/x"}}},
		"table missing":     {Rules: []Rule{{Name: "a", Type: TypeTable}}},
		"bad access":        {Rules: []Rule{{Name: "a", Type: TypeTable, Table: "t", Access: "admin"}}},
		"bracket pattern":   {Rules: []Rule{{Name: "a", Type: TypeTable, Table: "pay[ments]"}}},
		"resource no /":     {Rules: []Rule{{Name: "a", Type: TypeHTTPResource, Resource: "admin/*"}}},
		"status missing":    {Rules: []Rule{{Name: "a", Type: TypeHTTPStatus}}},
		"status range":      {Rules: []Rule{{Name: "a", Type: TypeHTTPStatus, Status: 99}}},
		"header missing":    {Rules: []Rule{{Name: "a", Type: TypeHTTPHeader}}},
		"bad phase":         {Rules: []Rule{{Name: "a", Type: TypeHTTPHeader, Header: "X-A", Phase: "both"}}},
		"pii no entities":   {Rules: []Rule{{Name: "a", Type: TypePII}}},
		"pii bad entity":    {Rules: []Rule{{Name: "a", Type: TypePII, Entities: []string{"DNA"}}}},
		"metadata no key":   {Rules: []Rule{{Name: "a", Type: TypeMetadata, Value: "prod"}}},
		"method not alpha":  {Rules: []Rule{{Name: "a", Type: TypeHTTPResource, Resource: "/x", Method: "GE T"}}},
		"resource bracket":  {Rules: []Rule{{Name: "a", Type: TypeHTTPResource, Resource: "/x[0]"}}},
		"header with space": {Rules: []Rule{{Name: "a", Type: TypeHTTPHeader, Header: "X Debug"}}},
		"header with colon": {Rules: []Rule{{Name: "a", Type: TypeHTTPHeader, Header: "X-Debug:"}}},
	}
	for name, p := range invalid {
		if err := p.Validate(); err == nil {
			t.Errorf("%s: want startup error, got nil", name)
		}
	}
}

func TestTableRuleMatch(t *testing.T) {
	p := mustPolicy(t, Policy{Rules: []Rule{
		{Name: "no-pay-write", Type: TypeTable, Table: "payments*", Access: AccessWrite, Message: "read-only"},
		{Name: "hold-ledger-read", Type: TypeTable, Table: "ledger", Access: AccessRead, Action: ActionHold},
	}})
	cases := []struct {
		stmt string
		want string // rule name, "" = no match
	}{
		{"INSERT INTO payments (id) VALUES (1)", "no-pay-write"},
		{"UPDATE public.payments_2026 SET x = 1 WHERE id = 2", "no-pay-write"},
		{"DELETE FROM payments WHERE id = 1", "no-pay-write"},
		{"SELECT id FROM payments WHERE id = 1", ""},
		{"SELECT id FROM ledger WHERE id = 1", "hold-ledger-read"},
		{"INSERT INTO ledger (id) VALUES (1)", ""},
		{"SELECT id FROM orders WHERE note = 'payments'", ""}, // literal cannot name a table
		{"SELECT id FROM orders -- payments\nWHERE id = 1", ""},
		{`SELECT id FROM "public"."payments" WHERE id = 1`, ""},
		{`DELETE FROM "payments" WHERE id = 1`, "no-pay-write"},
		{"WITH recent AS (SELECT id FROM orders) SELECT * FROM recent", ""},
		{"INSERT INTO archive SELECT * FROM payments", ""}, // source is a read
		{"INSERT INTO payments SELECT * FROM archive", "no-pay-write"},
	}
	for _, c := range cases {
		m, err := p.MatchStatement(SQLTables(c.stmt), c.stmt, map[string]string{"protocol": "postgres"})
		if err != nil {
			t.Fatalf("%q: %v", c.stmt, err)
		}
		got := ""
		if m != nil {
			got = m.Rule.Name
		}
		if got != c.want {
			t.Errorf("%q: match = %q, want %q (tables %+v)", c.stmt, got, c.want, SQLTables(c.stmt))
		}
	}
}

func TestSQLTablesAccess(t *testing.T) {
	cases := []struct {
		stmt string
		want []TableRef
	}{
		{"SELECT * FROM a JOIN b ON a.id = b.id", []TableRef{{"a", "read"}, {"b", "read"}}},
		{"SELECT * FROM a, b WHERE a.id = b.id", []TableRef{{"a", "read"}, {"b", "read"}}},
		{"UPDATE a SET x = 1 FROM b WHERE a.id = b.id", []TableRef{{"a", "write"}, {"b", "read"}}},
		{"DROP TABLE IF EXISTS a", []TableRef{{"a", "write"}}},
		{"TRUNCATE a", []TableRef{{"a", "write"}}},
		{"COPY a TO STDOUT", []TableRef{{"a", "read"}}},
		{"COPY a FROM STDIN", []TableRef{{"a", "write"}}},
		{"SELECT * FROM generate_series(1, 10)", nil},
		{"SELECT * FROM (SELECT id FROM a) sub", []TableRef{{"a", "read"}}},
	}
	for _, c := range cases {
		got := SQLTables(c.stmt)
		if len(got) != len(c.want) {
			t.Errorf("%q: tables = %+v, want %+v", c.stmt, got, c.want)
			continue
		}
		for i := range got {
			if got[i] != c.want[i] {
				t.Errorf("%q: tables[%d] = %+v, want %+v", c.stmt, i, got[i], c.want[i])
			}
		}
	}
}

func TestHTTPRequestRules(t *testing.T) {
	p := mustPolicy(t, Policy{Rules: []Rule{
		{Name: "no-admin", Type: TypeHTTPResource, Resource: "/admin/*"},
		{Name: "hold-export", Type: TypeHTTPResource, Resource: "/customers/*/export", Access: AccessRead, Action: ActionHold},
		{Name: "no-debug", Type: TypeHTTPHeader, Header: "X-Debug"},
		{Name: "no-ssn", Type: TypePII, Entities: []string{"US_SSN"}},
		{Name: "hold-prod", Type: TypeMetadata, Key: "environment", Value: "prod*", Action: ActionHold},
	}})
	cases := []struct {
		method, path, body string
		headers            http.Header
		metadata           map[string]string
		want               string
	}{
		{"GET", "/admin/keys", "", nil, nil, "no-admin"},
		{"GET", "/customers", "", nil, nil, ""},
		{"GET", "/customers/9/export", "", nil, nil, "hold-export"},
		{"POST", "/customers/9/export", `{}`, nil, nil, ""}, // write, rule is read-only
		{"GET", "/customers", "", http.Header{"X-Debug": []string{"1"}}, nil, "no-debug"},
		{"POST", "/customers", `{"ssn":"123-45-6789"}`, nil, nil, "no-ssn"},
		{"POST", "/customers", `{"note":"hello"}`, nil, nil, ""},
		{"GET", "/customers", "", nil, map[string]string{"environment": "prod-eu"}, "hold-prod"},
		{"GET", "/customers", "", nil, map[string]string{"environment": "dev"}, ""},
		// Deny wins over hold when both match.
		{"GET", "/admin/keys", "", nil, map[string]string{"environment": "prod"}, "no-admin"},
	}
	for _, c := range cases {
		m, err := p.MatchHTTPRequest(c.method, c.path, "", c.headers, []byte(c.body), c.metadata)
		if err != nil {
			t.Fatalf("%s %s: %v", c.method, c.path, err)
		}
		got := ""
		if m != nil {
			got = m.Rule.Name
			if strings.Contains(m.Detail, "123-45-6789") {
				t.Errorf("detail leaks entity value: %q", m.Detail)
			}
		}
		if got != c.want {
			t.Errorf("%s %s: match = %q, want %q", c.method, c.path, got, c.want)
		}
	}
}

func TestHTTPResponseRules(t *testing.T) {
	p := mustPolicy(t, Policy{Rules: []Rule{
		{Name: "hold-5xx", Type: TypeHTTPStatus, Statuses: []int{500, 502}, Action: ActionHold},
		{Name: "no-internal", Type: TypeHTTPHeader, Header: "X-Internal", Value: "true", Phase: "response"},
		{Name: "req-only", Type: TypeHTTPHeader, Header: "X-Req", Phase: "request"},
	}})
	if m := p.MatchHTTPResponse(502, nil); m == nil || m.Rule.Name != "hold-5xx" {
		t.Errorf("502: %+v", m)
	}
	if m := p.MatchHTTPResponse(200, nil); m != nil {
		t.Errorf("200: %+v", m)
	}
	if m := p.MatchHTTPResponse(200, http.Header{"X-Internal": []string{"TRUE"}}); m == nil || m.Rule.Name != "no-internal" {
		t.Errorf("response header: %+v", m)
	}
	if m := p.MatchHTTPResponse(200, http.Header{"X-Req": []string{"1"}}); m != nil {
		t.Errorf("request-phase header must not fire on response: %+v", m)
	}
	// Request phase must not fire response-phase rules either.
	m, err := p.MatchHTTPRequest("GET", "/x", "", http.Header{"X-Internal": []string{"true"}}, nil, nil)
	if err != nil || m != nil {
		t.Errorf("response-phase header on request: %+v %v", m, err)
	}
}

func TestObserveAndHoldHelpers(t *testing.T) {
	p := mustPolicy(t, Policy{Mode: ModeObserve, Rules: []Rule{
		{Name: "h", Type: TypeTable, Table: "t", Action: ActionHold},
	}})
	if !p.Observe() {
		t.Error("observe mode")
	}
	if p.HasHoldFor(TypeTable) {
		t.Error("observe hold must not require an approver")
	}
	p.Mode = ModeEnforce
	if !p.HasHoldFor(TypeTable) || p.HasHoldFor(TypeHTTPStatus) {
		t.Error("HasHoldFor type filter")
	}
}

func TestPolicyHelpersAndMessages(t *testing.T) {
	if !(Policy{}).Empty() {
		t.Error("empty policy")
	}
	p := mustPolicy(t, Policy{Rules: []Rule{
		{Name: "deny-first", Type: TypeTable, Table: "t"},
		{Name: "hold-second", Type: TypeTable, Table: "u", Action: ActionHold},
	}})
	if p.Empty() {
		t.Error("non-empty policy")
	}
	// A deny rule before the hold rule does not hide the hold.
	if !p.HasHoldFor(TypeTable) {
		t.Error("HasHoldFor must scan past deny rules")
	}
	if got := (&Match{Rule: Rule{Name: "x", Message: "operator text"}}).Message(); got != "operator text" {
		t.Errorf("operator message = %q", got)
	}
	if got := (&Match{Rule: Rule{Name: "x"}}).Message(); got != "blocked by Safety Rule x" {
		t.Errorf("default message = %q", got)
	}
	// Unknown type/action fail closed at match time, while a known
	// rule for the other path is skipped (one shared policy feeds
	// both the statement gate and the HTTP listener).
	for _, bad := range []Policy{
		{Rules: []Rule{{Name: "a", Type: "query"}}},
		{Rules: []Rule{{Name: "a", Type: TypeTable, Table: "t", Action: "allow"}}},
	} {
		if _, err := bad.MatchStatement(nil, "", nil); err == nil {
			t.Errorf("MatchStatement %+v: want error", bad.Rules)
		}
		if _, err := bad.MatchHTTPRequest("GET", "/x", "", nil, nil, nil); err == nil {
			t.Errorf("MatchHTTPRequest %+v: want error", bad.Rules)
		}
	}
	shared := mustPolicy(t, Policy{Rules: []Rule{
		{Name: "http-only", Type: TypeHTTPResource, Resource: "/admin/*"},
		{Name: "table-only", Type: TypeTable, Table: "payments"},
	}})
	if m, err := shared.MatchStatement(SQLTables("SELECT id FROM orders"), "", nil); err != nil || m != nil {
		t.Errorf("http rule on statement path: %+v %v", m, err)
	}
	if m, err := shared.MatchHTTPRequest("GET", "/customers", "", nil, nil, nil); err != nil || m != nil {
		t.Errorf("table rule on http path: %+v %v", m, err)
	}
}

func TestMatchStatementMetadataAndPII(t *testing.T) {
	p := mustPolicy(t, Policy{Rules: []Rule{
		{Name: "no-prod", Type: TypeMetadata, Key: "environment", Value: "prod*"},
		{Name: "no-ssn", Type: TypePII, Entities: []string{"US_SSN"}},
	}})
	m, err := p.MatchStatement(nil, "SELECT id FROM t WHERE id = 1",
		map[string]string{"environment": "prod-eu"})
	if err != nil || m == nil || m.Rule.Name != "no-prod" {
		t.Fatalf("metadata match: %+v %v", m, err)
	}
	m, err = p.MatchStatement(nil, "SELECT * FROM t WHERE ssn = '123-45-6789'", nil)
	if err != nil || m == nil || m.Rule.Name != "no-ssn" {
		t.Fatalf("pii match: %+v %v", m, err)
	}
	// Empty pii text (value-free summary) skips the scan.
	if m, err = p.MatchStatement(nil, "", nil); err != nil || m != nil {
		t.Fatalf("empty pii text: %+v %v", m, err)
	}
	// An unvalidated rule naming an unknown entity, or none, fails
	// closed instead of silently matching nothing.
	for _, entities := range [][]string{{"DNA"}, nil} {
		bad := Policy{Rules: []Rule{{Name: "bad", Type: TypePII, Entities: entities}}}
		if _, err := bad.MatchStatement(nil, "SELECT 1", nil); err == nil {
			t.Errorf("entities %v: want scan-unavailable error", entities)
		}
		if _, err := bad.MatchHTTPRequest("GET", "/x", "", nil, nil, nil); err == nil {
			t.Errorf("http entities %v: want scan-unavailable error", entities)
		}
	}
	// Entity casing is canonicalized even without Normalized first.
	lower := Policy{Rules: []Rule{{Name: "no-ssn", Type: TypePII, Entities: []string{"us_ssn"}}}}
	m, err = lower.MatchStatement(nil, "ssn 123-45-6789", nil)
	if err != nil || m == nil || m.Rule.Name != "no-ssn" {
		t.Fatalf("lowercase entity: %+v %v", m, err)
	}
}

func TestHTTPMethodHeaderValueAndSingleStatus(t *testing.T) {
	p := mustPolicy(t, Policy{Rules: []Rule{
		{Name: "no-post-export", Type: TypeHTTPResource, Resource: "/export", Method: "POST"},
		{Name: "no-debug-on", Type: TypeHTTPHeader, Header: "X-Debug", Value: "on", Phase: "request"},
		{Name: "no-500", Type: TypeHTTPStatus, Status: 500},
	}})
	if m, err := p.MatchHTTPRequest("GET", "/export", "", nil, nil, nil); err != nil || m != nil {
		t.Errorf("method mismatch must not match: %+v %v", m, err)
	}
	if m, err := p.MatchHTTPRequest("POST", "/export", "", nil, nil, nil); err != nil || m == nil || m.Rule.Name != "no-post-export" {
		t.Errorf("method match: %+v %v", m, err)
	}
	// Header present but value does not match the pattern.
	if m, err := p.MatchHTTPRequest("GET", "/x", "", http.Header{"X-Debug": []string{"off"}}, nil, nil); err != nil || m != nil {
		t.Errorf("header value mismatch must not match: %+v %v", m, err)
	}
	if m := p.MatchHTTPResponse(500, nil); m == nil || m.Rule.Name != "no-500" {
		t.Errorf("single status match: %+v", m)
	}
	if m := p.MatchHTTPResponse(201, nil); m != nil {
		t.Errorf("status mismatch: %+v", m)
	}
}

// TestSQLTablesDialectForms pins the extractor against the write
// forms that must not slip past a table rule: column lists after a
// write target, COPY sources, comma lists, privilege grants,
// EXPLAIN ANALYZE, and writes in later ;-separated segments.
func TestSQLTablesDialectForms(t *testing.T) {
	cases := []struct {
		stmt string
		want []TableRef
	}{
		{"INSERT INTO payments(id) VALUES (1)", []TableRef{{"payments", "write"}}},
		{"INSERT payments (id) VALUES (1)", []TableRef{{"payments", "write"}}},
		{"CREATE TABLE payments (id int)", []TableRef{{"payments", "write"}}},
		{"CREATE TABLE IF NOT EXISTS payments (id int)", []TableRef{{"payments", "write"}}},
		{"COPY payments (id) FROM STDIN", []TableRef{{"payments", "write"}}},
		{"COPY payments FROM PROGRAM 'load.sh'", []TableRef{{"payments", "write"}}},
		{"COPY (SELECT id FROM payments) TO STDOUT", []TableRef{{"payments", "read"}}},
		{"DROP TABLE a, payments", []TableRef{{"a", "write"}, {"payments", "write"}}},
		{"TRUNCATE TABLE a, payments", []TableRef{{"a", "write"}, {"payments", "write"}}},
		{"GRANT SELECT ON TABLE payments TO app", []TableRef{{"payments", "read"}, {"payments", "write"}}},
		{"REVOKE ALL ON payments FROM app", []TableRef{{"payments", "read"}, {"payments", "write"}}},
		{"GRANT SELECT ON ALL TABLES IN SCHEMA public TO app", []TableRef{{"*", "read"}, {"*", "write"}}},
		{"EXPLAIN ANALYZE DELETE FROM payments WHERE id = 1", []TableRef{{"payments", "write"}}},
		{"EXPLAIN SELECT id FROM payments", []TableRef{{"payments", "read"}}},
		{"SELECT id FROM a; DELETE FROM payments WHERE id = 1", []TableRef{{"a", "read"}, {"payments", "write"}}},
		{"FETCH ALL FROM cur", []TableRef{{"cur", "read"}, {"cur", "write"}}},
		{"LOAD DATA INFILE 'x.csv' INTO TABLE payments", []TableRef{{"payments", "write"}, {"payments", "read"}}},
		{"SELECT * FROM a, generate_series(1, 10)", []TableRef{{"a", "read"}}},
		{"SELECT * FROM a JOIN a ON a.id = a.id", []TableRef{{"a", "read"}}},
		{"", nil},
		{"123", nil},
		{"MERGE INTO payments USING staging ON payments.id = staging.id", []TableRef{{"payments", "write"}, {"staging", "read"}}},
		{"SELECT id INTO TEMP TABLE staging FROM payments", []TableRef{{"staging", "write"}, {"payments", "read"}}},
		{"SELECT id INTO OUTFILE 'x.csv' FROM payments", []TableRef{{"payments", "read"}}},
		{"CREATE INDEX idx ON payments (id)", []TableRef{{"payments", "write"}}},
		{"CREATE TABLE archive AS SELECT * FROM a JOIN b ON a.id = b.id", []TableRef{{"archive", "write"}, {"a", "read"}, {"b", "read"}}},
		{"ALTER TABLE payments ADD CONSTRAINT fk FOREIGN KEY (x) REFERENCES ledger (id)", []TableRef{{"payments", "write"}, {"ledger", "read"}}},
		{"VACUUM ANALYZE payments", []TableRef{{"payments", "write"}}},
		{"VACUUM (FULL) payments", []TableRef{{"payments", "write"}}},
		{"REFRESH MATERIALIZED VIEW payments", []TableRef{{"payments", "write"}}},
		{"LOCK TABLE payments IN ACCESS EXCLUSIVE MODE", []TableRef{{"payments", "write"}}},
		{"TABLE payments", []TableRef{{"payments", "read"}}},
		{"WITH gone AS (DELETE FROM payments RETURNING id) SELECT * FROM gone", []TableRef{{"payments", "write"}}},
		{"UPDATE ONLY payments SET x = 1", []TableRef{{"payments", "write"}}},
		{"DELETE FROM payments USING ledger WHERE payments.id = ledger.id", []TableRef{{"payments", "write"}, {"ledger", "read"}}},
		// Malformed input must not break extraction of the rest;
		// the unknown leading verb counts it as read and write.
		{") SELECT id FROM payments", []TableRef{{"payments", "read"}, {"payments", "write"}}},
	}
	for _, c := range cases {
		got := SQLTables(c.stmt)
		if len(got) != len(c.want) {
			t.Errorf("%q: tables = %+v, want %+v", c.stmt, got, c.want)
			continue
		}
		for i := range got {
			if got[i] != c.want[i] {
				t.Errorf("%q: tables[%d] = %+v, want %+v", c.stmt, i, got[i], c.want[i])
			}
		}
	}
	// The all-tables marker matches any table rule.
	p := mustPolicy(t, Policy{Rules: []Rule{
		{Name: "no-pay-write", Type: TypeTable, Table: "payments", Access: AccessWrite},
	}})
	m, err := p.MatchStatement(SQLTables("GRANT SELECT ON ALL TABLES IN SCHEMA public TO app"), "", nil)
	if err != nil || m == nil || m.Rule.Name != "no-pay-write" {
		t.Errorf("all-tables grant must match table rule: %+v %v", m, err)
	}
}

type failingDetector struct{}

func (failingDetector) DetectEntities(string) ([]string, error) {
	return nil, errors.New("detector down")
}

// A bundled-NER entity rule scans with the embedded detector, and a
// detector failure fails closed rather than matching nothing.
func TestPIIRuleNEREntityAndDetectorFailure(t *testing.T) {
	p := mustPolicy(t, Policy{Rules: []Rule{
		{Name: "no-person", Type: TypePII, Entities: []string{"PERSON"}},
	}})
	m, err := p.MatchStatement(nil, "SELECT * FROM t WHERE note = 'Dr. Jane Smith'", nil)
	if err != nil || m == nil || m.Rule.Name != "no-person" {
		t.Fatalf("person entity match: %+v %v", m, err)
	}
	orig := newEntityDetector
	newEntityDetector = func([]string, bool) entityDetector { return failingDetector{} }
	defer func() { newEntityDetector = orig }()
	if _, err := p.MatchStatement(nil, "SELECT 1", nil); err == nil ||
		!strings.Contains(err.Error(), "pii scan unavailable") {
		t.Fatalf("detector failure must fail closed, got %v", err)
	}
}
