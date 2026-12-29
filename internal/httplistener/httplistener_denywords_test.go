package httplistener

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

// Regression: an AWS destruction deny list must block destructive calls made
// over the HTTP API (Query Action= and REST DELETE shapes), not only
// CLI-shaped text, and reads must still reach the upstream.
var awsDenyWords = []string{
	"delete-bucket", "terminate-instances", "delete-db-instance",
	"delete-cluster", "delete-stack",
}

func TestDenyWordsBlockDestructiveAWSHTTP(t *testing.T) {
	var hits atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		writeTestJSON(w, http.StatusOK, map[string]any{"ok": true})
	}))
	t.Cleanup(upstream.Close)
	cfg := Config{
		Name: "aws-api", Listen: "127.0.0.1:0", Upstream: upstream.URL,
		Callers: []Caller{{Name: "agent", Token: writerToken, SafetyRules: SafetyRules{
			WriteAction: WriteAllow, DenyWords: awsDenyWords}}},
	}
	srv, err := New(cfg, Options{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	destructive := []struct{ method, path, body string }{
		{"POST", "/", "Action=TerminateInstances&InstanceId.1=i-0123"},
		{"POST", "/", "Action=DeleteDBInstance&DBInstanceIdentifier=db1"},
		{"POST", "/", "Action=DeleteStack&StackName=s1"},
		{"DELETE", "/my-bucket", ""},
		{"DELETE", "/clusters/c1", ""},
	}
	for _, c := range destructive {
		status, decoded, _ := do(t, c.method, ts.URL+c.path, writerToken, c.body)
		if status != http.StatusForbidden || decoded["error"] != "blocked_by_safety_rules" {
			t.Fatalf("%s %s %q: status=%d body=%v, want 403 blocked_by_safety_rules", c.method, c.path, c.body, status, decoded)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("upstream hits=%d, want 0 (destructive calls must not reach upstream)", hits.Load())
	}
	reads := []struct{ method, path, body string }{
		{"POST", "/", "Action=DescribeInstances"},
		{"GET", "/", ""},
	}
	for _, c := range reads {
		status, _, _ := do(t, c.method, ts.URL+c.path, writerToken, c.body)
		if status != http.StatusOK {
			t.Fatalf("read %s %s %q: status=%d, want 200", c.method, c.path, c.body, status)
		}
	}
	if hits.Load() != int64(len(reads)) {
		t.Fatalf("upstream hits=%d, want %d (only reads)", hits.Load(), len(reads))
	}
}

func TestDenyWordMatchShapes(t *testing.T) {
	g := SafetyRules{WriteAction: WriteAllow, DenyWords: awsDenyWords}
	cases := []struct {
		method, path, query, target, body string
		want                              decision
	}{
		{"POST", "/", "Action=TerminateInstances", "", "", decisionBlock},
		{"POST", "/", "", "AWSEvents.DeleteStack", "{}", decisionBlock},
		{"GET", "/delete-bucket", "", "", "", decisionBlock},
		{"POST", "/", "", "", "aws ec2 terminate-instances --instance-ids i-1", decisionBlock},
		{"POST", "/", "Action=DescribeInstances", "", "", decisionAllow},
		{"GET", "/buckets", "", "", "", decisionAllow},
	}
	for _, c := range cases {
		if d, _ := decideRequest(g, c.method, c.path, c.query, c.target, []byte(c.body)); d != c.want {
			t.Fatalf("decideRequest(%s %s ?%s target=%s body=%q)=%v want %v", c.method, c.path, c.query, c.target, c.body, d, c.want)
		}
	}
	if w := denyWordMatch(nil, "DELETE", "/my-bucket", "", "", nil); w != "" {
		t.Fatalf("no deny words: got %q want empty", w)
	}
	if w := denyWordMatch([]string{"---"}, "DELETE", "/my-bucket", "", "", nil); w != "" {
		t.Fatalf("empty-normalized deny word: got %q want empty", w)
	}
}

func TestDenyWordsValidate(t *testing.T) {
	cfg := Config{
		Name: "aws-api", Listen: "127.0.0.1:0", Upstream: "http://127.0.0.1:9",
		Callers: []Caller{{Name: "agent", Token: writerToken, SafetyRules: SafetyRules{
			DenyWords: []string{"---"}}}},
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("Validate: empty denyWords entry must fail")
	}
	cfg.Callers[0].SafetyRules.DenyWords = awsDenyWords
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
}
