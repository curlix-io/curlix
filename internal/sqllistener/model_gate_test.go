package sqllistener

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/curlix-io/curlix/internal/analyzer"
	"github.com/curlix-io/curlix/internal/approver"
)

// Model + routing options attach to a gate created for the model
// alone (no statementGate config).
func TestNewWithModelAndRouting(t *testing.T) {
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"score": 90}`)
	}))
	t.Cleanup(model.Close)
	rt, err := analyzer.NewRuntime(analyzer.RuntimeConfig{
		Provider: "custom", Model: "risk-1", Endpoint: model.URL,
		Actions: analyzer.Actions{High: analyzer.RiskBlock, Medium: analyzer.RiskWarn, Low: analyzer.RiskAllow},
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	routing, err := approver.ParseConfig(`{"groups":[{"name":"dba","candidates":["alice"]}],"defaultGroup":"dba"}`)
	if err != nil {
		t.Fatal(err)
	}
	cfg := chConfig()
	cfg.Upstream = "http://upstream.internal:8123"
	s, err := New(cfg, Options{Model: rt, ApproverRouting: routing})
	if err != nil {
		t.Fatal(err)
	}
	if s.gate == nil {
		t.Fatal("model alone must create a gate")
	}
}
