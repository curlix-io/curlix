package nativeproxy

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/curlix-io/curlix/internal/config"
	"github.com/curlix-io/curlix/internal/statementgate"
)

// Analyzer alone (no policy gate) still builds a gate that enforces
// model actions; a malformed analyzer/approvers block fails startup.
func TestBuildStatementGateAnalyzerAndRouting(t *testing.T) {
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"score": 90}`)
	}))
	t.Cleanup(model.Close)
	cfg := config.NativeProxy{
		AnalyzerJSON: `{"provider":"custom","model":"risk-1","endpoint":"` + model.URL +
			`","timeout":"5s","actions":{"high":"block","medium":"warn","low":"allow"}}`,
		ApproversJSON: `{"groups":[{"name":"dba","candidates":["alice"]}],"defaultGroup":"dba"}`,
	}
	gate, err := buildStatementGate(context.Background(), cfg, covLogger(), nil)
	if err != nil || gate == nil {
		t.Fatalf("gate = %v %v", gate, err)
	}
	err = gate.Check(context.Background(), "postgres", "SELECT id FROM t WHERE id = 1")
	if !errors.Is(err, statementgate.ErrBlocked) {
		t.Fatalf("model-high must block via analyzer-only gate, got %v", err)
	}
	for name, bad := range map[string]config.NativeProxy{
		"analyzer":  {AnalyzerJSON: `{"provider":"custom"}`},
		"approvers": {ApproversJSON: `{"groups":[{"name":"ai","kind":"ai"}],"defaultGroup":"ai"}`},
	} {
		if gate, err := buildStatementGate(context.Background(), bad, covLogger(), nil); err == nil || gate != nil {
			t.Errorf("%s: bad block accepted: %v %v", name, gate, err)
		}
	}
}
