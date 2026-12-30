package k8sapi

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/curlix-io/curlix/internal/safetyrules"
	"github.com/curlix-io/curlix/internal/statementgate"
	"github.com/curlix-io/curlix/internal/wire"
)

func TestClassifyVerbNamespace(t *testing.T) {
	cases := []struct{ method, path, query, verb, resource, ns string }{
		{"GET", "/api/v1/namespaces/prod/pods", "", "list", "pods", "prod"},
		{"GET", "/api/v1/namespaces/prod/pods/web-1", "", "get", "pods", "prod"},
		{"GET", "/api/v1/namespaces/prod/pods", "watch=true", "watch", "pods", "prod"},
		{"POST", "/apis/apps/v1/namespaces/prod/deployments", "", "create", "deployments", "prod"},
		{"PUT", "/api/v1/namespaces/prod/configmaps/c", "", "update", "configmaps", "prod"},
		{"PATCH", "/api/v1/namespaces/prod/secrets/s", "", "patch", "secrets", "prod"},
		{"DELETE", "/api/v1/namespaces/prod", "", "delete", "namespaces", "prod"},
		{"DELETE", "/api/v1/nodes/n1", "", "delete", "nodes", ""},
	}
	for _, c := range cases {
		d := ClassifyQuery(c.method, c.path, c.query)
		if d.Verb != c.verb || d.Resource != c.resource || d.Namespace != c.ns {
			t.Errorf("%s %s = %+v want %s/%s/%s", c.method, c.path, d, c.verb, c.resource, c.ns)
		}
	}
}

func TestEngineCheckPolicy(t *testing.T) {
	engine := New(nil)
	policy := safetyrules.Policy{Rules: []safetyrules.Rule{
		{Name: "no-delete-prod-secrets", Type: safetyrules.TypeKubernetes, Verb: "delete", Resource: "secrets", Namespace: "prod"},
		{Name: "label", Type: safetyrules.TypeMetadata, Key: "env", Value: "prod"},
	}}
	engine.SetPolicy(policy, map[string]string{"env": "staging"}, nil)
	req, _ := http.NewRequest(http.MethodDelete, "https://cluster/api/v1/namespaces/prod/secrets/s", nil)
	if err := engine.checkPolicy(context.Background(), req, nil); err == nil ||
		!strings.Contains(err.Error(), "no-delete-prod-secrets") {
		t.Fatalf("deny = %v", err)
	}
	req, _ = http.NewRequest(http.MethodGet, "https://cluster/api/v1/namespaces/prod/secrets/s", nil)
	if err := engine.checkPolicy(context.Background(), req, nil); err != nil {
		t.Fatalf("allow = %v", err)
	}
	// Label metadata rule fires with env=prod labels.
	engine.SetPolicy(policy, map[string]string{"env": "prod"}, nil)
	if err := engine.checkPolicy(context.Background(), req, nil); err == nil {
		t.Fatal("label rule must deny")
	}
	// Observe forwards; hold without gate fails closed.
	observe := policy
	observe.Mode = safetyrules.ModeObserve
	engine.SetPolicy(observe, map[string]string{"env": "prod"}, nil)
	if err := engine.checkPolicy(context.Background(), req, nil); err != nil {
		t.Fatalf("observe = %v", err)
	}
	hold := safetyrules.Policy{Rules: []safetyrules.Rule{
		{Name: "hold-delete", Type: safetyrules.TypeKubernetes, Verb: "delete", Action: safetyrules.ActionHold}}}
	engine.SetPolicy(hold, nil, nil)
	req, _ = http.NewRequest(http.MethodDelete, "https://cluster/api/v1/namespaces/dev/pods/p", nil)
	if err := engine.checkPolicy(context.Background(), req, nil); err == nil {
		t.Fatal("hold without approver gate must fail closed")
	}
	// Gate path: deny audited through the gate, labels attached.
	gate, err := statementgate.New(statementgate.Config{Rules: policy.Rules}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	clone, err := gate.WithListener(nil, map[string]string{"env": "staging"}, statementgate.Config{})
	if err != nil {
		t.Fatal(err)
	}
	engine.SetPolicy(policy, map[string]string{"env": "staging"}, clone)
	req, _ = http.NewRequest(http.MethodDelete, "https://cluster/api/v1/namespaces/prod/secrets/s", nil)
	if err := engine.checkPolicy(context.Background(), req, nil); err == nil {
		t.Fatal("gate deny")
	}
	req, _ = http.NewRequest(http.MethodGet, "https://cluster/api/v1/namespaces/prod/pods", nil)
	if err := engine.checkPolicy(context.Background(), req, nil); err != nil {
		t.Fatalf("gate allow = %v", err)
	}
	// No policy: no-op.
	engine.SetPolicy(safetyrules.Policy{}, nil, nil)
	if err := engine.checkPolicy(context.Background(), req, nil); err != nil {
		t.Fatal(err)
	}
}

func TestEngineCheckPolicyInvalidAndProxyDeny(t *testing.T) {
	engine := New(nil)
	engine.SetPolicy(safetyrules.Policy{Rules: []safetyrules.Rule{{Name: "x", Type: "nope"}}}, nil, nil)
	req, _ := http.NewRequest(http.MethodGet, "https://cluster/api/v1/pods", nil)
	if err := engine.checkPolicy(context.Background(), req, nil); err == nil {
		t.Fatal("invalid policy must fail closed")
	}
	// Full ProxyInject path: typed rule denies before upstream TLS.
	engine = New(selfSignedTLSConfig(t))
	engine.SetPolicy(safetyrules.Policy{Rules: []safetyrules.Rule{
		{Name: "no-delete-secrets", Type: safetyrules.TypeKubernetes, Verb: "delete", Resource: "secrets"},
	}}, map[string]string{"env": "prod"}, nil)
	clientPlain, agentEnd := net.Pipe()
	defer clientPlain.Close()
	_, upstreamEnd := net.Pipe()
	defer upstreamEnd.Close()
	done := make(chan error, 1)
	go func() {
		done <- engine.ProxyInject(context.Background(), agentEnd, upstreamEnd,
			func(context.Context, string) (UpstreamCredential, error) {
				return UpstreamCredential{BearerToken: "cluster-token"}, nil
			}, wire.NoopRecorder{})
	}()
	clientTLS := tls.Client(clientPlain, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // test
	if err := clientTLS.Handshake(); err != nil {
		t.Fatal(err)
	}
	req, _ = http.NewRequest(http.MethodDelete, "https://cluster/api/v1/namespaces/prod/secrets/s", nil)
	req.Header.Set("Authorization", "Bearer <redacted>")
	if err := req.Write(clientTLS); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(clientTLS), req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "no-delete-secrets") {
		t.Fatalf("proxy deny = %d %s", resp.StatusCode, body)
	}
	_ = clientTLS.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("ProxyInject did not return")
	}
}
