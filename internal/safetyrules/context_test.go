package safetyrules

import "testing"

func TestMatchContextNewTypes(t *testing.T) {
	pol := Policy{Rules: []Rule{
		{Name: "tool-deny", Type: TypeMCPTool, Tool: "delete_*"},
		{Name: "ssh-hold", Type: TypeSSHCommand, Command: "sudo *", Action: ActionHold},
		{Name: "k8s-deny", Type: TypeKubernetes, Verb: "delete", Resource: "secrets", Namespace: "prod*"},
		{Name: "label", Type: TypeMetadata, Key: "env", Value: "prod"},
	}}
	cases := []struct {
		ctx  Context
		want string
	}{
		{Context{Tool: "delete_user"}, "tool-deny"},
		{Context{Tool: "read_user"}, ""},
		{Context{Command: "sudo rm -rf /"}, "ssh-hold"},
		{Context{Command: "ls"}, ""},
		{Context{Kubernetes: true, Verb: "delete", Resource: "secrets", Namespace: "prod-eu"}, "k8s-deny"},
		{Context{Kubernetes: true, Verb: "get", Resource: "secrets", Namespace: "prod-eu"}, ""},
		{Context{Kubernetes: true, Verb: "delete", Resource: "pods", Namespace: "prod-eu"}, ""},
		{Context{Kubernetes: true, Verb: "delete", Resource: "secrets", Namespace: "dev"}, ""},
		// No context for the type: skipped, never matched.
		{Context{Verb: "delete", Resource: "secrets", Namespace: "prod"}, ""},
		{Context{Metadata: map[string]string{"env": "prod"}}, "label"},
		// Deny wins over hold.
		{Context{Tool: "delete_x", Command: "sudo ls"}, "tool-deny"},
	}
	for i, c := range cases {
		m, err := pol.MatchContext(c.ctx)
		if err != nil {
			t.Fatalf("case %d: %v", i, err)
		}
		got := ""
		if m != nil {
			got = m.Rule.Name
		}
		if got != c.want {
			t.Errorf("case %d: got %q want %q", i, got, c.want)
		}
	}
	// SSH detail never carries the command.
	m, _ := pol.MatchContext(Context{Command: "sudo secret-cmd"})
	if m == nil || m.Detail != "ssh command matched" {
		t.Fatalf("ssh detail = %+v", m)
	}
	// Kubernetes detail carries coordinates only.
	m, _ = pol.MatchContext(Context{Kubernetes: true, Verb: "DELETE", Resource: "secrets", Namespace: "prod"})
	if m == nil || m.Detail != "kubernetes delete secrets in namespace prod" {
		t.Fatalf("k8s detail = %+v", m)
	}
	// Cluster-scoped detail omits namespace; namespace-only rule matches any verb/resource.
	nsOnly := Policy{Rules: []Rule{{Name: "ns", Type: TypeKubernetes, Namespace: "kube-system"}}}
	m, _ = nsOnly.MatchContext(Context{Kubernetes: true, Verb: "get", Resource: "pods", Namespace: "kube-system"})
	if m == nil {
		t.Fatal("namespace-only rule did not match")
	}
	verbGlob := Policy{Rules: []Rule{{Name: "writes", Type: TypeKubernetes, Verb: "del*"}}}
	m, _ = verbGlob.MatchContext(Context{Kubernetes: true, Verb: "delete", Resource: "nodes"})
	if m == nil || m.Detail != "kubernetes delete nodes" {
		t.Fatalf("verb glob = %+v", m)
	}
}

func TestNewTypeValidation(t *testing.T) {
	bad := []Policy{
		{Rules: []Rule{{Name: "a", Type: TypeMCPTool}}},
		{Rules: []Rule{{Name: "a", Type: TypeMCPTool, Tool: "x[0]"}}},
		{Rules: []Rule{{Name: "a", Type: TypeSSHCommand}}},
		{Rules: []Rule{{Name: "a", Type: TypeSSHCommand, Command: `a\b`}}},
		{Rules: []Rule{{Name: "a", Type: TypeKubernetes}}},
		{Rules: []Rule{{Name: "a", Type: TypeKubernetes, Verb: "exec"}}},
		{Rules: []Rule{{Name: "a", Type: TypeKubernetes, Resource: "pods[0]"}}},
		{Rules: []Rule{{Name: "a", Type: TypeMCPTool, Tool: "x", Command: "y"}}},
		{Rules: []Rule{{Name: "a", Type: TypeKubernetes, Verb: "get", Tool: "x"}}},
	}
	for i, p := range bad {
		if err := p.Validate(); err == nil {
			t.Errorf("bad %d: want error", i)
		}
	}
	good := Policy{Rules: []Rule{
		{Name: "a", Type: TypeMCPTool, Tool: "read_*"},
		{Name: "b", Type: TypeSSHCommand, Command: "rm *"},
		{Name: "c", Type: TypeKubernetes, Verb: "*", Resource: "secrets"},
		{Name: "d", Type: TypeKubernetes, Namespace: "prod"},
	}}
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	if !good.HasHoldFor(TypeMCPTool) == false {
		t.Fatal("HasHoldFor")
	}
	hold := Policy{Rules: []Rule{{Name: "h", Type: TypeSSHCommand, Command: "x", Action: ActionHold}}}
	if !hold.HasHoldFor(TypeSSHCommand) || hold.HasHoldFor(TypeMCPTool) {
		t.Fatal("HasHoldFor new types")
	}
	// Unknown type/action fail closed at match time.
	if _, err := (Policy{Rules: []Rule{{Name: "x", Type: "nope"}}}).MatchContext(Context{}); err == nil {
		t.Fatal("unknown type must error")
	}
}

func TestMergeTighten(t *testing.T) {
	global := Policy{Mode: ModeEnforce, Rules: []Rule{{Name: "g", Type: TypeTable, Table: "payments"}}}
	merged, err := MergeTighten(global, Policy{Rules: []Rule{{Name: "o", Type: TypeMCPTool, Tool: "x"}}})
	if err != nil || merged.Mode != ModeEnforce || len(merged.Rules) != 2 {
		t.Fatalf("merge = %+v %v", merged, err)
	}
	// Observe override loosening enforced global: rejected.
	if _, err := MergeTighten(global, Policy{Mode: ModeObserve, Rules: []Rule{{Name: "o", Type: TypeMCPTool, Tool: "x"}}}); err == nil {
		t.Fatal("observe override must be rejected")
	}
	// Redefining a global rule name: rejected even if stricter.
	if _, err := MergeTighten(global, Policy{Rules: []Rule{{Name: "g", Type: TypeTable, Table: "*"}}}); err == nil {
		t.Fatal("redefine must be rejected")
	}
	// Global observe + enforce override tightens.
	merged, err = MergeTighten(Policy{Mode: ModeObserve, Rules: global.Rules},
		Policy{Mode: ModeEnforce, Rules: []Rule{{Name: "o", Type: TypeMCPTool, Tool: "x"}}})
	if err != nil || merged.Mode != ModeEnforce {
		t.Fatalf("tighten mode = %+v %v", merged, err)
	}
	// Empty global + observe override stays observe.
	merged, err = MergeTighten(Policy{}, Policy{Mode: ModeObserve, Rules: []Rule{{Name: "o", Type: TypeMCPTool, Tool: "x"}}})
	if err != nil || merged.Mode != ModeObserve {
		t.Fatalf("empty global = %+v %v", merged, err)
	}
	// Both empty.
	merged, err = MergeTighten(Policy{}, Policy{})
	if err != nil || len(merged.Rules) != 0 {
		t.Fatalf("both empty = %+v %v", merged, err)
	}
	// Invalid inputs.
	if _, err := MergeTighten(Policy{Mode: "x"}, Policy{}); err == nil {
		t.Fatal("bad global")
	}
	if _, err := MergeTighten(Policy{}, Policy{Rules: []Rule{{Name: "o", Type: "nope"}}}); err == nil {
		t.Fatal("bad override")
	}
}

func TestKubernetesValidVerbValidate(t *testing.T) {
	for _, verb := range []string{"get", "list", "watch", "create", "update", "patch", "delete"} {
		p := Policy{Rules: []Rule{{Name: "k", Type: TypeKubernetes, Verb: verb, Resource: "pods"}}}
		if err := p.Validate(); err != nil {
			t.Errorf("verb %s: %v", verb, err)
		}
	}
}
