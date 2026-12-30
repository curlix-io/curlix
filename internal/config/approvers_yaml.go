package config

import (
	"encoding/json"
	"strings"

	"github.com/curlix-io/curlix/internal/approver"
)

// approversYAML is the top-level approvers: block (simple schema,
// snake_case like policy:/analyzer:). It routes held calls to
// approver groups by risk level and resource:
//
//	approvers:
//	  groups:
//	    - name: dba
//	      candidates: [alice, bob]
//	    - name: model-review
//	      kind: ai            # advisory only, never decides
//	  routes:
//	    - {risk: high, resource: "payments_*", groups: [model-review, dba]}
//	    - {risk: medium, groups: [dba]}
//	  default_group: dba
//
// An AI group can sit on a route beside human groups but can never
// approve alone: every route and the default must include a human
// group (approver.Config.Validate). Absent means no routing: any
// holder of the approver token may decide, as before.
type approversYAML struct {
	Groups []struct {
		Name       string   `yaml:"name"`
		Kind       string   `yaml:"kind"` // human (default) | ai
		Candidates []string `yaml:"candidates"`
	} `yaml:"groups"`
	Routes []struct {
		Risk     string   `yaml:"risk"`
		Resource string   `yaml:"resource"`
		Groups   []string `yaml:"groups"`
	} `yaml:"routes"`
	DefaultGroup string `yaml:"default_group"`
}

// translateApprovers validates approvers: and wires the resolved
// block onto CURLIX_AGENT_APPROVERS. Absent wires nothing.
func translateApprovers(cfg nestedConfig, set func(string, string, string) error) error {
	a := cfg.Approvers
	if a == nil {
		return nil
	}
	out := approver.Config{DefaultGroup: strings.TrimSpace(a.DefaultGroup)}
	for _, g := range a.Groups {
		out.Groups = append(out.Groups, approver.Group{
			Name:       strings.TrimSpace(g.Name),
			Kind:       strings.ToLower(strings.TrimSpace(g.Kind)),
			Candidates: cleanList(g.Candidates),
		})
	}
	for _, r := range a.Routes {
		out.Routes = append(out.Routes, approver.Route{
			Risk:     strings.ToLower(strings.TrimSpace(r.Risk)),
			Resource: strings.TrimSpace(r.Resource),
			Groups:   cleanList(r.Groups),
		})
	}
	if err := out.Validate(); err != nil {
		return err
	}
	encoded, _ := json.Marshal(out) // plain strings/lists: cannot fail
	return set("CURLIX_AGENT_APPROVERS", string(encoded), "approvers")
}
