// Package approver routes a held call to the humans who may decide
// it. Groups name candidates (approver ids); routes pick groups by
// risk level and resource glob. An AI group is advisory only: it can
// be named on a route beside human groups, but validation requires
// every route (and the default) to include at least one human group,
// an AI group has no candidates, and CanDecide only ever matches a
// human candidate — so an AI approver can never approve alone, or
// at all. Routing narrows who may decide; it never approves by
// itself and never widens the approver-token / Slack-allowlist
// checks that already guard the decision endpoints.
package approver

import (
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"strings"
)

// Group is one approver group. Kind is "human" (default) or "ai".
// Human groups list candidate approver ids; AI groups list none —
// the model's advice already rides on the held call's risk record.
type Group struct {
	Name       string   `json:"name"`
	Kind       string   `json:"kind,omitempty"` // human | ai
	Candidates []string `json:"candidates,omitempty"`
}

// Route picks groups for held calls at one risk level and/or
// resource glob. Empty Risk matches any level; "high" also matches
// "critical". Empty Resource matches any resource. First match wins.
type Route struct {
	Risk     string   `json:"risk,omitempty"`     // low | medium | high | critical
	Resource string   `json:"resource,omitempty"` // glob, e.g. payments_*
	Groups   []string `json:"groups"`
}

// Config is the resolved approvers: block carried in
// CURLIX_AGENT_APPROVERS.
type Config struct {
	Groups       []Group `json:"groups"`
	Routes       []Route `json:"routes,omitempty"`
	DefaultGroup string  `json:"defaultGroup,omitempty"`
}

// Decision is the routing outcome for one held call.
type Decision struct {
	Groups         []string `json:"groups,omitempty"`         // every routed group
	HumanGroups    []string `json:"humanGroups,omitempty"`    // groups that may decide
	AdvisoryGroups []string `json:"advisoryGroups,omitempty"` // AI groups, advice only
	Candidates     []string `json:"candidates,omitempty"`     // human approver ids
	Matched        bool     `json:"matched"`
}

// CanDecide reports whether approverID may decide a call routed by
// d. Only a named human candidate matches: an empty id, an AI group
// name, or an unrouted call (no match) never decides.
func (d Decision) CanDecide(approverID string) bool {
	approverID = strings.TrimSpace(approverID)
	if approverID == "" || !d.Matched {
		return false
	}
	for _, c := range d.Candidates {
		if c == approverID {
			return true
		}
	}
	return false
}

// ParseConfig decodes CURLIX_AGENT_APPROVERS. Empty means routing is
// off (nil, nil): any holder of the approver token may decide, as
// before. A malformed or invalid block is a startup error.
func ParseConfig(raw string) (*Config, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var cfg Config
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("approvers config: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// Validate checks groups, routes, and the default. Every error names
// the YAML field to fix.
func (c Config) Validate() error {
	if len(c.Groups) == 0 {
		return errors.New("approvers.groups must name at least one group (or remove the approvers: block)")
	}
	byName := map[string]Group{}
	for i, g := range c.Groups {
		name := strings.TrimSpace(g.Name)
		if name == "" {
			return fmt.Errorf("approvers.groups[%d].name is required", i)
		}
		if _, dup := byName[name]; dup {
			return fmt.Errorf("approvers.groups[%d].name %q is duplicated; group names must be unique", i, name)
		}
		switch g.Kind {
		case "", "human":
			if len(g.Candidates) == 0 {
				return fmt.Errorf("approvers.groups[%d] (%s).candidates must name at least one approver id", i, name)
			}
			seen := map[string]bool{}
			for _, cand := range g.Candidates {
				if strings.TrimSpace(cand) == "" {
					return fmt.Errorf("approvers.groups[%d] (%s).candidates must not contain empty ids", i, name)
				}
				if seen[cand] {
					return fmt.Errorf("approvers.groups[%d] (%s).candidates duplicates %q", i, name, cand)
				}
				seen[cand] = true
			}
		case "ai":
			if len(g.Candidates) > 0 {
				return fmt.Errorf("approvers.groups[%d] (%s) is kind: ai and must not list candidates; an AI approver advises only and never decides", i, name)
			}
		default:
			return fmt.Errorf("approvers.groups[%d].kind %q is not supported (want human or ai)", i, g.Kind)
		}
		byName[name] = g
	}
	if len(c.Routes) == 0 && strings.TrimSpace(c.DefaultGroup) == "" {
		return errors.New("approvers needs routes and/or default_group so held calls route somewhere (or remove the approvers: block)")
	}
	for i, r := range c.Routes {
		switch r.Risk {
		case "", "low", "medium", "high", "critical":
		default:
			return fmt.Errorf("approvers.routes[%d].risk %q is not supported (want low, medium, high, or critical)", i, r.Risk)
		}
		if r.Resource != "" {
			if _, err := path.Match(strings.ToLower(r.Resource), "x"); err != nil {
				return fmt.Errorf("approvers.routes[%d].resource %q is not a valid glob (use * wildcards, e.g. payments_*)", i, r.Resource)
			}
		}
		if len(r.Groups) == 0 {
			return fmt.Errorf("approvers.routes[%d].groups must name at least one group", i)
		}
		humans := 0
		for _, name := range r.Groups {
			g, ok := byName[strings.TrimSpace(name)]
			if !ok {
				return fmt.Errorf("approvers.routes[%d].groups names unknown group %q (define it under approvers.groups)", i, name)
			}
			if g.Kind != "ai" {
				humans++
			}
		}
		if humans == 0 {
			return fmt.Errorf("approvers.routes[%d] routes only to AI groups; add a human group — an AI approver advises only and can never approve alone", i)
		}
	}
	if dg := strings.TrimSpace(c.DefaultGroup); dg != "" {
		g, ok := byName[dg]
		if !ok {
			return fmt.Errorf("approvers.default_group %q is not a defined group (define it under approvers.groups)", c.DefaultGroup)
		}
		if g.Kind == "ai" {
			return fmt.Errorf("approvers.default_group %q is kind: ai; the default must be a human group — an AI approver advises only", dg)
		}
	}
	return nil
}

func riskMatches(routeRisk, level string) bool {
	switch routeRisk {
	case "":
		return true
	case "high":
		return level == "high" || level == "critical"
	}
	return routeRisk == level
}

// Route resolves one held call (risk level + resource label) to its
// approver groups. First matching route wins; otherwise the default
// group; otherwise no match, which decides nobody (fail closed).
func (c *Config) Route(level, resource string) Decision {
	if c == nil {
		return Decision{}
	}
	for _, r := range c.Routes {
		if !riskMatches(r.Risk, strings.ToLower(strings.TrimSpace(level))) {
			continue
		}
		if r.Resource != "" {
			ok, err := path.Match(strings.ToLower(r.Resource), strings.ToLower(strings.TrimSpace(resource)))
			if err != nil || !ok {
				continue
			}
		}
		return c.decision(r.Groups)
	}
	if dg := strings.TrimSpace(c.DefaultGroup); dg != "" {
		return c.decision([]string{dg})
	}
	return Decision{}
}

func (c *Config) decision(groupNames []string) Decision {
	byName := map[string]Group{}
	for _, g := range c.Groups {
		byName[strings.TrimSpace(g.Name)] = g
	}
	d := Decision{Matched: true}
	seenCandidate := map[string]bool{}
	for _, name := range groupNames {
		g := byName[strings.TrimSpace(name)]
		d.Groups = append(d.Groups, g.Name)
		if g.Kind == "ai" {
			d.AdvisoryGroups = append(d.AdvisoryGroups, g.Name)
			continue
		}
		d.HumanGroups = append(d.HumanGroups, g.Name)
		for _, cand := range g.Candidates {
			if !seenCandidate[cand] {
				seenCandidate[cand] = true
				d.Candidates = append(d.Candidates, cand)
			}
		}
	}
	return d
}
