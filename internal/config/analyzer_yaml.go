package config

import (
	"encoding/json"
	"fmt"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/curlix-io/curlix/internal/analyzer"
)

// analyzerYAML is the top-level analyzer: block (simple schema,
// snake_case like policy:/listeners:). It configures optional
// model risk scoring on top of the deterministic analyzer floor:
// the model advises, the floor enforces, and actions can only
// tighten a decision, never lower it (analyzer.Actions.Decide).
// Opt-in: absent means no model scoring config and no behavior
// change; writing the block enables it unless enabled: false.
//
// There is no hosted-model default: provider, model, and an
// explicit endpoint are required, so statements only ever go to
// an endpoint the operator configured (customer-side intended).
// The API key is a secret reference only; inline values are
// rejected by secretRef. fail_open defaults to false: a model
// error blocks instead of silently allowing.
type analyzerYAML struct {
	Enabled        *bool                      `yaml:"enabled"`
	Provider       string                     `yaml:"provider"` // openai-compatible | anthropic | ollama | custom
	Model          string                     `yaml:"model"`
	Endpoint       string                     `yaml:"endpoint"`
	APIKey         *secretRef                 `yaml:"api_key"`
	Timeout        string                     `yaml:"timeout"`    // default 10s, max 5m
	MaxCalls       *int                       `yaml:"max_calls"`  // total model-call cap; unset = uncapped
	RateLimit      string                     `yaml:"rate_limit"` // e.g. 60/min, 2/s, 3600/hour
	Cache          *analyzerCacheYAML         `yaml:"cache"`
	FailOpen       *bool                      `yaml:"fail_open"` // default false (fail closed)
	Actions        *analyzerActionsYAML       `yaml:"actions"`
	Trigger        *analyzerTriggerYAML       `yaml:"trigger"`
	PromptTemplate string                     `yaml:"prompt_template"`
	ResourceCheck  *analyzerResourceCheckYAML `yaml:"resource_check"`
	Tuning         *analyzerTuningYAML        `yaml:"tuning"`
}

// analyzerResourceCheckYAML selects which label fields may leave
// the process in the scoring prompt (analyzer.resource_check).
// Statement text and argument values are not fields.
type analyzerResourceCheckYAML struct {
	Fields []string `yaml:"fields"`
}

// analyzerTuningYAML is analyzer.tuning: sampling knobs validated
// and passed to the endpoint in its own spelling.
type analyzerTuningYAML struct {
	Temperature     *float64 `yaml:"temperature"`
	TopP            *float64 `yaml:"top_p"`
	TopK            *int     `yaml:"top_k"`
	Seed            *int64   `yaml:"seed"`
	MaxOutputTokens *int     `yaml:"max_output_tokens"`
	MaxRetries      *int     `yaml:"max_retries"`
	Thinking        string   `yaml:"thinking"`
	Effort          string   `yaml:"effort"`
}

type analyzerCacheYAML struct {
	Enabled    *bool  `yaml:"enabled"`
	TTL        string `yaml:"ttl"`         // default 5m when enabled
	MaxEntries *int   `yaml:"max_entries"` // default 1024 when enabled
}

type analyzerActionsYAML struct {
	High   string `yaml:"high"`   // allow | warn | block | require_approval
	Medium string `yaml:"medium"` // default warn
	Low    string `yaml:"low"`    // default allow; high defaults require_approval
}

// analyzerTriggerYAML selects which calls trigger model scoring,
// globally (analyzer.trigger) or per listener
// (listeners[].analyzer_trigger, which overrides the global one).
type analyzerTriggerYAML struct {
	Operations []string             `yaml:"operations"`
	Tables     []string             `yaml:"tables"`
	Resources  []string             `yaml:"resources"`
	Any        *bool                `yaml:"any"`
	Exclude    *analyzerExcludeYAML `yaml:"exclude"`
}

type analyzerExcludeYAML struct {
	Operations []string `yaml:"operations"`
	Tables     []string `yaml:"tables"`
	Resources  []string `yaml:"resources"`
}

// analyzerJSON is the resolved block carried in CURLIX_AGENT_ANALYZER.
// It never contains the API key (CURLIX_AGENT_ANALYZER_API_KEY).
type analyzerJSON = analyzer.RuntimeConfig

type analyzerCacheJSON = analyzer.CacheConfig

func cleanList(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if s = strings.TrimSpace(s); s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func validatePatterns(field string, patterns []string) error {
	for _, p := range patterns {
		if _, err := path.Match(strings.ToLower(p), "x"); err != nil {
			return fmt.Errorf("%s: pattern %q is not a valid glob (use * wildcards, e.g. payments_*)", field, p)
		}
	}
	return nil
}

func translateTrigger(field string, t *analyzerTriggerYAML) (*analyzer.Trigger, error) {
	if t == nil {
		return nil, nil
	}
	out := &analyzer.Trigger{
		Operations: cleanList(t.Operations),
		Tables:     cleanList(t.Tables),
		Resources:  cleanList(t.Resources),
		Any:        t.Any != nil && *t.Any,
	}
	if out.Any && (len(out.Operations) > 0 || len(out.Tables) > 0 || len(out.Resources) > 0) {
		return nil, fmt.Errorf("%s.any: true conflicts with operations/tables/resources; keep one (any: true scores every call, lists score only matches)", field)
	}
	for _, dim := range []struct {
		name string
		list []string
	}{{"operations", out.Operations}, {"tables", out.Tables}, {"resources", out.Resources}} {
		if err := validatePatterns(field+"."+dim.name, dim.list); err != nil {
			return nil, err
		}
	}
	if t.Exclude != nil {
		out.Exclude = &analyzer.TriggerExclude{
			Operations: cleanList(t.Exclude.Operations),
			Tables:     cleanList(t.Exclude.Tables),
			Resources:  cleanList(t.Exclude.Resources),
		}
		for _, dim := range []struct {
			name string
			list []string
		}{{"operations", out.Exclude.Operations}, {"tables", out.Exclude.Tables}, {"resources", out.Exclude.Resources}} {
			if err := validatePatterns(field+".exclude."+dim.name, dim.list); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

func parseRateLimit(raw string) (int, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, nil
	}
	n, unit, ok := strings.Cut(raw, "/")
	count, err := strconv.Atoi(strings.TrimSpace(n))
	if !ok || err != nil || count <= 0 {
		return 0, fmt.Errorf("analyzer.rate_limit %q must look like 60/min, 2/s, or 3600/hour", raw)
	}
	switch strings.TrimSpace(unit) {
	case "s", "sec", "second":
		return count * 60, nil
	case "min", "minute":
		return count, nil
	case "hour", "h":
		if count%60 != 0 {
			return 0, fmt.Errorf("analyzer.rate_limit %q: hourly limits must divide evenly into minutes; use a /min limit instead", raw)
		}
		return count / 60, nil
	}
	return 0, fmt.Errorf("analyzer.rate_limit %q must look like 60/min, 2/s, or 3600/hour", raw)
}

// translateAnalyzer validates analyzer: plus per-listener
// analyzer_trigger overrides and wires the resolved block onto
// CURLIX_AGENT_ANALYZER (+ secret-ref API key). Absent or
// enabled: false wires nothing, but a listener trigger without an
// enabled analyzer block is an error, never silently ignored.
// Every error names the fix.
func translateAnalyzer(cfg nestedConfig, set func(string, string, string) error, setSecret func(string, *secretRef, string) error) error {
	a := cfg.Analyzer
	enabled := a != nil && (a.Enabled == nil || *a.Enabled)
	triggers := map[string]*analyzer.Trigger{}
	for i, l := range cfg.Listeners {
		if l.AnalyzerTrigger == nil {
			continue
		}
		if !enabled {
			return fmt.Errorf("listeners[%d].analyzer_trigger needs an enabled analyzer: block (add analyzer: with provider/model/endpoint, or remove analyzer_trigger)", i)
		}
		tr, err := translateTrigger(fmt.Sprintf("listeners[%d].analyzer_trigger", i), l.AnalyzerTrigger)
		if err != nil {
			return err
		}
		name := l.Name
		if name == "" {
			name = strings.ToLower(strings.TrimSpace(l.Protocol))
			if name == "k8s" {
				name = "kubernetes"
			}
		}
		triggers[name] = tr
	}
	if !enabled {
		return nil
	}
	provider := strings.ToLower(strings.TrimSpace(a.Provider))
	switch provider {
	case "openai-compatible", "anthropic", "ollama", "custom":
	case "":
		return fmt.Errorf("analyzer.provider is required when analyzer is set (openai-compatible, anthropic, ollama, or custom; there is no hosted default)")
	default:
		return fmt.Errorf("analyzer.provider %q is not supported (want openai-compatible, anthropic, ollama, or custom)", a.Provider)
	}
	model := strings.TrimSpace(a.Model)
	if model == "" {
		return fmt.Errorf("analyzer.model is required when analyzer is set (the model name at your endpoint; there is no default model)")
	}
	endpoint := strings.TrimSpace(a.Endpoint)
	if endpoint == "" {
		return fmt.Errorf("analyzer.endpoint is required when analyzer is set (point it at your customer-side model endpoint; no hosted endpoint is used by default, or remove analyzer)")
	}
	u, err := url.Parse(endpoint)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("analyzer.endpoint %q must be an http(s) URL with a host", endpoint)
	}
	if u.User != nil {
		return fmt.Errorf("analyzer.endpoint must not embed credentials; use analyzer.api_key: {env: NAME} or {file: /path}")
	}
	if u.Fragment != "" {
		return fmt.Errorf("analyzer.endpoint must not contain a fragment")
	}
	switch strings.ToLower(u.Hostname()) {
	case "metadata.google.internal", "169.254.169.254", "fd00:ec2::254":
		return fmt.Errorf("analyzer.endpoint must not point at a cloud-metadata address")
	}
	timeout := strings.TrimSpace(a.Timeout)
	if timeout == "" {
		timeout = "10s"
	}
	if d, err := time.ParseDuration(timeout); err != nil || d <= 0 || d > 5*time.Minute {
		return fmt.Errorf("analyzer.timeout %q must be a duration over 0 and at most 5m (e.g. 10s)", a.Timeout)
	}
	maxCalls := 0
	if a.MaxCalls != nil {
		if *a.MaxCalls < 0 {
			return fmt.Errorf("analyzer.max_calls %d must be positive (or remove it for no total cap)", *a.MaxCalls)
		}
		maxCalls = *a.MaxCalls
	}
	ratePerMinute, err := parseRateLimit(a.RateLimit)
	if err != nil {
		return err
	}
	cache := analyzerCacheJSON{}
	if a.Cache != nil && a.Cache.Enabled != nil && *a.Cache.Enabled {
		cache.Enabled = true
		cache.TTL = strings.TrimSpace(a.Cache.TTL)
		if cache.TTL == "" {
			cache.TTL = "5m"
		}
		if d, err := time.ParseDuration(cache.TTL); err != nil || d <= 0 || d > 24*time.Hour {
			return fmt.Errorf("analyzer.cache.ttl %q must be a duration over 0 and at most 24h (e.g. 5m)", a.Cache.TTL)
		}
		cache.MaxEntries = 1024
		if a.Cache.MaxEntries != nil {
			if *a.Cache.MaxEntries <= 0 {
				return fmt.Errorf("analyzer.cache.max_entries %d must be positive (or remove it for the 1024 default)", *a.Cache.MaxEntries)
			}
			cache.MaxEntries = *a.Cache.MaxEntries
		}
	}
	actions := analyzer.Actions{}
	if a.Actions != nil {
		actions = analyzer.Actions{
			High:   analyzer.RiskAction(strings.ToLower(strings.TrimSpace(a.Actions.High))),
			Medium: analyzer.RiskAction(strings.ToLower(strings.TrimSpace(a.Actions.Medium))),
			Low:    analyzer.RiskAction(strings.ToLower(strings.TrimSpace(a.Actions.Low))),
		}
	}
	actions = actions.WithDefaults()
	for _, lvl := range []struct {
		name string
		act  analyzer.RiskAction
	}{{"high", actions.High}, {"medium", actions.Medium}, {"low", actions.Low}} {
		if !lvl.act.Valid() {
			return fmt.Errorf("analyzer.actions.%s %q is not supported (want allow, warn, block, or require_approval)", lvl.name, lvl.act)
		}
	}
	if actions.High.Severity() < actions.Medium.Severity() || actions.Medium.Severity() < actions.Low.Severity() {
		return fmt.Errorf("analyzer.actions must not get stricter as risk drops (high >= medium >= low; got high=%s medium=%s low=%s)", actions.High, actions.Medium, actions.Low)
	}
	trigger, err := translateTrigger("analyzer.trigger", a.Trigger)
	if err != nil {
		return err
	}
	out := analyzerJSON{
		Provider: provider, Model: model, Endpoint: endpoint,
		Timeout: timeout, MaxCalls: maxCalls, RatePerMinute: ratePerMinute,
		Cache: cache, FailOpen: a.FailOpen != nil && *a.FailOpen,
		Actions: actions, Trigger: trigger,
		PromptTemplate: a.PromptTemplate,
	}
	if a.ResourceCheck != nil {
		fields := cleanList(a.ResourceCheck.Fields)
		for i := range fields {
			fields[i] = strings.ToLower(fields[i])
		}
		out.ResourceCheck = &analyzer.ResourceCheck{Fields: fields}
	}
	if a.Tuning != nil {
		out.Tuning = &analyzer.Tuning{
			Temperature: a.Tuning.Temperature, TopP: a.Tuning.TopP,
			TopK: a.Tuning.TopK, Seed: a.Tuning.Seed,
			MaxOutputTokens: a.Tuning.MaxOutputTokens,
			MaxRetries:      a.Tuning.MaxRetries,
			Thinking:        strings.ToLower(strings.TrimSpace(a.Tuning.Thinking)),
			Effort:          strings.ToLower(strings.TrimSpace(a.Tuning.Effort)),
		}
	}
	// One validator for YAML and runtime: prompt placeholders,
	// resource-check fields, and tuning ranges fail here with the
	// same message the agent would raise at startup.
	if err := out.Validate(); err != nil {
		return err
	}
	if len(triggers) > 0 {
		out.Triggers = triggers
	}
	encoded, _ := json.Marshal(out) // plain strings/numbers/bools: cannot fail
	if err := set("CURLIX_AGENT_ANALYZER", string(encoded), "analyzer"); err != nil {
		return err
	}
	return setSecret("CURLIX_AGENT_ANALYZER_API_KEY", a.APIKey, "analyzer.api_key")
}
