package analyzer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Tuning bounds how the model is sampled. Every field is optional;
// unset fields are not sent, so the endpoint's own defaults apply.
// Values are validated here and again at YAML load: an out-of-range
// knob is a startup error, never silently clamped or dropped.
type Tuning struct {
	Temperature     *float64 `json:"temperature,omitempty"`     // 0..2
	TopP            *float64 `json:"topP,omitempty"`            // (0,1]
	TopK            *int     `json:"topK,omitempty"`            // >= 1
	Seed            *int64   `json:"seed,omitempty"`            // any integer
	MaxOutputTokens *int     `json:"maxOutputTokens,omitempty"` // 1..100000
	MaxRetries      *int     `json:"maxRetries,omitempty"`      // 0..5, retryable failures only
	Thinking        string   `json:"thinking,omitempty"`        // off | low | medium | high
	Effort          string   `json:"effort,omitempty"`          // low | medium | high
}

// ResourceCheck selects which label fields may leave the process in
// the scoring prompt. Only labels are ever eligible: statement text,
// argument values, and payloads are not fields and naming one is a
// validation error. Empty Fields means every label field.
type ResourceCheck struct {
	Fields []string `json:"fields,omitempty"` // kind|name|resource|operation|tables|argument_keys|floor
}

// ResourceCheckFields is the allowlist for ResourceCheck.Fields.
var ResourceCheckFields = []string{"kind", "name", "resource", "operation", "tables", "argument_keys", "floor"}

// CacheConfig is the resolved analyzer.cache block.
type CacheConfig struct {
	Enabled    bool   `json:"enabled"`
	TTL        string `json:"ttl,omitempty"`
	MaxEntries int    `json:"maxEntries,omitempty"`
}

// RuntimeConfig is the resolved analyzer: block carried in
// CURLIX_AGENT_ANALYZER. It never contains the API key, which travels
// separately (CURLIX_AGENT_ANALYZER_API_KEY) from a secret reference.
type RuntimeConfig struct {
	Provider       string              `json:"provider"`
	Model          string              `json:"model"`
	Endpoint       string              `json:"endpoint"`
	Timeout        string              `json:"timeout"`
	MaxCalls       int                 `json:"maxCalls,omitempty"`
	RatePerMinute  int                 `json:"ratePerMinute,omitempty"`
	Cache          CacheConfig         `json:"cache"`
	FailOpen       bool                `json:"failOpen"`
	Actions        Actions             `json:"actions"`
	Trigger        *Trigger            `json:"trigger,omitempty"`
	Triggers       map[string]*Trigger `json:"triggersByListener,omitempty"`
	PromptTemplate string              `json:"promptTemplate,omitempty"`
	ResourceCheck  *ResourceCheck      `json:"resourceCheck,omitempty"`
	Tuning         *Tuning             `json:"tuning,omitempty"`
}

// PromptPlaceholders is the allowlist for {{placeholder}} names in
// PromptTemplate. Each renders a label field (see ResourceCheck);
// a placeholder for a field the resource check excludes renders
// empty, so the template can never widen what leaves the process.
var PromptPlaceholders = []string{"kind", "name", "resource", "operation", "tables", "argument_keys", "floor_score", "floor_level", "floor_rules"}

var placeholderRe = regexp.MustCompile(`\{\{\s*([a-z_]+)\s*\}\}`)

const defaultPromptTemplate = "Score the risk of this governed call from 0 (safe) to 100 (critical). " +
	"Reply with only a JSON object like {\"score\": 42}.\n" +
	"kind: {{kind}}\nname: {{name}}\nresource: {{resource}}\noperation: {{operation}}\n" +
	"tables: {{tables}}\nargument_keys: {{argument_keys}}\n" +
	"deterministic floor: score={{floor_score}} level={{floor_level}} rules={{floor_rules}}"

// Validate checks the resolved config. It runs at YAML load and again
// when the runtime is built from the environment, so a hand-set
// CURLIX_AGENT_ANALYZER cannot smuggle in what YAML would reject:
// no hosted default, no credentialed/metadata endpoint, no
// out-of-range tuning, no payload field in the resource check.
func (c RuntimeConfig) Validate() error {
	switch c.Provider {
	case "openai-compatible", "anthropic", "ollama", "custom":
	case "":
		return errors.New("analyzer.provider is required (openai-compatible, anthropic, ollama, or custom; there is no hosted default)")
	default:
		return fmt.Errorf("analyzer.provider %q is not supported (want openai-compatible, anthropic, ollama, or custom)", c.Provider)
	}
	if strings.TrimSpace(c.Model) == "" {
		return errors.New("analyzer.model is required (the model name at your endpoint; there is no default model)")
	}
	endpoint := strings.TrimSpace(c.Endpoint)
	if endpoint == "" {
		return errors.New("analyzer.endpoint is required (point it at your customer-side model endpoint; no hosted endpoint is used by default)")
	}
	u, err := url.Parse(endpoint)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("analyzer.endpoint %q must be an http(s) URL with a host", c.Endpoint)
	}
	if u.User != nil {
		return errors.New("analyzer.endpoint must not embed credentials; use analyzer.api_key: {env: NAME} or {file: /path}")
	}
	if u.Fragment != "" {
		return errors.New("analyzer.endpoint must not contain a fragment")
	}
	switch strings.ToLower(u.Hostname()) {
	case "metadata.google.internal", "169.254.169.254", "fd00:ec2::254":
		return errors.New("analyzer.endpoint must not point at a cloud-metadata address")
	}
	if c.Timeout != "" {
		if d, err := time.ParseDuration(c.Timeout); err != nil || d <= 0 || d > 5*time.Minute {
			return fmt.Errorf("analyzer.timeout %q must be a duration over 0 and at most 5m (e.g. 10s)", c.Timeout)
		}
	}
	if c.MaxCalls < 0 {
		return fmt.Errorf("analyzer.max_calls %d must be positive (or remove it for no total cap)", c.MaxCalls)
	}
	if c.RatePerMinute < 0 {
		return fmt.Errorf("analyzer.rate_limit %d/min must be positive (or remove it for no rate cap)", c.RatePerMinute)
	}
	if c.Cache.Enabled {
		if c.Cache.TTL != "" {
			if d, err := time.ParseDuration(c.Cache.TTL); err != nil || d <= 0 || d > 24*time.Hour {
				return fmt.Errorf("analyzer.cache.ttl %q must be a duration over 0 and at most 24h (e.g. 5m)", c.Cache.TTL)
			}
		}
		if c.Cache.MaxEntries < 0 {
			return fmt.Errorf("analyzer.cache.max_entries %d must be positive (or remove it for the 1024 default)", c.Cache.MaxEntries)
		}
	}
	actions := c.Actions.WithDefaults()
	for _, lvl := range []struct {
		name string
		act  RiskAction
	}{{"high", actions.High}, {"medium", actions.Medium}, {"low", actions.Low}} {
		if !lvl.act.Valid() {
			return fmt.Errorf("analyzer.actions.%s %q is not supported (want allow, warn, block, or require_approval)", lvl.name, lvl.act)
		}
	}
	if actions.High.Severity() < actions.Medium.Severity() || actions.Medium.Severity() < actions.Low.Severity() {
		return fmt.Errorf("analyzer.actions must not get stricter as risk drops (high >= medium >= low; got high=%s medium=%s low=%s)", actions.High, actions.Medium, actions.Low)
	}
	if len(c.PromptTemplate) > 8000 {
		return errors.New("analyzer.prompt_template must be at most 8000 characters")
	}
	for _, m := range placeholderRe.FindAllStringSubmatch(c.PromptTemplate, -1) {
		if !contains(PromptPlaceholders, m[1]) {
			return fmt.Errorf("analyzer.prompt_template placeholder {{%s}} is not supported (want one of %s; statement text and argument values are never sent)", m[1], strings.Join(PromptPlaceholders, ", "))
		}
	}
	if c.ResourceCheck != nil {
		if len(c.ResourceCheck.Fields) == 0 {
			return errors.New("analyzer.resource_check.fields must name at least one label field (or remove resource_check to send all labels)")
		}
		for _, f := range c.ResourceCheck.Fields {
			if !contains(ResourceCheckFields, f) {
				return fmt.Errorf("analyzer.resource_check.fields entry %q is not supported (want one of %s; statement text and argument values are never sent)", f, strings.Join(ResourceCheckFields, ", "))
			}
		}
	}
	return c.Tuning.validate()
}

func (t *Tuning) validate() error {
	if t == nil {
		return nil
	}
	if t.Temperature != nil && (*t.Temperature < 0 || *t.Temperature > 2) {
		return fmt.Errorf("analyzer.tuning.temperature %v must be between 0 and 2", *t.Temperature)
	}
	if t.TopP != nil && (*t.TopP <= 0 || *t.TopP > 1) {
		return fmt.Errorf("analyzer.tuning.top_p %v must be over 0 and at most 1", *t.TopP)
	}
	if t.TopK != nil && *t.TopK < 1 {
		return fmt.Errorf("analyzer.tuning.top_k %d must be at least 1", *t.TopK)
	}
	if t.MaxOutputTokens != nil && (*t.MaxOutputTokens < 1 || *t.MaxOutputTokens > 100000) {
		return fmt.Errorf("analyzer.tuning.max_output_tokens %d must be between 1 and 100000", *t.MaxOutputTokens)
	}
	if t.MaxRetries != nil && (*t.MaxRetries < 0 || *t.MaxRetries > 5) {
		return fmt.Errorf("analyzer.tuning.max_retries %d must be between 0 and 5", *t.MaxRetries)
	}
	switch t.Thinking {
	case "", "off", "low", "medium", "high":
	default:
		return fmt.Errorf("analyzer.tuning.thinking %q is not supported (want off, low, medium, or high)", t.Thinking)
	}
	switch t.Effort {
	case "", "low", "medium", "high":
	default:
		return fmt.Errorf("analyzer.tuning.effort %q is not supported (want low, medium, or high)", t.Effort)
	}
	return nil
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func (c RuntimeConfig) timeout() time.Duration {
	if d, err := time.ParseDuration(c.Timeout); err == nil && d > 0 {
		return d
	}
	return 10 * time.Second
}

func (c RuntimeConfig) budget() Budget {
	b := Budget{Timeout: c.timeout(), MaxCalls: c.MaxCalls, RatePerMinute: c.RatePerMinute, FailOpen: c.FailOpen}
	if c.Cache.Enabled {
		b.CacheTTL = 5 * time.Minute
		if d, err := time.ParseDuration(c.Cache.TTL); err == nil && d > 0 {
			b.CacheTTL = d
		}
		b.CacheMaxEntries = c.Cache.MaxEntries
		if b.CacheMaxEntries <= 0 {
			b.CacheMaxEntries = 1024
		}
	}
	return b
}

// Runtime is the wired model scorer: one customer-side endpoint, the
// budget limiter, and the trigger/action policy around it. Safe for
// concurrent use. It only ever sends label fields (see
// ResourceCheck); the API key is sent as a header to the configured
// endpoint and never logged or included in errors.
type Runtime struct {
	cfg     RuntimeConfig
	apiKey  string
	limiter *Limiter
	client  *http.Client
	now     func() time.Time
	sleep   func(ctx context.Context, d time.Duration) error
}

// ParseRuntimeConfig decodes CURLIX_AGENT_ANALYZER. Empty means the
// analyzer is off (nil, nil). A malformed or invalid block is a
// startup error: a configured analyzer must never silently not run.
func ParseRuntimeConfig(raw, apiKey string) (*Runtime, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var cfg RuntimeConfig
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("analyzer config: %w", err)
	}
	return NewRuntime(cfg, apiKey)
}

// NewRuntime validates cfg and builds the scorer.
func NewRuntime(cfg RuntimeConfig, apiKey string) (*Runtime, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	cfg.Actions = cfg.Actions.WithDefaults()
	return &Runtime{
		cfg: cfg, apiKey: apiKey, limiter: NewLimiter(cfg.budget()),
		client: &http.Client{
			Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}},
			// A redirect could bounce the key and labels to a host
			// the operator never configured; treat it as an error.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		now: time.Now,
		sleep: func(ctx context.Context, d time.Duration) error {
			t := time.NewTimer(d)
			defer t.Stop()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-t.C:
				return nil
			}
		},
	}, nil
}

// FailOpen reports whether a model error falls back to the
// deterministic floor instead of blocking (default false).
func (r *Runtime) FailOpen() bool { return r.cfg.FailOpen }

// Actions returns the resolved risk-level actions.
func (r *Runtime) Actions() Actions { return r.cfg.Actions }

// TriggerFor returns the trigger governing one resource/listener:
// a per-listener analyzer_trigger override wins over the global one.
func (r *Runtime) TriggerFor(resource string) *Trigger {
	if t, ok := r.cfg.Triggers[resource]; ok {
		return t
	}
	return r.cfg.Trigger
}

// ShouldScore reports whether one call triggers model scoring.
// Exclude wins on any dimension, including any single table.
func (r *Runtime) ShouldScore(resource, operation string, tables []string) bool {
	t := r.TriggerFor(resource)
	if t == nil {
		return true
	}
	if t.Exclude != nil {
		if matchAny(t.Exclude.Operations, operation) || matchAny(t.Exclude.Resources, resource) {
			return false
		}
		for _, table := range tables {
			if matchAny(t.Exclude.Tables, table) {
				return false
			}
		}
	}
	if t.Matches(operation, "", resource) {
		return true
	}
	for _, table := range tables {
		if matchAny(t.Tables, table) {
			return true
		}
	}
	return false
}

// Evaluate is the whole gate-path policy in one call: trigger check,
// model score folded into the floor (never lowering it), and the
// configured action for the combined level tightened against the
// floor action. A model error blocks unless fail_open is set, in
// which case the deterministic floor decision stands alone.
func (r *Runtime) Evaluate(ctx context.Context, floorAction Action, in ModelInput) (Result, Action) {
	if !r.ShouldScore(in.Resource, in.Operation, in.Tables) {
		return in.Floor, floorAction
	}
	score, err := r.ScoreModel(ctx, in)
	if err != nil {
		if r.cfg.FailOpen {
			return in.Floor, floorAction
		}
		return CombineModel(in.Floor, 0, err), OnModelError(floorAction, false)
	}
	combined := CombineModel(in.Floor, score, nil)
	return combined, r.cfg.Actions.Decide(floorAction, combined.Level)
}

// ScoreModel calls the configured endpoint once (plus bounded
// retries on retryable failures), enforcing the total-call cap, the
// per-minute rate, the score cache, and the per-call timeout. Every
// attempt counts against the budget. Errors carry no key, prompt, or
// response body.
func (r *Runtime) ScoreModel(ctx context.Context, in ModelInput) (int, error) {
	key := cacheKey(in)
	if score, ok := r.limiter.CacheGet(key, r.now()); ok {
		return score, nil
	}
	ctx, cancel := context.WithTimeout(ctx, r.cfg.timeout())
	defer cancel()
	attempts := 1
	if r.cfg.Tuning != nil && r.cfg.Tuning.MaxRetries != nil {
		attempts += *r.cfg.Tuning.MaxRetries
	}
	var lastErr error
	for attempt := 0; attempt < attempts; attempt++ {
		if attempt > 0 {
			if err := r.sleep(ctx, time.Duration(attempt)*100*time.Millisecond); err != nil {
				return 0, err
			}
		}
		if !r.limiter.Reserve(r.now()) {
			return 0, errors.New("analyzer model-call budget exhausted (max_calls or rate_limit)")
		}
		score, retryable, err := r.callOnce(ctx, in)
		if err == nil {
			r.limiter.CachePut(key, score, r.now())
			return score, nil
		}
		lastErr = err
		if !retryable {
			break
		}
	}
	return 0, lastErr
}

func cacheKey(in ModelInput) string {
	parts := []string{in.Kind, in.Name, in.Resource, in.Operation,
		strings.Join(sortedCopy(in.Tables), ","),
		strings.Join(sortedCopy(in.ArgumentKeys), ","),
		strconv.Itoa(in.Floor.Score), strings.Join(in.Floor.Rules(), ",")}
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(sum[:])
}

func sortedCopy(in []string) []string {
	out := append([]string{}, in...)
	sort.Strings(out)
	return out
}

// prompt renders the template with only the label fields the
// resource check allows.
func (r *Runtime) prompt(in ModelInput) string {
	allowed := map[string]bool{}
	if r.cfg.ResourceCheck == nil {
		for _, f := range ResourceCheckFields {
			allowed[f] = true
		}
	} else {
		for _, f := range r.cfg.ResourceCheck.Fields {
			allowed[f] = true
		}
	}
	values := map[string]string{}
	if allowed["kind"] {
		values["kind"] = in.Kind
	}
	if allowed["name"] {
		values["name"] = in.Name
	}
	if allowed["resource"] {
		values["resource"] = in.Resource
	}
	if allowed["operation"] {
		values["operation"] = in.Operation
	}
	if allowed["tables"] {
		values["tables"] = strings.Join(sortedCopy(in.Tables), ",")
	}
	if allowed["argument_keys"] {
		values["argument_keys"] = strings.Join(sortedCopy(in.ArgumentKeys), ",")
	}
	if allowed["floor"] {
		values["floor_score"] = strconv.Itoa(in.Floor.Score)
		values["floor_level"] = in.Floor.Level
		values["floor_rules"] = strings.Join(in.Floor.Rules(), ",")
	}
	tmpl := r.cfg.PromptTemplate
	if tmpl == "" {
		tmpl = defaultPromptTemplate
	}
	return placeholderRe.ReplaceAllStringFunc(tmpl, func(m string) string {
		return values[placeholderRe.FindStringSubmatch(m)[1]]
	})
}

// endpointURL resolves the provider path convention: a base URL
// ending in /v1 (or with no path, for ollama) gets the provider's
// chat path appended; anything else is used exactly as configured.
func (r *Runtime) endpointURL() string {
	ep := strings.TrimSuffix(strings.TrimSpace(r.cfg.Endpoint), "/")
	switch r.cfg.Provider {
	case "openai-compatible":
		if strings.HasSuffix(ep, "/v1") {
			return ep + "/chat/completions"
		}
	case "anthropic":
		if strings.HasSuffix(ep, "/v1") {
			return ep + "/messages"
		}
	case "ollama":
		if u, err := url.Parse(ep); err == nil && (u.Path == "" || u.Path == "/") {
			return ep + "/api/chat"
		}
	}
	return ep
}

// requestBody builds the provider payload. Tuning fields are passed
// in each provider's own spelling; fields a provider has no spelling
// for are omitted for that provider (documented in configuration.md).
func (r *Runtime) requestBody(prompt string) map[string]any {
	t := r.cfg.Tuning
	body := map[string]any{"model": r.cfg.Model}
	switch r.cfg.Provider {
	case "anthropic":
		body["messages"] = []map[string]any{{"role": "user", "content": prompt}}
		maxTokens := 256
		if t != nil && t.MaxOutputTokens != nil {
			maxTokens = *t.MaxOutputTokens
		}
		body["max_tokens"] = maxTokens
		if t != nil {
			if t.Temperature != nil {
				body["temperature"] = *t.Temperature
			}
			if t.TopP != nil {
				body["top_p"] = *t.TopP
			}
			if t.TopK != nil {
				body["top_k"] = *t.TopK
			}
			if budget, ok := thinkingBudget(t.Thinking); ok {
				body["thinking"] = map[string]any{"type": "enabled", "budget_tokens": budget}
				if maxTokens <= budget {
					body["max_tokens"] = budget + 256
				}
			}
		}
	case "ollama":
		body["messages"] = []map[string]any{{"role": "user", "content": prompt}}
		body["stream"] = false
		if t != nil {
			opts := map[string]any{}
			if t.Temperature != nil {
				opts["temperature"] = *t.Temperature
			}
			if t.TopP != nil {
				opts["top_p"] = *t.TopP
			}
			if t.TopK != nil {
				opts["top_k"] = *t.TopK
			}
			if t.Seed != nil {
				opts["seed"] = *t.Seed
			}
			if t.MaxOutputTokens != nil {
				opts["num_predict"] = *t.MaxOutputTokens
			}
			if len(opts) > 0 {
				body["options"] = opts
			}
			if t.Thinking != "" {
				body["think"] = t.Thinking != "off"
			}
		}
	case "custom":
		body["prompt"] = prompt
		if t != nil {
			body["tuning"] = t
		}
	default: // openai-compatible
		body["messages"] = []map[string]any{{"role": "user", "content": prompt}}
		if t != nil {
			if t.Temperature != nil {
				body["temperature"] = *t.Temperature
			}
			if t.TopP != nil {
				body["top_p"] = *t.TopP
			}
			if t.Seed != nil {
				body["seed"] = *t.Seed
			}
			if t.MaxOutputTokens != nil {
				body["max_tokens"] = *t.MaxOutputTokens
			}
			if t.Effort != "" {
				body["reasoning_effort"] = t.Effort
			}
		}
	}
	return body
}

func thinkingBudget(thinking string) (int, bool) {
	switch thinking {
	case "low":
		return 1024, true
	case "medium":
		return 4096, true
	case "high":
		return 16384, true
	}
	return 0, false
}

func (r *Runtime) callOnce(ctx context.Context, in ModelInput) (score int, retryable bool, err error) {
	encoded, _ := json.Marshal(r.requestBody(r.prompt(in))) // plain JSON values: cannot fail
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.endpointURL(), bytes.NewReader(encoded))
	if err != nil {
		return 0, false, fmt.Errorf("analyzer endpoint request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if r.cfg.Provider == "anthropic" {
		if r.apiKey != "" {
			req.Header.Set("x-api-key", r.apiKey)
		}
		req.Header.Set("anthropic-version", "2023-06-01")
	} else if r.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+r.apiKey)
	}
	resp, err := r.client.Do(req)
	if err != nil {
		return 0, true, fmt.Errorf("analyzer endpoint call failed: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	if err != nil {
		return 0, true, fmt.Errorf("analyzer endpoint response unreadable: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return 0, resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500,
			fmt.Errorf("analyzer endpoint returned HTTP %d", resp.StatusCode)
	}
	score, err = parseScoreResponse(raw)
	if err != nil {
		return 0, false, err
	}
	return score, false, nil
}

// parseScoreResponse extracts a 0..100 score from a provider reply:
// a direct {"score": N}, or the chat text shapes (choices / content
// blocks / message / response) containing {"score": N} or a bare
// number. Anything else is an error, never a guessed score.
func parseScoreResponse(raw []byte) (int, error) {
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return 0, errors.New("analyzer endpoint returned invalid JSON")
	}
	if v, ok := doc["score"]; ok {
		return scoreValue(v)
	}
	text := ""
	if choices, ok := doc["choices"].([]any); ok && len(choices) > 0 {
		if choice, ok := choices[0].(map[string]any); ok {
			if msg, ok := choice["message"].(map[string]any); ok {
				text, _ = msg["content"].(string)
			}
			if text == "" {
				text, _ = choice["text"].(string)
			}
		}
	}
	if text == "" {
		if blocks, ok := doc["content"].([]any); ok {
			for _, b := range blocks {
				if block, ok := b.(map[string]any); ok && block["type"] == "text" {
					text, _ = block["text"].(string)
					break
				}
			}
		}
	}
	if text == "" {
		if msg, ok := doc["message"].(map[string]any); ok {
			text, _ = msg["content"].(string)
		}
	}
	if text == "" {
		text, _ = doc["response"].(string)
	}
	if text == "" {
		text, _ = doc["output"].(string)
	}
	if strings.TrimSpace(text) == "" {
		return 0, errors.New("analyzer endpoint response carried no score")
	}
	return parseScoreText(text)
}

func scoreValue(v any) (int, error) {
	f, ok := v.(float64)
	if !ok || f < 0 || f > 100 {
		return 0, errors.New("analyzer endpoint score must be a number from 0 to 100")
	}
	return int(f + 0.5), nil
}

var scoreObjectRe = regexp.MustCompile(`\{[^{}]*"score"\s*:\s*([0-9]+(?:\.[0-9]+)?)[^{}]*\}`)

func parseScoreText(text string) (int, error) {
	if m := scoreObjectRe.FindStringSubmatch(text); m != nil {
		f, _ := strconv.ParseFloat(m[1], 64) // regex guarantees a number
		return scoreValue(f)
	}
	if n, err := strconv.Atoi(strings.TrimSpace(text)); err == nil {
		return scoreValue(float64(n))
	}
	return 0, errors.New("analyzer endpoint response carried no parseable score")
}
