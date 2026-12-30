package listeneropts

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/curlix-io/curlix/internal/safetyrules"
)

// MaskOverride is a per-listener masking tightening (http/mcp):
// extra detector entities and JSON fields masked on this listener
// on top of the global mask. Enabled=false is always rejected:
// an override can never turn masking off.
type MaskOverride struct {
	Enabled  *bool    `json:"enabled,omitempty"`
	Entities []string `json:"entities,omitempty"`
	Fields   []string `json:"fields,omitempty"`
}

// reservedLabelKeys are metadata keys the listeners set themselves;
// a label may not shadow them (a label protocol=ssh on an HTTP
// listener would corrupt metadata rules and audit).
var reservedLabelKeys = map[string]bool{
	"protocol": true, "caller": true, "listener": true,
	"method": true, "subject": true, "tool": true,
	"verb": true, "resource": true, "namespace": true,
}

var labelKeyRe = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)

func (o Options) validateExtensions() error {
	for k, v := range o.Labels {
		if !labelKeyRe.MatchString(k) {
			return fmt.Errorf("labels key %q is invalid (want lowercase letters, digits, '_', starting with a letter)", k)
		}
		if reservedLabelKeys[k] {
			return fmt.Errorf("labels key %q is reserved metadata; pick another label name", k)
		}
		if v == "" || len(v) > 128 || strings.ContainsAny(v, "\r\n\x00") || v != strings.TrimSpace(v) {
			return fmt.Errorf("labels[%q] value is empty, padded, oversized, or contains control characters", k)
		}
	}
	if len(o.Labels) > 32 {
		return fmt.Errorf("labels has %d entries (max 32)", len(o.Labels))
	}
	if o.CredentialPool != nil {
		if err := o.CredentialPool.Validate(); err != nil {
			return err
		}
	}
	if o.GoogleIdentity != nil {
		if err := o.GoogleIdentity.Validate(); err != nil {
			return err
		}
	}
	if o.PolicyOverride != nil {
		if err := o.PolicyOverride.Validate(); err != nil {
			return fmt.Errorf("policy_override: %w", err)
		}
	}
	if o.MaskOverride != nil {
		if o.MaskOverride.Enabled != nil && !*o.MaskOverride.Enabled {
			return errors.New("mask_override enabled: false would loosen masking; overrides only tighten (remove the override to use the global mask)")
		}
		for _, e := range o.MaskOverride.Entities {
			if strings.TrimSpace(e) == "" {
				return errors.New("mask_override entities entry is empty")
			}
		}
		for _, f := range o.MaskOverride.Fields {
			if strings.TrimSpace(f) == "" {
				return errors.New("mask_override fields entry is empty")
			}
		}
	}
	return nil
}

// ContextMetadata merges the listener labels into a metadata map
// for Safety Rules. Base entries (protocol/caller/listener) win:
// labels were validated not to shadow them, and a caller-supplied
// entry can never overwrite an operator label either.
func (o Options) ContextMetadata(base map[string]string) map[string]string {
	out := make(map[string]string, len(base)+len(o.Labels))
	for k, v := range o.Labels {
		out[k] = v
	}
	for k, v := range base {
		out[k] = v
	}
	return out
}

// EffectivePolicy merges the per-listener override into the global
// policy, tighten-only (see safetyrules.MergeTighten).
func (o Options) EffectivePolicy(global safetyrules.Policy) (safetyrules.Policy, error) {
	if o.PolicyOverride == nil {
		return global.Normalized(), global.Validate()
	}
	return safetyrules.MergeTighten(global, *o.PolicyOverride)
}

// MergeMaskOverride folds the override into global masking
// entities/fields, tighten-only. Naming a global entity in the
// override is fine; there is no way to remove one. "*" (full
// default set) absorbs entity additions. When globalEntities is
// non-empty and the override lists entities, every global entity
// must still be present in the result by construction (union).
func (o Options) MergeMaskOverride(entities, fields []string) ([]string, []string) {
	if o.MaskOverride == nil {
		return entities, fields
	}
	merge := func(base, extra []string, upper bool) []string {
		seen := map[string]bool{}
		var out []string
		for _, v := range append(append([]string{}, base...), extra...) {
			key := strings.ToLower(strings.TrimSpace(v))
			if upper {
				key = strings.ToUpper(key)
			}
			if key == "" || seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, key)
		}
		sort.Strings(out)
		return out
	}
	mergedEntities := merge(entities, o.MaskOverride.Entities, true)
	for _, e := range mergedEntities {
		if e == "*" {
			mergedEntities = []string{"*"}
			break
		}
	}
	return mergedEntities, merge(fields, o.MaskOverride.Fields, false)
}

// CheckMaskTighten verifies an override against the global mask
// entities at config time: if the operator spelled out the full
// per-listener entity list intending a replacement, a missing
// global entity is a clear error instead of a silent union. It is
// only a check; MergeMaskOverride still unions at runtime.
func CheckMaskTighten(global, override []string) error {
	if len(global) == 0 || len(override) == 0 {
		return nil
	}
	have := map[string]bool{}
	for _, e := range override {
		have[strings.ToUpper(strings.TrimSpace(e))] = true
	}
	if have["*"] {
		return nil
	}
	for _, e := range global {
		if e == "*" {
			continue
		}
		if !have[strings.ToUpper(strings.TrimSpace(e))] {
			return fmt.Errorf("mask_override entities would drop global entity %s; overrides only add entities (list every global entity plus the additions, or use *)", e)
		}
	}
	return nil
}

// Pool strategies.
const (
	PoolRoundRobin = "round_robin"
	PoolLeastUsed  = "least_used"
)

// PoolCredential is one agent-held upstream credential. Token is
// the http/mcp bearer form; Username/Password the ssh form. Values
// arrive resolved from secret references; never log them.
type PoolCredential struct {
	Name     string `json:"name"`
	Token    string `json:"token,omitempty"`
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
}

// PoolConfig is a per-listener upstream credential pool.
type PoolConfig struct {
	Strategy    string           `json:"strategy,omitempty"` // round_robin (default) | least_used
	Cooldown    string           `json:"cooldown,omitempty"` // health-skip window, default 30s
	Credentials []PoolCredential `json:"credentials"`
}

func (c PoolConfig) cooldown() time.Duration {
	if d, err := time.ParseDuration(c.Cooldown); err == nil && d > 0 {
		return d
	}
	return 30 * time.Second
}

// Validate checks the pool shape; problems are startup errors.
func (c PoolConfig) Validate() error {
	switch strings.ToLower(strings.TrimSpace(c.Strategy)) {
	case "", PoolRoundRobin, PoolLeastUsed:
	default:
		return fmt.Errorf("credential_pool strategy %q (want round_robin or least_used)", c.Strategy)
	}
	if c.Cooldown != "" {
		d, err := time.ParseDuration(c.Cooldown)
		if err != nil || d <= 0 || d > time.Hour {
			return fmt.Errorf("credential_pool cooldown %q must be a positive duration up to 1h (e.g. 30s)", c.Cooldown)
		}
	}
	if len(c.Credentials) < 2 {
		return errors.New("credential_pool needs at least two credentials (use upstream_token/upstream_password for a single credential)")
	}
	seen := map[string]bool{}
	for i, cred := range c.Credentials {
		if strings.TrimSpace(cred.Name) == "" {
			return fmt.Errorf("credential_pool credentials[%d]: name is required (it lands in audit, never the secret)", i)
		}
		if seen[cred.Name] {
			return fmt.Errorf("credential_pool credential name %q is duplicated", cred.Name)
		}
		seen[cred.Name] = true
		if cred.Token == "" && cred.Password == "" {
			return fmt.Errorf("credential_pool credential %q needs a token or password secret reference", cred.Name)
		}
	}
	return nil
}

// Pool is the runtime credential selector. Safe for concurrent use.
// A credential marked failed is skipped until its cooldown passes
// (health skip); when every credential is cooling down, Next
// fails closed instead of reusing a known-bad credential.
type Pool struct {
	cfg      PoolConfig
	now      func() time.Time
	mu       sync.Mutex
	cursor   int
	uses     map[string]int64
	until    map[string]time.Time
	failures map[string]int64
}

// NewPool builds a Pool; now may be nil.
func NewPool(cfg PoolConfig, now func() time.Time) (*Pool, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if now == nil {
		now = time.Now
	}
	return &Pool{cfg: cfg, now: now, uses: map[string]int64{},
		until: map[string]time.Time{}, failures: map[string]int64{}}, nil
}

// Next selects the next healthy credential.
func (p *Pool) Next() (PoolCredential, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	healthy := make([]PoolCredential, 0, len(p.cfg.Credentials))
	for _, cred := range p.cfg.Credentials {
		if until, bad := p.until[cred.Name]; !bad || !now.Before(until) {
			healthy = append(healthy, cred)
		}
	}
	if len(healthy) == 0 {
		return PoolCredential{}, errors.New("credential pool: every upstream credential is in failure cooldown; refusing to reuse a known-bad credential")
	}
	var pick PoolCredential
	if strings.EqualFold(strings.TrimSpace(p.cfg.Strategy), PoolLeastUsed) {
		pick = healthy[0]
		for _, cred := range healthy[1:] {
			if p.uses[cred.Name] < p.uses[pick.Name] {
				pick = cred
			}
		}
	} else {
		// Round-robin over the configured order, skipping unhealthy.
		for i := 0; i < len(p.cfg.Credentials); i++ {
			cred := p.cfg.Credentials[(p.cursor+i)%len(p.cfg.Credentials)]
			if until, bad := p.until[cred.Name]; !bad || !now.Before(until) {
				pick = cred
				p.cursor = (p.cursor + i + 1) % len(p.cfg.Credentials)
				break
			}
		}
	}
	p.uses[pick.Name]++
	return pick, nil
}

// MarkFailure puts a credential into health-skip cooldown.
func (p *Pool) MarkFailure(name string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.failures[name]++
	p.until[name] = p.now().Add(p.cfg.cooldown())
}

// MarkSuccess clears any cooldown for a credential.
func (p *Pool) MarkSuccess(name string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.until, name)
}

// Stats reports per-credential use/failure counts (names and
// counts only, never secret values) for audit/tests.
func (p *Pool) Stats() map[string][2]int64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := map[string][2]int64{}
	for _, cred := range p.cfg.Credentials {
		out[cred.Name] = [2]int64{p.uses[cred.Name], p.failures[cred.Name]}
	}
	return out
}
