package analyzer

import (
	"path"
	"strings"
	"sync"
	"time"
)

// ActionWarn lets a call proceed but marks it for audit/operator
// attention. It ranks above allow and below hold, so it can tighten
// an allow decision but never loosen a hold or block.
const ActionWarn Action = "warn"

// RiskAction is the operator-configured response to a model risk
// level (analyzer.actions in curlix.yaml). require_approval maps to
// the existing hold floor; warn maps to ActionWarn.
type RiskAction string

const (
	RiskAllow           RiskAction = "allow"
	RiskWarn            RiskAction = "warn"
	RiskRequireApproval RiskAction = "require_approval"
	RiskBlock           RiskAction = "block"
)

// Valid reports whether a is a known risk action.
func (a RiskAction) Valid() bool {
	switch a {
	case RiskAllow, RiskWarn, RiskRequireApproval, RiskBlock:
		return true
	}
	return false
}

// Severity ranks risk actions: allow < warn < require_approval <
// block. Unknown values rank as block (fail closed).
func (a RiskAction) Severity() int {
	switch a {
	case RiskAllow:
		return 0
	case RiskWarn:
		return 1
	case RiskRequireApproval:
		return 2
	}
	return 3
}

// ToAction maps a risk action onto the enforcement Action floor.
func (a RiskAction) ToAction() Action {
	switch a {
	case RiskAllow:
		return ActionAllow
	case RiskWarn:
		return ActionWarn
	case RiskRequireApproval:
		return ActionHold
	}
	return ActionBlock
}

// Actions maps model risk levels to responses. The zero value is
// filled by WithDefaults: high requires approval, medium warns,
// low allows. Critical scores use the high action.
type Actions struct {
	High   RiskAction `json:"high"`
	Medium RiskAction `json:"medium"`
	Low    RiskAction `json:"low"`
}

// WithDefaults fills unset levels with the default actions.
func (a Actions) WithDefaults() Actions {
	if a.High == "" {
		a.High = RiskRequireApproval
	}
	if a.Medium == "" {
		a.Medium = RiskWarn
	}
	if a.Low == "" {
		a.Low = RiskAllow
	}
	return a
}

func actionRank(a Action) int {
	switch a {
	case ActionAllow:
		return 0
	case ActionWarn:
		return 1
	case ActionHold:
		return 2
	}
	return 3 // block and anything unknown fail closed
}

// Decide folds a model risk level into the deterministic floor
// action. The model advises; the floor enforces: the result is the
// stricter of the two, so inference can tighten an allow into a
// warn, hold, or block but can never lower a hold or block.
func (a Actions) Decide(floor Action, level string) Action {
	a = a.WithDefaults()
	picked := a.Low
	switch level {
	case "critical", "high":
		picked = a.High
	case "medium":
		picked = a.Medium
	}
	if actionRank(picked.ToAction()) > actionRank(floor) {
		return picked.ToAction()
	}
	return floor
}

// OnModelError is the decision when the model is unavailable,
// times out, or returns an invalid score. failOpen=false (the
// default) blocks; failOpen=true keeps the deterministic floor
// decision, which still holds or blocks on its own thresholds.
func OnModelError(floor Action, failOpen bool) Action {
	if failOpen {
		return floor
	}
	return ActionBlock
}

// Trigger selects which calls are sent for model scoring. Empty
// lists (or Any) match everything; otherwise any listed dimension
// matching (case-insensitive glob) triggers. Exclude always wins.
type Trigger struct {
	Operations []string        `json:"operations,omitempty"`
	Tables     []string        `json:"tables,omitempty"`
	Resources  []string        `json:"resources,omitempty"`
	Any        bool            `json:"any,omitempty"`
	Exclude    *TriggerExclude `json:"exclude,omitempty"`
}

// TriggerExclude lists calls never sent for model scoring.
type TriggerExclude struct {
	Operations []string `json:"operations,omitempty"`
	Tables     []string `json:"tables,omitempty"`
	Resources  []string `json:"resources,omitempty"`
}

func matchAny(patterns []string, value string) bool {
	v := strings.ToLower(strings.TrimSpace(value))
	if v == "" {
		return false
	}
	for _, p := range patterns {
		p = strings.ToLower(strings.TrimSpace(p))
		if ok, err := path.Match(p, v); err == nil && ok {
			return true
		}
	}
	return false
}

// Matches reports whether one call (operation, table, resource;
// any may be empty when unknown) triggers model scoring.
func (t Trigger) Matches(operation, table, resource string) bool {
	if t.Exclude != nil &&
		(matchAny(t.Exclude.Operations, operation) ||
			matchAny(t.Exclude.Tables, table) ||
			matchAny(t.Exclude.Resources, resource)) {
		return false
	}
	if t.Any || (len(t.Operations) == 0 && len(t.Tables) == 0 && len(t.Resources) == 0) {
		return true
	}
	return matchAny(t.Operations, operation) ||
		matchAny(t.Tables, table) ||
		matchAny(t.Resources, resource)
}

// Budget bounds model-call cost: per-call timeout, total call cap,
// per-minute rate, and a score cache. Zero MaxCalls/RatePerMinute
// means uncapped; cache is off unless TTL and MaxEntries are set.
type Budget struct {
	Timeout         time.Duration
	MaxCalls        int
	RatePerMinute   int
	CacheTTL        time.Duration
	CacheMaxEntries int
	FailOpen        bool
}

type cacheEntry struct {
	score   int
	expires time.Time
}

// Limiter enforces a Budget across concurrent calls. Cache keys
// must be hashes or labels, never raw statement/payload text.
type Limiter struct {
	mu          sync.Mutex
	budget      Budget
	total       int
	windowStart time.Time
	windowCount int
	cache       map[string]cacheEntry
	order       []string
}

// NewLimiter returns a Limiter enforcing b.
func NewLimiter(b Budget) *Limiter {
	return &Limiter{budget: b, cache: map[string]cacheEntry{}}
}

// Reserve records one model call at now and reports whether the
// budget allows it. A refused call is not counted.
func (l *Limiter) Reserve(now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.budget.MaxCalls > 0 && l.total >= l.budget.MaxCalls {
		return false
	}
	if l.budget.RatePerMinute > 0 {
		if l.windowStart.IsZero() || now.Sub(l.windowStart) >= time.Minute {
			l.windowStart, l.windowCount = now, 0
		}
		if l.windowCount >= l.budget.RatePerMinute {
			return false
		}
		l.windowCount++
	}
	l.total++
	return true
}

func (l *Limiter) cacheOn() bool {
	return l.budget.CacheTTL > 0 && l.budget.CacheMaxEntries > 0
}

// CacheGet returns a cached score for key when present and fresh.
func (l *Limiter) CacheGet(key string, now time.Time) (int, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.cacheOn() {
		return 0, false
	}
	e, ok := l.cache[key]
	if !ok {
		return 0, false
	}
	if !now.Before(e.expires) {
		delete(l.cache, key)
		return 0, false
	}
	return e.score, true
}

// CachePut stores a score, evicting the oldest entries past the cap.
func (l *Limiter) CachePut(key string, score int, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.cacheOn() {
		return
	}
	if _, ok := l.cache[key]; !ok {
		l.order = append(l.order, key)
	}
	l.cache[key] = cacheEntry{score: score, expires: now.Add(l.budget.CacheTTL)}
	for len(l.cache) > l.budget.CacheMaxEntries && len(l.order) > 0 {
		delete(l.cache, l.order[0])
		l.order = l.order[1:]
	}
}
