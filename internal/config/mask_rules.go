package config

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"

	"github.com/curlix-io/curlix/internal/mask"
)

// Mask strategy rules: simple mask.rules[] (snake_case) and the
// advanced masking.rules[] / agent.*Listeners[].masking.rules[]
// (camelCase) compile to the same anonymizers map carried to every
// governed path. Strategies: redact (default), partial (keep_last,
// default 4), hash (optional salt secret ref), mask (mask_char,
// default *). Unknown strategies and invalid options fail config
// load closed. Rule count is unlimited.

type simpleMaskRule struct {
	Name     string     `yaml:"name"`
	Entity   string     `yaml:"entity"`
	Entities []string   `yaml:"entities"`
	Strategy string     `yaml:"strategy"`
	KeepLast *int       `yaml:"keep_last"`
	MaskChar string     `yaml:"mask_char"`
	Salt     *secretRef `yaml:"salt"`
}

type advancedMaskRule struct {
	Name     string     `yaml:"name"`
	Entity   string     `yaml:"entity"`
	Entities []string   `yaml:"entities"`
	Strategy string     `yaml:"strategy"`
	KeepLast *int       `yaml:"keepLast"`
	MaskChar string     `yaml:"maskChar"`
	Salt     *secretRef `yaml:"salt"`
}

type maskRuleInput struct {
	entities []string
	strategy mask.Strategy
	saltRef  *secretRef
}

// compiledMaskRules is the compiled form: detection entities plus
// the per-entity anonymizer ops.
type compiledMaskRules struct {
	entities    []string
	anonymizers map[string]any
}

func compileMaskRules(inputs []maskRuleInput, source string) (compiledMaskRules, error) {
	out := compiledMaskRules{anonymizers: map[string]any{}}
	for i, in := range inputs {
		src := fmt.Sprintf("%s[%d]", source, i)
		salt, err := resolveRef(in.saltRef, src+".salt")
		if err != nil {
			return compiledMaskRules{}, err
		}
		// resolveRef fails closed on an empty resolved secret, so a
		// configured salt ref can never yield an empty salt here.
		strat := in.strategy
		strat.Salt = salt
		if err := strat.Validate(); err != nil {
			return compiledMaskRules{}, fmt.Errorf("%s: %w", src, err)
		}
		entities := in.entities
		if len(entities) == 0 {
			entities = []string{"DEFAULT"}
		}
		for _, e := range entities {
			entity := strings.ToUpper(strings.TrimSpace(e))
			if entity == "" || !validEntityName(entity) {
				return compiledMaskRules{}, fmt.Errorf("%s: invalid entity %q", src, e)
			}
			op := strat.AnonymizerOp(entity)
			if prev, dup := out.anonymizers[entity]; dup && !reflect.DeepEqual(prev, op) {
				return compiledMaskRules{}, fmt.Errorf("%s: conflicting strategies for entity %s", src, entity)
			}
			out.anonymizers[entity] = op
			if entity != "DEFAULT" {
				out.entities = append(out.entities, entity)
			}
		}
	}
	return out, nil
}

func validEntityName(e string) bool {
	for _, r := range e {
		if !(r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_') {
			return false
		}
	}
	return e != ""
}

func simpleRuleInputs(rules []simpleMaskRule) []maskRuleInput {
	inputs := make([]maskRuleInput, 0, len(rules))
	for _, r := range rules {
		entities := append([]string{}, r.Entities...)
		if r.Entity != "" {
			entities = append([]string{r.Entity}, entities...)
		}
		inputs = append(inputs, maskRuleInput{
			entities: entities, saltRef: r.Salt,
			strategy: mask.Strategy{Kind: r.Strategy, KeepLast: r.KeepLast, MaskChar: r.MaskChar},
		})
	}
	return inputs
}

func advancedRuleInputs(rules []advancedMaskRule) []maskRuleInput {
	inputs := make([]maskRuleInput, 0, len(rules))
	for _, r := range rules {
		entities := append([]string{}, r.Entities...)
		if r.Entity != "" {
			entities = append([]string{r.Entity}, entities...)
		}
		inputs = append(inputs, maskRuleInput{
			entities: entities, saltRef: r.Salt,
			strategy: mask.Strategy{Kind: r.Strategy, KeepLast: r.KeepLast, MaskChar: r.MaskChar},
		})
	}
	return inputs
}

// topLevelMaskRules compiles simple mask.rules + advanced
// masking.rules together; conflicting strategies for one entity
// are an error, identical ones merge.
func topLevelMaskRules(cfg nestedConfig) (compiledMaskRules, error) {
	var inputs []maskRuleInput
	if cfg.Mask != nil {
		inputs = append(inputs, simpleRuleInputs(cfg.Mask.Rules)...)
	}
	inputs = append(inputs, advancedRuleInputs(cfg.Masking.Rules)...)
	return compileMaskRules(inputs, "mask.rules")
}

// listenerMasking merges top-level strategies with one advanced
// listener's own masking.rules (listener rules win per entity) and
// returns the entities + anonymizers for its JSON masking block.
func listenerMasking(cfg nestedConfig, listenerEntities []string, rules []advancedMaskRule, source string) ([]string, map[string]any, error) {
	top, err := topLevelMaskRules(cfg)
	if err != nil {
		return nil, nil, err
	}
	own, err := compileMaskRules(advancedRuleInputs(rules), source)
	if err != nil {
		return nil, nil, err
	}
	anonymizers := map[string]any{}
	for k, v := range top.anonymizers {
		anonymizers[k] = v
	}
	for k, v := range own.anonymizers {
		anonymizers[k] = v
	}
	if len(anonymizers) == 0 {
		return listenerEntities, nil, nil
	}
	entities := append([]string{}, listenerEntities...)
	seen := map[string]bool{}
	for _, e := range entities {
		seen[strings.ToUpper(e)] = true
	}
	for _, e := range append(top.entities, own.entities...) {
		if !seen[e] {
			seen[e] = true
			entities = append(entities, e)
		}
	}
	return entities, anonymizers, nil
}

func anonymizersJSON(anonymizers map[string]any) string {
	if len(anonymizers) == 0 {
		return ""
	}
	b, _ := json.Marshal(anonymizers)
	return string(b)
}
