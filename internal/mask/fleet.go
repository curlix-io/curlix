package mask

import (
	"context"
	"sort"
	"strings"

	"github.com/curlix-io/curlix/internal/fleet"
)

// Central (fleet) masking overlay enforcement, tighten-only over the
// local floor:
//   - central entities (mask_entities, detection-rule entity types,
//     bundles, recognizer entities, NER when enabled, matching
//     resource overrides) union with local entities;
//   - per-entity strategy is the strongest of local and central
//     (redact > hash > mask > partial); hash/partial/mask are always
//     applied in-process, never sent to a remote anonymize service
//     with a salt;
//   - column_name rules, column_rules pii/sql_pii names, and
//     field_rules pii_fields/jsonpath leaves are mandatory
//     whole-value masks for matching column names;
//   - central recognizer patterns/deny lists produce custom spans
//     in-process (local and remote paths alike);
//   - central strict makes masker failures fail closed even when
//     local mode is best-effort, and turns masking on when local
//     mode is off (FleetGateMasker); central best-effort never
//     loosens local strict;
//   - central ignored_entities/allow_list only suppress
//     central-added entities/values, never the local floor;
//   - attribute_ids non-empty applies to all resources (the
//     attribute catalog is central; applying everywhere only adds
//     masking).

func centralCompiled() (*fleet.Compiled, bool) {
	return fleet.CurrentCompiled()
}

// centralStrict reports whether central config tightens this
// connection to strict failure behavior.
func centralStrict(connectionKey string) bool {
	compiled, ok := centralCompiled()
	return ok && compiled.StrictFor(connectionKey)
}

// centralEntities returns central-added entities for a connection.
func centralEntities(connectionKey string) map[string]bool {
	compiled, ok := centralCompiled()
	if !ok {
		return nil
	}
	return compiled.EntitiesFor(connectionKey)
}

// centralSuppressed reports whether a span may be suppressed by
// central ignored_entities/allow_list: only when the entity is not
// part of the local floor (centralAdded) — local masking is never
// suppressed centrally.
func centralSuppressed(entity, value string, localFloor bool) bool {
	if localFloor {
		return false
	}
	compiled, ok := centralCompiled()
	if !ok {
		return false
	}
	if compiled.Ignored[strings.ToUpper(strings.TrimSpace(entity))] {
		return true
	}
	return compiled.AllowList[value]
}

// centralStrategyOp returns the anonymizer op for the strongest of
// the local op and the central strategy for entity, or nil when the
// local anonymizers already win / no central strategy applies. The
// implicit default redact is not an operator floor choice: when no
// explicit local op covers the entity, the central strategy applies
// as configured. Against an explicit local op, strongest wins, so
// central can never weaken a locally configured strategy.
func centralStrategyOp(anonymizers map[string]any, explicit bool, connectionKey, entity string) map[string]any {
	compiled, ok := centralCompiled()
	if !ok {
		return nil
	}
	strategy, ok := compiled.StrategyFor(connectionKey, entity)
	if !ok || strategy == "" {
		return nil
	}
	if explicit {
		if _, covered := anonymizers[entity]; covered || anonymizers["DEFAULT"] != nil {
			if fleet.StrategyStrength(strategy) <= localOpStrength(anonymizers, entity) {
				return nil
			}
		}
	}
	return Strategy{Kind: strategy}.AnonymizerOp(entity)
}

// localOpStrength rates the local anonymizer op for entity
// (entity-specific, else DEFAULT, else redact default).
func localOpStrength(anonymizers map[string]any, entity string) int {
	op, _ := anonymizers[entity].(map[string]any)
	if op == nil {
		op, _ = anonymizers["DEFAULT"].(map[string]any)
	}
	if op == nil {
		return fleet.StrategyStrength("redact")
	}
	if s, marked, err := strategyFromOp(op); marked {
		if err != nil {
			return fleet.StrategyStrength("redact")
		}
		return fleet.StrategyStrength(s.kind())
	}
	switch op["type"] {
	case "replace", "redact":
		return fleet.StrategyStrength("redact")
	case "hash":
		return fleet.StrategyStrength("hash")
	case "mask":
		return fleet.StrategyStrength("partial")
	}
	return fleet.StrategyStrength("redact")
}

// replacementWithCentral applies the strongest local/central
// strategy for one detected value.
func replacementWithCentral(anonymizers map[string]any, explicit bool, connectionKey, entity, value string) string {
	if op := centralStrategyOp(anonymizers, explicit, connectionKey, entity); op != nil {
		return applyAnonymizerOp(map[string]any{entity: op}, entity, value)
	}
	return applyAnonymizerOp(anonymizers, entity, value)
}

// anonymizersWithCentral returns a copy of anonymizers with central
// strategy ops installed where they are stronger than local. Marked
// strategy ops are applied locally by the remote path, so a central
// hash/partial/mask never reaches a remote anonymize service.
func anonymizersWithCentral(anonymizers map[string]any, explicit bool, connectionKey string) map[string]any {
	compiled, ok := centralCompiled()
	if !ok || (len(compiled.Strategies) == 0 && len(compiled.Scoped) == 0) {
		return anonymizers
	}
	out := make(map[string]any, len(anonymizers)+len(compiled.Strategies))
	for k, v := range anonymizers {
		out[k] = v
	}
	entities := map[string]bool{}
	for entity := range compiled.Strategies {
		entities[entity] = true
	}
	for _, rule := range compiled.Scoped {
		for _, entity := range rule.Entities {
			entities[entity] = true
		}
	}
	for entity := range entities {
		if op := centralStrategyOp(anonymizers, explicit, connectionKey, entity); op != nil {
			out[entity] = op
		}
	}
	return out
}

// centralColumnStrategy returns the mandatory whole-value strategy
// for a column name (case-insensitive; also matches the leaf of a
// dotted path), if central config names it.
func centralColumnStrategy(connectionKey, name string) (string, bool) {
	compiled, ok := centralCompiled()
	if !ok || len(compiled.ColumnStrategies) == 0 {
		return "", false
	}
	key := strings.ToLower(strings.TrimSpace(name))
	if strategy, ok := compiled.ColumnStrategyFor(connectionKey, key); ok {
		return strategy, true
	}
	if i := strings.LastIndex(key, "."); i >= 0 {
		return compiled.ColumnStrategyFor(connectionKey, key[i+1:])
	}
	return "", false
}

// maskMandatoryColumns applies central mandatory whole-value column
// masks in place and reports which columns were masked (callers skip
// detector analysis for them: mandatory values are never sent to a
// detector). Applies to text columns regardless of free-text typing
// or length; NULL stays NULL.
func maskMandatoryColumns(connectionKey string, cols []Column, row [][]byte) []bool {
	masked := make([]bool, len(row))
	for i := range row {
		if i >= len(cols) || row[i] == nil || !cols[i].Text {
			continue
		}
		name := cols[i].Name
		if cols[i].Path != "" {
			name = cols[i].Path
		}
		strategy, ok := centralColumnStrategy(connectionKey, name)
		if !ok {
			continue
		}
		row[i] = []byte(Strategy{Kind: strategy}.Apply("DEFAULT", string(row[i])))
		masked[i] = true
	}
	return masked
}

// centralRecognizerSpans runs central recognizer patterns/deny lists
// over text in-process. localFloorEntities are never suppressed by
// central ignored/allow-list; recognizer entities are central-added
// unless also local.
func centralRecognizerSpans(text string, localFloor map[string]bool) []detectedSpan {
	compiled, ok := centralCompiled()
	if !ok {
		return nil
	}
	var spans []detectedSpan
	for _, rec := range compiled.Recognizers {
		entity := "DEFAULT"
		if len(rec.Entities) > 0 {
			entity = rec.Entities[0]
		}
		for i, re := range rec.Patterns {
			score := 0.85
			if i < len(rec.Scores) && rec.Scores[i] > 0 {
				score = rec.Scores[i]
			}
			for _, loc := range re.FindAllStringIndex(text, -1) {
				if loc[0] >= loc[1] {
					continue
				}
				v := text[loc[0]:loc[1]]
				if centralSuppressed(entity, v, localFloor[entity]) {
					continue
				}
				spans = append(spans, detectedSpan{EntityType: entity, Start: loc[0], End: loc[1], Score: score})
			}
		}
		for _, deny := range rec.DenyList {
			if deny == "" {
				continue
			}
			for from := 0; ; {
				i := strings.Index(text[from:], deny)
				if i < 0 {
					break
				}
				start := from + i
				if !centralSuppressed(entity, deny, localFloor[entity]) {
					spans = append(spans, detectedSpan{EntityType: entity, Start: start, End: start + len(deny), Score: 1})
				}
				from = start + len(deny)
			}
		}
	}
	return spans
}

// mergeSpans sorts spans earliest-first (longer wins on overlap) and
// drops overlaps, matching Local.detectErr ordering.
func mergeSpans(spans []detectedSpan) []detectedSpan {
	sort.SliceStable(spans, func(i, j int) bool {
		if spans[i].Start != spans[j].Start {
			return spans[i].Start < spans[j].Start
		}
		return spans[i].End > spans[j].End
	})
	out := spans[:0]
	end := -1
	for _, s := range spans {
		if s.Start < end || s.Start >= s.End {
			continue
		}
		out = append(out, s)
		end = s.End
	}
	return out
}

// FleetGateMasker turns masking on when local mode is off but a
// central config has been applied: central policy tightens over the
// off floor, so the inner (central-only) detector runs. With no
// central config applied it is a passthrough, preserving explicit
// local opt-out in standalone/OSS operation.
type FleetGateMasker struct {
	inner *Local
}

// NewFleetGateMasker wraps a central-only Local detector (built with
// NoDefaultEntities so only central-added masking applies).
func NewFleetGateMasker(inner *Local) *FleetGateMasker {
	return &FleetGateMasker{inner: inner}
}

// MaskRow implements Masker.
func (g *FleetGateMasker) MaskRow(ctx context.Context, cols []Column, row [][]byte) ([][]byte, error) {
	if _, ok := centralCompiled(); !ok {
		return row, nil
	}
	return g.inner.MaskRow(ctx, cols, row)
}
