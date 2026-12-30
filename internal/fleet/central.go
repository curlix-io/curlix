package fleet

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strings"

	"github.com/curlix-io/curlix/internal/secretref"
)

// Full central masking config: the control plane serves one effective
// object (core + extended sections). Every field here is policy only.
// Customer endpoints and secret values never travel central; the sole
// exception is SecretRefs (purpose -> store path reference only),
// resolved customer-side by this process. Validation is fail-closed:
// any invalid field rejects the whole pulled config and the last good
// overlay keeps applying. Enforcement (internal/mask) is tighten-only
// over the local YAML floor: central can add masking, never remove or
// weaken what YAML set.

// ResourceOverride tightens masking for one named resource/connection.
type ResourceOverride struct {
	MaskEntities []string `json:"mask_entities"`
	MaskMode     string   `json:"mask_mode,omitempty"`
}

// FieldRule names PII fields of one driver/database/object.
type FieldRule struct {
	Driver             string         `json:"driver"`
	DatabaseName       string         `json:"database_name"`
	ObjectName         string         `json:"object_name"`
	ScopeType          string         `json:"scope_type,omitempty"`
	RedactionEnabled   *bool          `json:"redaction_enabled,omitempty"`
	PIIFields          map[string]any `json:"pii_fields,omitempty"`
	JSONPathPII        []string       `json:"jsonpath_pii,omitempty"`
	DiscoveredFields   map[string]any `json:"discovered_fields,omitempty"`
	Source             string         `json:"source,omitempty"`
	ValueShapeRequired *bool          `json:"value_shape_required,omitempty"`
	ContractID         string         `json:"contract_id,omitempty"`
	Description        string         `json:"description,omitempty"`
}

// DetectionRule is one named masking rule.
type DetectionRule struct {
	Name                 string   `json:"name"`
	Description          string   `json:"description,omitempty"`
	MatchBy              string   `json:"match_by,omitempty"`
	Preset               string   `json:"preset,omitempty"`
	Strategy             string   `json:"strategy,omitempty"`
	ColumnNames          []string `json:"column_names,omitempty"`
	EntityBundleName     string   `json:"entity_bundle_name,omitempty"`
	SupportedEntityTypes []string `json:"supported_entity_types,omitempty"`
	RecognizerNames      []string `json:"recognizer_names,omitempty"`
	ScoreThreshold       *float64 `json:"score_threshold,omitempty"`
	ConnectionIDs        []string `json:"connection_ids,omitempty"`
	DeliveryMode         string   `json:"delivery_mode,omitempty"`
}

// RecognizerPattern is one regex pattern of a custom recognizer.
type RecognizerPattern struct {
	Name  string   `json:"name,omitempty"`
	Regex string   `json:"regex"`
	Score *float64 `json:"score,omitempty"`
}

// Recognizer is a custom recognizer definition (policy, not endpoint).
type Recognizer struct {
	Name              string              `json:"name"`
	SupportedEntity   string              `json:"supported_entity,omitempty"`
	SupportedEntities []string            `json:"-"`
	Patterns          []RecognizerPattern `json:"patterns,omitempty"`
	DenyList          []string            `json:"deny_list,omitempty"`
	Language          string              `json:"supported_language,omitempty"`
	Context           []string            `json:"context,omitempty"`
}

// UnmarshalJSON accepts supported_entities as a string or a list
// (both shapes exist in recognizer definitions).
func (r *Recognizer) UnmarshalJSON(data []byte) error {
	type plain Recognizer
	var p plain
	if err := json.Unmarshal(data, &p); err != nil {
		return err
	}
	// The plain unmarshal above already proved data is a JSON object,
	// so decoding the raw field map cannot fail.
	var raw map[string]json.RawMessage
	_ = json.Unmarshal(data, &raw)
	if v, ok := raw["supported_entities"]; ok {
		var list []string
		if err := json.Unmarshal(v, &list); err == nil {
			p.SupportedEntities = list
		} else {
			var one string
			if err := json.Unmarshal(v, &one); err != nil {
				return fmt.Errorf("fleet config: recognizer supported_entities must be a string or list")
			}
			if strings.TrimSpace(one) != "" {
				p.SupportedEntities = []string{one}
			}
		}
	}
	if p.Language == "" {
		if v, ok := raw["language"]; ok {
			_ = json.Unmarshal(v, &p.Language)
		}
	}
	*r = Recognizer(p)
	return nil
}

// Entities returns the entity types this recognizer detects.
func (r Recognizer) Entities() []string {
	out := append([]string(nil), r.SupportedEntities...)
	if strings.TrimSpace(r.SupportedEntity) != "" {
		out = append(out, r.SupportedEntity)
	}
	return unionNormalized(out, nil, strings.ToUpper)
}

// EntityBundle is a named entity-type bundle.
type EntityBundle struct {
	Name        string   `json:"name"`
	EntityTypes []string `json:"entity_types,omitempty"`
}

var (
	languagePattern  = regexp.MustCompile(`^[a-z]{2,3}(-[A-Za-z]{2,4})?$`)
	secretRefPurpose = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
	rulePresets      = map[string][]string{
		"custom":      {},
		"common_pii":  {"EMAIL_ADDRESS", "PHONE_NUMBER", "PERSON", "US_SSN", "DATE_TIME"},
		"contact":     {"EMAIL_ADDRESS", "PHONE_NUMBER", "LOCATION"},
		"financial":   {"CREDIT_CARD", "IBAN_CODE", "US_BANK_NUMBER", "CRYPTO"},
		"identifiers": {"US_SSN", "IP_ADDRESS", "MEDICAL_LICENSE"},
		"health":      {"PERSON", "MEDICAL_LICENSE", "DATE_TIME"},
	}
	columnRuleSections = map[string]bool{"pii": true, "non_pii": true, "sql_pii": true, "sql_non_pii": true}
)

// StrategyStrength orders masking strategies strongest first:
// redact > hash > mask > partial. Unknown = -1.
func StrategyStrength(strategy string) int {
	switch strings.ToLower(strings.TrimSpace(strategy)) {
	case "redact":
		return 3
	case "hash":
		return 2
	case "mask":
		return 1
	case "partial":
		return 0
	}
	return -1
}

func checkText(field, value string, limit int, required bool) error {
	v := strings.TrimSpace(value)
	if required && v == "" {
		return fmt.Errorf("fleet config: %s is required", field)
	}
	if len(v) > limit {
		return fmt.Errorf("fleet config: %s exceeds %d characters", field, limit)
	}
	for _, ch := range v {
		if ch < 32 || ch == 127 {
			return fmt.Errorf("fleet config: %s contains control characters", field)
		}
	}
	return nil
}

func checkList(field string, values []string, limit int) error {
	if len(values) > limit {
		return fmt.Errorf("fleet config: %s has too many entries (max %d)", field, limit)
	}
	for _, v := range values {
		if err := checkText(field+" entry", v, 512, true); err != nil {
			return err
		}
	}
	return nil
}

func checkScore(field string, v *float64) error {
	if v == nil {
		return nil
	}
	if math.IsNaN(*v) || math.IsInf(*v, 0) || *v < 0 || *v > 1 {
		return fmt.Errorf("fleet config: %s must be between 0 and 1", field)
	}
	return nil
}

func checkMaskMode(field, mode string) error {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", "strict", "best-effort":
		return nil
	}
	return fmt.Errorf("fleet config: %s must be strict or best-effort", field)
}

// validateCentralFull validates the extended sections. Called by
// ValidateCentral; any error rejects the whole config.
func validateCentralFull(c CentralConfig) error {
	if err := checkText("name", c.Name, 120, false); err != nil {
		return err
	}
	if err := checkText("description", c.Description, 500, false); err != nil {
		return err
	}
	if err := checkMaskMode("mask_mode", c.MaskMode); err != nil {
		return err
	}
	if err := checkScore("default_score_threshold", c.DefaultScoreThreshold); err != nil {
		return err
	}
	if c.Language != "" && !languagePattern.MatchString(c.Language) {
		return errors.New("fleet config: language is invalid")
	}
	for field, list := range map[string][]string{
		"mask_entities": c.MaskEntities, "deny_words": c.DenyWords,
		"ignored_entities": c.IgnoredEntities, "allow_list": c.AllowList,
		"attribute_ids": c.AttributeIDs,
	} {
		limit := 512
		if field == "ignored_entities" {
			limit = 128
		}
		if field == "allow_list" || field == "attribute_ids" {
			limit = 256
		}
		if err := checkList(field, list, limit); err != nil {
			return err
		}
	}
	if len(c.ResourceOverrides) > 512 {
		return errors.New("fleet config: resource_overrides has too many entries")
	}
	for name, ov := range c.ResourceOverrides {
		if err := checkText("resource_overrides key", name, 512, true); err != nil {
			return err
		}
		if err := checkMaskMode("resource_overrides mask_mode", ov.MaskMode); err != nil {
			return err
		}
		if err := checkList("resource_overrides mask_entities", ov.MaskEntities, 128); err != nil {
			return err
		}
	}
	if err := validateColumnRules("column_rules", c.ColumnRules); err != nil {
		return err
	}
	if len(c.ColumnRuleScopes) > 128 {
		return errors.New("fleet config: column_rule_scopes has too many entries")
	}
	for scope, sections := range c.ColumnRuleScopes {
		if err := checkText("column_rule_scopes key", scope, 128, true); err != nil {
			return err
		}
		if err := validateColumnRules("column_rule_scopes."+scope, sections); err != nil {
			return err
		}
	}
	if len(c.FieldRules) > 2000 {
		return errors.New("fleet config: field_rules has too many entries")
	}
	for _, fr := range c.FieldRules {
		if err := checkText("field rule driver", fr.Driver, 64, true); err != nil {
			return err
		}
		if err := checkText("field rule database_name", fr.DatabaseName, 128, true); err != nil {
			return err
		}
		if err := checkText("field rule object_name", fr.ObjectName, 128, true); err != nil {
			return err
		}
		switch strings.ToLower(strings.TrimSpace(fr.ScopeType)) {
		case "", "collection", "table":
		default:
			return errors.New("fleet config: field rule scope_type must be collection or table")
		}
		switch strings.ToLower(strings.TrimSpace(fr.Source)) {
		case "", "platform", "org", "discovered":
		default:
			return errors.New("fleet config: field rule source is invalid")
		}
		if err := checkList("field rule jsonpath_pii", fr.JSONPathPII, 512); err != nil {
			return err
		}
		if len(fr.PIIFields) > 512 || len(fr.DiscoveredFields) > 512 {
			return errors.New("fleet config: field rule pii_fields has too many entries")
		}
		if (fr.RedactionEnabled == nil || *fr.RedactionEnabled) && len(fr.PIIFields) == 0 && len(fr.JSONPathPII) == 0 {
			return errors.New("fleet config: redaction_enabled field rule must define pii_fields or jsonpath_pii")
		}
	}
	if len(c.Recognizers) > 256 {
		return errors.New("fleet config: recognizers has too many entries")
	}
	recNames := map[string]bool{}
	for _, rec := range c.Recognizers {
		if err := checkText("recognizer name", rec.Name, 128, true); err != nil {
			return err
		}
		key := strings.ToLower(strings.TrimSpace(rec.Name))
		if recNames[key] {
			return fmt.Errorf("fleet config: duplicate recognizer name %q", rec.Name)
		}
		recNames[key] = true
		if len(rec.Patterns) == 0 && len(rec.DenyList) == 0 {
			return fmt.Errorf("fleet config: recognizer %q needs patterns or deny_list", rec.Name)
		}
		if len(rec.Patterns) > 64 {
			return fmt.Errorf("fleet config: recognizer %q patterns has too many entries", rec.Name)
		}
		for _, p := range rec.Patterns {
			if err := checkText("recognizer pattern regex", p.Regex, 1024, true); err != nil {
				return err
			}
			if _, err := regexp.Compile(p.Regex); err != nil {
				return fmt.Errorf("fleet config: recognizer %q pattern regex is invalid", rec.Name)
			}
			if err := checkScore("recognizer pattern score", p.Score); err != nil {
				return err
			}
		}
		if err := checkList("recognizer deny_list", rec.DenyList, 1024); err != nil {
			return err
		}
		if err := checkList("recognizer supported_entities", rec.Entities(), 128); err != nil {
			return err
		}
	}
	if len(c.EntityBundles) > 256 {
		return errors.New("fleet config: entity_bundles has too many entries")
	}
	bundleNames := map[string]bool{}
	for _, b := range c.EntityBundles {
		if err := checkText("entity bundle name", b.Name, 128, true); err != nil {
			return err
		}
		key := strings.ToLower(strings.TrimSpace(b.Name))
		if bundleNames[key] {
			return fmt.Errorf("fleet config: duplicate entity bundle name %q", b.Name)
		}
		bundleNames[key] = true
		if err := checkList("entity bundle entity_types", b.EntityTypes, 128); err != nil {
			return err
		}
	}
	if len(c.DetectionRules) > 256 {
		return errors.New("fleet config: detection_rules has too many entries")
	}
	ruleNames := map[string]bool{}
	for _, rule := range c.DetectionRules {
		if err := checkText("detection rule name", rule.Name, 128, true); err != nil {
			return err
		}
		key := strings.ToLower(strings.TrimSpace(rule.Name))
		if ruleNames[key] {
			return fmt.Errorf("fleet config: duplicate detection rule name %q", rule.Name)
		}
		ruleNames[key] = true
		if rule.Strategy != "" && StrategyStrength(rule.Strategy) < 0 {
			return fmt.Errorf("fleet config: detection rule %q strategy must be redact, mask, partial, or hash", rule.Name)
		}
		matchBy := strings.ToLower(strings.TrimSpace(rule.MatchBy))
		switch matchBy {
		case "", "detected_entities", "column_name", "recognizer":
		default:
			return fmt.Errorf("fleet config: detection rule %q match_by is invalid", rule.Name)
		}
		preset := strings.ToLower(strings.TrimSpace(rule.Preset))
		if preset == "" {
			preset = "custom"
		}
		if _, ok := rulePresets[preset]; !ok {
			return fmt.Errorf("fleet config: detection rule %q preset is invalid", rule.Name)
		}
		switch strings.ToLower(strings.TrimSpace(rule.DeliveryMode)) {
		case "", "manual", "api_push":
		default:
			return fmt.Errorf("fleet config: detection rule %q delivery_mode is invalid", rule.Name)
		}
		if err := checkScore("detection rule score_threshold", rule.ScoreThreshold); err != nil {
			return err
		}
		for field, list := range map[string][]string{
			"column_names": rule.ColumnNames, "supported_entity_types": rule.SupportedEntityTypes,
			"recognizer_names": rule.RecognizerNames, "connection_ids": rule.ConnectionIDs,
		} {
			if err := checkList("detection rule "+field, list, 512); err != nil {
				return err
			}
		}
		for _, ref := range rule.RecognizerNames {
			if !recNames[strings.ToLower(strings.TrimSpace(ref))] {
				return fmt.Errorf("fleet config: detection rule %q references unknown recognizer %q", rule.Name, ref)
			}
		}
		if rule.EntityBundleName != "" && len(bundleNames) > 0 &&
			!bundleNames[strings.ToLower(strings.TrimSpace(rule.EntityBundleName))] {
			return fmt.Errorf("fleet config: detection rule %q references unknown entity bundle", rule.Name)
		}
		entities := ruleEntityTypes(c, rule)
		effectiveMatch := matchBy
		if effectiveMatch == "" {
			effectiveMatch = inferMatchBy(rule, entities)
		}
		switch effectiveMatch {
		case "detected_entities":
			if len(entities) == 0 {
				return fmt.Errorf("fleet config: detection rule %q matches by detected entities but selects no entity types", rule.Name)
			}
		case "column_name":
			if len(rule.ColumnNames) == 0 {
				return fmt.Errorf("fleet config: detection rule %q matches by column name but names no columns", rule.Name)
			}
		case "recognizer":
			if len(rule.RecognizerNames) == 0 {
				return fmt.Errorf("fleet config: detection rule %q matches by recognizer but references none", rule.Name)
			}
		}
	}
	if len(c.SecretRefs) > 32 {
		return errors.New("fleet config: secret_refs has too many entries")
	}
	for purpose, ref := range c.SecretRefs {
		if !secretRefPurpose.MatchString(purpose) {
			return errors.New("fleet config: secret_refs purposes must be lowercase names like masking_llm")
		}
		if len(ref) > 512 || strings.Contains(ref, "..") {
			return fmt.Errorf("fleet config: secret_refs.%s must be a reference only", purpose)
		}
		if _, _, err := secretref.ParseCentralRef(ref); err != nil {
			return fmt.Errorf("fleet config: secret_refs.%s must be a reference only: ssm:/path, secrets-manager:name#key, vault:path#key, env:NAME, or file:/path", purpose)
		}
	}
	return nil
}

func validateColumnRules(field string, sections map[string]map[string]any) error {
	for section := range sections {
		if !columnRuleSections[section] {
			return fmt.Errorf("fleet config: unsupported %s section %q", field, section)
		}
	}
	return nil
}

func inferMatchBy(rule DetectionRule, entities []string) string {
	if len(rule.RecognizerNames) > 0 && len(entities) == 0 && rule.EntityBundleName == "" {
		return "recognizer"
	}
	if len(rule.ColumnNames) > 0 && len(entities) == 0 {
		return "column_name"
	}
	return "detected_entities"
}

// ruleEntityTypes resolves a rule's entity types: explicit list, else
// preset catalog, plus its named bundle's types.
func ruleEntityTypes(c CentralConfig, rule DetectionRule) []string {
	entities := rule.SupportedEntityTypes
	if len(entities) == 0 {
		preset := strings.ToLower(strings.TrimSpace(rule.Preset))
		entities = rulePresets[preset]
	}
	out := append([]string(nil), entities...)
	for _, b := range c.EntityBundles {
		if rule.EntityBundleName != "" &&
			strings.EqualFold(strings.TrimSpace(b.Name), strings.TrimSpace(rule.EntityBundleName)) {
			out = append(out, b.EntityTypes...)
		}
	}
	return unionNormalized(out, nil, strings.ToUpper)
}

// CompiledRecognizer is a recognizer with compiled patterns.
type CompiledRecognizer struct {
	Name     string
	Entities []string
	Patterns []*regexp.Regexp
	Scores   []float64 // parallel to Patterns; 0 = unset
	DenyList []string
	Strategy string // strongest strategy of rules referencing it; "" = none
}

// Compiled is the precompiled enforcement view of a central config,
// built once at apply time so per-row masking never recompiles.
type Compiled struct {
	Config CentralConfig
	// Entities is every central-added entity type (mask_entities,
	// detection rules, bundles, recognizer entities, NER when
	// enabled), excluding resource-override-only entities.
	Entities map[string]bool
	// ResourceEntities / ResourceStrict are per connection key
	// (lower-cased) tightenings from resource_overrides and
	// detection-rule connection_ids scoping is handled via Rules.
	ResourceEntities map[string]map[string]bool
	ResourceStrict   map[string]bool
	// Strategies maps entity type -> strongest central strategy.
	Strategies map[string]string
	// ColumnStrategies maps lower-cased column name -> strongest
	// mandatory whole-value strategy ("" value means redact).
	ColumnStrategies map[string]string
	Recognizers      []CompiledRecognizer
	// Scoped holds detection rules restricted by connection_ids;
	// they apply only to matching connection keys.
	Scoped    []ScopedRule
	Ignored   map[string]bool
	AllowList map[string]bool
	Strict    bool
}

// ScopedRule is a detection rule restricted to connection ids.
type ScopedRule struct {
	ConnectionIDs []string
	Entities      []string
	Strategy      string
	ColumnNames   []string
	MatchBy       string
}

// CompileCentral builds the enforcement view. The config must have
// passed ValidateCentral; pattern compile errors still fail closed.
func CompileCentral(c CentralConfig) (*Compiled, error) {
	out := &Compiled{
		Config:           c,
		Entities:         map[string]bool{},
		ResourceEntities: map[string]map[string]bool{},
		ResourceStrict:   map[string]bool{},
		Strategies:       map[string]string{},
		ColumnStrategies: map[string]string{},
		Ignored:          map[string]bool{},
		AllowList:        map[string]bool{},
		Strict:           strings.EqualFold(strings.TrimSpace(c.MaskMode), "strict"),
	}
	addEntities := func(list []string) {
		for _, e := range unionNormalized(list, nil, strings.ToUpper) {
			out.Entities[e] = true
		}
	}
	addEntities(c.MaskEntities)
	for _, b := range c.EntityBundles {
		addEntities(b.EntityTypes)
	}
	if c.NEREnabled {
		addEntities([]string{"PERSON", "LOCATION", "ORGANIZATION"})
	}
	for _, e := range unionNormalized(c.IgnoredEntities, nil, strings.ToUpper) {
		out.Ignored[e] = true
	}
	for _, v := range c.AllowList {
		out.AllowList[v] = true
	}
	for name, ov := range c.ResourceOverrides {
		key := strings.ToLower(strings.TrimSpace(name))
		set := map[string]bool{}
		for _, e := range unionNormalized(ov.MaskEntities, nil, strings.ToUpper) {
			set[e] = true
		}
		out.ResourceEntities[key] = set
		if strings.EqualFold(strings.TrimSpace(ov.MaskMode), "strict") {
			out.ResourceStrict[key] = true
		}
	}
	// Recognizer strategies come from referencing detection rules.
	// recStrategyGlobal only collects unscoped rules: a strategy from
	// a connection-scoped rule must not promote to every connection.
	recStrategy := map[string]string{}
	recStrategyGlobal := map[string]string{}
	for _, rule := range c.DetectionRules {
		strategy := strings.ToLower(strings.TrimSpace(rule.Strategy))
		if strategy == "" {
			strategy = "redact"
		}
		entities := ruleEntityTypes(c, rule)
		matchByEarly := strings.ToLower(strings.TrimSpace(rule.MatchBy))
		if matchByEarly == "" {
			matchByEarly = inferMatchBy(rule, entities)
		}
		if len(rule.ConnectionIDs) > 0 {
			out.Scoped = append(out.Scoped, ScopedRule{
				ConnectionIDs: append([]string(nil), rule.ConnectionIDs...),
				Entities:      entities, Strategy: strategy,
				ColumnNames: append([]string(nil), rule.ColumnNames...), MatchBy: matchByEarly,
			})
			for _, ref := range rule.RecognizerNames {
				key := strings.ToLower(strings.TrimSpace(ref))
				if cur, ok := recStrategy[key]; !ok || StrategyStrength(strategy) > StrategyStrength(cur) {
					recStrategy[key] = strategy
				}
			}
			continue
		}
		addEntities(entities)
		for _, e := range entities {
			if StrategyStrength(strategy) > StrategyStrength(out.Strategies[e]) || out.Strategies[e] == "" {
				if _, exists := out.Strategies[e]; !exists || StrategyStrength(strategy) > StrategyStrength(out.Strategies[e]) {
					out.Strategies[e] = strategy
				}
			}
		}
		matchBy := strings.ToLower(strings.TrimSpace(rule.MatchBy))
		if matchBy == "" {
			matchBy = inferMatchBy(rule, entities)
		}
		if matchBy == "column_name" {
			for _, col := range rule.ColumnNames {
				out.addColumn(col, strategy)
			}
		}
		for _, ref := range rule.RecognizerNames {
			key := strings.ToLower(strings.TrimSpace(ref))
			if cur, ok := recStrategy[key]; !ok || StrategyStrength(strategy) > StrategyStrength(cur) {
				recStrategy[key] = strategy
			}
			if cur, ok := recStrategyGlobal[key]; !ok || StrategyStrength(strategy) > StrategyStrength(cur) {
				recStrategyGlobal[key] = strategy
			}
		}
	}
	for _, rec := range c.Recognizers {
		cr := CompiledRecognizer{
			Name:     rec.Name,
			Entities: rec.Entities(),
			DenyList: append([]string(nil), rec.DenyList...),
			Strategy: recStrategy[strings.ToLower(strings.TrimSpace(rec.Name))],
		}
		addEntities(cr.Entities)
		globalStrategy := recStrategyGlobal[strings.ToLower(strings.TrimSpace(rec.Name))]
		for _, e := range cr.Entities {
			if globalStrategy != "" {
				if cur, ok := out.Strategies[e]; !ok || StrategyStrength(globalStrategy) > StrategyStrength(cur) {
					out.Strategies[e] = globalStrategy
				}
			}
		}
		for _, p := range rec.Patterns {
			re, err := regexp.Compile(p.Regex)
			if err != nil {
				return nil, fmt.Errorf("fleet config: recognizer %q pattern regex is invalid", rec.Name)
			}
			cr.Patterns = append(cr.Patterns, re)
			score := 0.0
			if p.Score != nil {
				score = *p.Score
			}
			cr.Scores = append(cr.Scores, score)
		}
		out.Recognizers = append(out.Recognizers, cr)
	}
	collectColumnRules(out, c.ColumnRules)
	for _, sections := range c.ColumnRuleScopes {
		// Attribute/scope selection is not known customer-side;
		// applying every scope tightens (more masking), never loosens.
		collectColumnRules(out, sections)
	}
	for _, fr := range c.FieldRules {
		if fr.RedactionEnabled != nil && !*fr.RedactionEnabled {
			continue
		}
		for field := range fr.PIIFields {
			out.addColumn(leafName(field), "redact")
		}
		for _, pattern := range fr.JSONPathPII {
			out.addColumn(leafName(pattern), "redact")
		}
	}
	return out, nil
}

func (c *Compiled) addColumn(name, strategy string) {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" {
		return
	}
	if strategy == "" {
		strategy = "redact"
	}
	if cur, ok := c.ColumnStrategies[name]; !ok || StrategyStrength(strategy) > StrategyStrength(cur) {
		c.ColumnStrategies[name] = strategy
	}
}

// leafName extracts the leaf field name from a JSONPath-ish pattern
// ("$..payment_token" -> "payment_token", "a.b.email" -> "email").
func leafName(pattern string) string {
	p := strings.TrimSpace(pattern)
	p = strings.TrimPrefix(p, "$")
	p = strings.TrimLeft(p, ".")
	if i := strings.LastIndex(p, "."); i >= 0 {
		p = p[i+1:]
	}
	return strings.Trim(p, "[]'\" ")
}

// collectColumnRules extracts mandatory column names from the pii /
// sql_pii sections. non_pii / sql_non_pii never subtract: central
// config only tightens over the local floor, so a central non-PII
// label cannot unmask a locally masked column.
func collectColumnRules(out *Compiled, sections map[string]map[string]any) {
	for _, section := range []string{"pii", "sql_pii"} {
		body := sections[section]
		for _, key := range []string{
			"direct_pii_field_names", "nested_values_pii_field_names",
			"mandatory_pii_field_names", "sql_pii_fields", "pii_fields",
			"field_names", "columns",
		} {
			for _, name := range stringList(body[key]) {
				out.addColumn(leafName(name), "redact")
			}
		}
		if partial, ok := body["partial_redaction_config"].(map[string]any); ok {
			for _, raw := range partial {
				cfg, ok := raw.(map[string]any)
				if !ok {
					continue
				}
				for _, pattern := range stringList(cfg["patterns"]) {
					out.addColumn(leafName(pattern), "partial")
				}
			}
		}
	}
}

func stringList(v any) []string {
	list, ok := v.([]any)
	if !ok {
		return nil
	}
	var out []string
	for _, item := range list {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// EntitiesFor returns central-added entities for a connection key:
// the global set plus any resource override matching the key (exact,
// case-insensitive; also matches the driver prefix before "__" and
// the role suffix, so overrides may name either).
func (c *Compiled) EntitiesFor(connectionKey string) map[string]bool {
	out := make(map[string]bool, len(c.Entities))
	for e := range c.Entities {
		out[e] = true
	}
	for _, key := range connectionKeys(connectionKey) {
		for e := range c.ResourceEntities[key] {
			out[e] = true
		}
	}
	for _, rule := range c.Scoped {
		if c.scopedMatches(rule, connectionKey) {
			for _, e := range rule.Entities {
				out[e] = true
			}
		}
	}
	return out
}

func (c *Compiled) scopedMatches(rule ScopedRule, connectionKey string) bool {
	keys := connectionKeys(connectionKey)
	for _, id := range rule.ConnectionIDs {
		id = strings.ToLower(strings.TrimSpace(id))
		for _, key := range keys {
			if id == key {
				return true
			}
		}
	}
	return false
}

// StrategyFor returns the strongest central strategy for entity on
// this connection (base rules plus matching scoped rules).
func (c *Compiled) StrategyFor(connectionKey, entity string) (string, bool) {
	entity = strings.ToUpper(strings.TrimSpace(entity))
	best, ok := c.Strategies[entity]
	for _, rule := range c.Scoped {
		if !c.scopedMatches(rule, connectionKey) {
			continue
		}
		for _, e := range rule.Entities {
			if e == entity && (!ok || StrategyStrength(rule.Strategy) > StrategyStrength(best)) {
				best, ok = rule.Strategy, true
			}
		}
	}
	return best, ok
}

// ColumnStrategyFor returns the mandatory column strategy for this
// connection (base plus matching scoped column_name rules).
func (c *Compiled) ColumnStrategyFor(connectionKey, column string) (string, bool) {
	column = strings.ToLower(strings.TrimSpace(column))
	best, ok := c.ColumnStrategies[column]
	for _, rule := range c.Scoped {
		if rule.MatchBy != "column_name" || !c.scopedMatches(rule, connectionKey) {
			continue
		}
		for _, name := range rule.ColumnNames {
			if strings.ToLower(strings.TrimSpace(name)) == column &&
				(!ok || StrategyStrength(rule.Strategy) > StrategyStrength(best)) {
				best, ok = rule.Strategy, true
			}
		}
	}
	return best, ok
}

// StrictFor reports central strict for a connection key.
func (c *Compiled) StrictFor(connectionKey string) bool {
	if c.Strict {
		return true
	}
	for _, key := range connectionKeys(connectionKey) {
		if c.ResourceStrict[key] {
			return true
		}
	}
	return false
}

func connectionKeys(connectionKey string) []string {
	key := strings.ToLower(strings.TrimSpace(connectionKey))
	if key == "" {
		return nil
	}
	keys := []string{key}
	if i := strings.Index(key, "__"); i > 0 {
		keys = append(keys, key[:i], key[i+2:])
	}
	return keys
}

// CurrentCompiled returns the compiled central overlay, if applied.
func CurrentCompiled() (*Compiled, bool) {
	s := applied.Load()
	if s == nil || s.compiled == nil {
		return nil, false
	}
	return s.compiled, true
}

// SortedEntities is a deterministic view for tests/diagnostics.
func (c *Compiled) SortedEntities() []string {
	out := make([]string, 0, len(c.Entities))
	for e := range c.Entities {
		out = append(out, e)
	}
	sort.Strings(out)
	return out
}
