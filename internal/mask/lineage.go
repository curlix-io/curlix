package mask

import (
	"fmt"
	"strings"
)

// Lineage decision core: the deterministic masking floor for one query
// output, mirroring the decision matrix in the masking PRD. Callers
// supply lineage facts (classified sources, operator, predicate taint);
// this package never parses statements and never sees values. Unknown
// facts fail closed: withhold, never show.

// Decision is the release outcome for one output. Order is strictness:
// Show < Mask < Withhold, so the stricter of two decisions is the max.
type Decision int

const (
	Show Decision = iota
	Mask
	Withhold
)

func (d Decision) String() string {
	switch d {
	case Show:
		return "show"
	case Mask:
		return "mask"
	default:
		return "withhold"
	}
}

// Stricter returns the more restrictive decision (most-restrictive-wins).
func Stricter(a, b Decision) Decision {
	if b > a {
		return b
	}
	return a
}

// AggregatePolicy governs predicate-tainted counts only (allow < mask <
// withhold). Plain counts always show; classified value aggregates
// always mask, under every policy.
type AggregatePolicy string

const (
	AggregateAllow    AggregatePolicy = "allow"
	AggregateMask     AggregatePolicy = "mask"
	AggregateWithhold AggregatePolicy = "withhold"
)

// NormalizeAggregatePolicy fails closed: empty or unknown means mask.
func NormalizeAggregatePolicy(v string) AggregatePolicy {
	switch AggregatePolicy(strings.ToLower(strings.TrimSpace(v))) {
	case AggregateAllow:
		return AggregateAllow
	case AggregateWithhold:
		return AggregateWithhold
	default:
		return AggregateMask
	}
}

func (p AggregatePolicy) decision() Decision {
	switch p {
	case AggregateAllow:
		return Show
	case AggregateWithhold:
		return Withhold
	default:
		return Mask
	}
}

// ResolveAggregatePolicy is strictest-wins over the org floor and every
// role policy: roles can only tighten, never loosen the floor.
func ResolveAggregatePolicy(floor string, roles ...string) AggregatePolicy {
	resolved := NormalizeAggregatePolicy(floor)
	for _, role := range roles {
		if role == "" {
			continue // unset role inherits the floor
		}
		if d := NormalizeAggregatePolicy(role).decision(); d > resolved.decision() {
			resolved = NormalizeAggregatePolicy(role)
		}
	}
	return resolved
}

// OperatorClass labels an operator by what it can leak. No label rule
// means unknown, and unknown withholds.
type OperatorClass int

const (
	OperatorUnknown OperatorClass = iota
	OperatorCountLike
	OperatorValueAggregate
	OperatorTransformInherits
	OperatorDirect
)

var sqlCountLike = map[string]bool{"count": true}

var sqlValueAggregate = map[string]bool{
	"sum": true, "avg": true, "min": true, "max": true,
	"string_agg": true, "array_agg": true, "group_concat": true,
	"json_agg": true, "jsonb_agg": true, "stddev": true,
	"stddev_pop": true, "stddev_samp": true, "variance": true,
	"var_pop": true, "var_samp": true, "bool_and": true,
	"bool_or": true, "every": true, "bit_and": true, "bit_or": true,
	"bit_xor": true, "percentile_cont": true, "percentile_disc": true,
	"mode": true, "corr": true, "covar_pop": true, "covar_samp": true,
	"regr_slope": true, "regr_intercept": true,
}

var sqlTransform = map[string]bool{
	"upper": true, "lower": true, "trim": true, "ltrim": true,
	"rtrim": true, "substring": true, "substr": true, "left": true,
	"right": true, "concat": true, "concat_ws": true, "coalesce": true,
	"nullif": true, "cast": true, "abs": true, "round": true,
	"ceil": true, "ceiling": true, "floor": true, "length": true,
	"char_length": true, "octet_length": true, "replace": true,
	"split_part": true, "initcap": true, "reverse": true,
	"md5": true, "sha256": true, "encode": true, "to_char": true,
	"date_trunc": true, "extract": true, "case": true,
}

// ClassifySQLOperator labels a SQL function/operator name. Window and
// FILTER forms are handled by the caller via OutputFacts flags, since
// they revoke the count exception regardless of the inner operator.
func ClassifySQLOperator(name string) OperatorClass {
	n := strings.ToLower(strings.TrimSpace(name))
	switch {
	case n == "":
		return OperatorDirect
	case sqlCountLike[n]:
		return OperatorCountLike
	case sqlValueAggregate[n]:
		return OperatorValueAggregate
	case sqlTransform[n]:
		return OperatorTransformInherits
	default:
		return OperatorUnknown
	}
}

var mongoValueAggregate = map[string]bool{
	"$sum": true, "$avg": true, "$min": true, "$max": true,
	"$push": true, "$addToSet": true, "$first": true, "$last": true,
	"$stdDevPop": true, "$stdDevSamp": true, "$mergeObjects": true,
	"$accumulator": true, "$median": true, "$percentile": true,
}

var mongoTransform = map[string]bool{
	"$toUpper": true, "$toLower": true, "$trim": true, "$ltrim": true,
	"$rtrim": true, "$substr": true, "$substrBytes": true,
	"$substrCP": true, "$concat": true, "$ifNull": true,
	"$convert": true, "$toString": true, "$abs": true, "$ceil": true,
	"$floor": true, "$round": true, "$strLenBytes": true,
	"$strLenCP": true, "$split": true, "$replaceOne": true,
	"$replaceAll": true, "$dateToString": true, "$year": true,
	"$month": true, "$dayOfMonth": true, "$cond": true,
	"$switch": true, "$add": true, "$subtract": true,
	"$multiply": true, "$divide": true, "$mod": true,
}

// ClassifyMongoOperator labels a Mongo accumulator/expression operator.
// $sum is count-like only as {$sum: 1}; $sum over a field is a value
// aggregate. literalOne reports that exact shape.
func ClassifyMongoOperator(name string, literalOne bool) OperatorClass {
	n := strings.TrimSpace(name)
	switch {
	case n == "$count":
		return OperatorCountLike
	case n == "$sum" && literalOne:
		return OperatorCountLike
	case mongoValueAggregate[n]:
		return OperatorValueAggregate
	case mongoTransform[n]:
		return OperatorTransformInherits
	default:
		return OperatorUnknown
	}
}

// OutputFacts are the lineage facts for one output. ClassifiedSources
// names the classified source columns the value derives from (for a
// count, the counted column is not a source: cardinality leaks no
// value). MixedClassified marks a classified term outside a count,
// e.g. COUNT(*) + salary.
type OutputFacts struct {
	Operator         OperatorClass
	Classified       bool
	MixedClassified  bool
	PredicateTainted bool // classified WHERE/GROUP/HAVING/join/order, $match, $group _id
	WindowOrFilter   bool // FILTER / OVER: outside the aggregate exception
	Unknown          bool // unknown lineage, unparseable, unknown stage
}

// Reason codes are counts-only telemetry: no values, no column names.
const (
	ReasonPlainCount       = "plain_count"
	ReasonTaintedCount     = "tainted_count_policy"
	ReasonValueAggregate   = "classified_value_aggregate"
	ReasonClassifiedSource = "classified_source"
	ReasonMixedCount       = "mixed_count_classified"
	ReasonWindowFilter     = "window_filter_count"
	ReasonUnknown          = "unknown_withhold"
	ReasonUnclassified     = "unclassified"
	ReasonStarKnown        = "star_known_columns"
	ReasonStarUnknown      = "star_unknown_relation"
)

// DecideOutput applies the decision matrix to one output.
func DecideOutput(f OutputFacts, policy AggregatePolicy) (Decision, string) {
	if f.Unknown || f.Operator == OperatorUnknown {
		return Withhold, ReasonUnknown
	}
	if f.Operator == OperatorCountLike {
		switch {
		case f.MixedClassified:
			return Mask, ReasonMixedCount
		case f.WindowOrFilter:
			return Mask, ReasonWindowFilter
		case f.PredicateTainted:
			return NormalizeAggregatePolicy(string(policy)).decision(), ReasonTaintedCount
		default:
			return Show, ReasonPlainCount
		}
	}
	if f.Classified || f.MixedClassified {
		if f.Operator == OperatorValueAggregate {
			return Mask, ReasonValueAggregate
		}
		return Mask, ReasonClassifiedSource
	}
	return Show, ReasonUnclassified
}

// StarOutput is one expanded star column with its decision.
type StarOutput struct {
	Column   string
	Decision Decision
	Reason   string
}

// ExpandStar expands SELECT * only when the full column list is known:
// classified columns mask, the rest show (entity scrub stays the
// backstop). An unknown relation withholds as a single output.
func ExpandStar(knownColumns []string, classified map[string]bool) []StarOutput {
	if len(knownColumns) == 0 {
		return []StarOutput{{Column: "*", Decision: Withhold, Reason: ReasonStarUnknown}}
	}
	out := make([]StarOutput, 0, len(knownColumns))
	for _, col := range knownColumns {
		if classified[strings.ToLower(col)] {
			out = append(out, StarOutput{col, Mask, ReasonStarKnown})
		} else {
			out = append(out, StarOutput{col, Show, ReasonStarKnown})
		}
	}
	return out
}

// Bounds are admin-set inference/aggregate limits from curlix.yaml.
// They are never machine-edited; learned state lives in the overlay.
// Zero values mean "not configured" for the numeric bounds.
type Bounds struct {
	AggregatePolicy     string // floor for tainted counts
	SmallGroupK         int    // suppress counts below k (0 = off)
	AggregateBudget     int    // tainted counts per window (0 = off)
	ShadowEnabled       bool   // shadow inference reports, changes nothing
	AllowModelLoosening bool   // must stay false: loosening is never model-decided
}

// Validate rejects negative bounds and any model-loosening bound.
func (b Bounds) Validate() error {
	if b.SmallGroupK < 0 {
		return fmt.Errorf("masking.bounds.smallGroupK must be >= 0")
	}
	if b.AggregateBudget < 0 {
		return fmt.Errorf("masking.bounds.aggregateBudget must be >= 0")
	}
	if b.AllowModelLoosening {
		return fmt.Errorf("masking.bounds.allowModelLoosening must be false: loosening is never decided by a model")
	}
	if p := strings.ToLower(strings.TrimSpace(b.AggregatePolicy)); p != "" &&
		p != string(AggregateAllow) && p != string(AggregateMask) && p != string(AggregateWithhold) {
		return fmt.Errorf("masking.aggregateCountPolicy must be allow, mask, or withhold")
	}
	return nil
}

// SuppressSmallGroup reports whether a released count falls below the
// configured small-group threshold and must be suppressed/bucketed.
func (b Bounds) SuppressSmallGroup(count int64) bool {
	return b.SmallGroupK > 0 && count < int64(b.SmallGroupK)
}

// BudgetDecision tightens once the per-window tainted-count budget is
// exhausted: differencing reconstruction is bounded by withholding.
func (b Bounds) BudgetDecision(usedInWindow int) (Decision, bool) {
	if b.AggregateBudget > 0 && usedInWindow >= b.AggregateBudget {
		return Withhold, true
	}
	return Show, false
}

// ShadowReport is the outcome of comparing a shadow inference verdict
// with the deterministic floor. Shadow changes no outcome; the report
// only splits disagreement into tighten vs loosen for calibration.
type ShadowReport struct {
	Effective    Decision
	Disagreement string // none | tighten | loosen
}

// EvaluateShadow keeps the floor decision always. A shadow verdict that
// would loosen is reported, never applied.
func EvaluateShadow(floor, shadow Decision) ShadowReport {
	switch {
	case shadow > floor:
		return ShadowReport{floor, "tighten"}
	case shadow < floor:
		return ShadowReport{floor, "loosen"}
	default:
		return ShadowReport{floor, "none"}
	}
}

// ApplyTightenOnly is asymmetric learning: a learned proposal may
// tighten the floor immediately; a loosening proposal is ignored until
// it passes the deterministic/calibrated gate outside this package.
func ApplyTightenOnly(floor, proposed Decision) Decision {
	return Stricter(floor, proposed)
}
