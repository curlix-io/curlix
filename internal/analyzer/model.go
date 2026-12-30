package analyzer

import "context"

// ModelInput is what an optional inference scorer may see: the call
// kind/name, argument key names, and the deterministic floor result.
// Argument values and payloads are never included, so a model running
// outside the customer boundary receives labels only.
type ModelInput struct {
	Kind         string // e.g. "mcp_tool_call", "statement"
	Name         string // tool / operation name
	Resource     string // listener/resource label
	Operation    string // operation label (select, delete, tool name, ...)
	Tables       []string
	ArgumentKeys []string
	Floor        Result
}

// ModelScorer is an optional inference-time risk scorer. It advises
// only: CombineModel never lets it lower the deterministic floor.
type ModelScorer interface {
	ScoreModel(ctx context.Context, in ModelInput) (int, error)
}

// CombineModel folds a model score into the deterministic floor.
// The combined score is max(floor, model): inference can raise risk
// (and therefore hold/block via Thresholds, with a human deciding
// held calls) but can never lower it. A scorer error or an
// out-of-range score fails closed at critical (80) so configured
// thresholds hold or block instead of silently allowing.
func CombineModel(floor Result, modelScore int, err error) Result {
	if err != nil || modelScore < 0 || modelScore > 100 {
		findings := append([]Finding{}, floor.Findings...)
		findings = append(findings, Finding{
			Rule: "model_unavailable", Points: 80,
			Detail: "inference scorer unavailable or invalid; failing closed",
		})
		return raiseTo(floor, 80, findings)
	}
	if modelScore <= floor.Score {
		return floor
	}
	findings := append([]Finding{}, floor.Findings...)
	findings = append(findings, Finding{
		Rule: "model_risk", Points: modelScore,
		Detail: "inference scorer raised the risk score above the rules floor",
	})
	return raiseTo(floor, modelScore, findings)
}

func raiseTo(floor Result, score int, findings []Finding) Result {
	if floor.Score > score {
		score = floor.Score
	}
	return Result{Score: score, Level: levelFor(score), Findings: findings}
}
