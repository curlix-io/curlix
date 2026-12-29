package mask

import "context"

// PreDetectorMasker resolves explicit field policy before probabilistic content detection.
// bypass marks columns whose value must not be passed to later detector or role/default layers.
type PreDetectorMasker interface {
	MaskBeforeDetection(ctx context.Context, cols []Column, row [][]byte) (masked [][]byte, bypass []bool, err error)
}

// PolicyResolver composes non-overridable organization rules with confirmed field-level labels.
// Mandatory organization rules win first; confirmed path/key decisions (including do_not_mask)
// win next. Unlabelled and proposed-only fields remain eligible for the existing detector chain.
type PolicyResolver struct {
	mandatory *Overlay
	paths     *PathOverlay
}

func NewPolicyResolver(mandatory *Overlay, paths *PathOverlay) *PolicyResolver {
	return &PolicyResolver{mandatory: mandatory, paths: paths}
}

// MaskBeforeDetection applies mandatory rules first, then confirmed field decisions. A confirmed
// do_not_mask decision bypasses detection and later role/default overlays without changing bytes.
// Proposed/dismissed labels are not decisions and therefore do not bypass the existing detector.
func (p *PolicyResolver) MaskBeforeDetection(ctx context.Context, cols []Column, row [][]byte) ([][]byte, []bool, error) {
	bypass := make([]bool, len(row))
	if p == nil {
		return row, bypass, nil
	}
	if p.mandatory != nil {
		var matched []bool
		var err error
		row, matched, err = overlayMaskMandatory(p.mandatory, cols, row)
		if err != nil {
			return nil, nil, err
		}
		for i := range matched {
			bypass[i] = matched[i]
		}
	}
	if p.paths != nil {
		var matched []bool
		var err error
		row, matched, err = p.paths.MaskRowWithMatches(ctx, cols, row, bypass)
		if err != nil {
			return nil, nil, err
		}
		for i := range matched {
			bypass[i] = bypass[i] || matched[i]
		}
	}
	return row, bypass, nil
}

// MaskRow makes PolicyResolver usable in a Chain. Chain detects PreDetectorMasker and uses
// MaskBeforeDetection's bypass bitmap; direct callers still receive the resolved row.
func (p *PolicyResolver) MaskRow(ctx context.Context, cols []Column, row [][]byte) ([][]byte, error) {
	masked, _, err := p.MaskBeforeDetection(ctx, cols, row)
	return masked, err
}

var _ Masker = (*PolicyResolver)(nil)
