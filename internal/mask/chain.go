package mask

import "context"

// Chain applies maskers in order (e.g. the remote masker, then the column overlay). The first
// error short-circuits. Nil maskers are skipped.
type Chain struct {
	maskers []Masker
}

// NewChain composes maskers left-to-right.
func NewChain(maskers ...Masker) *Chain {
	out := make([]Masker, 0, len(maskers))
	for _, m := range maskers {
		if m != nil {
			out = append(out, m)
		}
	}
	return &Chain{maskers: out}
}

// MaskRow implements Masker.
func (c *Chain) MaskRow(ctx context.Context, cols []Column, row [][]byte) ([][]byte, error) {
	effectiveCols := cols
	var err error
	for _, m := range c.maskers {
		if pre, ok := m.(PreDetectorMasker); ok {
			var bypass []bool
			row, bypass, err = pre.MaskBeforeDetection(ctx, effectiveCols, row)
			if err != nil {
				return row, err
			}
			if len(bypass) > 0 {
				effectiveCols = append([]Column(nil), effectiveCols...)
				for i, skip := range bypass {
					if skip && i < len(effectiveCols) {
						// FreeText gates both Remote and the ordinary role/default Overlay.
						// The caller's original column slice is never mutated.
						effectiveCols[i].FreeText = false
						effectiveCols[i].skipPolicy = true
					}
				}
			}
			continue
		}
		row, err = m.MaskRow(ctx, effectiveCols, row)
		if err != nil {
			return row, err
		}
	}
	return row, nil
}

// IsNoop reports whether m performs no masking at all: nil, Noop, or a Chain whose every member
// is itself a no-op (an empty chain included). This is what a MaskOff configuration builds, so
// strict callers can fail closed on it instead of silently returning unmasked rows.
func IsNoop(m Masker) bool {
	switch x := m.(type) {
	case nil:
		return true
	case Noop, *Noop:
		return true
	case *Chain:
		if x == nil {
			return true
		}
		for _, member := range x.maskers {
			if !IsNoop(member) {
				return false
			}
		}
		return true
	default:
		return false
	}
}
