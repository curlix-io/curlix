package nativeproxy

import (
	"context"
	"errors"
	"unicode/utf8"

	"github.com/curlix-io/curlix/internal/mask"
	"github.com/curlix-io/curlix/internal/wasmplugin"
)

// pluginMasker is the WASM mask hook as the last layer of the
// native masking chain: it runs after entity detection and column
// policy, so a plugin only ever sees already-masked text and can
// tighten further, never restore an original value.
//
// Only free-text cells are offered to plugins (Text && FreeText,
// non-null, non-empty, valid UTF-8) — the same eligibility rule as
// the in-process detector. Typed cells (numeric, date, boolean,
// binary) are never rewritten by a plugin, so a plugin cannot
// corrupt a value the client's type decoder must parse. Each
// eligible cell is one fresh sandbox invocation; operators should
// measure that cost before enabling mask plugins on wide or
// high-volume result sets.
//
// An enforced plugin failure returns an error, and every wire
// engine aborts the session on a MaskRow error instead of
// forwarding the row — fail closed. An advisory failure leaves the
// (already masked) cell unchanged.
type pluginMasker struct {
	plugins  *wasmplugin.Set
	protocol string
}

// wrapPluginMasker appends the plugin mask layer when mask-hook
// plugins are loaded; otherwise the masker is returned unchanged.
func wrapPluginMasker(masker mask.Masker, plugins *wasmplugin.Set, protocol string) mask.Masker {
	if !plugins.HasMask() {
		return masker
	}
	return mask.NewChain(masker, pluginMasker{plugins: plugins, protocol: protocol})
}

// MaskRow implements mask.Masker.
func (m pluginMasker) MaskRow(ctx context.Context, cols []mask.Column, row [][]byte) ([][]byte, error) {
	for i := range row {
		if i >= len(cols) || row[i] == nil || len(row[i]) == 0 ||
			!cols[i].Text || !cols[i].FreeText || !utf8.Valid(row[i]) {
			continue
		}
		out, err := m.plugins.MaskAll(ctx, wasmplugin.Input{
			Protocol: m.protocol, Resource: cols[i].Name,
			Action: "mask", Text: string(row[i]),
		})
		if err != nil && errors.Is(err, wasmplugin.ErrEnforcedPlugin) {
			return row, err
		}
		// Advisory failure: out is the text piped through the
		// remaining plugins; keep it.
		row[i] = []byte(out)
	}
	return row, nil
}
