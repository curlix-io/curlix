# Confirmed field policy precedence

Curlix Gateway resolves explicit organization and field-level decisions before content detection. This
keeps the three field actions meaningful across the runtime chain instead of applying them only
after a detector has already transformed the value.

## Effective order

1. **Organization-mandatory column rule** — applied first and cannot be weakened by a role or field
   exception. Free-text values use the configured token; supported typed values use a type-valid
   placeholder. Unknown typed shapes are not rewritten with an invalid string.
2. **Confirmed field-path/key decision** — a manual or platform label is applied before detection.
   `full_redact` and `partial_mask` transform the value; `do_not_mask` preserves the original bytes.
   Any confirmed decision bypasses later content detection and role/default overlays for that field.
3. **Content detector** — unchanged for fields without a confirmed decision. A detector miss or
   unsupported/unparseable result path remains outside any blanket masking guarantee.
4. **Resource Role / ordinary organization overlay** — retains its existing behavior for fields
   without a higher-precedence mandatory or confirmed field decision.

## Label authority

Only `manual` and `platform` labels are confirmed enforcement decisions. `proposed` and `dismissed`
labels do not bypass the detector and do not change live values. A proposed AI classification remains
inert until a steward confirms it.

## Type handling

Typed columns are only transformed when the wire parser provides a supported `TypeKind` and Curlix Gateway
has a type-valid replacement. For example, a confirmed date redaction uses a date placeholder rather
than the free-text token `[redacted]`. A confirmed `do_not_mask` decision preserves the original
typed bytes. Unknown typed shapes are left unchanged rather than risking protocol corruption.

## Scope and limitations

This policy is applied only to values exposed by supported, successfully parsed result paths that
invoke the masking chain. It does not make unsupported wire messages, passthrough traffic, detector
misses, or unparsed values universally masked. Existing best-effort/strict behavior for detector
availability is unchanged. The policy resolver does not claim that every value containing PII is
identified automatically.
