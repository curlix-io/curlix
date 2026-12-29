# Bundled entity detection (PERSON / LOCATION / ORGANIZATION)

Pattern recognizers see emails, cards, SSNs, and similar shaped
values. Names of people, places, and organizations in free text
need entity detection. Curlix bundles that detection in the Agent
process — customer-side, next to the resource — so free text is
masked before it leaves the network and no detector service is
required.

## Enable it

Add the entity types to `masking.entities` in `curlix.yaml`:

```yaml
masking:
  mode: strict
  entities: [EMAIL_ADDRESS, US_SSN, PERSON, LOCATION, ORGANIZATION]
```

With any of `PERSON`, `LOCATION`, or `ORGANIZATION` enabled, the
in-process detector masks them in free-text values alongside the
pattern recognizers:

```text
Dr. Jane Smith lives in Springfield and works at Acme Inc
→ Dr. [REDACTED:PERSON] lives in [REDACTED:LOCATION] and works at [REDACTED:ORGANIZATION]
```

Detection returns labels only (entity type, offsets, score); the
matched text is never logged or sent anywhere. The allow list
(`masking.allowList`) still wins over a detection.

## How the bundled detector works

The default backend is an embedded rules/gazetteer engine
(`internal/ner`), pure standard library:

- context cues: titles (`Dr.`, `Mr.`), role words (`patient`,
  `named`), place cues (`lives in`, `based in`), organization
  cues (`works at`, `employed by`);
- suffix rules: `Inc`, `Corp`, `University`, `Hospital`, … for
  organizations; `Street`, `City`, `County`, … for locations;
- a small place gazetteer for common cities/countries;
- capitalized-sequence heuristics for names the cues miss
  (mid-sentence only, so sentence-initial capitalization and
  month/day names are not masked).

It is deterministic and offline. No model file is shipped: the
embedded data is a few KiB of source, and the binary grows only
by the detector package's code — measured at about 94 KiB
(stripped, `go build -ldflags="-s -w"`, detector linked into a
minimal program versus the same program without it). There is no
multi-megabyte model weight in the binary.

## Model backend (optional)

Masking depends only on the `ner.Detector` interface. A build
that links a model runtime (for example an ONNX runtime with an
operator-supplied model file) registers it with
`ner.RegisterModelFactory("onnx", …)`; `ner.New` with
`Mode: ner.ModeModel` then builds it from the model path. When
model mode is requested but no backend is registered in the
build, construction fails closed with `ner.ErrUnavailable`
instead of silently running without model detection. The stock
binary ships the embedded backend only; it does not bundle a
model runtime or weights.

Detector errors are fail-closed when configured
(`LocalConfig.NERFailClosed`): masking returns
`ErrMaskerUnavailable` and the value is not forwarded unmasked.
The embedded backend itself does not error.

## Limits

- The embedded engine is heuristic: it favors masking names in
  prose over catching every name in arbitrary text. Lowercase
  names, single first names without a cue, and names that look
  like ordinary capitalized words can be missed; capitalized
  product/section names mid-sentence can be over-masked.
  Mandatory column/path masking rules remain the guarantee for
  known-sensitive fields; entity detection is the free-text layer.
- English-oriented cues and gazetteer.
- For model-grade recall, run a detector service and point
  `masking.analyzeUrl`/`anonymizeUrl` at it, or register a model
  backend in your build.
