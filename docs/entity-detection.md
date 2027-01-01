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

The stock binary ships no neural model runtime or weights. With
`ner.enabled: true` and `models_dir` set, it loads a deterministic
operator gazetteer instead — `gazetteer.json` in that directory:

```json
{"person": ["Ada Lovelace"], "location": ["Springfield"],
 "organization": ["Acme Corp"]}
```

Entries match case-insensitively on word boundaries, in addition
to the embedded engine. This is gazetteer detection, not a
learned model: it catches exactly the phrases listed (plus the
embedded heuristics). A missing, corrupt, oversized (>4 MiB), or
empty `gazetteer.json`, or a directory with only unknown model
files, fails closed. `threads` is validated (>= 1) and bounds a
registered model backend; gazetteer matching runs sequentially.
For model-grade recall, run a detector service and point
`masking.analyzeUrl`/`anonymizeUrl` at it (labels only return),
or register a model backend in your build.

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

## Entity types, ignored types, and NER config

48 entity types are known to configuration. An unknown name in
`entities` or `ignored`, or a type in both lists, is a startup
error — never silently dropped. The default set is unchanged
(8 types); every wider type is opt-in via `entities`.

| Entity | Local recognizer | Default |
| --- | --- | --- |
| `EMAIL_ADDRESS`, `PHONE_NUMBER`, `CREDIT_CARD`, `US_SSN`, `IP_ADDRESS`, `IBAN_CODE`, `CRYPTO` | pattern + checksum where applicable | yes |
| `URL` | `http(s)://…` / `www.…` with a real host | opt-in |
| `MAC_ADDRESS` | colon/hyphen MAC, one separator kind | opt-in |
| `US_ITIN` | `9XX` area, IRS middle-group ranges (70–88, 90–92, 94–99) | opt-in |
| `DATE_TIME` | ISO date/datetime, `MM/DD/YYYY`, `January 5, 2026`, `5 January 2026`; must be a real calendar date. Bare years/times are not masked | opt-in |
| `US_PASSPORT` | context cue (`passport …`) + 9 digits or letter + 8 digits; a bare number is not masked | opt-in |
| `US_DRIVER_LICENSE` | context cue (`driver license …` / `DL:`) + digit-bearing 6–16 char token (state formats vary) | opt-in |
| `DATE_OF_BIRTH` | context cue (`dob`, `date of birth`, `born`) + real date, year 1900–current; columns named `dob`/`date_of_birth`/`birth_date`/`birthdate` mask whole-cell. A bare date elsewhere (`created_at`) is not masked — that is opt-in `DATE_TIME` | yes |
| `UK_NHS_NUMBER` | 10 digits (3-3-4 or plain), mod-11 checksum | opt-in |
| `ES_NIF` | DNI 8 digits + control letter, or NIE `X/Y/Z` + 7 digits + letter | opt-in |
| `IN_AADHAAR` | 12 digits (4-4-4 or plain), Verhoeff checksum | opt-in |
| `IN_PAN` | 5 letters + 4 digits + letter, holder-type 4th character | opt-in |
| `AU_TFN` | 8/9 digits, weighted mod-11 checksum | opt-in |
| `CA_SIN` | 9 digits (3-3-3 or plain), Luhn checksum | opt-in |
| `DE_TAX_ID` | 11 digits, ISO 7064 MOD 11,10 check digit | opt-in |
| `FR_INSEE` | 13-char NIR (incl. Corsica `2A`/`2B`) + 2-digit mod-97 key | opt-in |
| `BR_CPF` | 11 digits, both check digits | opt-in |
| `BR_CNPJ` | 14 digits, both check digits | opt-in |
| `MX_CURP` | 18 chars, birth date + state code + check digit | opt-in |
| `JP_MYNUMBER` | 12 digits, check digit | opt-in |
| `KR_RRN` | `YYMMDD-…` 13 digits, birth date + checksum (post-2020 randomized numbers may not carry the legacy checksum and are not matched) | opt-in |
| `SG_NRIC` | `S/T/F/G` series + 7 digits + check letter (`M` series not matched) | opt-in |
| `ZA_ID_NUMBER` | 13 digits, birth date + citizenship digit + Luhn | opt-in |
| `PL_PESEL` | 11 digits, century-encoded birth date + checksum | opt-in |
| `IT_FISCAL_CODE` | 16 chars, month/day structure + check character | opt-in |
| `NL_BSN` | 9 digits, 11-test | opt-in |
| `SE_PERSONNUMMER` | `YYMMDD-XXXX` / `YYYYMMDD-XXXX` (incl. coordination numbers), Luhn | opt-in |
| `VIN` | 17 chars, North-American position-9 check digit (VINs issued without it are not matched) | opt-in |
| `SWIFT_BIC` | 8/11 chars, ISO country code in positions 5–6 | opt-in |
| `GPS_COORDINATES` | `lat, lon` decimal pair, ≥4 decimal places, in range, not `0, 0` | opt-in |
| `BITCOIN_ADDRESS` | base58check (P2PKH/P2SH) or bech32/bech32m (`bc1q…`/`bc1p…`) checksum | opt-in |
| `ETHEREUM_ADDRESS` | `0x` + 40 hex; mixed case must satisfy EIP-55 casing | opt-in |
| `AWS_ACCESS_KEY_ID` | `AKIA`/`ASIA`/`ABIA`/`ACCA` + 16 chars | opt-in |
| `API_KEY` | context cue (`api_key = …`, `access_token: …`) + 16+ char value, or `sk-…` prefixed token | opt-in |
| `JWT_TOKEN` | three base64url parts; header must decode to JSON with an `alg` | opt-in |
| `PRIVATE_KEY` | `-----BEGIN … PRIVATE KEY-----` block (whole block when the `END` line is present) | opt-in |
| `PERSON`, `LOCATION`, `ORGANIZATION` | bundled NER (above) | opt-in |
| `US_BANK_NUMBER`, `MEDICAL_LICENSE`, `NRP` | none — remote analyze service only | opt-in |

That is 42 pattern + 3 NER + 3 remote-only = 48. A value whose
checksum fails is not masked as that type. Listing a remote-only
type without `masking.analyzeUrl`/`anonymizeUrl` masks nothing
for that type. Custom recognizer types are enabled by defining
the recognizer (`masking.recognizersFile`), not by listing them
in `entities`.

`ignored` subtracts types from `entities` (or from the default set
when `entities` is empty), on both the local and remote paths; a
control-plane entity swap cannot re-add an ignored type, and spans
of an ignored type returned by a remote service are dropped:

```yaml
mask:            # simple schema; masking: is the advanced spelling
  entities: [EMAIL_ADDRESS, URL, DATE_TIME]
  ignored: [PHONE_NUMBER]
  ner:
    enabled: true
    threads: 2
```

`mask.ner` / `masking.ner` (`enabled`, `models_dir`/`modelsDir`,
`threads`):

- unset: the embedded detector runs iff `PERSON`, `LOCATION`, or
  `ORGANIZATION` is in `entities` (today's behavior);
- `enabled: true`: bundled NER on, adding those three types unless
  ignored. With `models_dir` set, that directory must exist, contain
  a model file, and the build must register a model backend —
  otherwise masking fails closed (`ErrMaskerUnavailable`) instead of
  running without detection. The stock binary has no model backend,
  so `models_dir` fails closed until one is linked. `models_dir` applies to the local detector; with a remote analyze service configured, that service does NER and `models_dir` is not consulted;
- `enabled: false`: NER off (listing a NER type in `entities` at
  the same time is a startup error);
- `threads` must be >= 1 when set; `models_dir`/`threads` without
  `enabled: true` is a startup error.

Env equivalents: `CURLIX_AGENT_MASK_IGNORED_ENTITIES`,
`CURLIX_AGENT_MASK_NER_ENABLED`, `CURLIX_AGENT_MASK_NER_MODELS_DIR`,
`CURLIX_AGENT_MASK_NER_THREADS`.
