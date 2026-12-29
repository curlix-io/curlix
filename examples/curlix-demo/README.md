# Curlix one-command demo

Local, asserted demo. One command builds the stack, seeds a Postgres and
an API with dummy customers, runs every assertion, prints PASS lines, and
tears down. Exit code is non-zero on the first failed assertion.

```bash
bash examples/curlix-demo/run.sh          # --keep leaves the stack running
```

Needs Podman Compose or Docker Compose (the script picks whichever is
installed). No Curlix key, no cloud contact, nothing published.

## What is product code and what is not

| Section | What runs | Scope |
|---|---|---|
| DB alias masking | `SELECT email AS contact, ssn AS tax_id ...` through `internal/agent/dbquery.Execute` with a strict `MaskingPlan` | Real product enforcement code, same in-process path the Curlix Agent applies on governed dispatch. The demo supplies the plan directly instead of receiving it from Curlix Cloud. |
| DB transform masking | `upper(email)`, `substring(ssn ...)`, `base64(email)` outputs in the same strict plan | Real product code; transformed classified outputs are masked whole-cell. |
| DB `SELECT *` | Strict plan, `unknown_lineage` over classified `email`/`ssn` | Real product code; fails closed before execution, no rows produced. |
| HTTP mask / block / hold | Product HTTP listener (`agent.httpListeners` in `curlix.yaml`, run by the `curlix agent` service): `GET /customers` masked, read-only caller `DELETE` blocked (403), writer export held (202), upstream counters prove neither was forwarded | Real product listener. Approvals are local to the Agent process in this release. |

Seed data is dummy only: proper dummy names (Maya Patel, Jordan Lee,
Priya Nair), `example.com` addresses, `555-01xx` phones, and
never-issued-style SSNs. The same seed backs `seed.sql` and the demo API.

## Layout

| File | Purpose |
|---|---|
| `run.sh` | One-command entry point; compose-CLI detection, teardown, exit-code propagation |
| `compose.yml` | `db` (seeded Postgres), `api` (seeded upstream), `agent` (product `curlix agent` + HTTP listener), `demo` (asserted runner) |
| `curlix.yaml` | Agent config: `agent.httpListeners` callers, safety rules, masking |
| `main.go` | `serve-api` / `assert` subcommands |
| `main_test.go` | Pins dummy-seed rules |
| `seed.sql` | Postgres seed, loaded on first database init |
| `Dockerfile` | Builds the demo runner and the product `curlix` binary from the repo root |

## Expected output

```text
Curlix one-command demo — asserted output
DB: real dbquery.Execute + strict MaskingPlan (plan supplied by demo, not control plane)
HTTP: product agent.httpListeners (curlix agent) mask/block/hold

PASS 1. DB alias masking: email AS contact / ssn AS tax_id -> [REDACTED], full_name visible, raw absent
PASS 2. DB transform masking: upper(email) / substring(ssn) / base64(email) -> [REDACTED] whole-cell
PASS 3. DB SELECT * fail-closed: strict unknown-lineage plan errors before execution, no rows
PASS 4. DB control: unclassified full_name/city returned unchanged
PASS 5. HTTP mask (product listener): GET /customers -> email/ssn/phone redacted, name visible
PASS 6. HTTP block (product listener): DELETE /customers/1 -> 403, not forwarded
PASS 7. HTTP hold (product listener): POST /customers/1/export -> 202 held for approval, not forwarded
PASS 8. HTTP block/hold proof: upstream export/delete counters unchanged

curlix-demo OK — 8 assertions passed
```
