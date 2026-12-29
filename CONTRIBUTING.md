# Contributing to Curlix

Thanks for considering a contribution. Curlix is a standalone, independently open-sourced Go
module — see the [README](./README.md) for the architecture overview and
[CONTRACT.md](./CONTRACT.md) for the wire/control-plane contracts before diving in.

## Before you start

- For anything beyond a small fix, open an issue first to discuss the approach. It saves everyone
  a wasted PR.
- Check existing issues and PRs so you're not duplicating in-flight work.

## Development setup

```sh
go build ./...        # needs only Go >= 1.26; stdlib-only core, no external services required
make build             # builds bin/curlix (all roles: agent/gateway)
make test              # go test ./...
make race              # go test -race ./...
make vet               # go vet ./...
make fmt               # go fmt ./...
make lint              # gofmt -l . (what CI runs)
```

No editable installs, no service containers required to build or run the unit test suite. The
`deploy/docker-compose.yml` stack (Presidio analyzer/anonymizer + the agent) is only needed to
exercise the `Remote` content-detection masking layer end to end — see the
[README's Quick start](./README.md#quick-start).

**Every PR must include reproducible before/after test evidence.** Add or extend table-driven tests for the behavior being changed, including what is redacted, what is preserved, and what is passed through or rejected. Use synthetic fixtures; never log raw masked/unmasked values, production PII, or secrets. Tests that report behavior should emit concise `REDACTED`, `PRESERVED`, and `STRICT_REJECTED`/`STRICT_ACCEPTED` lines with fixture identifiers and outcome labels, not the underlying values. Run `make redaction-report` locally before opening a PR. It compares the merge-base with `origin/main` against your current working tree, runs `go test -race -v ./...` on both, and writes `before.log`, `after.log`, and `summary.txt` under `test-results/redaction-before-after/`. For a true same-test comparison, add a `*_before_after_test.go` file that compiles against the baseline API and exercises the behavior through an existing boundary. The runner copies those exact test files into the detached baseline worktree before running it, then lists behavior labels from both logs. By default it overlays all marked tests; for a historical or stacked comparison, select only the relevant newline-separated paths with `BEFORE_AFTER_TESTS` (for example, `BEFORE_AFTER_TESTS=internal/wire/mongo/strict_bson_types_before_after_test.go make redaction-report BASE_REF=<base-commit>`). This makes the baseline demonstrate the old behavior (or fail the new expectation) using the same test source; it does not pretend a newly introduced API exists on the baseline. Override the comparison ref with `make redaction-report BASE_REF=main`. Fetch the base ref first if it is not available locally. This requires no GitHub Actions or external services. Include the summary and relevant output in the PR description; do not claim a test passed unless it completed successfully.

**Before opening a PR**, run the local evidence report and the normal checks:

```sh
make redaction-report && make lint && make vet && go test -race ./...
```

## Code guidelines

- The wire-proxy core (`internal/wire`, `internal/mask`, `internal/tunnel`, `internal/gateway`) is
  **stdlib-only by design** — don't introduce a third-party dependency there. The single binary's
  other roles (aws-sdk-go-v2, gRPC, k8s client libs) already have looser constraints, but a new
  dependency anywhere still needs justification in the PR description.
- **Fallthrough, never corrupt.** Every masking layer and every wire-protocol parser must leave an
  unhandled value exactly as it was rather than guess, drop, or partially transform it. This is a
  hard invariant — see [AGENTS.md](./AGENTS.md) for the security rules that govern this repo.
- Never log a raw masked/unmasked value, a session token, or a minted database credential.
- Bug fixes need a regression test that fails before the fix and passes after.
- Test names follow `Test<Subject>_<Condition>` (e.g. `TestRemoteMasker_MaskRow`).
- Keep new tests hermetic (in-process TLS listener, `httptest.Server`, etc.) rather than reaching
  for Docker — a handful of packages already do this (`internal/agent/transport`, `internal/wiremtls`,
  `internal/gateway`).

## Docs stay in sync

If your change touches a wire/HTTP contract, an `CURLIX_AGENT_*` env var, the masking chain's layer
order, or a role's wiring in `cmd/curlix`, update the corresponding doc in the same PR:

| Change | Update |
|---|---|
| Tunnel frame format, control message, or either HTTP contract body | `CONTRACT.md` |
| New/changed `CURLIX_AGENT_*` env var | `internal/config/config.go` doc comment + README's Configure table |
| Masking chain layer order, fallthrough behavior, or what's live vs. groundwork | README masking notes + `SECURITY.md` scoped claims |
| A role added/moved/renamed under `cmd/curlix` | README layout section + relevant workflow/goreleaser config |

## Commit messages / PRs

- Keep the PR title short and focused on the "why", not just the "what".
- Squash noisy WIP commits before requesting review where practical.
- Link the issue you discussed the approach in, if there was one.

## Reporting bugs

Open a GitHub issue with reproduction steps, expected vs. actual behavior, and your Curlix
version/role/config (`CURLIX_AGENT_DB_TYPE`, role, relevant env vars — redact secrets).

## Reporting security issues

Do **not** open a public issue for a security vulnerability. See [SECURITY.md](./SECURITY.md).

## License

By contributing, you agree that your contributions will be licensed under the
[Apache-2.0 license](./LICENSE) that covers this project.
