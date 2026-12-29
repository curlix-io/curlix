# Contributing quickstart

The full rules live in [CONTRIBUTING.md](../CONTRIBUTING.md); this page
is the shortest path to a first change. Participation follows the
[Code of Conduct](../CODE_OF_CONDUCT.md).

## 1. Pick and discuss

- For anything beyond a small fix, open an issue first and agree the
  approach. Check open issues/PRs to avoid duplicate work.
- Good first changes: a failing test for a reported bug, a doc fix with
  a verified command, a new example with synthetic data.

## 2. Build and test

Use the Go toolchain version declared in `go.mod`. From the repo root:

```bash
go build ./...
go vet ./...
go test ./...
```

Run the tests for the package you touched first, then the full suite
before opening a pull request. Add or extend tests for the behavior
you change, including negative cases: what is masked, what is held,
what is refused, and what passes through on the governed path.
Synthetic fixtures only — no production data, secrets, or raw values
in tests, logs, or PR text.

## 3. Docs and examples

- Behavior, config, or CLI change: update the matching doc in the same
  PR. New example: placeholders only, no real hostnames or credentials.
- Claims stay scoped: governed paths, configured masking, supported
  results. No absolutes without proof on the governed path.

## 4. Pull request

- Short title stating why; link the issue.
- Include before/after test evidence: command run and result summary.
  Do not claim a check passed unless it completed successfully.
- Keep the diff focused; unrelated reformatting slows review.
- Security-sensitive change (auth, policy, masking, parser, network):
  state the threat considered and the negative test that covers it.
  Report vulnerabilities privately per [SECURITY.md](../SECURITY.md),
  not in a PR description.

## 5. After merge

Merged is not released. Releases follow [releasing.md](releasing.md);
your change ships in the next version whose notes name it.
