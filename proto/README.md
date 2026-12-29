# Curlix Gateway contracts (`proto/`)

Versioned gRPC contracts for the Curlix Gateway call-home data plane. This directory
is the source of truth for the agent and Query gateway contracts; release
artifacts (proto tarball + Python stubs) are built from it on `v*` tags — see
`.github/workflows/release.yml` and `scripts/package-release-artifacts.sh`.

| Contract | Package | Owner | Boundary |
|---|---|---|---|
| `curlix/connector/v1/connector_gateway.proto` | `curlix.connector.v1` | **Curlix Gateway** (this repo) | Gateway ↔ agent: call-home stream, enrollment/renew, `PreConnect` admission, metadata discovery. |
| `curlix/studiogateway/v1/studio_gateway.proto` | `curlix.studiogateway.v1` | **Curlix Gateway** (this repo) | Query gateway ↔ Query agent: call-home stream, enrollment/renew, `PreConnect`, leased query execution. |
| `curlix/agent/v1/agent_runner.proto` | `curlix.agent.v1` | **Curlix** (`curlix-io/curlix`) — vendored, pinned | Agent Runner contract. `connector_gateway.proto` imports its messages, so a pinned copy lives here for generation. |

## Vendored file pin

`curlix/agent/v1/agent_runner.proto` is vendored from `curlix-io/curlix` `dev` at
`4683724efa65841c6eca071f0edf0b7784a9f21c`. File hashes:

| File | sha256 |
|---|---|
| `curlix/connector/v1/connector_gateway.proto` | `777eefcda377383c855cc5fe6853049146b899f1d2e63109fcf9b35f30a96935` |
| `curlix/studiogateway/v1/studio_gateway.proto` | `e0dd430b33dddc4d220f42a804cc4f122c49643d061ae6e79f0c62ff3c5dae1d` |
| `curlix/agent/v1/agent_runner.proto` (vendored, Curlix-owned) | `4f6df8942c6bd7520f7d8307bb0da976706214708335f640fa661ace73c59507` |

To refresh the vendored `agent_runner.proto`: copy the new file from Curlix,
update the hash above in the same PR, and regenerate stubs. Never edit the
vendored copy locally — changes belong in Curlix first. A breaking change to
`curlix.agent.v1` breaks the agent contract too.

## Versioning policy

The package version (`v1`) is part of the contract identity, carried on the wire.

1. Additive, backward-compatible changes only within a `vN` package.
2. Never reuse or renumber a field; `reserved` removed numbers/names.
3. Breaking changes require a new package (e.g. `curlix.agent.v2`) served
   alongside `v1` until every client has migrated.
4. Auth/identity is an internal envelope: the gateway trusts the resolved
   identity because the channel is service-authenticated (mTLS, or bearer
   credential over gateway TLS). Changing that trust model is a contract change.

## Governance

```bash
cd proto && buf lint          # or: make proto-lint
buf breaking --against "../.git#subdir=proto"   # vs committed contract
```

CI runs `buf lint` on PRs touching `proto/**` (`.github/workflows/proto.yml`).

## Code generation

Go stubs (committed under `internal/genpb/`, needs `buf` +
`protoc-gen-go`/`protoc-gen-go-grpc` on `PATH`):

```bash
make gen        # buf generate proto --template buf.gen.yaml (all three contracts)
make gen-check  # regenerate and fail if internal/genpb drifts
```

Python stubs (release artifact; agent + Query only — the
`curlix.agent.v1` stub stays Curlix-owned and is not shipped here, so consumers
of `agent_gateway_pb2` need Curlix's `agent_runner_pb2` on their path):

```bash
pip install "grpcio-tools==1.62.3" "protobuf>=4.25,<5"
python -m grpc_tools.protoc -I proto \
  --python_out=<out> --grpc_python_out=<out> --pyi_out=<out> \
  proto/curlix/connector/v1/connector_gateway.proto \
  proto/curlix/studiogateway/v1/studio_gateway.proto
```

Regenerate and commit Go stubs in the same PR as any `.proto` change.
