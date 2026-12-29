# Curlix — Go data plane for governed native database access + agent tool execution.
# The wire-proxy core is stdlib-only; the agent role adds gRPC + aws-sdk-go-v2 (committed stubs in
# internal/genpb, so `go build` still works offline once deps are cached).
#
# One binary (./cmd/curlix), one image — the role (agent | gateway) is picked by the
# first argument at run time, e.g. `bin/curlix agent` or `docker run <image> agent`, not by which
# binary was built. Query dispatch (internal/agent/querytransport, dbexec, dbquery) is always
# compiled in and simply stays dormant unless CURLIX_AGENT_GATEWAY_ADDR is set at runtime.
GO       ?= go
GOFLAGS  ?=
BINDIR   ?= bin
LDFLAGS  ?= -s -w
BUF      ?= buf
GOTAGS   ?=

.PHONY: all build gen gen-check proto-lint helm-lint version-check test race vet fmt lint tidy clean verify redaction-report examples-check curlix-demo proof proof-native security fuzz sbom iam-audit

all: build

build:
	CGO_ENABLED=0 $(GO) build $(GOFLAGS) -trimpath -tags "$(GOTAGS)" -ldflags="$(LDFLAGS)" -o $(BINDIR)/curlix ./cmd/curlix

# Regenerate the Go gRPC stubs for the call-home contracts in ./proto (needs buf +
# protoc-gen-go[-grpc] on PATH). Agent + Query are Curlix Gateway-owned;
# agent_runner.proto is vendored/pinned from Curlix (see proto/README.md).
gen:
	$(BUF) generate proto --template buf.gen.yaml \
	  --path proto/curlix/agent/v1/agent_runner.proto \
	  --path proto/curlix/connector/v1/connector_gateway.proto \
	  --path proto/curlix/studiogateway/v1/studio_gateway.proto

proto-lint:
	cd proto && $(BUF) lint

# Regenerate and fail if the committed Go stubs drift from proto/.
gen-check: gen
	@git diff --exit-code -- internal/genpb || { echo "internal/genpb is stale — run 'make gen' and commit"; exit 1; }

helm-lint:
	helm lint deploy/helm/curlix-agent

# Fail if Chart version/appVersion, values image.tag and the CloudFormation
# AgentImage default disagree. Pass VERSION=x.y.z to also check a release tag.
version-check:
	bash scripts/check-version.sh $(VERSION)

test:
	$(GO) test ./...

race:
	$(GO) test -race ./...

vet:
	$(GO) vet ./...

fmt:
	$(GO) fmt ./...

# gofmt check used in CI (fails if anything is unformatted).
lint:
	@out="$$(gofmt -l . )"; if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi

tidy:
	$(GO) mod tidy

clean:
	rm -rf $(BINDIR) dist

# Mirrors CI: lint, vet, then the race-enabled test suite.
BASE_REF ?= origin/main
redaction-report:
	BASE_REF="$(BASE_REF)" bash scripts/redaction-before-after.sh

verify: lint vet race

# Validate the canonical example configs with the built binary (asserted demo).
examples-check: build
	bash examples/curlix/assert-demo.sh $(BINDIR)/curlix

# One-command asserted local demo (seeded Postgres + API, masking and
# HTTP mask/block/hold assertions; needs Docker Compose or Podman Compose).
curlix-demo:
	bash examples/curlix-demo/run.sh

# Local proof harnesses (e2e/proof): fixture Slack/Teams/MCP/IdP/gRPC/governance proof,
# no Docker. Fixture proof is not live vendor proof; see e2e/proof/README.md.
proof:
	bash e2e/proof/run.sh all-local

# Native-client proof: psql/mysql/mongosh/sqlcmd against seeded local
# databases (needs Docker Compose).
proof-native:
	bash e2e/proof/run.sh native all

# Local security gate: SAST, dependency vulns, secret scan, optional DAST (DAST_URL=...).
security:
	bash scripts/security-gate.sh

# Short fuzz run over untrusted-input parsers (FUZZTIME=60s for a longer pass).
FUZZTIME ?= 15s
fuzz:
	$(GO) test ./internal/config/ -run '^$$' -fuzz FuzzParseConfigYAML -fuzztime $(FUZZTIME)
	$(GO) test ./internal/tunnel/ -run '^$$' -fuzz FuzzDecodeOpenMeta -fuzztime $(FUZZTIME)
	$(GO) test ./internal/rdpproxy/ -run '^$$' -fuzz FuzzParseConnectionRequest -fuzztime $(FUZZTIME)
	$(GO) test ./internal/dispatch/ -run '^$$' -fuzz FuzzParseSPIFFE -fuzztime $(FUZZTIME)

sbom:
	bash scripts/sbom.sh

iam-audit:
	python3 scripts/iam-audit.py .
