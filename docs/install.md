# Install Curlix

One binary, two options. **Option 1 — Sidecar**: `curlix sidecar
--config curlix.yaml` next to the resource, no Gateway/control
plane/key. **Option 2 — Agent + Gateway**: `curlix agent` +
`curlix gateway` for human
identity/access requests, session replay/runbooks, RDP, generic TCP/web
terminal, managed credentials, and central policy/approvals/audit.
Architecture: [sidecar.md](sidecar.md). Pick one path.

| Path | Command | Status |
|---|---|---|
| Option 1 — Sidecar | `curlix sidecar --config curlix.yaml` | Build from source or container image; see [connect-database.md](connect-database.md) |
| Demo compose (gateway + agent + seeded DB) | `docker compose -f examples/demo-app/docker-compose.yml up -d` (or `podman compose …`) | Local evaluation only; public image, no login |
| Container (agent) | `docker run … ghcr.io/curlix-io/curlix:0.3.4 agent` | Public image; enrollment files pin the exact version |
| Kubernetes (Helm) | `helm install curlix-agent ./deploy/helm/curlix-agent` | Enrollment key required |
| Binary (install script) | `curl -fsSL https://raw.githubusercontent.com/curlix-io/curlix/v0.3.4/scripts/install.sh \| sh` | Live with v0.3.4; checksum-verified |
| Homebrew | `brew tap curlix-io/tap && brew install curlix` | Live with v0.3.4; macOS + Linux, arm64 + amd64 |
| Build from source (advanced) | `go build -o bin/curlix ./cmd/curlix` | Advanced / customization; always works |

## Demo compose — gateway and agent from a clone

From a clone of this repo, start the seeded demo and check the
sample app result. Docker or Podman:

```bash
docker compose -f examples/demo-app/docker-compose.yml up -d
# Podman instead: podman compose -f examples/demo-app/docker-compose.yml up -d
docker compose -f examples/demo-app/docker-compose.yml logs sample-app
psql "postgres://demo:demo@127.0.0.1:25433/appdb"
```

The sample-app log ends with `sample-app: PASS` when masking is
verified. Tear down with
`docker compose -f examples/demo-app/docker-compose.yml down -v`
(or the `podman compose` equivalent).

This stack is for local evaluation: demo credentials, a shared local
token, a plaintext gateway–agent link, and a stub control plane that
only resolves the demo target. Published ports bind `127.0.0.1` only. It pulls `ghcr.io/curlix-io/curlix:0.3.4` from GHCR — public, no login needed.
Configured masking applies on supported governed paths; it is not a
blanket guarantee for every query or result shape. For a real
deployment, enroll an agent (below) or run your own control plane,
certificates, and secrets — never these defaults.

## Container — agent next to your resources

Enroll an Agent in Curlix first; enrollment gives one key,
`CURLIX_AGENT_KEY`, and ready-to-run files with your exact endpoint
and pinned image version — prefer those. The shape:

```bash
docker run -d --name curlix-agent \
  --restart unless-stopped \
  --env-file ./curlix-agent.env \
  ghcr.io/curlix-io/curlix agent
docker logs curlix-agent | grep "registered session"
```

The `agent` argument is required. Podman works the same way. The
agent dials out (port 8010) and opens no inbound ports. Gateway
operators run the same image with the `gateway` argument and their
own certificates and control-plane integration.

## Kubernetes — Helm

```bash
helm install curlix-agent ./deploy/helm/curlix-agent \
  --namespace curlix --create-namespace \
  --set connection.agentKey="<key-from-curlix>"
kubectl -n curlix logs deploy/curlix-agent
```

Keep the key in a Secret and `replicaCount: 1` — one key is one agent
identity. No Service or Ingress is needed for the dial-out path.
Chart reference: [`deploy/helm/curlix-agent`](../deploy/helm/curlix-agent).

## Binary — install script

Checksum-verified install from the v0.3.4 GitHub release:

```bash
curl -fsSL https://raw.githubusercontent.com/curlix-io/curlix/v0.3.4/scripts/install.sh | sh
```

The script ([`scripts/install.sh`](../scripts/install.sh)) downloads
the archive for your OS/architecture, verifies its SHA-256 against
the release `checksums.txt`, and installs to `~/.local/bin` (override
with `CURLIX_INSTALL_DIR`; pin a version with `CURLIX_VERSION`).

## Homebrew — macOS and Linux

```bash
brew tap curlix-io/tap
brew install curlix
curlix demo
```

The tap is [curlix-io/homebrew-tap](https://github.com/curlix-io/homebrew-tap);
the formula downloads the checksum-verified release tarball for your
platform. On Homebrew versions that require tap trust, run
`brew trust curlix-io/tap` once after tapping.

## Advanced: build from source

For advanced users and customization — pinning, auditing, patching,
or cross-compiling. Most users should use an install path above.
Full customization notes:
[README](../README.md#advanced-build-from-source-and-customize).

```bash
git clone https://github.com/curlix-io/curlix.git
cd curlix
go build -o bin/curlix ./cmd/curlix
./bin/curlix --help
```

Use `./bin/curlix` so you run the binary you just built, even if
another `curlix` is already on your `PATH` (check with
`command -v curlix`).

Then connect a database with the Sidecar: save `curlix.yaml`,
`./bin/curlix sidecar --config curlix.yaml --validate`, run it, and point
your client at the listener port — [connect-database.md](connect-database.md).
