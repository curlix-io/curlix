# Install Curlix

One binary. **Sidecar is the default**: `curlix sidecar --config
curlix.yaml` next to the resource, no Gateway/control plane/key.
`curlix agent` + `curlix gateway` is the fallback for human
identity/access requests, session replay/runbooks, RDP, generic TCP/web
terminal, managed credentials, and central policy/approvals/audit.
Architecture: [sidecar.md](sidecar.md). Pick one path.

| Path | Command | Status |
|---|---|---|
| Sidecar (default) | `curlix sidecar --config curlix.yaml` | Build from source or container image; see [connect-database.md](connect-database.md) |
| Demo compose (gateway + agent + seeded DB) | `docker compose -f examples/demo-app/docker-compose.yml up -d` (or `podman compose …`) | Local evaluation; image pull access needed until published |
| Container (agent) | `docker run … ghcr.io/curlix-io/curlix agent` | Prepared; public image not live yet, enrollment files pin the exact version |
| Kubernetes (Helm) | `helm install curlix-agent ./deploy/helm/curlix-agent` | Enrollment key required |
| Binary (install script) | Prepared in `scripts/install.sh` | Not live until the first public release |
| Homebrew | `brew tap curlix-io/tap && brew install --cask curlix` | Prepared; live with first release |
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
only resolves the demo target. Published ports bind `127.0.0.1` only. It pulls `ghcr.io/curlix-io/curlix`; until that image is published publicly, you need pull access (`docker login ghcr.io`) or a locally built image tagged the same way.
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

## Binary — install script (prepared, not live)

The checksum-verified install script is prepared in
[`scripts/install.sh`](../scripts/install.sh) and goes live with the
first public release; there is no public download URL to run yet.
Until then, build from source (below) — that path works today.

## Homebrew

Prepared, not live: the release pipeline (`.goreleaser.yaml`) is
configured to publish the cask to the `curlix-io/homebrew-tap`
repository on each release. With the first published release:

```bash
brew tap curlix-io/tap
brew install --cask curlix
```

Until then, build from source. Do not
point users at the tap before the first cask lands.

## Advanced: build from source

For advanced users and customization — pinning, auditing, patching,
or cross-compiling. Most users should use an install path above;
until the first public release, this is also the working binary
path. Full customization notes:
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

Then connect a database with the default Sidecar: save `curlix.yaml`,
`./bin/curlix sidecar --config curlix.yaml --validate`, run it, and point
your client at the listener port — [connect-database.md](connect-database.md).
