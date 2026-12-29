#!/usr/bin/env bash
# Build the versioned fleet artifacts for a release into dist/release/:
#   curlix-proto-<version>.tar.gz          proto/ contracts (see proto/README.md)
#   curlix-python-stubs-<version>.tar.gz   agent+query Python stubs
#                                             (grpcio-tools==1.62.3, protobuf>=4.25,<5;
#                                             curlix.agent.v1 stub stays Curlix-owned)
#   curlix-agent-<version>.tgz            Helm chart (helm package)
#   curlix-agent.yaml / curlix-agent-network.yaml / parameters.example.json
#   checksums.txt                             sha256 of every artifact above
# Usage: scripts/package-release-artifacts.sh <version|vX.Y.Z>
# Requires: python3 with grpcio-tools==1.62.3 + "protobuf>=4.25,<5", helm, tar.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

raw="${1:?usage: package-release-artifacts.sh <version>}"
version="${raw#v}"
bash scripts/check-version.sh "$version"

out="dist/release"
rm -rf "$out"
mkdir -p "$out"

# Proto tarball
tar -czf "$out/curlix-proto-${version}.tar.gz" proto

# Python stubs: agent gateway + Query gateway.
stubs="$(mktemp -d)"
trap 'rm -rf "$stubs"' EXIT
python3 -m grpc_tools.protoc -I proto \
  --python_out="$stubs" --grpc_python_out="$stubs" --pyi_out="$stubs" \
  proto/curlix/connector/v1/connector_gateway.proto \
  proto/curlix/studiogateway/v1/studio_gateway.proto
# Namespace-package markers so `import curlix.connector.v1...` works unpacked.
for d in curlix curlix/connector curlix/connector/v1 curlix/studiogateway curlix/studiogateway/v1; do
  touch "$stubs/$d/__init__.py"
done
cat > "$stubs/README.md" <<EOF
# Curlix Python stubs ${version}

Generated from curlix-io/curlix proto/ at v${version} with
grpcio-tools==1.62.3 and protobuf>=4.25,<5:
curlix.connector.v1 and curlix.studiogateway.v1.
EOF
tar -czf "$out/curlix-python-stubs-${version}.tar.gz" -C "$stubs" .

# Helm chart
helm package deploy/helm/curlix-agent --destination "$out" >/dev/null

# CloudFormation templates + scrubbed example parameters
cp deploy/cloudformation/curlix-agent.yaml \
   deploy/cloudformation/curlix-agent-network.yaml \
   deploy/cloudformation/parameters.example.json "$out/"

# checksums.txt must not list itself, or `sha256sum -c` can never pass.
(cd "$out" && sha256sum ./* > ../checksums.txt.tmp && mv ../checksums.txt.tmp checksums.txt)
ls -l "$out"
