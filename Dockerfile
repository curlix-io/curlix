# Curlix data plane (Go) — single binary, single image. The role (agent | gateway)
# is picked by the container's runtime command/args, e.g. `docker run <image> agent`, not by a build
# arg — there is nothing left to select at build time.
#
# Base is python:3.13-slim + awscli rather than a distroless image: only the agent role's
# this one image also runs agent/gateway/labeller, every deployment carries that layer even when it
# never uses it — an accepted trade-off of collapsing to a single image.
FROM golang:1.26.12@sha256:32e4116251cf38ec753a68834050bf4c973d3fd6678ffc02a0d932d1bcd4b0f3 AS build
WORKDIR /src
COPY go.mod go.sum ./
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/curlix ./cmd/curlix

FROM python:3.13-slim@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f
# Pick up Debian security fixes published after the base image was built, and upgrade the
# pip-bundled setuptools/urllib3/msgpack copies Trivy flags in python:3.13-slim
# (CVE-2025-47273, CVE-2026-97687/97689, CVE-2026-114613) instead of shipping them stale.
RUN apt-get update && apt-get upgrade -y && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir --upgrade pip setuptools && rm -rf /root/.cache /tmp/*
# AWS CLI v2 (official binary): pip awscli v1 pins vulnerable docutils/urllib3.
RUN apt-get update && apt-get install -y --no-install-recommends curl unzip ca-certificates && \
    ARCH=$(dpkg --print-architecture) && \
    case "$ARCH" in amd64) AWS_ARCH=x86_64 ;; arm64) AWS_ARCH=aarch64 ;; *) echo unsupported-arch >&2; exit 1 ;; esac && \
    curl -fsSL -o /tmp/awscliv2.zip "https://awscli.amazonaws.com/awscli-exe-linux-${AWS_ARCH}.zip" && \
    unzip -q /tmp/awscliv2.zip -d /tmp && /tmp/aws/install && rm -rf /tmp/aws /tmp/awscliv2.zip && \
    apt-get purge -y curl unzip && apt-get autoremove -y && rm -rf /var/lib/apt/lists/* && aws --version
# kubectl: only the agent role's kubectl_exec/k8s_token_request tools (internal/agent/k8sexec,
# internal/agent/k8stoken) shell out to a real `kubectl` binary, but per this file's own top
# comment about awscli, every deployment carries this layer even when it never uses it — same
# accepted trade-off of collapsing agent/gateway into one image. python:3.13-slim
# has no curl by default, so install it first (removed again in the same layer).
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates && \
    ARCH=$(dpkg --print-architecture) && \
    KUBECTL_VERSION=v1.38.0 && \
    case "$ARCH" in amd64) KUBECTL_SHA256=1926169e7cc6b4db41157ea544fb523ef2bf610602d2685839e5628fea9c6cdd ;; arm64) KUBECTL_SHA256=221b7e17e75568a6b65f8c73e8c2db5392784c0083328b83e9c80e603817eee0 ;; *) echo unsupported-arch >&2; exit 1 ;; esac && \
    curl -fsSL -o /usr/local/bin/kubectl \
    "https://dl.k8s.io/release/${KUBECTL_VERSION}/bin/linux/${ARCH}/kubectl" && \
    echo "${KUBECTL_SHA256}  /usr/local/bin/kubectl" | sha256sum -c - && \
    chmod +x /usr/local/bin/kubectl && \
    apt-get purge -y curl && apt-get autoremove -y && \
    rm -rf /var/lib/apt/lists/*
COPY --from=build /out/curlix /usr/local/bin/curlix
EXPOSE 15432 13306 27018 8010
ENV PYTHONUNBUFFERED=1
# Fixed non-root user (10001:10001) for every role. All listen ports are >1024, so no
# capability is needed to bind them. HOME is a real writable directory because the agent
# role shells out to awscli/kubectl, which write caches under ~/.aws and ~/.kube; deployments
# with a read-only root filesystem mount a writable volume over /home/curlix (and /tmp, where
# the binary keeps its TLS material). /var/lib/gateway is the identity/TLS directory the Helm
# chart points CURLIX_AGENT_TLS_DIR at; created here owned by the runtime user so a plain
# `docker run` can write it too.
RUN groupadd --gid 10001 curlix && \
    useradd --uid 10001 --gid 10001 --home-dir /home/curlix --create-home curlix && \
    install -d -o curlix -g curlix /var/lib/gateway
ENV HOME=/home/curlix
USER 10001:10001
ENTRYPOINT ["/usr/local/bin/curlix"]
