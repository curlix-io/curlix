# Demo harness image. Build context is the repository root so the harness
# can import the real internal/agent/dbquery + internal/mask packages.
FROM docker.io/library/golang:1.26.12 AS build
WORKDIR /src
COPY go.mod go.sum ./
COPY cmd ./cmd
COPY internal ./internal
COPY examples/curlix-demo ./examples/curlix-demo
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/curlix-demo ./examples/curlix-demo && \
      CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/curlix ./cmd/curlix

FROM docker.io/library/alpine:3.21
COPY --from=build /out/curlix-demo /usr/local/bin/curlix-demo
COPY --from=build /out/curlix /usr/local/bin/curlix
USER 10001:10001
ENTRYPOINT ["/usr/local/bin/curlix-demo"]
