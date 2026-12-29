# kubeproof-agent: a static binary on distroless, running as non-root with nothing else inside.
#
#   docker build -t ghcr.io/ayanasarkar/kubeproof-agent:0.2.0 agent
# The build stage runs on the builder's own CPU and cross-compiles, so amd64 and arm64 images build
# without emulation.
FROM --platform=$BUILDPLATFORM golang:1.27 AS build
ARG TARGETOS TARGETARCH
WORKDIR /src
COPY go.mod ./
COPY *.go ./
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o /kubeproof-agent .

FROM gcr.io/distroless/static:nonroot
COPY --from=build /kubeproof-agent /kubeproof-agent
USER 65532:65532
ENTRYPOINT ["/kubeproof-agent"]
