# kubeproof-agent: a static binary on distroless, running as non-root with nothing else inside.
#
#   docker build -t ghcr.io/ayanasarkar/kubeproof-agent:0.1.0 agent
FROM golang:1.22 AS build
WORKDIR /src
COPY go.mod ./
COPY *.go ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /kubeproof-agent .

FROM gcr.io/distroless/static:nonroot
COPY --from=build /kubeproof-agent /kubeproof-agent
USER 65532:65532
ENTRYPOINT ["/kubeproof-agent"]
