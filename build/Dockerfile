FROM --platform=$BUILDPLATFORM golang:1.24-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG TARGETOS
ARG TARGETARCH
ARG GOPROXY
RUN GOPROXY=${GOPROXY:-https://proxy.golang.org,direct} CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH} go build -trimpath -o /out/kubecap ./cmd/kubecap

FROM debian:bookworm-slim
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=build /out/kubecap /usr/local/bin/kubecap
ENTRYPOINT ["/usr/local/bin/kubecap"]
CMD ["--help"]
