# gosec, built from source so the image is multi-arch on Apple Silicon without
# relying on an upstream arm64 publish.
FROM golang:1.25-alpine AS build
ENV CGO_ENABLED=0
RUN apk add --no-cache git \
 && go install github.com/securego/gosec/v2/cmd/gosec@latest

FROM golang:1.25-alpine
# The Go toolchain has to stay in the final image: gosec type-checks through
# go/packages, so it needs `go list` and the module cache at scan time.
RUN apk add --no-cache git ca-certificates
COPY --from=build /go/bin/gosec /usr/local/bin/gosec
ENV GOMODCACHE=/gomodcache \
    GOFLAGS=-mod=mod \
    GOTOOLCHAIN=local
WORKDIR /src
