# syntax=docker/dockerfile:1

# base: toolchain, downloaded modules, and source
FROM --platform=$BUILDPLATFORM golang:1.27 AS base

WORKDIR /app

COPY go.mod go.sum ./
RUN go mod download

COPY . .

# dev: builds the selected service from source on every start so docker compose
# watch can restart it; exec hands signals to the app for graceful shutdown
FROM base AS dev

ENV SERVICE=monitoring
CMD ["sh", "-c", "go build -o /tmp/${SERVICE} ./cmd/${SERVICE} && exec /tmp/${SERVICE}"]

# builder: cross-compiles static binaries for the target platform
FROM base AS builder

ARG TARGETOS
ARG TARGETARCH

RUN --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w" -o /bin/monitoring ./cmd/monitoring && \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w" -o /bin/auth ./cmd/auth && \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w" -o /bin/policy ./cmd/policy && \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w" -o /bin/journal ./cmd/journal && \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w" -o /bin/notification ./cmd/notification && \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w" -o /bin/billing ./cmd/billing && \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w" -o /bin/worker ./cmd/worker && \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w" -o /bin/gateway ./cmd/gateway

# production: minimal runtime image running as an unprivileged user
FROM alpine:3.24 AS production

RUN apk add --no-cache ca-certificates tzdata

COPY --from=builder /bin/monitoring /bin/monitoring
COPY --from=builder /bin/auth /bin/auth
COPY --from=builder /bin/policy /bin/policy
COPY --from=builder /bin/journal /bin/journal
COPY --from=builder /bin/notification /bin/notification
COPY --from=builder /bin/billing /bin/billing
COPY --from=builder /bin/worker /bin/worker
COPY --from=builder /bin/gateway /bin/gateway

USER 65534:65534

ENTRYPOINT ["/bin/monitoring"]
