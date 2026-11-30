# syntax=docker/dockerfile:1
ARG GO_VERSION=1.27.1

FROM --platform=$BUILDPLATFORM golang:${GO_VERSION:-1.27.1}-alpine AS builder
ARG TARGETOS=linux
ARG TARGETARCH
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download && go mod verify

COPY . .
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w" -o /out/misiva-backend ./cmd/server

FROM alpine:3.21 AS runner
LABEL org.opencontainers.image.title="Misiva Go Backend" \
      org.opencontainers.image.description="Servicio en Go para autenticación, usuarios, proyectos y tokens MCP de Misiva" \
      org.opencontainers.image.vendor="Zegiru Labs"

RUN apk add --no-cache ca-certificates tzdata tini && \
    addgroup -S -g 1001 misiva && \
    adduser -S -u 1001 -G misiva misiva && \
    mkdir -p /data && chown -R misiva:misiva /data

WORKDIR /app
COPY --from=builder --chown=misiva:misiva /out/misiva-backend /app/misiva-backend

ENV GO_HOST=0.0.0.0 \
    GO_PORT=8080 \
    SQLITE_PATH=/data/misiva.db

USER misiva
EXPOSE 8080
VOLUME ["/data"]

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
  CMD ["/app/misiva-backend", "-healthcheck"]

ENTRYPOINT ["/sbin/tini", "--"]
CMD ["/app/misiva-backend"]
