# syntax=docker/dockerfile:1
ARG NODE_VERSION=22

FROM node:${NODE_VERSION:-22}-alpine AS dependencies
WORKDIR /app
# Evita descargar binarios de escritorio de Electron (~100 MB+) en compilaciones de servidor.
ENV ELECTRON_SKIP_BINARY_DOWNLOAD=1 \
    NEXT_TELEMETRY_DISABLED=1
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund

FROM node:${NODE_VERSION:-22}-alpine AS builder
WORKDIR /app
ENV NODE_ENV=production \
    NEXT_TELEMETRY_DISABLED=1
COPY --from=dependencies /app/node_modules ./node_modules
COPY . .
RUN npm run build

FROM node:${NODE_VERSION:-22}-alpine AS runner
LABEL org.opencontainers.image.title="Misiva Web & MCP" \
      org.opencontainers.image.description="Editor visual de correos HTML y servidor MCP (Next.js standalone)" \
      org.opencontainers.image.vendor="Zegiru Labs"

WORKDIR /app
ENV NODE_ENV=production \
    NEXT_TELEMETRY_DISABLED=1 \
    HOSTNAME=0.0.0.0 \
    PORT=3000 \
    MAILING_STORAGE_DIR=/data \
    MISIVA_SERVER_PROJECTS=1

RUN apk add --no-cache tini tzdata libc6-compat && \
    addgroup --system --gid 1001 misiva && \
    adduser --system --uid 1001 --ingroup misiva misiva && \
    mkdir -p /data/uploads /app/.next/cache && \
    chown -R misiva:misiva /data /app

COPY --from=builder --chown=misiva:misiva /app/.next/standalone ./
COPY --from=builder --chown=misiva:misiva /app/.next/static ./.next/static
COPY --from=builder --chown=misiva:misiva /app/public ./public

USER misiva
EXPOSE 3000
VOLUME ["/data"]

HEALTHCHECK --interval=15s --timeout=5s --start-period=20s --retries=5 \
  CMD ["node", "-e", "fetch('http://127.0.0.1:' + (process.env.PORT || 3000) + '/api/health?ready=1').then((r) => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"]

ENTRYPOINT ["/sbin/tini", "--"]
CMD ["node", "server.js"]
