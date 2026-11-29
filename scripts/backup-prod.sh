#!/usr/bin/env bash
set -euo pipefail

# =============================================================================
# Script de respaldo de producción para Misiva (PostgreSQL + imágenes subidas)
# Uso: ./scripts/backup-prod.sh [directorio_destino]
# =============================================================================

BACKUP_DIR="${1:-./backups}"
RETENTION_DAYS="${RETENTION_DAYS:-14}"
TIMESTAMP="$(date -u +%Y%m%dT%H%M%SZ)"

if [ -f .env ]; then
  set -a
  # shellcheck disable=SC1091
  . ./.env
  set +a
fi

PG_USER="${POSTGRES_USER:-misiva}"
PG_DB="${POSTGRES_DB:-misiva}"

mkdir -p "${BACKUP_DIR}"

DB_DUMP="${BACKUP_DIR}/misiva-postgres-${TIMESTAMP}.dump"
MEDIA_TAR="${BACKUP_DIR}/misiva-media-${TIMESTAMP}.tar.gz"

echo "[1/3] Exportando base de datos PostgreSQL (${PG_DB})..."
docker compose exec -T postgres pg_dump -Fc -U "${PG_USER}" -d "${PG_DB}" > "${DB_DUMP}"

echo "[2/3] Empaquetando volumen de imágenes subidas (/data)..."
docker compose exec -T misiva tar -czf - -C /data . > "${MEDIA_TAR}"

echo "[3/3] Aplicando política de retención (${RETENTION_DAYS} días)..."
find "${BACKUP_DIR}" -type f \( -name "misiva-postgres-*.dump" -o -name "misiva-media-*.tar.gz" \) -mtime "+${RETENTION_DAYS}" -delete

echo "Respaldo completado:"
echo "  - Base de datos: ${DB_DUMP}"
echo "  - Multimedia:    ${MEDIA_TAR}"
