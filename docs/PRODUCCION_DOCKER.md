# Guía de Despliegue en Producción con Docker y Docker Compose

Este documento describe la arquitectura de contenedores de **Misiva**, las medidas de seguridad de producción implementadas y los procedimientos operativos de despliegue, proxy inverso HTTPS, monitoreo y copias de seguridad.

---

## 1. Arquitectura de Contenedores y Segmentación de Red

El archivo [`compose.yaml`](../compose.yaml) orquesta los servicios aplicando **segmentación de red de confianza cero (*zero-trust*)**:

```text
Internet (HTTPS :443 / :80)
        │
        ▼
┌───────────────────────────────────────────────────────────┐
│ Proxy Inverso: Caddy (--profile tls) o Nginx / Traefik    │
└───────────────────────────┬───────────────────────────────┘
                            │ Red `web_net`
                            ▼
┌───────────────────────────────────────────────────────────┐
│ Servicio `misiva` (Next.js 16 Standalone + MCP /mcp)      │
│  • Usuario sin privilegios (1001:1001) + tini (PID 1)     │
│  • Volumen persistente: misiva_data (/data/uploads)       │
│  • Sonda: GET /api/health?ready=1                         │
└───────────────────────────┬───────────────────────────────┘
                            │ Red `api_net` (internal: true)
                            ▼
┌───────────────────────────────────────────────────────────┐
│ Servicio `backend-go` (Go puro CGO_ENABLED=0, :8080)      │
│  • Filesystem de solo lectura (read_only: true)           │
│  • cap_drop: ALL, no-new-privileges                       │
│  • Sonda nativa: /app/misiva-backend -healthcheck         │
└───────────────────────────┬───────────────────────────────┘
                            │ Red `db_net` (internal: true)
                            ▼
┌───────────────────────────────────────────────────────────┐
│ Servicio `postgres` (PostgreSQL 17 Alpine, :5432)         │
│  • Aislado de Internet y del frontend                     │
│  • shm_size: 128mb + volumen: postgres_data               │
└───────────────────────────────────────────────────────────┘
```

### Mejoras clave para producción

1. **Imágenes multi-etapa mínimas y rápidas**:
   - [`Dockerfile`](../Dockerfile) omite la descarga de binarios de escritorio de Electron (`ELECTRON_SKIP_BINARY_DOWNLOAD=1`), reduciendo más de 100 MB y acelerando compilaciones CI/CD, empaquetando únicamente `.next/standalone`, `.next/static` y `public`.
   - [`backend/Dockerfile`](../backend/Dockerfile) soporta compilación multi-arquitectura (`linux/amd64` y `linux/arm64`) con `CGO_ENABLED=0`, `-trimpath` y `-ldflags="-s -w"`, produciendo un binario estático ligero con su propia sonda `-healthcheck`.
   - [`.dockerignore`](../.dockerignore) y [`backend/.dockerignore`](../backend/.dockerignore) aíslan los contextos de compilación para evitar transferir artefactos locales, binarios o secretos.
2. **Endurecimiento de contenedores**:
   - Ejecución bajo UID/GID `1001:1001` (`misiva`), nunca `root`.
   - Proceso init [`tini`](https://github.com/krallin/tini) en ambos contenedores para manejo limpio de señales `SIGTERM` en despliegues y recolección de subprocesos.
   - `security_opt: ["no-new-privileges:true"]` en todos los servicios y `cap_drop: ["ALL"]` en `misiva` y `backend-go`.
   - Sistema de archivos raíz en modo solo lectura (`read_only: true`) para `backend-go`.
3. **Contraseñas seguras sin errores de URL**:
   - El backend en Go construye el DSN de PostgreSQL mediante `net/url.UserPassword` a partir de `POSTGRES_*`, por lo que las claves generadas con `openssl rand -base64 32` que contienen `/`, `+`, `=`, `@` o `#` funcionan directamente sin codificación manual.
4. **Control de recursos y rotación de logs**:
   - Rotación automática `json-file` (`max-size: 10m`, `max-file: 5`) para evitar llenar el disco del VPS.
   - Límites de CPU y memoria configurables desde `.env` (`POSTGRES_MEM_LIMIT`, `GO_MEM_LIMIT`, `WEB_MEM_LIMIT`).

---

## 2. Preparación del Entorno (`.env`)

En el servidor de producción:

```bash
cp .env.production.example .env
chmod 600 .env
```

Genere una contraseña criptográfica para PostgreSQL:

```bash
openssl rand -base64 32
```

Edite `.env` y ajuste al menos:

```dotenv
APP_ORIGIN=https://misiva.tudominio.com
MISIVA_DOMAIN=misiva.tudominio.com
POSTGRES_PASSWORD=<clave-generada>
```

> **Importante:** No incluya barra final `/` en `APP_ORIGIN` (aunque el backend la normaliza automáticamente por seguridad). Al usar `https://`, las cookies `misiva_session` se emiten automáticamente con los atributos `HttpOnly; Secure; SameSite=Lax`.

Valide la configuración interpolada antes de construir:

```bash
docker compose config
```

---

## 3. Opciones de Despliegue

### Opción A — Servidor VPS limpio con HTTPS automático integrado (Caddy)

Si el servidor tiene los puertos `80` y `443` libres y el registro DNS `A`/`AAAA` de `MISIVA_DOMAIN` ya apunta a la IP del servidor:

```bash
docker compose --profile tls up -d --build
```

Esto levanta `postgres` → `backend-go` → `misiva` → `caddy`:
- Obtiene y renueva certificados TLS Let's Encrypt automáticamente.
- Habilita HTTP/2, HTTP/3 (QUIC) y compresión `zstd`/`gzip`.
- Desactiva el *buffering* en `/mcp` (`flush_interval -1` en [`deploy/Caddyfile`](../deploy/Caddyfile)) para que el transporte **Streamable HTTP / SSE** de MCP responda en tiempo real.

### Opción B — Servidor con Nginx, Traefik, Cloudflare Tunnel, Coolify o Dokploy existente

Si ya opera un proxy inverso en el host, ejecute el stack estándar (que publica únicamente en loopback `127.0.0.1:3000`):

```bash
docker compose up -d --build
```

Use como plantilla [`deploy/nginx.conf.example`](../deploy/nginx.conf.example) para reenviar el tráfico hacia `http://127.0.0.1:3000`. Asegúrese de:
1. Enviar las cabeceras `X-Forwarded-Proto`, `X-Forwarded-Host` y `X-Forwarded-For`.
2. Desactivar `proxy_buffering off;` en la ruta `/mcp`.

### Opción C — Base de datos PostgreSQL gestionada externa (RDS, Cloud SQL, Supabase, Neon)

Si desea usar un clúster PostgreSQL externo con SSL obligatorio, defina en `.env`:

```dotenv
DATABASE_URL=postgresql://usuario:clave@host-externo:5432/misiva?sslmode=require
```

---

## 4. Verificación y Sondas de Salud (*Healthchecks*)

Compruebe el estado de los contenedores:

```bash
docker compose ps
```

Todos los servicios deben aparecer como `healthy`. Puede inspeccionar los endpoints diagnósticos:

| Endpoint | Servicio | Descripción |
| :--- | :--- | :--- |
| `GET /api/health` | `misiva` (Next.js) | Sonda de vida (*liveness*) del servidor web (`200 OK`). |
| `GET /api/health?ready=1` | `misiva` → `backend-go` | Sonda de disponibilidad (*readiness*): verifica conexión activa entre Next.js, Go y PostgreSQL (`200` o `503`). |
| `GET /mcp` *(navegador)* | `misiva` (MCP) | Confirma que el servidor MCP v0.2 está listo y reporta `authBackend: "go"`. |
| `/app/misiva-backend -healthcheck` | `backend-go` (interno) | Sonda CLI interna usada por Docker para validar `/healthz` y latencia SQL. |

Prueba rápida desde el servidor:

```bash
curl -fsS http://127.0.0.1:3000/api/health?ready=1
```

### Creación del primer administrador

1. Abra `https://misiva.tudominio.com` en el navegador.
2. Regístrese con su correo corporativo y una contraseña de al menos 12 caracteres.
3. **La primera cuenta registrada recibe automáticamente el rol `admin`**. Desde el menú de cuenta podrá administrar usuarios, revisar sesiones activas y emitir tokens personales para clientes MCP (`https://misiva.tudominio.com/mcp`).

---

## 5. Copias de Seguridad y Restauración

### Ejecutar respaldo (PostgreSQL + imágenes subidas)

El repositorio incluye [`scripts/backup-prod.sh`](../scripts/backup-prod.sh), que genera un volcado comprimido consistente (`pg_dump -Fc`) y empaqueta el volumen `/data` con limpieza automática de respaldos antiguos (14 días por defecto):

```bash
./scripts/backup-prod.sh ./backups
```

Puede automatizarlo en `crontab -e` todos los días a las 03:00 UTC:

```cron
0 3 * * * cd /opt/misiva && ./scripts/backup-prod.sh /opt/misiva/backups >> /var/log/misiva-backup.log 2>&1
```

### Restaurar desde un respaldo

```bash
# 1. Restaurar base de datos PostgreSQL
cat ./backups/misiva-postgres-FECHA.dump | docker compose exec -T postgres \
  pg_restore -U misiva -d misiva --clean --if-exists

# 2. Restaurar imágenes subidas
cat ./backups/misiva-media-FECHA.tar.gz | docker compose exec -T misiva \
  tar -xzf - -C /data
```

---

## 6. Actualización en Producción

Para desplegar una nueva versión del código manteniendo intactos los volúmenes de datos (`postgres_data` y `misiva_data`):

```bash
git pull origin main
docker compose up -d --build --remove-orphans
docker image prune -f
```

*(Si utiliza el perfil TLS con Caddy, añada `--profile tls` al comando `docker compose`).*
