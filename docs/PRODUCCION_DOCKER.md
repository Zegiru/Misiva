# Guía de Despliegue en Producción con Docker, Docker Compose y Coolify

Este documento describe la arquitectura de contenedores de **Misiva**, las medidas de seguridad de producción implementadas y los procedimientos operativos de despliegue (tanto en **Coolify** como en **VPS tradicional**), proxy inverso HTTPS, monitoreo y copias de seguridad.

---

## 1. Arquitectura de Contenedores y Segmentación de Red

Los archivos [`compose.yaml`](../compose.yaml) y [`compose.coolify.yaml`](../compose.coolify.yaml) orquestan los servicios aplicando **segmentación de red de confianza cero (*zero-trust*)**:

```text
Internet (HTTPS :443 / :80)
        │
        ▼
┌───────────────────────────────────────────────────────────┐
│ Proxy Inverso: Coolify (Traefik) / Caddy / Nginx          │
└───────────────────────────┬───────────────────────────────┘
                            │ Red externa del proxy
                            ▼
┌───────────────────────────────────────────────────────────┐
│ Servicio `misiva` (Next.js 16 Standalone + MCP /mcp)      │
│  • Puerto interno 3000 (SERVICE_URL_MISIVA_3000)          │
│  • Usuario sin privilegios (1001:1001) + tini (PID 1)     │
│  • Volumen persistente: misiva_data (/data/uploads)       │
│  • Sonda: GET /api/health?ready=1                         │
└───────────────────────────┬───────────────────────────────┘
                            │ Red de servicios
                            ▼
┌───────────────────────────────────────────────────────────┐
│ Servicio `backend-go` (Go puro CGO_ENABLED=0, :8080)      │
│  • Servidor Auth + OAuth 2.1 MCP + Login Social/OIDC      │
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

---

## 2. Despliegue en Coolify

1. Crea una aplicación desde el repositorio Git. Elige **Docker Compose**, deja la raíz del repositorio como directorio base y carga `/compose.coolify.yaml`.
2. Usa el modo administrado de Compose de Coolify. Si la aplicación ya existía, pulsa **Reload Compose File** para cargar la definición nueva.
3. En **Domains**, selecciona el servicio `misiva` y el puerto interno `3000`. Usa el dominio generado por Coolify si ya lo tienes disponible. Para un dominio propio, apunta el DNS al servidor y permite tráfico entrante en los puertos TCP `80` y `443`. Si tu versión de Coolify usa un solo campo, escribe `https://misiva.tudominio.com:3000`.
4. *(Opcional)* Si deseas habilitar inicio de sesión con **Google**, **GitHub** o **OIDC / SSO**, define sus credenciales `GOOGLE_CLIENT_*`, `GITHUB_CLIENT_*` u `OIDC_*` en la pestaña **Environment Variables** de Coolify.
5. Guarda y pulsa **Deploy**. Abre `https://misiva.tudominio.com` en el navegador y comprueba `/api/health?ready=1`.

La declaración `SERVICE_URL_MISIVA_3000` en `misiva` asocia automáticamente tu dominio al puerto interno y configura el *issuer* OAuth 2.1 (`APP_ORIGIN`). Coolify genera y conserva entre despliegues tanto la contraseña de PostgreSQL (`SERVICE_PASSWORD_64_POSTGRES`) como el secreto de firma OAuth (`SERVICE_PASSWORD_64_OAUTHSTATE`). Solo `misiva` recibe tráfico del proxy.

---

## 3. Docker Compose en tu Propio Servidor

```bash
cp .env.production.example .env
chmod 600 .env
# Define POSTGRES_PASSWORD (openssl rand -base64 32) y OAUTH_STATE_SECRET (openssl rand -hex 32) en .env
docker compose up -d --build
```

Abre `http://127.0.0.1:3000` desde el servidor. Para servir por HTTPS configura `APP_ORIGIN=https://misiva.tudominio.com` y elige una opción:

- **Caddy integrado.** Apunta el DNS al servidor, deja libres los puertos TCP 80 y 443, define `MISIVA_DOMAIN=misiva.tudominio.com` en `.env` y ejecuta `docker compose --profile tls up -d --build`.
- **Proxy propio.** Apunta el proxy a `http://127.0.0.1:3000`. La plantilla [`deploy/nginx.conf.example`](../deploy/nginx.conf.example) incluye la configuración de *streaming* para `/mcp`.

Para probar desde una red privada, puedes definir `MISIVA_BIND_IP` con la IP del servidor en esa red y abrir `http://IP_DEL_SERVIDOR:3000`.

---

## 4. Verificación y Sondas de Salud (*Healthchecks*)

| Endpoint / Comando | Servicio | Descripción |
| :--- | :--- | :--- |
| `GET /api/health` | `misiva` (Next.js) | Sonda de vida (*liveness*) del servidor web (`200 OK`). |
| `GET /api/health?ready=1` | `misiva` → `backend-go` | Sonda de disponibilidad (*readiness*): verifica conexión activa entre Next.js, Go y PostgreSQL (`200` o `503`). |
| `GET /mcp` *(navegador)* | `misiva` (MCP) | Confirma que el servidor MCP v0.3 está listo y reporta `authBackend: "go-oauth-2.1"`. |
| `GET /.well-known/oauth-authorization-server` | `misiva` → `backend-go` | Verifica los metadatos públicos OAuth 2.1 (RFC 8414) con el dominio canónico. |
| `/app/misiva-backend -healthcheck` | `backend-go` (interno) | Sonda CLI interna usada por Docker para validar `/healthz` y latencia SQL. |
| `pg_isready -q -h 127.0.0.1` | `postgres` (interno) | Verifica que el motor TCP de PostgreSQL acepta conexiones antes de iniciar Go. |

Si Coolify marca `backend-go` como `unhealthy`, abre los **Runtime Logs** del servicio: la línea `Error iniciando almacenamiento` detalla cualquier fallo de credenciales o migración. Si aparece `password authentication failed` tras reutilizar un volumen existente, restaura en Coolify el valor original de `SERVICE_PASSWORD_64_POSTGRES` (PostgreSQL solo aplica `POSTGRES_PASSWORD` al inicializar un volumen vacío).

---

## 5. Copias de Seguridad y Restauración

Ejecute [`scripts/backup-prod.sh`](../scripts/backup-prod.sh) para respaldar PostgreSQL (`pg_dump -Fc`) y el volumen `/data`:

```bash
./scripts/backup-prod.sh ./backups
```

Restauración:

```bash
cat ./backups/misiva-postgres-FECHA.dump | docker compose exec -T postgres \
  pg_restore -U misiva -d misiva --clean --if-exists

cat ./backups/misiva-media-FECHA.tar.gz | docker compose exec -T misiva \
  tar -xzf - -C /data
```
