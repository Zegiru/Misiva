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
4. Guarda y pulsa **Deploy**. Abre `https://misiva.tudominio.com` en el navegador y comprueba `/api/health?ready=1`.

La declaración `SERVICE_URL_MISIVA_3000` en `misiva` asocia su dominio al puerto interno. Coolify genera la contraseña de PostgreSQL y conserva su valor entre despliegues. Solo `misiva` recibe tráfico del proxy.

Si ya tienes un despliegue con datos, conserva el recurso de Coolify y su contraseña de PostgreSQL al recargar el Compose.

## 3. Docker Compose en tu propio servidor

```bash
cp .env.production.example .env
chmod 600 .env
# Define POSTGRES_PASSWORD en .env con el resultado de openssl rand -base64 32.
docker compose up -d --build
```

Abre `http://127.0.0.1:3000` desde el servidor. Para servir por HTTPS configura `APP_ORIGIN=https://misiva.tudominio.com` y elige una opción:

- **Caddy integrado.** Apunta el DNS al servidor, deja libres los puertos TCP 80 y 443, define `MISIVA_DOMAIN=misiva.tudominio.com` en `.env` y ejecuta `docker compose --profile tls up -d --build`.
- **Proxy propio.** Apunta el proxy a `http://127.0.0.1:3000`. La plantilla [nginx.conf.example](../deploy/nginx.conf.example) incluye la configuración de `/mcp`.

Para probar desde una red privada, puedes definir `MISIVA_BIND_IP` con la IP del servidor en esa red y abrir `http://IP_DEL_SERVIDOR:3000`.

---

## 4. Verificación y Sondas de Salud (*Healthchecks*)

| Endpoint | Servicio | Descripción |
| :--- | :--- | :--- |
| `GET /api/health` | `misiva` (Next.js) | Sonda de vida (*liveness*) del servidor web (`200 OK`). |
| `GET /api/health?ready=1` | `misiva` → `backend-go` | Sonda de disponibilidad (*readiness*): verifica conexión activa entre Next.js, Go y PostgreSQL (`200` o `503`). |
| `GET /mcp` *(navegador)* | `misiva` (MCP) | Confirma que el servidor MCP v0.2 está listo y reporta `authBackend: "go"`. |
| `/app/misiva-backend -healthcheck` | `backend-go` (interno) | Sonda CLI interna usada por Docker para validar `/healthz` y latencia SQL. |
| `SELECT 1` por TCP | `postgres` (interno) | Verifica el acceso a la base de datos con el usuario y la contraseña configurados antes de iniciar Go. |

Si Coolify marca `backend-go` como `unhealthy`, abre los **Runtime Logs** del servicio. La línea `Error iniciando almacenamiento` identifica el fallo de conexión o migración. Si falla la sonda de `postgres`, en el servidor puedes consultar su salida con `docker inspect --format '{{range .State.Health.Log}}{{println .Output}}{{end}}' <contenedor-postgres>`.

Si aparece `password authentication failed` con un volumen existente, restaura en Coolify el valor de `SERVICE_PASSWORD_64_POSTGRES` que corresponde al usuario de esa base o actualiza la contraseña del rol con una sesión de administración. PostgreSQL solo aplica su contraseña de inicialización al crear la base en un volumen vacío. Conserva el volumen para preservar los datos.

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
