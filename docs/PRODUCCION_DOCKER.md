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

---

## 2. Despliegue en Coolify (Detección Automática de Dominio y Base de Datos)

El proyecto incluye **[`compose.coolify.yaml`](../compose.coolify.yaml)** diseñado específicamente siguiendo las *Magic Environment Variables* oficiales de Coolify v4+:

- **`${SERVICE_URL_MISIVA_3000}`**: le indica a Coolify que el servicio público se llama **`misiva`** y escucha en el puerto interno **`3000`**. Coolify habilita automáticamente el campo **Domains (Misiva)** en su interfaz, genera un subdominio temporal si tienes wildcard configurado, enruta Traefik/Caddy con certificado SSL automático hacia `misiva:3000` e inyecta la URL resultante en `APP_ORIGIN` y `CORS_ALLOWED_ORIGINS` tanto en Next.js como en Go (soportando incluso varios dominios separados por comas).
- **`${SERVICE_PASSWORD_64_POSTGRES}`**: hace que Coolify genere y guarde automáticamente una contraseña aleatoria de 64 caracteres compartida entre `postgres` y `backend-go`, sin tener que crear secretos a mano.
- **`expose: ["3000"]` (sin `ports:`)**: evita publicar puertos en el host del servidor, previniendo conflictos de puertos con otras apps de Coolify y permitiendo redespliegues limpios.

### Pasos exactos en Coolify

1. En Coolify, haga clic en **+ New Resource** → **Public / Private Repository (Git)**.
2. Seleccione su repositorio y en **Build Pack** elija **Docker Compose**.
3. En **Docker Compose Location**, escriba:
   ```text
   /compose.coolify.yaml
   ```
   *(Nota: [`/compose.yaml`](../compose.yaml) también incluye las variables mágicas de respaldo, pero `/compose.coolify.yaml` es el recomendado porque no expone puertos en el host).*
4. Haga clic en **Reload Compose File** (si ya había cargado uno antes).
5. Verá automáticamente en la pestaña **General → Domains for Misiva** un campo de dominio ya vinculado al puerto `:3000`:
   - Escriba su dominio con `https://` (sin barra final), por ejemplo: `https://misiva.tudominio.com` *(no hace falta añadir `:3000` al final porque `_3000` ya está declarado en `SERVICE_URL_MISIVA_3000`, aunque si su versión de Coolify muestra `:3000` puede mantener `https://misiva.tudominio.com:3000`)*.
6. Pulse **Save** y luego **Deploy**.

¡Listo! No necesita crear manualmente `POSTGRES_PASSWORD` ni `APP_ORIGIN`.

---

## 3. Despliegue en Servidor VPS Propio (Sin Coolify)

En el servidor Linux de producción:

```bash
cp .env.production.example .env
chmod 600 .env
```

Genere una contraseña criptográfica para PostgreSQL (`openssl rand -base64 32`) y edite `.env`:

```dotenv
APP_ORIGIN=https://misiva.tudominio.com
MISIVA_DOMAIN=misiva.tudominio.com
POSTGRES_PASSWORD=<clave-generada>
```

### Opción A — VPS limpio con HTTPS automático integrado (Caddy)

Si los puertos `80` y `443` están libres y el DNS `A`/`AAAA` apunta al servidor:

```bash
docker compose --profile tls up -d --build
```

### Opción B — Servidor con Nginx o Traefik propio en el host

```bash
docker compose up -d --build
```

Use [`deploy/nginx.conf.example`](../deploy/nginx.conf.example) como plantilla hacia `http://127.0.0.1:3000` (manteniendo `proxy_buffering off;` en `/mcp`).

---

## 4. Verificación y Sondas de Salud (*Healthchecks*)

| Endpoint | Servicio | Descripción |
| :--- | :--- | :--- |
| `GET /api/health` | `misiva` (Next.js) | Sonda de vida (*liveness*) del servidor web (`200 OK`). |
| `GET /api/health?ready=1` | `misiva` → `backend-go` | Sonda de disponibilidad (*readiness*): verifica conexión activa entre Next.js, Go y PostgreSQL (`200` o `503`). |
| `GET /mcp` *(navegador)* | `misiva` (MCP) | Confirma que el servidor MCP v0.2 está listo y reporta `authBackend: "go"`. |
| `/app/misiva-backend -healthcheck` | `backend-go` (interno) | Sonda CLI interna usada por Docker para validar `/healthz` y latencia SQL. |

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
