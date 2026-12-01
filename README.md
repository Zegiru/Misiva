<p align="center">
  <img src="public/brand/icon.svg" alt="Misiva" width="170">
</p>

<h1 align="center">Misiva</h1>

<p align="center">
  <strong>Estudio visual open source para diseñar, auditar y automatizar correos HTML profesionales.</strong><br>
  Compatible con Gmail, Outlook, Apple Mail y 14 plataformas de envío — impulsado por Next.js 16, un motor de autenticación y OAuth 2.1 en Go y un servidor MCP nativo para agentes de IA.
</p>

<p align="center">
  <a href="https://github.com/LeoRami99/Mailing-Studio/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/LeoRami99/Mailing-Studio/actions/workflows/ci.yml/badge.svg"></a>
  <a href="LICENSE"><img alt="Licencia MIT" src="https://img.shields.io/badge/licencia-MIT-008F55"></a>
  <img alt="Next.js 16" src="https://img.shields.io/badge/Next.js-16-000000">
  <img alt="Go 1.27+" src="https://img.shields.io/badge/Go-1.27+-00ADD8">
  <img alt="MCP + OAuth 2.1" src="https://img.shields.io/badge/MCP-OAuth%202.1%20PKCE-5b3df5">
  <img alt="Docker y Coolify" src="https://img.shields.io/badge/despliegue-Docker%20%7C%20Coolify-2496ED">
  <img alt="Escritorio" src="https://img.shields.io/badge/escritorio-Linux%20%7C%20Windows%20%7C%20macOS-ff6b4a">
</p>

<p align="center">
  <a href="#inicio-rápido">Inicio rápido</a> ·
  <a href="#características-principales">Características</a> ·
  <a href="#servidor-mcp-y-oauth-21-para-agentes-de-ia">MCP &amp; OAuth 2.1</a> ·
  <a href="#despliegue-en-producción">Docker &amp; Coolify</a> ·
  <a href="#documentación">Documentación</a>
</p>

<p align="center">
  <img src="docs/screenshot.png" alt="Interfaz del editor visual de Misiva" width="920">
</p>

---

## Qué es Misiva

**Misiva** (del latín *missīva*, «carta que se envía») es una plataforma autoalojable y de escritorio para crear correos electrónicos HTML listos para producción sin pelear con tablas heredadas ni clientes antiguos.

Combina un **editor visual de bloques con edición de código en vivo**, traducción automática de variables para **14 proveedores de envío (ESP)**, un **backend paralelo en Go** (`SQLite` en desarrollo, `PostgreSQL` en producción) y un **servidor Model Context Protocol (MCP) con OAuth 2.1 nativo** para que asistentes como Claude, Cursor o VS Code diseñen, editen y auditen campañas directamente sobre su cuenta.

---

## Características Principales

### Editor Visual e Importación Híbrida
- **11 bloques nativos**: título, texto enriquecido, imagen, botón, columnas responsivas (2–4), portada (*hero*), separador, espaciador, redes sociales, pie legal y HTML libre.
- **Diseño global y modo oscuro**: tipografías web, paleta para `prefers-color-scheme` y Outlook, parámetros UTM automáticos y hojas CSS dedicadas.
- **Visibilidad condicional**: mostrar/ocultar por dispositivo (escritorio/móvil) o según expresiones de variables.
- **Importación inteligente de HTML/CSS**: carga plantillas externas, convierte secciones compatibles a bloques visuales, preserva estructuras complejas y normaliza *merge tags* (`*|FNAME|*`, `{{ contact.email }}`, `%%email%%`) a una sintaxis unificada.

### Compatibilidad Real y Exportación a 14 ESP
- **Renderizado a prueba de clientes**: maquetación con `<table role="presentation">`, estilos en línea, tablas fantasma y **VML para Outlook de escritorio**, más columnas híbridas que apilan en la app móvil de Gmail.
- **Auditoría antes de exportar**: control del umbral de recorte de **102 KB de Gmail**, imágenes sin `alt` o dimensiones, enlaces inseguros, ausencia de enlace de baja y variables huérfanas.
- **Traducción automática de sintaxis** para *SendGrid, Mailchimp, Brevo, HubSpot, Klaviyo, Mailgun, Amazon SES, Postmark, Mailjet, ActiveCampaign, Salesforce Marketing Cloud, Zoho Campaigns*, genérico o patrones propios:

| Sintaxis en Misiva | Propósito |
| :--- | :--- |
| `{{nombre}}` | Variable dinámica traducida al formato exacto del ESP elegido |
| `{{nombre\|"amigo"}}` | Variable con valor de respaldo (*fallback*) |
| `{{#if vip}}…{{else}}…{{/if}}` | Bloque condicional nativo del proveedor |
| `{{@unsubscribe}}` · `{{@preferences}}` · `{{@webversion}}` | Enlaces especiales del sistema de envío |

### Backend en Go, Cuentas Multiusuario y OAuth
- **Binario estático ultrarrápido (`CGO_ENABLED=0`)** en [`backend/`](backend) con migraciones automáticas para **SQLite WAL** y **PostgreSQL 17**.
- **Seguridad moderna**: contraseñas **Argon2id**, sesiones `HttpOnly`, control de sesiones activas por dispositivo, protección contra fuerza bruta, roles (`admin` / `member`) y bitácora de auditoría.
- **Login social y corporativo nativo**: soporte integrado para **Google**, **GitHub** y cualquier proveedor **OIDC / SSO** sin servicios intermedios.

### Servidor MCP y OAuth 2.1 para Agentes de IA
- **18 herramientas, 5 recursos `misiva://` y 3 prompts** accesibles por **Streamable HTTP** (`/mcp`) y **`stdio`**.
- **OAuth 2.1 + PKCE `S256` integrado**: descubrimiento automático (RFC 9728 / RFC 8414), registro dinámico de clientes (RFC 7591), pantalla de consentimiento con selección de permisos (`/oauth/authorize`), rotación de *refresh tokens* y revocación (RFC 7009).

---

## Inicio Rápido

**Requisitos para desarrollo:** [Node.js](https://nodejs.org/) 20.9+ (recomendado **22 LTS**) y [Go](https://go.dev/) 1.27+ *(opcional si solo desea abrir el editor local sin cuentas)*.

```bash
git clone https://github.com/LeoRami99/Mailing-Studio.git
cd Mailing-Studio
npm install

# Levanta en paralelo el motor Go (:8080, SQLite) + Next.js (:3000) + Servidor MCP:
npm run dev:full
```

Abra **<http://localhost:3000>**. La primera cuenta registrada recibe automáticamente permisos de administrador (`admin`).

> Para usar únicamente el editor en modo local sin cuentas ni servidor Go, ejecute `npm run dev`.

### Comandos Principales

| Comando | Descripción |
| :--- | :--- |
| `npm run dev:full` | Inicia simultáneamente el backend en Go (`:8080`) y `next dev` (`:3000`). |
| `npm run dev` | Inicia solo el frontend Next.js en modo local. |
| `npm run go:test` | Ejecuta las pruebas unitarias e integrales (Auth + OAuth 2.1 PKCE) en Go. |
| `npm run go:build` | Compila el binario de producción `backend/bin/misiva-backend`. |
| `npm run lint` | Ejecuta el análisis estático con ESLint. |
| `npm run typecheck` | Genera tipos de rutas de Next.js 16 (`next typegen`) y valida TypeScript. |
| `npm run mcp:stdio` | Inicia el servidor MCP sobre transporte local `stdio`. |
| `npm run electron:dev` | Abre Misiva como aplicación nativa de escritorio en desarrollo. |

---

## Servidor MCP y OAuth 2.1 para Agentes de IA

Misiva implementa el estándar oficial de autorización **MCP OAuth 2.1 con PKCE `S256`**, permitiendo conectar clientes compatibles sin copiar tokens manualmente:

```bash
# Claude Code CLI
claude mcp add --transport http misiva https://misiva.tudominio.com/mcp
```

O en clientes con configuración JSON (**Cursor, Windsurf, VS Code, MCP Inspector**):

```json
{
  "mcpServers": {
    "misiva": {
      "url": "https://misiva.tudominio.com/mcp"
    }
  }
}
```

Al conectar por primera vez se abrirá su navegador en `/oauth/authorize` para iniciar sesión y aprobar los permisos (`projects:read`, `projects:write`, `projects:delete`, `assets:read`). También puede emitir **tokens personales estáticos (`misiva_mcp_...`)** para scripts, CI/CD o transporte `stdio` desde **Cuenta → Acceso MCP**.

Consulte el catálogo completo de las 18 herramientas en **[docs/MCP.md](docs/MCP.md)**.

---

## Despliegue en Producción

### Opción 1: Coolify (Cero Configuración Manual)
1. Cree un recurso **Docker Compose** conectado a este repositorio y seleccione `/compose.coolify.yaml`.
2. Asigne su dominio público al servicio `misiva` (puerto interno `3000`).
3. Pulse **Deploy**: Coolify aprovisiona TLS automático, configura `APP_ORIGIN` y genera de forma persistente las claves de PostgreSQL y OAuth.

### Opción 2: Docker Compose en VPS Propio

```bash
cp .env.production.example .env
chmod 600 .env
# Defina POSTGRES_PASSWORD y OAUTH_STATE_SECRET en .env
docker compose up -d --build
```

Para publicar con HTTPS automático mediante el perfil integrado de **Caddy**, defina `MISIVA_DOMAIN` y `APP_ORIGIN` en `.env` y ejecute:

```bash
docker compose --profile tls up -d --build
```

Incluye respaldos automatizados con `./scripts/backup-prod.sh` y plantillas listas para [`deploy/Caddyfile`](deploy/Caddyfile) y [`deploy/nginx.conf.example`](deploy/nginx.conf.example).

### Opción 3: Instaladores de Escritorio (Electron)

| Plataforma | Comando | Salida |
| :--- | :--- | :--- |
| Linux | `npm run dist:linux` | `dist-electron/Misiva-<versión>-linux-x86_64.AppImage` |
| Windows | `npm run dist:win` | `dist-electron/Misiva-<versión>-win-x64.exe` |
| macOS | `npm run dist:mac` | `dist-electron/Misiva-<versión>-mac-<arch>.dmg` |

---

## Arquitectura

```mermaid
flowchart LR
  Browser["Navegador / App Electron"] --> Next["Next.js 16 Standalone (:3000)"]
  Agent["Cliente IA (Claude / Cursor)"] -- "MCP + OAuth 2.1 PKCE" --> Next
  Next -- "REST interno" --> Go["Backend Go (:8080)\nAuth · OAuth 2.1 · OIDC"]
  Go --> DB[("SQLite WAL (dev)\nPostgreSQL 17 (prod)")]
  Next --> Media[("Volumen /data/uploads")]
```

```text
├── app/                   Rutas App Router (Editor, API REST, Proxy OAuth 2.1, /.well-known y /mcp)
├── backend/               Servidor autónomo en Go (Argon2id, OAuth 2.1 PKCE, OIDC, SQLite/PostgreSQL)
├── components/            Interfaz del editor visual, modales de exportación, login y consentimiento OAuth
├── lib/
│   ├── email/             Modelo EmailDoc, compilador HTML/VML, 14 plataformas ESP y validador
│   ├── mcp/               Servidor MCP (18 herramientas, 5 recursos y 3 prompts)
│   └── server/            Puente HTTP con Go, sesiones y almacenamiento multimedia
├── deploy/                Configuraciones de proxy inverso HTTPS (Caddy y Nginx)
├── electron/              Proceso principal para la aplicación de escritorio
└── scripts/               Orquestación en paralelo, transporte MCP stdio, empaquetado y backups
```

---

## Documentación

- **[Backend en Go y OAuth 2.1](docs/BACKEND_GO.md)** — Variables de entorno, modelo criptográfico, proveedores externos (Google, GitHub, OIDC), tablas SQL y endpoints internos.
- **[Servidor MCP](docs/MCP.md)** — Flujo OAuth 2.1 paso a paso, scopes y referencia detallada de herramientas, recursos y prompts.
- **[Producción con Docker y Coolify](docs/PRODUCCION_DOCKER.md)** — Segmentación de red *zero-trust*, sondas de salud, HTTPS y restauración de copias de seguridad.

---

## Comunidad y Seguridad

- **Contribuir:** Lea la guía en [CONTRIBUTING.md](CONTRIBUTING.md) y nuestro [Código de conducta](CODE_OF_CONDUCT.md).
- **Seguridad:** Revise la arquitectura de protección y cómo reportar vulnerabilidades de forma privada en [SECURITY.md](SECURITY.md).
- **Historial de versiones:** Consulte [CHANGELOG.md](CHANGELOG.md).

---

## Identidad de Marca

| Elemento | Especificación |
| :--- | :--- |
| Producto | **Misiva** (*misiva.*) — desarrollado por **Zegiru Labs** |
| Paleta principal | Esmeralda `#008F55` · Verde eléctrico `#00E878` · Lima `#C8FF00` · Bosque `#073B2A` |
| Recursos gráficos | [`public/brand/icon.svg`](public/brand/icon.svg) · [`public/brand/icon-1024.png`](public/brand/icon-1024.png) · [`build/icon.png`](build/icon.png) |

## Licencia

Distribuido bajo la licencia [MIT](LICENSE) © 2026 Leonardo Ramírez y colaboradores de Misiva (**Zegiru Labs**).
