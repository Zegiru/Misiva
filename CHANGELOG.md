# Registro de Cambios

Todos los cambios notables de **Misiva** se documentan en este archivo.
Formato basado en [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/) y [Versionado Semántico](https://semver.org/lang/es/).

## [0.3.0] - 2026-11-30

### Agregado

- **Servidor de Autorización OAuth 2.1 nativo en Go para MCP**:
  - Descubrimiento estándar **RFC 9728** (`/.well-known/oauth-protected-resource`) y **RFC 8414** (`/.well-known/oauth-authorization-server`).
  - Registro dinámico de clientes **RFC 7591** (`POST /api/oauth/register`), flujo de código de autorización con **PKCE `S256` obligatorio**, pantalla interactiva de consentimiento (`/oauth/authorize`), rotación atómica de `refresh_token` y revocación **RFC 7009** (`POST /api/oauth/revoke`).
  - Conexión en un clic desde Claude Code, Claude Desktop, Cursor, VS Code y MCP Inspector sin copiar tokens manualmente.
- **Inicio de sesión externo OAuth 2.0 / OIDC nativo en Go**: soporte integrado para **Google**, **GitHub** (con verificación de correos privados) y proveedores **OIDC / SSO** corporativos.
- **Despliegue directo en Coolify y Docker endurecido**:
  - Plantilla dedicada `compose.coolify.yaml` con autodetección de dominio (`SERVICE_URL_MISIVA_3000`) y generación automática de secretos (`SERVICE_PASSWORD_64_POSTGRES`, `SERVICE_PASSWORD_64_OAUTHSTATE`).
  - Contenedores sin privilegios (`uid 1001`), `read_only: true`, `cap_drop: ALL`, segmentación de red `internal: true` para PostgreSQL 17, perfil opcional TLS con Caddy y script de copias de seguridad (`scripts/backup-prod.sh`).
- **CI/CD integral en GitHub Actions**: validación paralela de Next.js 16 (`lint`, `next typegen && tsc --noEmit`, `build`), Go (`go vet`, tests E2E y compilación estática) y manifiestos Docker Compose / Coolify.

### Cambiado

- Eliminada documentación de auditoría transitoria y archivos de bloqueo duplicados para mantener una estructura de repositorio limpia.
- Actualizada la política de seguridad (`SECURITY.md`) para reflejar la arquitectura real de cuentas, OAuth 2.1 y aislamiento en contenedores.

## [0.2.0] - 2026-11-26

### Agregado

- **Backend independiente en paralelo en Go (`backend/`)**:
  - Almacenamiento SQL dual con **SQLite WAL** (cero configuración local) y **PostgreSQL** (producción).
  - Autenticación con **Argon2id**, sesiones `HttpOnly`, control de intentos fallidos, bitácora de auditoría, administración de usuarios (`admin` / `member`) y aislamiento de proyectos y recursos multimedia por cuenta.
- **Servidor MCP ampliado (18 herramientas, 5 recursos `misiva://` y 3 prompts)**:
  - Edición granular por bloques (`add_block`, `update_block`, `move_block`, `remove_block`, `update_settings`, `set_variables`), importación híbrida de HTML y auditoría de entregabilidad por plataforma ESP.
  - Soporte dual **Streamable HTTP** (`/mcp`) y transporte local **`stdio`** (`npm run mcp:stdio`).

## [0.1.0] - 2026-11-20

### Agregado

- Editor visual de bloques con arrastrar y soltar: título, texto enriquecido, imagen, botón, columnas (2–4), portada, separador, espacio, redes sociales, pie legal y HTML libre.
- Sistema de variables con valor por defecto, condicionales y enlaces especiales de baja, preferencias y versión web.
- Exportación nativa para 14 plataformas de envío (SendGrid, Mailchimp, Brevo, HubSpot, Klaviyo, Amazon SES, Salesforce Marketing Cloud, etc.) y patrones personalizados en HTML, texto plano y JSON de prueba.
- Auditoría preventiva de compatibilidad y peso frente al límite de 102 KB de Gmail.
- Vista previa multidispositivo (escritorio, tablet, móvil), simulación de modo oscuro e imágenes bloqueadas.
- Importación híbrida de plantillas HTML/CSS externas con conversión automática de *merge tags*.
- Aplicación de escritorio multiplataforma con Electron para Linux, Windows y macOS.
