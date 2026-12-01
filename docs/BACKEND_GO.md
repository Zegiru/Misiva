# Backend en Go: Autenticación, OAuth 2.1 MCP y Persistencia

El directorio [`backend/`](../backend) contiene un servidor HTTP independiente escrito en **Go nativo** (biblioteca estándar `net/http` + `database/sql` + `crypto/*`), diseñado para ejecutarse en paralelo a Next.js con latencias por debajo del milisegundo y cero dependencias de CGO (`CGO_ENABLED=0`).

Además de gestionar usuarios, sesiones y proyectos, actúa como **Servidor de Autorización OAuth 2.1 completo para MCP** (RFC 9728, RFC 8414, RFC 7591, PKCE `S256`, Refresh Token Rotation y RFC 7009) y soporta **inicio de sesión social / corporativo OAuth 2.0 nativo** con **Google**, **GitHub** y cualquier proveedor **OIDC / SSO**.

---

## 1. Inicio Rápido

```bash
npm run dev:full    # Levanta Go (:8080 con SQLite) + Next.js (:3000) simultáneamente
npm run go:dev      # Ejecuta solo el servidor Go (:8080)
npm run go:test     # Ejecuta pruebas unitarias y E2E (Auth + OAuth 2.1 PKCE + GitHub OAuth)
npm run go:build    # Compila el binario estático en backend/bin/misiva-backend
```

---

## 2. Variables de Entorno

### Motor Principal y Base de Datos
| Variable | Descripción | Valor por defecto |
| --- | --- | --- |
| `GO_HOST` / `GO_PORT` | Interfaz y puerto donde escucha el servicio Go. | `127.0.0.1` / `8080` |
| `DB_DRIVER` | `sqlite` o `postgres` (autodetecta `postgres` si hay `DATABASE_URL` o `POSTGRES_HOST`). | `sqlite` |
| `SQLITE_PATH` | Archivo SQLite en modo desarrollo (`WAL` + `foreign_keys=ON`). | `../storage/misiva.db` |
| `DATABASE_URL` / `POSTGRES_*` | Conexión PostgreSQL (escapa contraseñas con caracteres especiales de forma segura). | — |
| `APP_ORIGIN` | Origen público canónico para issuer OAuth 2.1, CSRF y cookies `Secure` (en Coolify autodetecta `SERVICE_URL_MISIVA_3000`). | `http://localhost:3000` |
| `SESSION_DAYS` | Duración en días de sesiones interactivas. | `30` |

### Servidor OAuth 2.1 (MCP) y Proveedores Externos OAuth 2.0
| Variable | Descripción | Valor por defecto |
| --- | --- | --- |
| `OAUTH_STATE_SECRET` | Secreto HMAC-SHA256 (>= 32 bytes) para firmar cookies temporales `misiva_oauth_state` (en Coolify se autogenera con `SERVICE_PASSWORD_64_OAUTHSTATE`). | Efímero aleatorio en dev |
| `OAUTH_ACCESS_TOKEN_TTL_SECONDS` | Tiempo de vida en segundos de los `access_token` emitidos vía OAuth 2.1. | `3600` (1 h) |
| `OAUTH_REFRESH_TOKEN_DAYS` | Tiempo de vida en días de los `refresh_token` rotativos. | `30` |
| `GOOGLE_CLIENT_ID` / `GOOGLE_CLIENT_SECRET` | Activa el botón **Continuar con Google**. Callback: `<APP_ORIGIN>/api/auth/oauth/google/callback`. | *(desactivado)* |
| `GITHUB_CLIENT_ID` / `GITHUB_CLIENT_SECRET` | Activa el botón **Continuar con GitHub** (verifica correos privados en `/user/emails`). Callback: `<APP_ORIGIN>/api/auth/oauth/github/callback`. | *(desactivado)* |
| `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET`, `OIDC_AUTH_URL`, `OIDC_TOKEN_URL`, `OIDC_USERINFO_URL` | Activa login SSO genérico (`OIDC_DISPLAY_NAME`, `OIDC_SCOPES`). Callback: `<APP_ORIGIN>/api/auth/oauth/oidc/callback`. | *(desactivado)* |

---

## 3. Modelo de Seguridad y Tablas SQL

1. **Contraseñas Argon2id**: Parámetros OWASP (`m=19456 KiB, t=2, p=1, keyLen=32`) compatibles con `@node-rs/argon2`.
2. **PKCE `S256` obligatorio (RFC 7636)**: Verificación en tiempo constante (`subtle.ConstantTimeCompare`). Los códigos de autorización (`oauth_auth_codes`) expiran en **5 minutos** y se marcan atómicamente como usados en transacción SQL (`used_at`) para impedir ataques de repetición (*replay*).
3. **Validación estricta de `redirect_uris` (RFC 8252 / OAuth 2.1)**: El registro dinámico de clientes rechaza esquemas peligrosos (`javascript:`, `data:`, `file:`) y HTTP sin TLS fuera de loopback (`localhost`, `127.0.0.1`, `[::1]`), permitiendo `https://` y esquemas nativos de escritorio (`cursor://`, `claude://`, `vscode://`).
4. **Rotación atómica de Refresh Tokens**: Cada uso de `grant_type=refresh_token` revoca inmediatamente el `refresh_token` anterior y su `access_token` vinculado antes de emitir un par nuevo.
5. **Vinculación segura de identidades (`oauth_identities`)**: Solo vincula cuentas por correo cuando el proveedor externo confirma que el correo está verificado (`email_verified: true` o correo verificado en GitHub `/user/emails`).

### Esquema Migrado Automáticamente (SQLite y PostgreSQL)
- `users`, `sessions`, `api_tokens` (incluye `client_id` para tokens OAuth 2.1)
- `oauth_identities` (`provider`, `provider_user_id`, `user_id`, `email`)
- `oauth_clients` (clientes MCP registrados dinámicamente vía RFC 7591)
- `oauth_auth_codes` (códigos temporales de un solo uso con desafío PKCE `S256`)
- `oauth_refresh_tokens` (tokens de refresco rotativos vinculados a `api_tokens`)
- `projects`, `upload_assets`, `auth_attempts`, `audit_logs`

---

## 4. Referencia de Endpoints OAuth 2.1 y Autenticación

### Servidor de Autorización OAuth 2.1 (Expuesto en Next.js y en Go)
| Ruta Pública (Next.js) | Ruta Interna (Go) | Estándar / Descripción |
| --- | --- | --- |
| `GET /.well-known/oauth-protected-resource` y `/mcp` | `GET /api/v1/oauth/protected-resource` | **RFC 9728**: Declara el recurso `/mcp`, scopes y servidor de autorización. |
| `GET /.well-known/oauth-authorization-server` | `GET /api/v1/oauth/metadata` | **RFC 8414**: Publica endpoints de autorización, token, registro y revocación. |
| `POST /api/oauth/register` | `POST /api/v1/oauth/register` | **RFC 7591**: Registro dinámico de clientes públicos (`none`) o confidenciales (`client_secret_basic` / `client_secret_post`). |
| `GET /oauth/authorize` (UI) + `GET/POST /api/oauth/authorize` | `GET/POST /api/v1/oauth/authorize` | **OAuth 2.1 Consent**: Valida `client_id`, coincidencia exacta de `redirect_uri` y `code_challenge` `S256`; emite código de un solo uso. |
| `POST /api/oauth/token` | `POST /api/v1/oauth/token` | **OAuth 2.1 Token**: Soporta `authorization_code` (verifica PKCE `S256`) y `refresh_token` (rotación atómica). |
| `POST /api/oauth/revoke` | `POST /api/v1/oauth/revoke` | **RFC 7009**: Revoca un `access_token` o `refresh_token` y su par vinculado. |

### Login Externo OAuth 2.0 (Google / GitHub / OIDC)
| Ruta Pública (Next.js) | Ruta Interna (Go) | Descripción |
| --- | --- | --- |
| `GET /api/auth/oauth/{provider}?next=...` | `GET /api/v1/auth/oauth/{provider}` | Genera `state` + PKCE `S256` firmado con HMAC-SHA256 en cookie `HttpOnly` y redirige `302` al proveedor. |
| `GET /api/auth/oauth/{provider}/callback` | `GET /api/v1/auth/oauth/{provider}/callback` | Verifica firma + PKCE, obtiene correo verificado, vincula/crea usuario, emite sesión `misiva_session` y redirige a `next` (ej. `/` o `/oauth/authorize?...`). |
