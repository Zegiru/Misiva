# Política de Seguridad

## Versiones con Soporte

Solo la última versión publicada en la rama `main` o en [GitHub Releases](https://github.com/LeoRami99/Mailing-Studio/releases) recibe parches de seguridad.

| Versión | Soporte |
| :--- | :--- |
| `0.3.x` | Activo |
| `< 0.3.0` | Sin soporte |

## Cómo Reportar una Vulnerabilidad

**Por favor, no abra un *issue* público para vulnerabilidades de seguridad.**

Utilice el canal confidencial de [GitHub Security Advisories](https://github.com/LeoRami99/Mailing-Studio/security/advisories/new) (*Security* → *Report a vulnerability*) e incluya:

1. Descripción clara de la vulnerabilidad y su impacto potencial.
2. Pasos detallados o prueba de concepto (*PoC*) para reproducirla (entorno, versión, configuración relevante).
3. Si dispone de ella, una sugerencia de mitigación o parche.

Confirmaremos la recepción en un plazo máximo de **7 días** y coordinaremos la publicación del parche antes de cualquier divulgación pública.

## Arquitectura de Seguridad

Misiva incorpora controles de seguridad por defecto en todas sus capas:

- **Contraseñas**: Hash **Argon2id** en formato estándar PHC (`m=19456 KiB, t=2, p=1, keyLen=32`) resistente a ataques por GPU/ASIC.
- **Sesiones interactivas**: Tokens opacos de 256 bits (`crypto/rand`) almacenados únicamente como hash `SHA-256` en base de datos, enviados en cookies `HttpOnly`, `SameSite=Lax` y `Secure` (automático bajo HTTPS).
- **Protección CSRF y CORS**: Validación estricta de cabeceras `Origin` frente a `APP_ORIGIN` en mutaciones de estado.
- **OAuth 2.1 Nativo para MCP**:
  - **PKCE `S256` obligatorio** (RFC 7636) verificado en tiempo constante (`subtle.ConstantTimeCompare`).
  - Códigos de autorización de un solo uso con expiración de 5 minutos consumidos en transacción SQL atómica.
  - Rotación atómica de `refresh_token` y revocación estándar (RFC 7009).
  - Validación estricta de `redirect_uris` (bloqueo de `javascript:`, `data:`, `file:` y HTTP fuera de *loopback*).
- **Login Social / OIDC**: Vinculación de identidades limitada exclusivamente a cuentas con correo verificado por el proveedor (`email_verified`) y protección de estado mediante cookie temporal firmada con `HMAC-SHA256`.
- **Protección contra fuerza bruta y auditoría**: Ventana deslizante de intentos fallidos (`auth_attempts`) y bitácora de eventos sensibles (`audit_logs`).
- **Contenedores endurecidos**: Ejecución sin privilegios (`uid 1001`), `cap_drop: ALL`, `no-new-privileges:true`, sistema de archivos de solo lectura (`read_only: true`) en el motor Go y aislamiento de PostgreSQL en red interna (`internal: true`).

## Recomendaciones para Producción

- Sirva siempre Misiva sobre **HTTPS** definiendo `APP_ORIGIN=https://su-dominio.com`.
- Configure secretos criptográficos únicos para `POSTGRES_PASSWORD` y `OAUTH_STATE_SECRET` (`openssl rand -hex 32`), o utilice `compose.coolify.yaml` para que Coolify los genere y persista automáticamente.
- No exponga nunca el puerto de PostgreSQL (`5432`) ni el puerto interno del backend en Go (`8080`) directamente a Internet.
