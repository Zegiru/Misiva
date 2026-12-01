# Servidor MCP de Misiva (v0.3 · OAuth 2.1 Nativo)

Misiva integra un servidor **Model Context Protocol (MCP)** completo con **OAuth 2.1 + PKCE S256 nativo en Go** para que asistentes de IA (Claude Desktop, Claude Code, Cursor, Windsurf, VS Code Copilot, ChatGPT MCP, MCP Inspector, etc.) se conecten en un clic desde el navegador o mediante tokens personales sobre la cuenta del usuario.

---

## 1. Arquitectura de Autenticación MCP (OAuth 2.1 + Tokens Personales)

El endpoint `/mcp` soporta **dos modos complementarios** validados contra el motor en Go (`/backend`):

1. **OAuth 2.1 Automático con PKCE `S256` (Estándar oficial MCP)**:
   - Cuando un cliente MCP intenta conectarse a `/mcp` sin credenciales, recibe `401 Unauthorized` con `WWW-Authenticate: Bearer resource_metadata="<origen>/.well-known/oauth-protected-resource/mcp"`.
   - El cliente descubre automáticamente los metadatos **RFC 9728** (`/.well-known/oauth-protected-resource/mcp`) y **RFC 8414** (`/.well-known/oauth-authorization-server`).
   - Se registra dinámicamente mediante **RFC 7591** (`POST /api/oauth/register`).
   - Abre el navegador en `/oauth/authorize`, donde el usuario inicia sesión (correo/contraseña, **Google**, **GitHub** o **SSO OIDC**), elige qué permisos (`scopes`) conceder y pulsa **Autorizar acceso**.
   - El cliente canjea el código de un solo uso con `code_verifier` PKCE `S256` en `POST /api/oauth/token` y recibe un `access_token` (`misiva_mcp_...`, 1 h) + `refresh_token` rotativo (`misiva_rt_...`, 30 días).
   - El usuario puede ver y revocar cualquier cliente OAuth autorizado desde **Cuenta → Acceso MCP** (o el propio cliente mediante **RFC 7009** `POST /api/oauth/revoke`).

2. **Tokens Personales MCP (`misiva_mcp_...`)**:
   - Ideales para automatizaciones, CI/CD, transporte local `stdio` o clientes que prefieren `Authorization: Bearer <TOKEN>` estático.

---

## 2. Cómo Conectar un Cliente MCP

### Opción A: Conexión Automática OAuth 2.1 (Sin copiar tokens — Recomendado)

Solo necesita la URL pública o local de su instancia (`https://misiva.ejemplo.com/mcp` o `http://localhost:3000/mcp`):

- **Claude Code CLI**:
  ```bash
  claude mcp add --transport http misiva https://misiva.ejemplo.com/mcp
  ```
- **Cursor / VS Code / Windsurf / MCP Inspector**:
  ```json
  {
    "mcpServers": {
      "misiva": {
        "url": "https://misiva.ejemplo.com/mcp"
      }
    }
  }
  ```
  Al conectar por primera vez se abrirá `/oauth/authorize` en su navegador para aprobar los permisos.

### Opción B: Streamable HTTP con Token Personal Manual

1. Entre a Misiva → **Cuenta** → **Acceso MCP**, elija los permisos y pulse **+ Token**.
2. Configure su cliente con el encabezado `Authorization`:

```json
{
  "mcpServers": {
    "misiva": {
      "url": "http://localhost:3000/mcp",
      "headers": {
        "Authorization": "Bearer misiva_mcp_SU_TOKEN_PERSONAL"
      }
    }
  }
}
```

### Opción C: Transporte Local STDIO

```json
{
  "mcpServers": {
    "misiva": {
      "command": "node",
      "args": ["/ruta/absoluta/a/Mailing-Studio/scripts/mcp-stdio.mjs"],
      "env": {
        "GO_BACKEND_URL": "http://127.0.0.1:8080",
        "MISIVA_MCP_TOKEN": "misiva_mcp_SU_TOKEN_PERSONAL"
      }
    }
  }
}
```

---

## 3. Permisos Granulares (`scopes`)

| Scope | Descripción | Por defecto |
| --- | --- | --- |
| `projects:read` | Listar, leer y renderizar/auditar mailings. | Sí |
| `projects:write` | Crear mailings, editar ajustes, bloques, variables e importar HTML. | Sí |
| `projects:delete` | Eliminar proyectos permanentemente. | No |
| `assets:read` | Consultar la biblioteca multimedia del usuario. | Sí |
| `assets:write` | Registrar o eliminar recursos multimedia. | No |

---

## 4. Catálogo de las 18 Herramientas MCP

### Descubrimiento y Catálogos (`readOnly`)
| Herramienta | Scope | Descripción |
| --- | --- | --- |
| `list_templates` | — | Lista las 5 plantillas base (`blank`, `newsletter`, `event`, `promo`, `transactional`) y su estructura. |
| `list_platforms` | — | Lista las 14 plataformas ESP soportadas (SendGrid, Mailchimp, Brevo, HubSpot, Klaviyo, SES, SFMC, etc.) y su sintaxis. |
| `list_block_types` | — | Devuelve los 11 tipos de bloques visuales y todas sus propiedades por defecto (`defaultProperties`). |
| `list_assets` | `assets:read` | Lista las imágenes disponibles en la biblioteca del usuario (`/media/...`). |

### Gestión de Proyectos
| Herramienta | Scope | Descripción |
| --- | --- | --- |
| `list_projects` | `projects:read` | Lista proyectos del usuario con búsqueda opcional (`search`) por nombre o asunto. |
| `get_project` | `projects:read` | Obtiene el proyecto completo o un árbol ligero de bloques (`summaryOnly: true`). |
| `create_mailing` | `projects:write` | Crea un proyecto desde plantilla aplicando `subject`, `preheader`, `brandColor` y `publicBaseUrl`. |
| `duplicate_project` | `projects:write` | Clona un mailing regenerando IDs de bloques para variantes A/B o envíos periódicos. |
| `delete_project` | `projects:delete` | Elimina un proyecto (solo si el token o autorización OAuth incluye `projects:delete`). |
| `save_project` | `projects:write` | Guarda el `EmailDoc` completo con control optimista (`expectedUpdatedAt`) y diagnóstico detallado de errores. |

### Edición Granular por Bloques, Ajustes, Variables e Importación
| Herramienta | Scope | Descripción |
| --- | --- | --- |
| `update_settings` | `projects:write` | Modifica parcialmente `doc.settings` (asunto, preheader, colores claro/oscuro, ancho, UTM, CSS, `outlookVml`). |
| `add_block` | `projects:write` | Crea e inserta un bloque con valores por defecto seguros en raíz (`index`) o dentro de columnas (`parentColumnsId` + `columnIndex`). |
| `update_block` | `projects:write` | Actualiza parcialmente las propiedades de un bloque existente mediante su `blockId`. |
| `move_block` | `projects:write` | Reordena un bloque existente a otro índice `toIndex`. |
| `remove_block` | `projects:write` | Elimina un bloque específico por su `blockId`. |
| `set_variables` | `projects:write` | Crea, fusiona (`merge: true`) o reemplaza variables `{{clave}}` y sus etiquetas por plataforma. |
| `import_html_mailing` | `projects:write` | Importa HTML/CSS externo en modo `code` o `visual`, normalizando merge tags (`*\|FNAME\|*` → `{{nombre}}`) y autodetectando variables. |

### Renderizado y Auditoría de Entregabilidad
| Herramienta | Scope | Descripción |
| --- | --- | --- |
| `render_project` | `projects:read` | Renderiza HTML (tablas + VML Outlook + modo oscuro) y texto plano en modo `export` (14 plataformas o `customPlatform`) o `preview` (`sampleData`), devolviendo peso en KB frente al límite de 102 KB de Gmail y lista de `issues` (`error`, `warning`, `info`). |

---

## 5. Recursos MCP (`misiva://`) y Prompts

- `misiva://catalog/platforms`, `misiva://catalog/blocks`, `misiva://guidelines/email-deliverability`, `misiva://projects/{id}` y `misiva://projects/{id}/html`.
- Prompts integrados: `design_campaign`, `audit_deliverability` y `ab_test_variants`.
