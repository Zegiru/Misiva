# Servidor MCP Universal de Misiva (v0.3 · Compatible con Cualquier IA)

Misiva integra un servidor **Model Context Protocol (MCP)** de compatibilidad universal para que **cualquier asistente de IA, IDE, orquestador de automatizaciones o agente de voz** pueda crear, editar y auditar correos HTML sobre la cuenta del usuario.

---

## 1. Matriz de Transportes y Métodos de Autenticación

Para que ninguna plataforma de IA quede fuera por diferencias de versión del protocolo MCP o limitaciones de interfaz, Misiva expone **4 transportes simultáneos** y **4 métodos de autenticación**:

### Transportes Soportados
| Transporte | Endpoint / Comando | Versiones / Clientes Compatibles |
| :--- | :--- | :--- |
| **Streamable HTTP** *(Estándar moderno)* | `POST / GET / DELETE /mcp` | MCP `2024-10-07` → `2025-11-25` y `2026+` (Claude, ChatGPT, Cursor, VS Code, Windsurf, Gemini CLI, Codex, Zed, Raycast). |
| **JSON-RPC HTTP directo** *(Sin SSE)* | `POST /mcp` (`Accept: application/json` o `*/*`) | Agentes Python/Go/JS propios, LangChain, llamadas HTTP directas y `curl` (evita errores `406 Not Acceptable`). |
| **Legacy HTTP + SSE** *(MCP `2024-11-05`)* | `GET /mcp/sse` + `POST /mcp/messages` | n8n (nodo MCP Client), LibreChat, Open WebUI, AnythingLLM, Flowise, Langflow, Make, Cline/Continue clásicos. |
| **STDIO Local** | `npm run mcp:stdio` | Procesos locales en la misma máquina. |

### Métodos de Autenticación Soportados
1. **OAuth 2.1 + PKCE `S256` Automático (Sin copiar tokens)**:
   - Descubrimiento **RFC 9728** (`/.well-known/oauth-protected-resource/mcp`), **RFC 8414** (`/.well-known/oauth-authorization-server`) y alias **OpenID Discovery** (`/.well-known/openid-configuration` para ChatGPT Connectors y Copilot Studio).
   - Soporta tanto **Registro Dinámico de Clientes (RFC 7591)** como **Client ID Metadata Documents HTTPS (`client_id_metadata_document_supported: true`)** (VS Code Copilot / MCP `2025-11-25+`).
2. **Cabecera `Authorization: Bearer misiva_mcp_...`**: Tokens personales o tokens OAuth emitidos.
3. **Cabeceras `X-API-Key` o `X-MCP-Token`**: Ideal para proxies, LiteLLM, Dify o API Gateways.
4. **Parámetro en URL `?token=misiva_mcp_...` (o `?api_key=...`)**: Diseñado específicamente para plataformas cloud y agentes de voz que solo ofrecen un campo **Server URL** sin cabeceras personalizadas (ElevenLabs Agents, Vapi, Retell AI, Make, Zapier).

---

## 2. Cómo Conectar Cada IA

> En Misiva, abra **Cuenta → Acceso MCP** para copiar estas configuraciones prellenadas con su dominio y token en un clic.

### A) Claude (Claude.ai Web, Claude Desktop y Claude Code)
- **Claude.ai Web / Desktop:** *Settings → Integrations → Add Custom Connector* → pegue `https://misiva.tudominio.com/mcp` y autorice en el navegador.
- **Claude Code CLI:**
  ```bash
  claude mcp add --transport http misiva https://misiva.tudominio.com/mcp
  ```

### B) ChatGPT (Connectors / Deep Research) y OpenAI Codex CLI
- **ChatGPT Web:** *Settings → Connectors → Create* → URL: `https://misiva.tudominio.com/mcp` (usa OAuth 2.1 automático vía `/.well-known/openid-configuration` y `/.well-known/oauth-authorization-server`).
- **OpenAI Codex CLI (`~/.codex/config.toml`):**
  ```toml
  [mcp_servers.misiva]
  url = "https://misiva.tudominio.com/mcp"
  ```

### C) Cursor, Windsurf, Cline y Roo Code (`mcp.json`)
```json
{
  "mcpServers": {
    "misiva": {
      "url": "https://misiva.tudominio.com/mcp"
    }
  }
}
```

### D) VS Code — GitHub Copilot Agent Mode (`.vscode/mcp.json`)
```json
{
  "servers": {
    "misiva": {
      "type": "http",
      "url": "https://misiva.tudominio.com/mcp"
    }
  }
}
```

### E) Gemini CLI y Antigravity (`~/.gemini/settings.json`)
```json
{
  "mcpServers": {
    "misiva": {
      "httpUrl": "https://misiva.tudominio.com/mcp",
      "headers": {
        "Authorization": "Bearer misiva_mcp_SU_TOKEN"
      }
    }
  }
}
```

### F) n8n, LibreChat, Open WebUI, AnythingLLM y Flowise (SSE)
Si la herramienta pide una URL **SSE** (`2024-11-05`):
- **SSE Endpoint:** `https://misiva.tudominio.com/mcp/sse`
- **Header:** `Authorization: Bearer misiva_mcp_SU_TOKEN` *(o `X-API-Key: misiva_mcp_SU_TOKEN`)*

### G) Agentes de Voz y Automatizadores de Solo URL (ElevenLabs, Vapi, Retell, Make, Zapier)
Cree un token personal con los permisos mínimos necesarios en **Cuenta → Acceso MCP** y pegue:
```text
https://misiva.tudominio.com/mcp?token=misiva_mcp_SU_TOKEN
# O si exige SSE:
https://misiva.tudominio.com/mcp/sse?token=misiva_mcp_SU_TOKEN
```

---

## 3. Permisos Granulares (`scopes`)

| Scope | Descripción | Por defecto |
| :--- | :--- | :--- |
| `projects:read` | Listar, leer y renderizar/auditar mailings. | Sí |
| `projects:write` | Crear mailings, editar ajustes, bloques, variables e importar HTML. | Sí |
| `projects:delete` | Eliminar proyectos permanentemente. | No |
| `assets:read` | Consultar la biblioteca multimedia del usuario. | Sí |
| `assets:write` | Registrar o eliminar recursos multimedia. | No |

---

## 4. Catálogo de las 18 Herramientas MCP

### Descubrimiento y Catálogos (`readOnly`)
| Herramienta | Scope | Descripción |
| :--- | :--- | :--- |
| `list_templates` | — | Lista las 5 plantillas base (`blank`, `newsletter`, `event`, `promo`, `transactional`) y su estructura. |
| `list_platforms` | — | Lista las 14 plataformas ESP soportadas (SendGrid, Mailchimp, Brevo, HubSpot, Klaviyo, SES, SFMC, etc.) y su sintaxis. |
| `list_block_types` | — | Devuelve los 11 tipos de bloques visuales y todas sus propiedades por defecto (`defaultProperties`). |
| `list_assets` | `assets:read` | Lista las imágenes disponibles en la biblioteca del usuario (`/media/...`). |

### Gestión de Proyectos
| Herramienta | Scope | Descripción |
| :--- | :--- | :--- |
| `list_projects` | `projects:read` | Lista proyectos del usuario con búsqueda opcional (`search`) por nombre o asunto. |
| `get_project` | `projects:read` | Obtiene el proyecto completo o un árbol ligero de bloques (`summaryOnly: true`). |
| `create_mailing` | `projects:write` | Crea un proyecto desde plantilla aplicando `subject`, `preheader`, `brandColor` y `publicBaseUrl`. |
| `duplicate_project` | `projects:write` | Clona un mailing regenerando IDs de bloques para variantes A/B o envíos periódicos. |
| `delete_project` | `projects:delete` | Elimina un proyecto (solo si el token o autorización OAuth incluye `projects:delete`). |
| `save_project` | `projects:write` | Guarda el `EmailDoc` completo con control optimista (`expectedUpdatedAt`) y diagnóstico detallado de errores. |

### Edición Granular por Bloques, Ajustes, Variables e Importación
| Herramienta | Scope | Descripción |
| :--- | :--- | :--- |
| `update_settings` | `projects:write` | Modifica parcialmente `doc.settings` (asunto, preheader, colores claro/oscuro, ancho, UTM, CSS, `outlookVml`). |
| `add_block` | `projects:write` | Crea e inserta un bloque con valores por defecto seguros en raíz (`index`) o dentro de columnas (`parentColumnsId` + `columnIndex`). |
| `update_block` | `projects:write` | Actualiza parcialmente las propiedades de un bloque existente mediante su `blockId`. |
| `move_block` | `projects:write` | Reordena un bloque existente a otro índice `toIndex`. |
| `remove_block` | `projects:write` | Elimina un bloque específico por su `blockId`. |
| `set_variables` | `projects:write` | Crea, fusiona (`merge: true`) o reemplaza variables `{{clave}}` y sus etiquetas por plataforma. |
| `import_html_mailing` | `projects:write` | Importa HTML/CSS externo en modo `code` o `visual`, normalizando merge tags (`*\|FNAME\|*` → `{{nombre}}`) y autodetectando variables. |

### Renderizado y Auditoría de Entregabilidad
| Herramienta | Scope | Descripción |
| :--- | :--- | :--- |
| `render_project` | `projects:read` | Renderiza HTML (tablas + VML Outlook + modo oscuro) y texto plano en modo `export` (14 plataformas o `customPlatform`) o `preview` (`sampleData`), devolviendo peso en KB frente al límite de 102 KB de Gmail y lista de `issues` (`error`, `warning`, `info`). |

---

## 5. Recursos MCP (`misiva://`) y Prompts

- `misiva://catalog/platforms`, `misiva://catalog/blocks`, `misiva://guidelines/email-deliverability`, `misiva://projects/{id}` y `misiva://projects/{id}/html`.
- Prompts integrados: `design_campaign`, `audit_deliverability` y `ab_test_variants`.
