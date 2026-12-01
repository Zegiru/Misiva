# Cómo Contribuir a Misiva

¡Gracias por su interés en mejorar **Misiva**! Toda contribución suma: reportes de errores, pruebas en clientes de correo, mejoras de accesibilidad, documentación y nuevas funcionalidades.

## Antes de Empezar

- Revise los [*issues* abiertos](https://github.com/LeoRami99/Mailing-Studio/issues) para evitar duplicados.
- Para cambios arquitectónicos grandes (un nuevo tipo de bloque, otra plataforma ESP, cambios en el esquema SQL o en las herramientas MCP), abra primero un *issue* para alinear el diseño.
- Al participar en este proyecto usted acepta nuestro [Código de conducta](CODE_OF_CONDUCT.md).

## Entorno de Desarrollo

**Requisitos:** [Node.js](https://nodejs.org/) 20.9+ (recomendado **22 LTS**, ver `.nvmrc`), `npm` y [Go](https://go.dev/) 1.27+ (opcional si solo trabaja sobre el editor visual en modo local).

```bash
git clone https://github.com/LeoRami99/Mailing-Studio.git
cd Mailing-Studio
npm install

# Desarrollo completo en paralelo (Backend Go con SQLite + Next.js + MCP):
npm run dev:full

# O solo el editor visual local sin cuentas:
npm run dev
```

Antes de abrir un *Pull Request*, asegúrese de que todas las verificaciones de CI pasen localmente:

```bash
npm run lint
npm run typecheck
npm run go:test
npm run build
```

## Mapa Rápido para Colaboradores

| Si quiere modificar… | Archivos clave |
| :--- | :--- |
| Compilador de HTML / VML / modo oscuro | `lib/email/render.ts` |
| Bloques del editor e inspector | `lib/email/types.ts`, `lib/email/defaults.ts`, `lib/email/render.ts`, `components/editor/Inspector.tsx` |
| Plataformas de envío (ESP) y *merge tags* | `lib/email/platforms.ts`, `components/editor/Modals.tsx` |
| Reglas de validación y entregabilidad | `lib/email/validate.ts` |
| Herramientas, recursos y prompts MCP | `lib/mcp/server.ts`, `app/mcp/route.ts` |
| Autenticación, OAuth 2.1, OIDC y SQL en Go | `backend/internal/server/`, `backend/internal/store/`, `backend/internal/security/` |
| Pantalla de consentimiento y login UI | `app/oauth/authorize/page.tsx`, `components/auth/` |
| Empaquetado de escritorio (Electron) | `electron/main.cjs`, `scripts/` |
| Despliegue Docker / Coolify / Proxies | `Dockerfile`, `backend/Dockerfile`, `compose.yaml`, `compose.coolify.yaml`, `deploy/` |

> **Nota sobre Next.js 16:** Este proyecto utiliza Next.js 16 App Router. Ejecute `npm run typecheck` (`next typegen && tsc --noEmit`) para generar los tipos globales de rutas (`LayoutProps`, `PageProps`) antes de validar TypeScript en un entorno limpio.

## Reglas para el HTML de Correo

El HTML exportado debe renderizarse correctamente en **Outlook de escritorio (motor Word)**, **Gmail (web y móvil)** y **Apple Mail**:

- Maquetación basada en `<table role="presentation">`; nunca utilice `flex`, `grid`, `float` ni `position` para estructura crítica.
- Estilos en línea (`style="..."`); la etiqueta `<style>` en `<head>` se reserva para *media queries* responsivas y soporte de modo oscuro.
- Todas las imágenes deben incluir `width` explícito, atributo `alt` y URLs absolutas en exportación.
- Al añadir una plataforma ESP en `lib/email/platforms.ts`, enlace su documentación oficial de variables.

## Estilo y Convenciones

- **TypeScript estricto** en frontend/MCP y **Go idiomático** (`gofmt` + `go vet`) sin dependencias CGO en `backend/`.
- La interfaz de usuario y la documentación están en español claro y consistente.
- Mensajes de commit concisos orientados a la intención del cambio.

## Publicar una Nueva Versión (Mantenedores)

1. Actualice `version` en `package.json` y documente las novedades en `CHANGELOG.md`.
2. Cree y suba la etiqueta semántica:
   ```bash
   git tag v0.3.0 && git push origin v0.3.0
   ```
3. El flujo **Release Desktop** de GitHub Actions compilará los instaladores para Linux (`.AppImage`), Windows (`.exe`) y macOS (`.dmg`) y creará un borrador en GitHub Releases listo para revisión.
