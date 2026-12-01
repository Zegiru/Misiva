import { configuredAppOrigins, resolvePublicOrigin, sameSecret, userFromApiToken } from "@/lib/server/auth";
import { databaseEnabled } from "@/lib/server/db";
import { goBackendEnabled, verifyGoMcpToken } from "@/lib/server/go-backend";

const normalizeOrigin = (value: string | undefined | null) => (value ?? "").trim().replace(/\/+$/, "");

function explicitAllowedOrigins(): Set<string> | null {
  const raw = (process.env.MISIVA_MCP_ALLOWED_ORIGINS ?? "").trim();
  if (!raw) return null;
  const items = raw
    .split(",")
    .map((item) => normalizeOrigin(item))
    .filter(Boolean);
  for (const appOrigin of configuredAppOrigins()) {
    items.push(appOrigin);
  }
  return new Set(items.map((item) => item.toLowerCase()));
}

export function isMcpOriginAllowed(request: Request, rawOrigin: string | null): boolean {
  if (!rawOrigin) return true;
  const origin = normalizeOrigin(rawOrigin);
  const explicit = explicitAllowedOrigins();
  if (explicit) {
    if (explicit.has("*") || explicit.has(origin.toLowerCase())) return true;
  } else if (goBackendEnabled()) {
    // /mcp y /mcp/sse nunca usan cookies de sesión del navegador (solo OAuth 2.1 PKCE / tokens),
    // permitiendo clientes IA web (Claude.ai, ChatGPT, Copilot Studio, Open WebUI, MCP Inspector).
    try {
      const parsed = new URL(origin);
      if (
        parsed.protocol === "https:" ||
        parsed.hostname === "localhost" ||
        parsed.hostname === "127.0.0.1" ||
        parsed.hostname === "[::1]"
      ) {
        return true;
      }
    } catch {
      return false;
    }
  }

  for (const appOrigin of configuredAppOrigins()) {
    if (appOrigin.toLowerCase() === origin.toLowerCase()) return true;
  }
  if (origin.toLowerCase() === normalizeOrigin(new URL(request.url).origin).toLowerCase()) return true;

  const proto = (request.headers.get("x-forwarded-proto") ?? "").split(",")[0].trim();
  const host = (request.headers.get("x-forwarded-host") ?? request.headers.get("host") ?? "").split(",")[0].trim();
  if (proto && host && origin.toLowerCase() === `${proto}://${host}`.toLowerCase()) {
    return true;
  }
  return false;
}

export function mcpCorsHeaders(request: Request): Record<string, string> {
  const origin = request.headers.get("origin");
  if (!origin || !isMcpOriginAllowed(request, origin)) return {};
  return {
    "Access-Control-Allow-Origin": normalizeOrigin(origin),
    "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
    "Access-Control-Allow-Headers":
      "Authorization, X-API-Key, X-MCP-Token, Content-Type, Accept, MCP-Protocol-Version, Mcp-Session-Id, Last-Event-ID, X-Requested-With",
    "Access-Control-Expose-Headers": "WWW-Authenticate, MCP-Protocol-Version, Mcp-Session-Id",
    Vary: "Origin",
  };
}

export function withExtraHeaders(response: Response, extra: Record<string, string>): Response {
  if (Object.keys(extra).length === 0) return response;
  const headers = new Headers(response.headers);
  for (const [k, v] of Object.entries(extra)) headers.set(k, v);
  return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
}

export function buildMcpWwwAuthenticateChallenge(request: Request): string {
  if (!goBackendEnabled()) {
    return "Bearer";
  }
  const publicOrigin = resolvePublicOrigin(request);
  const resourceMetadataUrl = `${publicOrigin}/.well-known/oauth-protected-resource/mcp`;
  return `Bearer resource_metadata="${resourceMetadataUrl}", scope="projects:read projects:write assets:read"`;
}

/**
 * Extrae credenciales MCP soportando todos los estilos usados por clientes de IA:
 * 1. `Authorization: Bearer <token>` (OAuth 2.1 estándar y tokens personales en Claude, ChatGPT, Cursor, VS Code, Gemini CLI)
 * 2. `X-API-Key: <token>` o `X-MCP-Token: <token>` (Gateways IA, LiteLLM, Dify, Smithery)
 * 3. `?token=<token>` o `?api_key=<token>` (Plataformas cloud sin cabeceras personalizadas: ElevenLabs, Vapi, Retell, Make, Zapier)
 */
export function extractMcpToken(request: Request): string {
  const authorization = (request.headers.get("authorization") ?? "").trim();
  if (authorization.toLowerCase().startsWith("bearer ")) {
    const bearer = authorization.slice(7).trim();
    if (bearer) return bearer;
  }

  const headerKey = (request.headers.get("x-mcp-token") ?? request.headers.get("x-api-key") ?? "").trim();
  if (headerKey) return headerKey;

  try {
    const url = new URL(request.url);
    const queryToken = (url.searchParams.get("token") ?? url.searchParams.get("api_key") ?? "").trim();
    if (queryToken) return queryToken;
  } catch {
    // ignore malformed URL
  }
  return "";
}

export type AuthenticatedMcpPrincipal = {
  token: string;
  userId?: string;
  clientId: string;
  scopes: string[];
  expiresAtEpoch?: number;
  goBearer?: string;
};

export async function authenticateMcpRequest(request: Request): Promise<AuthenticatedMcpPrincipal | null> {
  const received = extractMcpToken(request);
  if (!received) return null;

  if (goBackendEnabled()) {
    const verified = await verifyGoMcpToken(received);
    if (!verified) return null;
    let expiresAtEpoch: number | undefined;
    if (verified.expiresAt) {
      const ts = Math.floor(new Date(verified.expiresAt).getTime() / 1000);
      if (Number.isFinite(ts)) expiresAtEpoch = ts;
    }
    return {
      token: received,
      userId: verified.user.id,
      clientId: verified.clientId || verified.user.id,
      scopes: verified.scopes,
      expiresAtEpoch,
      goBearer: received,
    };
  }

  if (databaseEnabled()) {
    const verified = await userFromApiToken(received);
    if (!verified) return null;
    return {
      token: received,
      userId: verified.user.id,
      clientId: verified.user.id,
      scopes: verified.scopes,
    };
  }

  const legacyToken = process.env.MISIVA_MCP_TOKEN;
  if (legacyToken && sameSecret(received, legacyToken)) {
    return {
      token: received,
      clientId: "misiva-mcp-local",
      scopes: ["projects:read", "projects:write", "projects:delete", "assets:read", "assets:write"],
    };
  }

  return null;
}

export function unauthorizedMcpResponse(request: Request, cors: Record<string, string>): Response {
  return Response.json(
    {
      error: "unauthorized",
      error_description:
        "Autentíquese mediante OAuth 2.1 automático o envíe un token MCP válido en 'Authorization: Bearer <token>', 'X-API-Key: <token>' o '?token=<token>'.",
    },
    {
      status: 401,
      headers: {
        "WWW-Authenticate": buildMcpWwwAuthenticateChallenge(request),
        "Cache-Control": "no-store",
        ...cors,
      },
    },
  );
}
