import { createMcpHandler } from "@modelcontextprotocol/server";
import { createMisivaMcpServer } from "@/lib/mcp/server";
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

function isOriginAllowed(request: Request, rawOrigin: string | null): boolean {
  if (!rawOrigin) return true;
  const origin = normalizeOrigin(rawOrigin);
  const explicit = explicitAllowedOrigins();
  if (explicit) {
    if (explicit.has("*") || explicit.has(origin.toLowerCase())) return true;
  } else if (goBackendEnabled()) {
    // Cuando OAuth 2.1 / Bearer está activo en Go, /mcp no usa cookies ambientales,
    // por lo que clientes MCP web (Claude.ai, ChatGPT, MCP Inspector) pueden conectarse vía Bearer + PKCE.
    try {
      const parsed = new URL(origin);
      if (parsed.protocol === "https:" || parsed.hostname === "localhost" || parsed.hostname === "127.0.0.1") {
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

function corsHeaders(request: Request): Record<string, string> {
  const origin = request.headers.get("origin");
  if (!origin || !isOriginAllowed(request, origin)) return {};
  return {
    "Access-Control-Allow-Origin": normalizeOrigin(origin),
    "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
    "Access-Control-Allow-Headers": "Authorization, Content-Type, Accept, MCP-Protocol-Version, Mcp-Session-Id, Last-Event-ID",
    "Access-Control-Expose-Headers": "WWW-Authenticate, MCP-Protocol-Version, Mcp-Session-Id",
    Vary: "Origin",
  };
}

function withHeaders(response: Response, extra: Record<string, string>): Response {
  if (Object.keys(extra).length === 0) return response;
  const headers = new Headers(response.headers);
  for (const [k, v] of Object.entries(extra)) headers.set(k, v);
  return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
}

function buildWwwAuthenticateChallenge(request: Request): string {
  if (!goBackendEnabled()) {
    return "Bearer";
  }
  const publicOrigin = resolvePublicOrigin(request);
  const resourceMetadataUrl = `${publicOrigin}/.well-known/oauth-protected-resource/mcp`;
  return `Bearer resource_metadata="${resourceMetadataUrl}", scope="projects:read projects:write assets:read"`;
}

export async function OPTIONS(request: Request) {
  return new Response(null, { status: 204, headers: corsHeaders(request) });
}

async function mcp(request: Request) {
  const cors = corsHeaders(request);
  const origin = request.headers.get("origin");
  if (origin && !isOriginAllowed(request, origin)) {
    return Response.json({ error: "Origen no permitido." }, { status: 403 });
  }

  const authorization = request.headers.get("authorization") ?? "";
  const received = authorization.startsWith("Bearer ") ? authorization.slice(7).trim() : "";

  // Si un usuario abre /mcp desde el navegador para verificar que el endpoint existe:
  const accept = request.headers.get("accept") ?? "";
  if (request.method === "GET" && !received && accept.includes("text/html") && !accept.includes("text/event-stream")) {
    const publicOrigin = resolvePublicOrigin(request);
    return Response.json({
      service: "misiva-mcp",
      version: "0.3.0",
      transport: "Streamable HTTP",
      status: "ready",
      authBackend: goBackendEnabled() ? "go-oauth-2.1" : databaseEnabled() ? "postgres" : "local-token",
      oauthProtectedResource: goBackendEnabled() ? `${publicOrigin}/.well-known/oauth-protected-resource/mcp` : undefined,
      oauthAuthorizationServer: goBackendEnabled() ? `${publicOrigin}/.well-known/oauth-authorization-server` : undefined,
      usage: "Conecte su cliente MCP mediante OAuth 2.1 automático (PKCE S256) o envíe 'Authorization: Bearer <TOKEN_MCP>'.",
    }, { headers: { "Cache-Control": "no-store", ...cors } });
  }

  let userId: string | undefined;
  let clientId: string | undefined;
  let expiresAtEpoch: number | undefined;
  let scopes: string[] = ["projects:read", "projects:write", "assets:read"];
  let authenticated = false;
  let goBearer: string | undefined;

  if (goBackendEnabled()) {
    const verified = received ? await verifyGoMcpToken(received) : null;
    if (verified) {
      authenticated = true;
      userId = verified.user.id;
      clientId = verified.clientId || verified.user.id;
      if (verified.expiresAt) {
        const ts = Math.floor(new Date(verified.expiresAt).getTime() / 1000);
        if (Number.isFinite(ts)) expiresAtEpoch = ts;
      }
      scopes = verified.scopes;
      goBearer = received;
    }
  } else if (databaseEnabled()) {
    const verified = received ? await userFromApiToken(received) : null;
    if (verified) {
      authenticated = true;
      userId = verified.user.id;
      clientId = verified.user.id;
      scopes = verified.scopes;
    }
  } else {
    const legacyToken = process.env.MISIVA_MCP_TOKEN;
    if (legacyToken && received && sameSecret(received, legacyToken)) {
      authenticated = true;
      scopes = ["projects:read", "projects:write", "projects:delete", "assets:read", "assets:write"];
    }
  }

  if (!authenticated) {
    return Response.json(
      {
        error: "unauthorized",
        error_description: "Autentíquese mediante OAuth 2.1 o envíe un token MCP válido en 'Authorization: Bearer <token>'.",
      },
      {
        status: 401,
        headers: {
          "WWW-Authenticate": buildWwwAuthenticateChallenge(request),
          ...cors,
        },
      },
    );
  }

  const handler = createMcpHandler(
    () =>
      createMisivaMcpServer({
        userId,
        scopes,
        goAuth: goBearer ? { bearerToken: goBearer } : undefined,
      }),
    { responseMode: "auto" },
  );

  const response = await handler.fetch(request, {
    authInfo: {
      token: received,
      clientId: clientId ?? userId ?? "misiva-mcp-local",
      scopes,
      ...(expiresAtEpoch !== undefined ? { expiresAt: expiresAtEpoch } : {}),
    },
  });

  return withHeaders(response, cors);
}

export const GET = mcp;
export const POST = mcp;
export const DELETE = mcp;
