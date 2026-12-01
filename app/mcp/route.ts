import { createMcpHandler } from "@modelcontextprotocol/server";
import {
  authenticateMcpRequest,
  extractMcpToken,
  isMcpOriginAllowed,
  mcpCorsHeaders,
  unauthorizedMcpResponse,
  withExtraHeaders,
} from "@/lib/mcp/http-auth";
import { createMisivaMcpServer } from "@/lib/mcp/server";
import { resolvePublicOrigin } from "@/lib/server/auth";
import { databaseEnabled } from "@/lib/server/db";
import { goBackendEnabled } from "@/lib/server/go-backend";

export async function OPTIONS(request: Request) {
  return new Response(null, { status: 204, headers: mcpCorsHeaders(request) });
}

/**
 * Convierte una respuesta SSE de mensaje único (`event: message\ndata: {...}`) a JSON puro
 * cuando el cliente IA (ej. agente Python/LangChain/OpenAI HTTP/curl) solo solicitó `application/json`.
 */
async function unwrapSseToJsonIfNeeded(response: Response): Promise<Response> {
  const ct = (response.headers.get("content-type") ?? "").toLowerCase();
  if (!ct.includes("text/event-stream")) return response;

  const raw = await response.text();
  const dataPayloads: unknown[] = [];
  for (const block of raw.split(/\r?\n\r?\n/)) {
    const dataLines = block
      .split(/\r?\n/)
      .filter((line) => line.startsWith("data:"))
      .map((line) => line.slice(5).trimStart());
    if (dataLines.length === 0) continue;
    try {
      dataPayloads.push(JSON.parse(dataLines.join("\n")));
    } catch {
      // ignore non-JSON frames
    }
  }
  if (dataPayloads.length === 0) {
    return new Response(null, { status: response.status === 200 ? 202 : response.status });
  }
  const headers = new Headers(response.headers);
  headers.set("Content-Type", "application/json; charset=utf-8");
  const finalPayload = dataPayloads.length === 1 ? dataPayloads[0] : dataPayloads[dataPayloads.length - 1];
  return new Response(JSON.stringify(finalPayload), { status: response.status, headers });
}

async function mcp(request: Request) {
  const cors = mcpCorsHeaders(request);
  const origin = request.headers.get("origin");
  if (origin && !isMcpOriginAllowed(request, origin)) {
    return Response.json({ error: "Origen no permitido." }, { status: 403 });
  }

  const received = extractMcpToken(request);
  const callerAccept = (request.headers.get("accept") ?? "").toLowerCase();

  // Si un usuario abre /mcp desde el navegador para verificar el estado y endpoints compatibles:
  if (request.method === "GET" && !received && callerAccept.includes("text/html") && !callerAccept.includes("text/event-stream")) {
    const publicOrigin = resolvePublicOrigin(request);
    return Response.json(
      {
        service: "misiva-mcp",
        version: "0.3.0",
        transports: {
          streamableHttp: `${publicOrigin}/mcp`,
          jsonRpcHttp: `${publicOrigin}/mcp`,
          legacySse: `${publicOrigin}/mcp/sse`,
          stdio: "npm run mcp:stdio",
        },
        authMethods: ["oauth2.1-pkce-s256", "bearer-header", "x-api-key-header", "url-query-token"],
        status: "ready",
        authBackend: goBackendEnabled() ? "go-oauth-2.1" : databaseEnabled() ? "postgres" : "local-token",
        oauthProtectedResource: goBackendEnabled() ? `${publicOrigin}/.well-known/oauth-protected-resource/mcp` : undefined,
        oauthAuthorizationServer: goBackendEnabled() ? `${publicOrigin}/.well-known/oauth-authorization-server` : undefined,
        openidConfiguration: goBackendEnabled() ? `${publicOrigin}/.well-known/openid-configuration` : undefined,
        usage:
          "Compatible con cualquier cliente IA: Claude, ChatGPT, Cursor, VS Code, Windsurf, Gemini CLI, Codex, Zed, n8n, LibreChat, Open WebUI, Make, ElevenLabs y agentes propios.",
      },
      { headers: { "Cache-Control": "no-store", ...cors } },
    );
  }

  const principal = await authenticateMcpRequest(request);
  if (!principal) {
    return unauthorizedMcpResponse(request, cors);
  }

  const handler = createMcpHandler(
    () =>
      createMisivaMcpServer({
        userId: principal.userId,
        scopes: principal.scopes,
        goAuth: principal.goBearer ? { bearerToken: principal.goBearer } : undefined,
      }),
    { responseMode: "auto" },
  );

  // Muchos clientes IA personalizados envían `Accept: application/json` o `*/*` en POST /mcp.
  // Normalizamos el header internamente para evitar `406 Not Acceptable` y devolvemos JSON limpio si no pidieron SSE.
  let sdkRequest = request;
  let callerWantsPlainJson = false;
  if (request.method === "POST") {
    const hasJson = callerAccept.includes("application/json");
    const hasSse = callerAccept.includes("text/event-stream");
    if (!hasJson || !hasSse) {
      const patchedHeaders = new Headers(request.headers);
      patchedHeaders.set("Accept", "application/json, text/event-stream");
      sdkRequest = new Request(request.url, {
        method: request.method,
        headers: patchedHeaders,
        body: request.body,
        // @ts-expect-error Node fetch duplex option required when forwarding streaming Request bodies
        duplex: "half",
      });
      callerWantsPlainJson = !hasSse;
    }
  }

  let response = await handler.fetch(sdkRequest, {
    authInfo: {
      token: principal.token,
      clientId: principal.clientId,
      scopes: principal.scopes,
      ...(principal.expiresAtEpoch !== undefined ? { expiresAt: principal.expiresAtEpoch } : {}),
    },
  });

  if (callerWantsPlainJson) {
    response = await unwrapSseToJsonIfNeeded(response);
  }

  return withExtraHeaders(response, cors);
}

export const GET = mcp;
export const POST = mcp;
export const DELETE = mcp;
