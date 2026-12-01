import {
  authenticateMcpRequest,
  isMcpOriginAllowed,
  mcpCorsHeaders,
  unauthorizedMcpResponse,
} from "@/lib/mcp/http-auth";
import { forwardLegacySseMessage } from "@/lib/mcp/legacy-sse";

export async function OPTIONS(request: Request) {
  return new Response(null, { status: 204, headers: mcpCorsHeaders(request) });
}

export async function POST(request: Request) {
  const cors = mcpCorsHeaders(request);
  const origin = request.headers.get("origin");
  if (origin && !isMcpOriginAllowed(request, origin)) {
    return Response.json({ error: "Origen no permitido." }, { status: 403 });
  }

  const url = new URL(request.url);
  const sessionId = (url.searchParams.get("sessionId") ?? url.searchParams.get("session_id") ?? "").trim();
  const sig = url.searchParams.get("sig");

  if (!sessionId) {
    return Response.json(
      { error: "invalid_request", error_description: "Falta el parámetro sessionId." },
      { status: 400, headers: cors },
    );
  }

  const principal = await authenticateMcpRequest(request);
  if (!sig && !principal) {
    return unauthorizedMcpResponse(request, cors);
  }

  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return Response.json(
      { jsonrpc: "2.0", error: { code: -32700, message: "Parse error: invalid JSON" }, id: null },
      { status: 400, headers: cors },
    );
  }

  const result = await forwardLegacySseMessage(sessionId, sig, principal, body);
  if (result.status === 202) {
    return new Response("Accepted", {
      status: 202,
      headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store", ...cors },
    });
  }
  if (result.status === 401) {
    return unauthorizedMcpResponse(request, cors);
  }
  return Response.json(result.payload, { status: result.status, headers: { "Cache-Control": "no-store", ...cors } });
}
