import {
  authenticateMcpRequest,
  isMcpOriginAllowed,
  mcpCorsHeaders,
  unauthorizedMcpResponse,
} from "@/lib/mcp/http-auth";
import { openLegacySseStream } from "@/lib/mcp/legacy-sse";

export async function OPTIONS(request: Request) {
  return new Response(null, { status: 204, headers: mcpCorsHeaders(request) });
}

export async function GET(request: Request) {
  const cors = mcpCorsHeaders(request);
  const origin = request.headers.get("origin");
  if (origin && !isMcpOriginAllowed(request, origin)) {
    return Response.json({ error: "Origen no permitido." }, { status: 403 });
  }

  const principal = await authenticateMcpRequest(request);
  if (!principal) {
    return unauthorizedMcpResponse(request, cors);
  }

  return openLegacySseStream(request, principal, cors);
}
