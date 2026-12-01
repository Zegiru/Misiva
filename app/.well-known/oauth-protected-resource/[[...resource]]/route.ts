import { resolvePublicOrigin } from "@/lib/server/auth";
import { goBackendEnabled, proxyToGoBackend } from "@/lib/server/go-backend";

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, MCP-Protocol-Version",
};

export async function OPTIONS() {
  return new Response(null, { status: 204, headers: CORS_HEADERS });
}

export async function GET(request: Request) {
  if (goBackendEnabled()) {
    return proxyToGoBackend(request, "/api/v1/oauth/protected-resource", {
      corsWildcard: true,
      forceJsonAccept: true,
    });
  }
  const origin = resolvePublicOrigin(request);
  return Response.json(
    {
      resource: `${origin}/mcp`,
      resource_name: "Misiva Mailing Studio MCP",
      authorization_servers: [origin],
      scopes_supported: ["projects:read", "projects:write", "projects:delete", "assets:read", "assets:write"],
      bearer_methods_supported: ["header"],
    },
    { headers: { "Cache-Control": "no-store", ...CORS_HEADERS } },
  );
}
