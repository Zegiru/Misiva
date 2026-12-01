import { resolvePublicOrigin } from "@/lib/server/auth";
import { goBackendEnabled, proxyToGoBackend } from "@/lib/server/go-backend";

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, Accept, MCP-Protocol-Version, Mcp-Session-Id",
};

export async function OPTIONS() {
  return new Response(null, { status: 204, headers: CORS_HEADERS });
}

export async function GET(request: Request) {
  if (goBackendEnabled()) {
    return proxyToGoBackend(request, "/api/v1/oauth/metadata", {
      corsWildcard: true,
      forceJsonAccept: true,
    });
  }
  const origin = resolvePublicOrigin(request);
  return Response.json(
    {
      issuer: origin,
      authorization_endpoint: `${origin}/oauth/authorize`,
      token_endpoint: `${origin}/api/oauth/token`,
      registration_endpoint: `${origin}/api/oauth/register`,
      revocation_endpoint: `${origin}/api/oauth/revoke`,
      scopes_supported: ["projects:read", "projects:write", "projects:delete", "assets:read", "assets:write"],
      response_types_supported: ["code"],
      grant_types_supported: ["authorization_code", "refresh_token"],
      token_endpoint_auth_methods_supported: ["none", "client_secret_post", "client_secret_basic"],
      code_challenge_methods_supported: ["S256"],
      client_id_metadata_document_supported: true,
    },
    { headers: { "Cache-Control": "no-store", ...CORS_HEADERS } },
  );
}
