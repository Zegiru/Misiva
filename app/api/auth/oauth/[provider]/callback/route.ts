import { proxyToGoBackend } from "@/lib/server/go-backend";

export async function GET(
  request: Request,
  context: { params: Promise<{ provider: string }> },
) {
  const { provider } = await context.params;
  const search = new URL(request.url).search;
  return proxyToGoBackend(request, `/api/v1/auth/oauth/${encodeURIComponent(provider)}/callback${search}`);
}
