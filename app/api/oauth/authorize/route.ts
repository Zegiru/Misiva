import { proxyToGoBackend } from "@/lib/server/go-backend";

export async function GET(request: Request) {
  const search = new URL(request.url).search;
  return proxyToGoBackend(request, `/api/v1/oauth/authorize${search}`, {
    forceJsonAccept: true,
  });
}

export async function POST(request: Request) {
  return proxyToGoBackend(request, "/api/v1/oauth/authorize", {
    forceJsonAccept: true,
  });
}
