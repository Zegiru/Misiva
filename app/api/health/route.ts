import { connection } from "next/server";
import { databaseEnabled, query } from "@/lib/server/db";
import { goBackendEnabled, goBackendUrl } from "@/lib/server/go-backend";

export async function GET(request: Request) {
  await connection();
  const checkReady = new URL(request.url).searchParams.get("ready") === "1";

  let upstreamStatus: "ok" | "degraded" | "local" = "local";
  if (goBackendEnabled()) {
    upstreamStatus = "ok";
    if (checkReady) {
      try {
        const res = await fetch(`${goBackendUrl()}/healthz`, {
          cache: "no-store",
          signal: AbortSignal.timeout(3_000),
        });
        if (!res.ok) upstreamStatus = "degraded";
      } catch {
        upstreamStatus = "degraded";
      }
    }
  } else if (databaseEnabled()) {
    upstreamStatus = "ok";
    if (checkReady) {
      try {
        await query("SELECT 1");
      } catch {
        upstreamStatus = "degraded";
      }
    }
  }

  const healthy = upstreamStatus !== "degraded";
  return Response.json(
    {
      status: healthy ? "ok" : "degraded",
      service: "misiva-web",
      version: "0.2.0",
      backend: goBackendEnabled() ? "go" : databaseEnabled() ? "postgres" : "local",
      upstream: upstreamStatus,
      uptimeSeconds: Math.floor(process.uptime()),
      timestamp: new Date().toISOString(),
    },
    {
      status: healthy ? 200 : 503,
      headers: { "Cache-Control": "no-store" },
    },
  );
}
