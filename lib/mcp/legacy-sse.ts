import { randomBytes, randomUUID } from "node:crypto";
import { InMemoryTransport, type McpServer } from "@modelcontextprotocol/server";
import { createMisivaMcpServer } from "@/lib/mcp/server";
import type { AuthenticatedMcpPrincipal } from "@/lib/mcp/http-auth";
import { sameSecret } from "@/lib/server/auth";

type LegacySseSession = {
  id: string;
  sig: string;
  userId?: string;
  clientTransport: InMemoryTransport;
  serverTransport: InMemoryTransport;
  server: McpServer;
  createdAt: number;
  lastActivityAt: number;
  cleanup: () => Promise<void>;
};

const MAX_ACTIVE_SSE_SESSIONS = 200;
const SESSION_IDLE_TTL_MS = 60 * 60 * 1000; // 1 hora

declare global {
  var __misivaMcpSseSessions: Map<string, LegacySseSession> | undefined;
}

function sessionMap(): Map<string, LegacySseSession> {
  if (!globalThis.__misivaMcpSseSessions) {
    globalThis.__misivaMcpSseSessions = new Map();
  }
  return globalThis.__misivaMcpSseSessions;
}

function pruneStaleSessions() {
  const store = sessionMap();
  const now = Date.now();
  for (const [id, sess] of store.entries()) {
    if (now - sess.lastActivityAt > SESSION_IDLE_TTL_MS) {
      void sess.cleanup();
      store.delete(id);
    }
  }
  while (store.size >= MAX_ACTIVE_SSE_SESSIONS) {
    const oldestKey = store.keys().next().value;
    if (!oldestKey) break;
    const oldest = store.get(oldestKey);
    store.delete(oldestKey);
    if (oldest) void oldest.cleanup();
  }
}

export async function openLegacySseStream(
  request: Request,
  principal: AuthenticatedMcpPrincipal,
  cors: Record<string, string>,
): Promise<Response> {
  pruneStaleSessions();

  const id = randomUUID();
  const sig = randomBytes(24).toString("base64url");
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();

  const server = createMisivaMcpServer({
    userId: principal.userId,
    scopes: principal.scopes,
    goAuth: principal.goBearer ? { bearerToken: principal.goBearer } : undefined,
  });

  await server.connect(serverTransport);
  await clientTransport.start();

  const encoder = new TextEncoder();
  let closed = false;
  let keepAliveTimer: ReturnType<typeof setInterval> | undefined;

  const store = sessionMap();

  const cleanup = async () => {
    if (closed) return;
    closed = true;
    store.delete(id);
    if (keepAliveTimer) clearInterval(keepAliveTimer);
    try {
      await clientTransport.close();
    } catch {
      // ignore
    }
    try {
      await server.close();
    } catch {
      // ignore
    }
  };

  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      const enqueueRaw = (chunk: string) => {
        if (closed) return;
        try {
          controller.enqueue(encoder.encode(chunk));
        } catch {
          void cleanup();
        }
      };

      // Evento inicial requerido por el transporte HTTP+SSE 2024-11-05 (n8n, LibreChat, Open WebUI, AnythingLLM, Cline, Make).
      const endpointPath = `/mcp/messages?sessionId=${encodeURIComponent(id)}&sig=${encodeURIComponent(sig)}`;
      enqueueRaw(`event: endpoint\ndata: ${endpointPath}\n\n`);

      clientTransport.onmessage = (message) => {
        const sess = store.get(id);
        if (sess) sess.lastActivityAt = Date.now();
        enqueueRaw(`event: message\ndata: ${JSON.stringify(message)}\n\n`);
      };

      clientTransport.onclose = () => {
        if (!closed) {
          try {
            controller.close();
          } catch {
            // ignore
          }
        }
        void cleanup();
      };

      keepAliveTimer = setInterval(() => {
        enqueueRaw(`: keepalive ${Date.now()}\n\n`);
      }, 20_000);

      request.signal.addEventListener(
        "abort",
        () => {
          try {
            controller.close();
          } catch {
            // ignore
          }
          void cleanup();
        },
        { once: true },
      );
    },
    cancel() {
      void cleanup();
    },
  });

  store.set(id, {
    id,
    sig,
    userId: principal.userId,
    clientTransport,
    serverTransport,
    server,
    createdAt: Date.now(),
    lastActivityAt: Date.now(),
    cleanup,
  });

  return new Response(stream, {
    status: 200,
    headers: {
      "Content-Type": "text/event-stream; charset=utf-8",
      "Cache-Control": "no-cache, no-transform",
      Connection: "keep-alive",
      "X-Accel-Buffering": "no",
      ...cors,
    },
  });
}

export async function forwardLegacySseMessage(
  sessionId: string,
  sig: string | null,
  callerPrincipal: AuthenticatedMcpPrincipal | null,
  body: unknown,
): Promise<{ status: number; payload: unknown }> {
  const sess = sessionMap().get(sessionId);
  if (!sess) {
    return {
      status: 404,
      payload: { error: "session_not_found", error_description: "La sesión SSE no existe o ya se cerró." },
    };
  }

  // Autoriza si el cliente presenta la firma efímera `sig` recibida en `event: endpoint`
  // o si vuelve a enviar el mismo token/usuario autenticado que abrió el canal SSE.
  const validSig = Boolean(sig && sameSecret(sig, sess.sig));
  const validPrincipal = Boolean(callerPrincipal && (!sess.userId || callerPrincipal.userId === sess.userId));
  if (!validSig && !validPrincipal) {
    return {
      status: 401,
      payload: { error: "unauthorized", error_description: "No autorizado para publicar en esta sesión SSE." },
    };
  }

  sess.lastActivityAt = Date.now();
  const messages = Array.isArray(body) ? body : [body];
  for (const msg of messages) {
    if (!msg || typeof msg !== "object") {
      return {
        status: 400,
        payload: { jsonrpc: "2.0", error: { code: -32600, message: "Invalid JSON-RPC message" }, id: null },
      };
    }
    await sess.clientTransport.send(msg as Parameters<InMemoryTransport["send"]>[0]);
  }

  return { status: 202, payload: "Accepted" };
}
