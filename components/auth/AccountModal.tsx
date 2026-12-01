"use client";

import { useEffect, useState } from "react";
import {
  LuCheck,
  LuCopy,
  LuKeyRound,
  LuLaptop,
  LuLogOut,
  LuPlugZap,
  LuPlus,
  LuShieldCheck,
  LuTrash2,
  LuUserCog,
  LuUsers,
} from "react-icons/lu";
import type { AuthUser } from "./AuthGate";
import { Btn, inputCls, Modal } from "@/components/editor/fields";

type TokenInfo = {
  id: string;
  name: string;
  prefix: string;
  clientId?: string;
  scopes?: string[];
  createdAt: string;
  lastUsedAt: string | null;
  expiresAt?: string | null;
};

type SessionItem = {
  id: string;
  userAgent: string;
  ipAddress?: string;
  createdAt: string;
  lastSeenAt: string;
  current?: boolean;
};

type AdminUserItem = AuthUser & {
  projectCount: number;
  activeSessions: number;
  activeTokens: number;
  createdAt: string;
};

type AiClientPresetId = "claude" | "chatgpt" | "cursor" | "vscode" | "gemini" | "sse" | "urlonly";

const AI_CLIENT_PRESETS: { id: AiClientPresetId; label: string }[] = [
  { id: "claude", label: "Claude / Claude Code" },
  { id: "chatgpt", label: "ChatGPT / Codex" },
  { id: "cursor", label: "Cursor / Windsurf / Cline" },
  { id: "vscode", label: "VS Code Copilot" },
  { id: "gemini", label: "Gemini CLI / Antigravity" },
  { id: "sse", label: "n8n / LibreChat / Open WebUI (SSE)" },
  { id: "urlonly", label: "Solo URL (Make / ElevenLabs / Vapi)" },
];

const DEFAULT_OAUTH_CALLBACKS = [
  "https://chatgpt.com/connector_platform_oauth_redirect",
  "https://platform.openai.com/apps-manage/oauth",
  "https://claude.ai/api/mcp/auth_callback",
  "https://claude.com/api/mcp/auth_callback",
  "cursor://anysphere.cursor-mcp/oauth/callback",
  "https://vscode.dev/redirect",
  "http://127.0.0.1/callback",
  "http://127.0.0.1/",
  "http://localhost/callback",
  "http://localhost/",
];

const AVAILABLE_SCOPES = [
  { id: "projects:read", label: "Leer proyectos" },
  { id: "projects:write", label: "Crear y editar mailings" },
  { id: "projects:delete", label: "Eliminar proyectos" },
  { id: "assets:read", label: "Ver biblioteca de imágenes" },
  { id: "assets:write", label: "Gestionar activos" },
];

export function AccountModal({
  user,
  authBackend,
  onUserUpdated,
  onClose,
  onSignedOut,
}: {
  user: AuthUser;
  authBackend?: string;
  onUserUpdated?: (user: AuthUser) => void;
  onClose: () => void;
  onSignedOut: () => void;
}) {
  const [tab, setTab] = useState<"mcp" | "profile" | "users">("mcp");

  // Estado Tokens MCP y selector multi-IA
  const [aiClient, setAiClient] = useState<AiClientPresetId>("claude");
  const [tokens, setTokens] = useState<TokenInfo[]>([]);
  const [tokenName, setTokenName] = useState("Token MCP Personal");
  const [selectedScopes, setSelectedScopes] = useState<string[]>(["projects:read", "projects:write", "assets:read"]);
  const [expiresDays, setExpiresDays] = useState<string>("90");
  const [newToken, setNewToken] = useState("");
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [mcpError, setMcpError] = useState("");
  const [busy, setBusy] = useState(false);

  // Generador opcional de Client ID + Client Secret OAuth 2.1 manual (para conectores que no hacen DCR automático)
  const [oauthClientName, setOauthClientName] = useState("Conector IA Personalizado");
  const [customRedirectUri, setCustomRedirectUri] = useState("");
  const [generatedOAuthClient, setGeneratedOAuthClient] = useState<{
    clientId: string;
    clientSecret?: string;
  } | null>(null);

  // Estado Perfil y Sesiones
  const [profileName, setProfileName] = useState(user.name);
  const [profileEmail, setProfileEmail] = useState(user.email);
  const [profileCompany, setProfileCompany] = useState(user.company ?? "");
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [profileMsg, setProfileMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [sessions, setSessions] = useState<SessionItem[]>([]);

  // Estado Administración de Usuarios
  const [adminUsers, setAdminUsers] = useState<AdminUserItem[]>([]);
  const [adminError, setAdminError] = useState("");

  const fetchTokens = async () => {
    const response = await fetch("/api/auth/tokens", { cache: "no-store" });
    return response.ok ? ((await response.json()) as { tokens: TokenInfo[] }).tokens : [];
  };

  const fetchSessions = async () => {
    const response = await fetch("/api/auth/sessions", { cache: "no-store" });
    return response.ok ? ((await response.json()) as { sessions: SessionItem[] }).sessions : [];
  };

  const fetchAdminUsers = async () => {
    const response = await fetch("/api/users", { cache: "no-store" });
    if (!response.ok) return [];
    return ((await response.json()) as { users: AdminUserItem[] }).users ?? [];
  };

  useEffect(() => {
    let active = true;
    void fetchTokens().then((value) => {
      if (active) setTokens(value);
    });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    let active = true;
    if (tab === "profile") {
      void fetchSessions().then((value) => {
        if (active) setSessions(value);
      });
    } else if (tab === "users" && user.role === "admin") {
      void fetchAdminUsers().then((value) => {
        if (active) setAdminUsers(value);
      });
    }
    return () => {
      active = false;
    };
  }, [tab, user.role]);

  const toggleScope = (scope: string) => {
    setSelectedScopes((prev) =>
      prev.includes(scope) ? (prev.length > 1 ? prev.filter((s) => s !== scope) : prev) : [...prev, scope],
    );
  };

  const createToken = async () => {
    setBusy(true);
    setMcpError("");
    setNewToken("");
    const days = Number(expiresDays);
    const response = await fetch("/api/auth/tokens", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: tokenName,
        scopes: selectedScopes,
        ...(days > 0 ? { expiresInDays: days } : {}),
      }),
    });
    const result = (await response.json()) as { token?: string; error?: string };
    setBusy(false);
    if (!response.ok || !result.token) return setMcpError(result.error || "No se pudo crear el token.");
    setNewToken(result.token);
    setTokens(await fetchTokens());
  };

  const createManualOAuthClient = async () => {
    setBusy(true);
    setMcpError("");
    setGeneratedOAuthClient(null);
    const redirectUris = [...DEFAULT_OAUTH_CALLBACKS];
    const extra = customRedirectUri.trim();
    if (extra && !redirectUris.includes(extra)) {
      redirectUris.unshift(extra);
    }
    try {
      const res = await fetch("/api/oauth/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          client_name: oauthClientName.trim() || "Conector IA Personalizado",
          redirect_uris: redirectUris,
          grant_types: ["authorization_code", "refresh_token"],
          response_types: ["code"],
          token_endpoint_auth_method: "client_secret_post",
        }),
      });
      const data = (await res.json().catch(() => ({}))) as {
        client_id?: string;
        client_secret?: string;
        error_description?: string;
        error?: string;
      };
      if (!res.ok || !data.client_id) {
        setMcpError(data.error_description || data.error || "No se pudo registrar el cliente OAuth.");
      } else {
        setGeneratedOAuthClient({
          clientId: data.client_id,
          clientSecret: data.client_secret,
        });
      }
    } catch {
      setMcpError("Error de red al registrar el cliente OAuth.");
    } finally {
      setBusy(false);
    }
  };

  const revokeToken = async (id: string) => {
    await fetch("/api/auth/tokens", {
      method: "DELETE",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ id }),
    });
    setTokens((current) => current.filter((token) => token.id !== id));
  };

  const copyText = async (key: string, value: string) => {
    await navigator.clipboard.writeText(value);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 1600);
  };

  const saveProfile = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setProfileMsg(null);
    const res = await fetch("/api/auth/me", {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: profileName, email: profileEmail, company: profileCompany }),
    });
    const data = (await res.json()) as { user?: AuthUser; error?: string };
    setBusy(false);
    if (!res.ok || !data.user) {
      setProfileMsg({ ok: false, text: data.error || "No se pudo actualizar el perfil." });
      return;
    }
    onUserUpdated?.(data.user);
    setProfileMsg({ ok: true, text: "Perfil actualizado correctamente." });
  };

  const changePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setProfileMsg(null);
    const res = await fetch("/api/auth/me", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ currentPassword, newPassword }),
    });
    const data = (await res.json()) as { ok?: boolean; error?: string };
    setBusy(false);
    if (!res.ok) {
      setProfileMsg({ ok: false, text: data.error || "No se pudo cambiar la contraseña." });
      return;
    }
    setCurrentPassword("");
    setNewPassword("");
    setSessions(await fetchSessions());
    setProfileMsg({ ok: true, text: "Contraseña actualizada y demás sesiones cerradas." });
  };

  const revokeSession = async (id?: string) => {
    await fetch(`/api/auth/sessions${id ? `?id=${encodeURIComponent(id)}` : ""}`, { method: "DELETE" });
    setSessions(await fetchSessions());
  };

  const updateAdminUser = async (id: string, patch: { role?: string; active?: boolean }) => {
    setAdminError("");
    const res = await fetch("/api/users", {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ id, ...patch }),
    });
    const data = (await res.json()) as { error?: string };
    if (!res.ok) {
      setAdminError(data.error || "No se pudo actualizar el usuario.");
      return;
    }
    setAdminUsers(await fetchAdminUsers());
  };

  const logout = async () => {
    await fetch("/api/auth/logout", { method: "POST" });
    onSignedOut();
  };

  const mcpEndpoint = typeof location !== "undefined" ? `${location.origin}/mcp` : "http://localhost:3000/mcp";
  const mcpSseEndpoint = `${mcpEndpoint}/sse`;
  const oauthActive = authBackend === "go";
  const tokenPlaceholder = newToken || "SU_TOKEN_MCP";

  const buildPresetGuide = (preset: AiClientPresetId): { title: string; hint: string; snippet: string } => {
    switch (preset) {
      case "claude":
        return {
          title: "Claude.ai Web, Claude Desktop y Claude Code",
          hint: oauthActive && !newToken
            ? "En Claude.ai / Desktop vaya a Settings → Integrations → Add Custom Connector y pegue la URL (deje Client ID vacío para OAuth automático), o ejecute:"
            : "Comando listo para Claude Code CLI con su token personal:",
          snippet:
            oauthActive && !newToken
              ? `claude mcp add --transport http misiva ${mcpEndpoint}`
              : `claude mcp add --transport http misiva ${mcpEndpoint} --header "Authorization: Bearer ${tokenPlaceholder}"`,
        };
      case "chatgpt":
        return {
          title: "ChatGPT (Connectors / Deep Research) y OpenAI Codex CLI",
          hint: oauthActive && !newToken
            ? "En ChatGPT → Settings → Connectors → Create pegue la URL con OAuth automático, o en Codex CLI (~/.codex/config.toml):"
            : "Configuración para OpenAI Codex CLI (~/.codex/config.toml) con token Bearer:",
          snippet:
            oauthActive && !newToken
              ? `# URL para ChatGPT Connectors (OAuth 2.1 automático):\n# ${mcpEndpoint}\n\n# O en ~/.codex/config.toml:\n[mcp_servers.misiva]\nurl = "${mcpEndpoint}"`
              : `[mcp_servers.misiva]\nurl = "${mcpEndpoint}"\nbearer_token_env_var = "MISIVA_MCP_TOKEN"\n# export MISIVA_MCP_TOKEN="${tokenPlaceholder}"`,
        };
      case "cursor":
        return {
          title: "Cursor, Windsurf, Cline, Roo Code y Claude Desktop JSON",
          hint: "Agregue este bloque en mcp.json (con OAuth 2.1 se abrirá el navegador automáticamente al conectar):",
          snippet: JSON.stringify(
            {
              mcpServers: {
                misiva:
                  oauthActive && !newToken
                    ? { url: mcpEndpoint }
                    : { url: mcpEndpoint, headers: { Authorization: `Bearer ${tokenPlaceholder}` } },
              },
            },
            null,
            2,
          ),
        };
      case "vscode":
        return {
          title: "VS Code (GitHub Copilot Agent Mode — .vscode/mcp.json)",
          hint: "VS Code utiliza la clave raíz \"servers\" y soporta OAuth 2.1 + Client Metadata Documents nativamente:",
          snippet: JSON.stringify(
            {
              servers: {
                misiva:
                  oauthActive && !newToken
                    ? { type: "http", url: mcpEndpoint }
                    : { type: "http", url: mcpEndpoint, headers: { Authorization: `Bearer ${tokenPlaceholder}` } },
              },
            },
            null,
            2,
          ),
        };
      case "gemini":
        return {
          title: "Gemini CLI, Antigravity, Zed y Goose",
          hint: "Pegue este bloque en ~/.gemini/settings.json (httpUrl para Streamable HTTP):",
          snippet: JSON.stringify(
            {
              mcpServers: {
                misiva:
                  oauthActive && !newToken
                    ? { httpUrl: mcpEndpoint }
                    : { httpUrl: mcpEndpoint, headers: { Authorization: `Bearer ${tokenPlaceholder}` } },
              },
            },
            null,
            2,
          ),
        };
      case "sse":
        return {
          title: "n8n, LibreChat, Open WebUI, AnythingLLM y Flowise (Transporte SSE)",
          hint: "Para clientes que exigen el transporte clásico HTTP+SSE (2024-11-05), use /mcp/sse:",
          snippet: JSON.stringify(
            {
              mcpServers: {
                misiva: {
                  transport: "sse",
                  url: mcpSseEndpoint,
                  headers: { Authorization: `Bearer ${tokenPlaceholder}` },
                },
              },
            },
            null,
            2,
          ),
        };
      case "urlonly":
        return {
          title: "Plataformas de solo URL (ElevenLabs Agents, Vapi, Retell, Make, Zapier)",
          hint: "Si la plataforma IA solo tiene un campo Server URL y no soporta OAuth ni cabeceras, cree un token abajo y use:",
          snippet: `# Streamable HTTP:\n${mcpEndpoint}?token=${tokenPlaceholder}\n\n# Legacy SSE (si la plataforma pide SSE):\n${mcpSseEndpoint}?token=${tokenPlaceholder}`,
        };
    }
  };

  const activeGuide = buildPresetGuide(aiClient);

  return (
    <Modal
      title="Cuenta, Seguridad y Acceso MCP Universal"
      onClose={onClose}
      footer={
        <Btn variant="danger" onClick={logout}>
          <LuLogOut aria-hidden /> Cerrar sesión
        </Btn>
      }
    >
      <div className="flex flex-col gap-5 p-4 sm:p-5">
        <div className="flex items-center gap-3 rounded-2xl border border-brand-100 bg-brand-50/70 p-4">
          <div className="flex h-11 w-11 items-center justify-center rounded-xl bg-brand-700 font-bold text-white">
            {user.name.slice(0, 1).toUpperCase()}
          </div>
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <p className="truncate font-semibold text-zinc-900">{user.name}</p>
              <span className="rounded-full bg-brand-100 px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-brand-800">
                {user.role === "admin" ? "Admin" : "Miembro"}
              </span>
            </div>
            <p className="truncate text-sm text-zinc-500">
              {user.email}
              {user.company ? ` · ${user.company}` : ""}
            </p>
          </div>
          <LuShieldCheck className="ml-auto h-5 w-5 shrink-0 text-brand-600" aria-label="Sesión protegida" />
        </div>

        {/* Pestañas */}
        <div className="flex gap-1 rounded-xl bg-zinc-100 p-1 text-xs font-semibold">
          <button
            type="button"
            onClick={() => setTab("mcp")}
            className={`flex flex-1 items-center justify-center gap-1.5 rounded-lg py-2 transition ${tab === "mcp" ? "bg-white text-brand-800 shadow-xs" : "text-zinc-600 hover:text-zinc-900"}`}
          >
            <LuKeyRound aria-hidden /> Acceso MCP
          </button>
          <button
            type="button"
            onClick={() => setTab("profile")}
            className={`flex flex-1 items-center justify-center gap-1.5 rounded-lg py-2 transition ${tab === "profile" ? "bg-white text-brand-800 shadow-xs" : "text-zinc-600 hover:text-zinc-900"}`}
          >
            <LuUserCog aria-hidden /> Perfil y sesiones
          </button>
          {user.role === "admin" && authBackend === "go" && (
            <button
              type="button"
              onClick={() => setTab("users")}
              className={`flex flex-1 items-center justify-center gap-1.5 rounded-lg py-2 transition ${tab === "users" ? "bg-white text-brand-800 shadow-xs" : "text-zinc-600 hover:text-zinc-900"}`}
            >
              <LuUsers aria-hidden /> Usuarios
            </button>
          )}
        </div>

        {tab === "mcp" && (
          <section className="flex flex-col gap-3.5">
            <div className="rounded-2xl border border-emerald-200 bg-emerald-50/60 p-3.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-emerald-950">
                  <LuPlugZap className="h-4 w-4 text-emerald-700" aria-hidden />
                  Conectar con cualquier IA (HTTP · JSON-RPC · SSE · OAuth 2.1)
                </span>
                <div className="flex items-center gap-1.5">
                  <code className="rounded bg-white px-2 py-0.5 font-mono text-[11px] text-emerald-900">
                    {mcpEndpoint}
                  </code>
                  <button
                    type="button"
                    onClick={() => void copyText("mcpUrl", mcpEndpoint)}
                    className="rounded-md bg-emerald-700 px-2 py-0.5 text-[11px] font-semibold text-white hover:bg-emerald-800"
                  >
                    {copiedKey === "mcpUrl" ? "Copiada" : "Copiar URL"}
                  </button>
                </div>
              </div>

              <div className="mt-2.5 flex flex-wrap gap-1.5">
                {AI_CLIENT_PRESETS.map((preset) => (
                  <button
                    key={preset.id}
                    type="button"
                    onClick={() => setAiClient(preset.id)}
                    className={`rounded-lg border px-2.5 py-1 text-[11px] font-medium transition ${
                      aiClient === preset.id
                        ? "border-emerald-700 bg-emerald-700 text-white"
                        : "border-emerald-200 bg-white text-emerald-950 hover:border-emerald-400"
                    }`}
                  >
                    {preset.label}
                  </button>
                ))}
              </div>

              <div className="mt-3 rounded-xl bg-zinc-900 p-3 text-xs text-zinc-200">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-white">{activeGuide.title}</span>
                  <button
                    type="button"
                    onClick={() => void copyText("presetCfg", activeGuide.snippet)}
                    className="inline-flex shrink-0 items-center gap-1 rounded-md bg-zinc-800 px-2 py-1 text-[11px] font-semibold text-emerald-300 hover:bg-zinc-700"
                  >
                    {copiedKey === "presetCfg" ? <LuCheck aria-hidden /> : <LuCopy aria-hidden />}
                    {copiedKey === "presetCfg" ? "Copiado" : "Copiar"}
                  </button>
                </div>
                <p className="mt-1 text-[11px] leading-4 text-zinc-400">{activeGuide.hint}</p>
                <pre className="mt-2 overflow-x-auto rounded-lg bg-black/40 p-2.5 font-mono text-[11px] text-emerald-300">
                  {activeGuide.snippet}
                </pre>
              </div>

              {oauthActive && (
                <details className="mt-2.5 rounded-xl border border-emerald-200/80 bg-white/90 p-2.5 text-xs">
                  <summary className="cursor-pointer font-semibold text-emerald-950">
                    ¿Su conector IA pide Client ID y Client Secret OAuth manuales? (Opcional)
                  </summary>
                  <p className="mt-1.5 text-[11px] leading-4 text-zinc-600">
                    En Claude, ChatGPT, Cursor y VS Code <strong>deje vacíos Client ID y Secret</strong> para usar
                    autodescubrimiento OAuth. Si conecta una plataforma que exige credenciales OAuth manuales, genérelas
                    aquí (incluye callbacks de ChatGPT, Claude, Cursor, VS Code y localhost):
                  </p>
                  <div className="mt-2 grid gap-2 sm:grid-cols-[1fr_1fr_auto]">
                    <input
                      className={inputCls}
                      value={oauthClientName}
                      onChange={(e) => setOauthClientName(e.target.value)}
                      placeholder="Nombre del cliente (ej. ChatGPT)"
                    />
                    <input
                      className={inputCls}
                      value={customRedirectUri}
                      onChange={(e) => setCustomRedirectUri(e.target.value)}
                      placeholder="Redirect URI extra opcional (https://...)"
                    />
                    <Btn variant="primary" onClick={() => void createManualOAuthClient()} disabled={busy}>
                      Generar OAuth
                    </Btn>
                  </div>
                  {generatedOAuthClient && (
                    <div className="mt-2.5 space-y-1.5 rounded-lg border border-emerald-200 bg-emerald-50/70 p-2.5">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono text-[11px] text-zinc-800">
                          <strong>Client ID:</strong> {generatedOAuthClient.clientId}
                        </span>
                        <button
                          type="button"
                          onClick={() => void copyText("oauthCid", generatedOAuthClient.clientId)}
                          className="rounded bg-white px-2 py-0.5 text-[11px] font-semibold text-emerald-800 shadow-2xs"
                        >
                          {copiedKey === "oauthCid" ? "Copiado" : "Copiar ID"}
                        </button>
                      </div>
                      {generatedOAuthClient.clientSecret && (
                        <div className="flex items-center justify-between gap-2">
                          <span className="truncate font-mono text-[11px] text-zinc-800">
                            <strong>Client Secret:</strong> {generatedOAuthClient.clientSecret}
                          </span>
                          <button
                            type="button"
                            onClick={() => void copyText("oauthCsec", generatedOAuthClient.clientSecret ?? "")}
                            className="shrink-0 rounded bg-white px-2 py-0.5 text-[11px] font-semibold text-emerald-800 shadow-2xs"
                          >
                            {copiedKey === "oauthCsec" ? "Copiado" : "Copiar Secret"}
                          </button>
                        </div>
                      )}
                    </div>
                  )}
                </details>
              )}
            </div>

            <div>
              <h3 className="text-sm font-semibold text-zinc-900">Conexiones OAuth y Tokens personales MCP</h3>
              <p className="mt-0.5 text-xs leading-5 text-zinc-500">
                Si su IA soporta OAuth 2.1 (Claude, ChatGPT, Cursor, VS Code), aparecerá aquí automáticamente al autorizar. Para n8n, scripts o plataformas sin OAuth, cree un token manual:
              </p>
            </div>

            <div className="grid gap-2 sm:grid-cols-[1fr_130px_auto]">
              <input
                className={inputCls}
                value={tokenName}
                onChange={(e) => setTokenName(e.target.value)}
                placeholder="Nombre para token manual (ej. n8n / ElevenLabs)"
              />
              <select className={inputCls} value={expiresDays} onChange={(e) => setExpiresDays(e.target.value)} aria-label="Caducidad">
                <option value="30">30 días</option>
                <option value="90">90 días</option>
                <option value="365">1 año</option>
                <option value="0">Sin expiración</option>
              </select>
              <Btn variant="primary" onClick={createToken} disabled={busy}>
                <LuPlus aria-hidden /> Token
              </Btn>
            </div>

            <div className="flex flex-wrap gap-1.5">
              {AVAILABLE_SCOPES.map((sc) => {
                const checked = selectedScopes.includes(sc.id);
                return (
                  <button
                    key={sc.id}
                    type="button"
                    onClick={() => toggleScope(sc.id)}
                    className={`rounded-lg border px-2.5 py-1 text-[11px] font-medium transition ${
                      checked
                        ? "border-brand-300 bg-brand-50 text-brand-800"
                        : "border-zinc-200 bg-white text-zinc-500 hover:border-zinc-300"
                    }`}
                  >
                    {checked ? "✓ " : ""}
                    {sc.label}
                  </button>
                );
              })}
            </div>

            {mcpError && <p className="text-sm text-red-600">{mcpError}</p>}

            {newToken && (
              <div className="rounded-xl border border-lime-300 bg-lime-50 p-3">
                <p className="text-xs font-semibold text-lime-900">
                  Copie este token ahora (el bloque de configuración arriba ya se actualizó automáticamente con este valor):
                </p>
                <div className="mt-2 flex items-center gap-2">
                  <code className="min-w-0 flex-1 overflow-hidden text-ellipsis whitespace-nowrap rounded-lg bg-white px-2.5 py-2 text-xs text-zinc-800">
                    {newToken}
                  </code>
                  <Btn onClick={() => void copyText("token", newToken)}>
                    {copiedKey === "token" ? <LuCheck aria-hidden /> : <LuCopy aria-hidden />}
                    {copiedKey === "token" ? "Copiado" : "Copiar"}
                  </Btn>
                </div>
              </div>
            )}

            <div className="overflow-hidden rounded-xl border border-zinc-200/80 bg-white/70">
              {tokens.length === 0 ? (
                <p className="p-4 text-center text-sm text-zinc-500">Todavía no hay clientes ni tokens MCP activos.</p>
              ) : (
                tokens.map((token) => (
                  <div key={token.id} className="flex items-center gap-3 border-b border-zinc-100 px-3 py-2.5 last:border-0">
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-2">
                        <p className="truncate text-sm font-medium text-zinc-800">{token.name}</p>
                        {token.clientId && (
                          <span className="shrink-0 rounded-md bg-emerald-100 px-1.5 py-0.5 text-[10px] font-semibold text-emerald-800">
                            OAuth 2.1
                          </span>
                        )}
                      </div>
                      <p className="font-mono text-[11px] text-zinc-400">
                        {token.prefix}… · {token.lastUsedAt ? `Usado ${new Date(token.lastUsedAt).toLocaleDateString("es")}` : "Sin uso"}
                        {token.scopes?.length ? ` · [${token.scopes.join(", ")}]` : ""}
                      </p>
                    </div>
                    <button
                      type="button"
                      onClick={() => void revokeToken(token.id)}
                      className="rounded-lg p-2 text-zinc-400 transition hover:bg-red-50 hover:text-red-600"
                      aria-label={`Revocar ${token.name}`}
                    >
                      <LuTrash2 aria-hidden />
                    </button>
                  </div>
                ))
              )}
            </div>
          </section>
        )}

        {tab === "profile" && (
          <section className="flex flex-col gap-5">
            {profileMsg && (
              <p className={`rounded-xl border px-3 py-2 text-xs font-medium ${profileMsg.ok ? "border-emerald-200 bg-emerald-50 text-emerald-800" : "border-red-200 bg-red-50 text-red-700"}`}>
                {profileMsg.text}
              </p>
            )}
            <form onSubmit={saveProfile} className="flex flex-col gap-3">
              <h3 className="text-sm font-semibold text-zinc-900">Datos de la cuenta</h3>
              <div className="grid gap-2.5 sm:grid-cols-2">
                <input className={inputCls} value={profileName} onChange={(e) => setProfileName(e.target.value)} placeholder="Nombre" required />
                <input className={inputCls} type="email" value={profileEmail} onChange={(e) => setProfileEmail(e.target.value)} placeholder="Correo" required />
              </div>
              {authBackend === "go" && (
                <input className={inputCls} value={profileCompany} onChange={(e) => setProfileCompany(e.target.value)} placeholder="Empresa o equipo" />
              )}
              <div>
                <Btn variant="primary" disabled={busy}>Guardar perfil</Btn>
              </div>
            </form>

            <form onSubmit={changePassword} className="flex flex-col gap-3 border-t border-zinc-200/70 pt-4">
              <h3 className="text-sm font-semibold text-zinc-900">Cambiar contraseña</h3>
              <div className="grid gap-2.5 sm:grid-cols-2">
                <input className={inputCls} type="password" value={currentPassword} onChange={(e) => setCurrentPassword(e.target.value)} placeholder="Contraseña actual" required />
                <input className={inputCls} type="password" value={newPassword} onChange={(e) => setNewPassword(e.target.value)} placeholder="Nueva contraseña (mín. 12)" required />
              </div>
              <div>
                <Btn disabled={busy}>Actualizar contraseña</Btn>
              </div>
            </form>

            <div className="border-t border-zinc-200/70 pt-4">
              <div className="mb-2 flex items-center justify-between">
                <h3 className="flex items-center gap-1.5 text-sm font-semibold text-zinc-900">
                  <LuLaptop aria-hidden /> Sesiones activas ({sessions.length})
                </h3>
                {sessions.length > 1 && (
                  <button type="button" onClick={() => void revokeSession()} className="text-xs font-semibold text-red-600 hover:underline">
                    Cerrar demás sesiones
                  </button>
                )}
              </div>
              <div className="overflow-hidden rounded-xl border border-zinc-200/80 bg-white/70">
                {sessions.map((s) => (
                  <div key={s.id} className="flex items-center gap-3 border-b border-zinc-100 px-3 py-2.5 text-xs last:border-0">
                    <div className="min-w-0 flex-1">
                      <p className="truncate font-medium text-zinc-800">
                        {s.userAgent || "Navegador / Cliente HTTP"}
                        {s.current && <span className="ml-2 rounded bg-emerald-100 px-1.5 py-0.5 text-[10px] font-semibold text-emerald-800">Actual</span>}
                      </p>
                      <p className="text-zinc-400">
                        {s.ipAddress ? `${s.ipAddress} · ` : ""}Última actividad: {new Date(s.lastSeenAt).toLocaleString("es")}
                      </p>
                    </div>
                    {!s.current && (
                      <button
                        type="button"
                        onClick={() => void revokeSession(s.id)}
                        className="rounded-lg p-1.5 text-zinc-400 hover:bg-red-50 hover:text-red-600"
                        title="Cerrar esta sesión"
                      >
                        <LuTrash2 aria-hidden />
                      </button>
                    )}
                  </div>
                ))}
              </div>
            </div>
          </section>
        )}

        {tab === "users" && user.role === "admin" && (
          <section className="flex flex-col gap-3">
            <div>
              <h3 className="text-sm font-semibold text-zinc-900">Usuarios registrados ({adminUsers.length})</h3>
              <p className="text-xs text-zinc-500">Gestione roles y acceso de las cuentas en el servidor Go.</p>
            </div>
            {adminError && <p className="rounded-lg bg-red-50 px-3 py-2 text-xs text-red-700">{adminError}</p>}
            <div className="overflow-hidden rounded-xl border border-zinc-200/80 bg-white/70">
              {adminUsers.map((u) => (
                <div key={u.id} className="flex flex-wrap items-center gap-2 border-b border-zinc-100 px-3 py-2.5 text-xs last:border-0">
                  <div className="min-w-0 flex-1">
                    <p className="truncate font-semibold text-zinc-800">
                      {u.name} {!u.active && <span className="ml-1 rounded bg-red-100 px-1.5 py-0.5 text-[10px] text-red-700">Suspendido</span>}
                    </p>
                    <p className="truncate text-zinc-500">
                      {u.email} · {u.projectCount} correo(s) · {u.activeTokens} token(s) MCP
                    </p>
                  </div>
                  <select
                    className="rounded-lg border border-zinc-200 bg-white px-2 py-1 text-xs"
                    value={u.role}
                    disabled={u.id === user.id}
                    onChange={(e) => void updateAdminUser(u.id, { role: e.target.value })}
                  >
                    <option value="member">Miembro</option>
                    <option value="admin">Admin</option>
                  </select>
                  {u.id !== user.id && (
                    <Btn onClick={() => void updateAdminUser(u.id, { active: !u.active })}>
                      {u.active ? "Suspender" : "Reactivar"}
                    </Btn>
                  )}
                </div>
              ))}
            </div>
          </section>
        )}
      </div>
    </Modal>
  );
}
