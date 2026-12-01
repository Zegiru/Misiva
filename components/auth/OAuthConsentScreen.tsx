"use client";

import Link from "next/link";
import { useCallback, useEffect, useState } from "react";
import {
  LuArrowLeft,
  LuBuilding2,
  LuCheck,
  LuCircleAlert,
  LuExternalLink,
  LuLoaderCircle,
  LuLockKeyhole,
  LuLogOut,
  LuMail,
  LuPlugZap,
  LuShieldCheck,
  LuUserRound,
} from "react-icons/lu";
import { inputCls } from "@/components/editor/fields";
import type { AuthUser } from "./AuthGate";
import { OAuthProviderButtons, type OAuthProviderInfo, translateOAuthError } from "./OAuthProviderButtons";

type AuthorizeMeta = {
  client: {
    clientId: string;
    clientName: string;
    clientUri?: string;
    redirectHost: string;
  };
  redirectUri: string;
  requestedScopes: string[];
  availableScopes: string[];
  authenticated: boolean;
  user: AuthUser | null;
  oauthProviders?: OAuthProviderInfo[];
};

type OAuthQueryParams = {
  rawSearch: string;
  cleanNextPath: string;
  clientId: string;
  redirectUri: string;
  state: string;
  codeChallenge: string;
  codeChallengeMethod: string;
  resource: string;
};

const SCOPE_DESCRIPTIONS: Record<string, { title: string; detail: string }> = {
  "projects:read": {
    title: "Leer proyectos y campañas",
    detail: "Consultar plantillas, bloques de correo y previsualizaciones HTML.",
  },
  "projects:write": {
    title: "Crear y editar mailings",
    detail: "Generar nuevas campañas y modificar bloques en sus proyectos.",
  },
  "projects:delete": {
    title: "Eliminar proyectos",
    detail: "Borrar permanentemente proyectos de correo de su cuenta.",
  },
  "assets:read": {
    title: "Ver biblioteca multimedia",
    detail: "Listar imágenes y recursos alojados en su espacio de Misiva.",
  },
  "assets:write": {
    title: "Gestionar recursos multimedia",
    detail: "Registrar o eliminar archivos en la biblioteca de activos.",
  },
};

export default function OAuthConsentScreen() {
  const [params, setParams] = useState<OAuthQueryParams | null>(null);
  const [meta, setMeta] = useState<AuthorizeMeta | null>(null);
  const [selectedScopes, setSelectedScopes] = useState<string[]>([]);
  const [fatalError, setFatalError] = useState("");
  const [actionError, setActionError] = useState("");
  const [busy, setBusy] = useState(false);

  // Estado login inline cuando el usuario aún no tiene sesión activa
  const [authMode, setAuthMode] = useState<"login" | "register">("login");
  const [name, setName] = useState("");
  const [company, setCompany] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");

  const fetchAuthorizeMeta = useCallback(async (rawSearch: string) => {
    const res = await fetch(`/api/oauth/authorize${rawSearch}`, {
      headers: { Accept: "application/json" },
      cache: "no-store",
    });
    const data = (await res.json().catch(() => ({}))) as AuthorizeMeta & {
      error?: string;
      error_description?: string;
    };
    return { ok: res.ok, data };
  }, []);

  const reloadAuthorizeInfo = useCallback(
    async (rawSearch: string) => {
      setFatalError("");
      try {
        const { ok, data } = await fetchAuthorizeMeta(rawSearch);
        if (!ok || !data.client) {
          setFatalError(data.error_description || data.error || "Solicitud de autorización OAuth 2.1 inválida.");
          return;
        }
        setMeta(data);
        setSelectedScopes(data.requestedScopes);
      } catch {
        setFatalError("No se pudo contactar con el servidor OAuth de Misiva.");
      }
    },
    [fetchAuthorizeMeta],
  );

  useEffect(() => {
    const sp = new URLSearchParams(window.location.search);
    const authErrCode = sp.get("auth_error");
    if (authErrCode) {
      sp.delete("auth_error");
      const cleaned = sp.toString();
      window.history.replaceState({}, "", `${window.location.pathname}${cleaned ? `?${cleaned}` : ""}`);
    }

    const cleanQuery = sp.toString();
    const rawSearch = cleanQuery ? `?${cleanQuery}` : "";
    const parsed: OAuthQueryParams = {
      rawSearch,
      cleanNextPath: `/oauth/authorize${rawSearch}`,
      clientId: (sp.get("client_id") ?? "").trim(),
      redirectUri: (sp.get("redirect_uri") ?? "").trim(),
      state: sp.get("state") ?? "",
      codeChallenge: sp.get("code_challenge") ?? "",
      codeChallengeMethod: sp.get("code_challenge_method") || "S256",
      resource: sp.get("resource") ?? "",
    };

    let active = true;
    const load = async () => {
      await Promise.resolve();
      if (!active) return;
      if (!parsed.clientId) {
        setParams(parsed);
        return;
      }
      try {
        const { ok, data } = await fetchAuthorizeMeta(rawSearch);
        if (!active) return;
        setParams(parsed);
        if (authErrCode) {
          setActionError(translateOAuthError(authErrCode));
        }
        if (!ok || !data.client) {
          setFatalError(data.error_description || data.error || "Solicitud de autorización OAuth 2.1 inválida.");
          return;
        }
        setMeta(data);
        setSelectedScopes(data.requestedScopes);
      } catch {
        if (active) {
          setParams(parsed);
          setFatalError("No se pudo contactar con el servidor OAuth de Misiva.");
        }
      }
    };
    void load();

    return () => {
      active = false;
    };
  }, [fetchAuthorizeMeta]);

  const toggleScope = (scope: string) => {
    setSelectedScopes((prev) =>
      prev.includes(scope) ? (prev.length > 1 ? prev.filter((s) => s !== scope) : prev) : [...prev, scope],
    );
  };

  const handleInlineAuth = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!params) return;
    setBusy(true);
    setActionError("");
    try {
      const res = await fetch(`/api/auth/${authMode}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(authMode === "register" ? { name, company, email, password } : { email, password }),
      });
      const data = (await res.json().catch(() => ({}))) as { user?: AuthUser; error?: string };
      if (!res.ok || !data.user) {
        throw new Error(data.error || "No se pudo iniciar la sesión.");
      }
      setPassword("");
      await reloadAuthorizeInfo(params.rawSearch);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Error de autenticación.");
    } finally {
      setBusy(false);
    }
  };

  const handleSwitchAccount = async () => {
    if (!params) return;
    setBusy(true);
    await fetch("/api/auth/logout", { method: "POST" });
    await reloadAuthorizeInfo(params.rawSearch);
    setBusy(false);
  };

  const submitDecision = async (approve: boolean) => {
    if (!params || !meta) return;
    setBusy(true);
    setActionError("");
    try {
      const res = await fetch("/api/oauth/authorize", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          clientId: meta.client.clientId,
          redirectUri: meta.redirectUri,
          state: params.state,
          codeChallenge: params.codeChallenge,
          codeChallengeMethod: params.codeChallengeMethod,
          resource: params.resource,
          scopes: selectedScopes,
          approve,
        }),
      });
      const data = (await res.json().catch(() => ({}))) as {
        redirectTo?: string;
        error?: string;
        error_description?: string;
      };
      if (!res.ok || !data.redirectTo) {
        throw new Error(data.error_description || data.error || "No se pudo procesar la autorización.");
      }
      window.location.assign(data.redirectTo);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "No se pudo completar la autorización.");
      setBusy(false);
    }
  };

  if (params && !params.clientId) {
    const mcpUrl = typeof window !== "undefined" ? `${window.location.origin}/mcp` : "/mcp";
    return (
      <main className="misiva-shell flex min-h-screen items-center justify-center p-6">
        <section className="w-full max-w-md rounded-3xl border border-emerald-200/80 bg-white p-8 text-center shadow-xl">
          <div className="mx-auto mb-4 flex h-12 w-12 items-center justify-center rounded-2xl bg-emerald-50 text-emerald-700">
            <LuShieldCheck className="h-6 w-6" aria-hidden />
          </div>
          <h1 className="text-lg font-semibold text-zinc-950">Servidor OAuth 2.1 MCP activo</h1>
          <p className="mt-2 text-sm leading-6 text-zinc-600">
            Esta pantalla de consentimiento la abre automáticamente su asistente de IA (Claude, ChatGPT, Cursor o VS
            Code) al conectar el endpoint MCP:
          </p>
          <code className="mt-3 block overflow-x-auto rounded-xl bg-zinc-900 px-3 py-2 font-mono text-xs text-emerald-300">
            {mcpUrl}
          </code>
          <Link
            href="/"
            className="mt-5 inline-flex items-center justify-center gap-2 rounded-xl bg-brand-600 px-4 py-2.5 text-sm font-semibold text-white transition hover:bg-brand-700"
          >
            <LuArrowLeft className="h-4 w-4" aria-hidden />
            Ir al estudio Misiva
          </Link>
        </section>
      </main>
    );
  }

  if (fatalError) {
    return (
      <main className="misiva-shell flex min-h-screen items-center justify-center p-6">
        <section className="w-full max-w-md rounded-3xl border border-zinc-200/80 bg-white p-8 text-center shadow-xl">
          <div className="mx-auto mb-4 flex h-12 w-12 items-center justify-center rounded-2xl bg-amber-50 text-amber-600">
            <LuCircleAlert className="h-6 w-6" aria-hidden />
          </div>
          <h1 className="text-lg font-semibold text-zinc-950">No se puede autorizar este cliente MCP</h1>
          <p className="mt-2 text-sm leading-6 text-zinc-600">{fatalError}</p>
          {params?.clientId && (
            <div className="mt-3 rounded-xl border border-zinc-200 bg-zinc-50 px-3 py-2 text-left">
              <p className="text-[11px] font-semibold uppercase tracking-wide text-zinc-400">client_id recibido</p>
              <code className="mt-0.5 block break-all font-mono text-xs text-zinc-700">{params.clientId}</code>
            </div>
          )}
          <p className="mt-4 rounded-xl bg-zinc-50 px-3 py-2 text-xs leading-5 text-zinc-500">
            Si su plataforma de IA le solicitó un <strong>Client ID</strong> y <strong>Client Secret</strong> manuales,
            genérelos en 1 clic desde <strong>Cuenta → Acceso MCP</strong> dentro de Misiva.
          </p>
          <Link
            href="/"
            className="mt-5 inline-flex items-center justify-center gap-2 rounded-xl border border-zinc-200 bg-white px-4 py-2 text-xs font-semibold text-zinc-700 transition hover:bg-zinc-50"
          >
            <LuArrowLeft className="h-3.5 w-3.5" aria-hidden />
            Abrir Misiva
          </Link>
        </section>
      </main>
    );
  }

  if (!meta || !params) {
    return (
      <main className="misiva-shell flex min-h-screen items-center justify-center p-6">
        <div className="workspace-panel flex max-w-sm flex-col items-center rounded-2xl p-7 text-center">
          <LuLoaderCircle className="mb-3 h-7 w-7 animate-spin text-brand-600" aria-hidden />
          <p className="text-sm text-zinc-600">Verificando cliente MCP y desafío PKCE…</p>
        </div>
      </main>
    );
  }

  return (
    <main className="misiva-shell flex min-h-screen items-center justify-center p-4 sm:p-8">
      <section className="w-full max-w-lg overflow-hidden rounded-[28px] border border-white/80 bg-white/95 shadow-[0_30px_100px_rgba(6,32,21,0.18)]">
        {/* Cabecera oscura de identidad Misiva + Cliente MCP */}
        <div className="relative overflow-hidden bg-[#050806] px-7 py-6 text-white">
          <div className="absolute -right-12 -top-12 h-44 w-44 rounded-full bg-[#00e878]/20 blur-2xl" />
          <div className="relative flex items-center justify-between">
            <div className="flex items-center gap-2.5">
              {/* eslint-disable-next-line @next/next/no-img-element */}
              <img src="/brand/icon.svg" alt="" className="h-9 w-9 rounded-xl" />
              <span className="text-lg font-extrabold tracking-tight">
                misiva<span className="text-[#c8ff00]">.</span>
              </span>
            </div>
            <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-400/30 bg-emerald-400/10 px-2.5 py-1 text-[11px] font-medium text-emerald-300">
              <LuShieldCheck className="h-3.5 w-3.5" aria-hidden />
              OAuth 2.1 · PKCE S256
            </span>
          </div>

          <div className="relative mt-5 flex items-start gap-3.5">
            <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-2xl border border-white/15 bg-white/10 text-[#c8ff00]">
              <LuPlugZap className="h-5 w-5" aria-hidden />
            </div>
            <div className="min-w-0">
              <p className="text-xs font-medium uppercase tracking-wider text-white/55">Solicitud de conexión MCP</p>
              <h1 className="mt-0.5 truncate text-xl font-semibold tracking-tight text-white">
                {meta.client.clientName}
              </h1>
              <p className="mt-0.5 truncate text-xs text-white/60">
                Redirigirá a <code className="text-emerald-300">{meta.client.redirectHost}</code>
                {meta.client.clientUri && (
                  <>
                    {" · "}
                    <a
                      href={meta.client.clientUri}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex items-center gap-0.5 underline hover:text-white"
                    >
                      Sitio del cliente <LuExternalLink className="h-3 w-3" aria-hidden />
                    </a>
                  </>
                )}
              </p>
            </div>
          </div>
        </div>

        <div className="p-6 sm:p-8">
          {actionError && (
            <p role="alert" className="mb-5 rounded-xl border border-red-200 bg-red-50 px-3.5 py-2.5 text-sm text-red-700">
              {actionError}
            </p>
          )}

          {!meta.authenticated || !meta.user ? (
            <div>
              <h2 className="text-base font-semibold text-zinc-900">
                {authMode === "login" ? "Inicie sesión para continuar" : "Cree su cuenta en Misiva"}
              </h2>
              <p className="mt-1 text-xs leading-5 text-zinc-500">
                Autentíquese para elegir qué permisos desea conceder a <strong>{meta.client.clientName}</strong>.
              </p>

              <OAuthProviderButtons providers={meta.oauthProviders} nextPath={params.cleanNextPath} />

              <form onSubmit={handleInlineAuth} className="mt-4 flex flex-col gap-3.5">
                {authMode === "register" && (
                  <>
                    <ConsentInput
                      icon={<LuUserRound aria-hidden />}
                      placeholder="Su nombre"
                      value={name}
                      onChange={setName}
                      required
                    />
                    <ConsentInput
                      icon={<LuBuilding2 aria-hidden />}
                      placeholder="Empresa o equipo (opcional)"
                      value={company}
                      onChange={setCompany}
                    />
                  </>
                )}
                <ConsentInput
                  icon={<LuMail aria-hidden />}
                  type="email"
                  placeholder="nombre@empresa.com"
                  value={email}
                  onChange={setEmail}
                  required
                />
                <ConsentInput
                  icon={<LuLockKeyhole aria-hidden />}
                  type="password"
                  placeholder={authMode === "register" ? "Contraseña (mínimo 12 caracteres)" : "Su contraseña"}
                  value={password}
                  onChange={setPassword}
                  required
                />
                <button
                  disabled={busy}
                  className="mt-1 inline-flex items-center justify-center gap-2 rounded-xl bg-gradient-to-b from-brand-500 to-brand-600 px-4 py-2.5 text-sm font-semibold text-white shadow-sm transition hover:brightness-105 disabled:opacity-50"
                >
                  {busy && <LuLoaderCircle className="animate-spin" aria-hidden />}
                  {authMode === "login" ? "Iniciar sesión" : "Crear cuenta y continuar"}
                </button>
              </form>

              <p className="mt-5 text-center text-xs text-zinc-500">
                {authMode === "login" ? "¿No tiene cuenta en Misiva?" : "¿Ya tiene una cuenta?"}{" "}
                <button
                  type="button"
                  onClick={() => {
                    setAuthMode(authMode === "login" ? "register" : "login");
                    setActionError("");
                  }}
                  className="font-semibold text-brand-700 hover:underline"
                >
                  {authMode === "login" ? "Registrarse" : "Iniciar sesión"}
                </button>
              </p>
            </div>
          ) : (
            <div className="flex flex-col gap-5">
              {/* Usuario activo */}
              <div className="flex items-center gap-3 rounded-2xl border border-zinc-200/80 bg-zinc-50/80 px-3.5 py-2.5">
                <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-brand-700 text-sm font-bold text-white">
                  {meta.user.name.slice(0, 1).toUpperCase()}
                </div>
                <div className="min-w-0 flex-1">
                  <p className="truncate text-sm font-semibold text-zinc-900">{meta.user.name}</p>
                  <p className="truncate text-xs text-zinc-500">{meta.user.email}</p>
                </div>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void handleSwitchAccount()}
                  className="inline-flex items-center gap-1 rounded-lg px-2 py-1 text-xs font-medium text-zinc-600 hover:bg-zinc-200/70 hover:text-zinc-900"
                >
                  <LuLogOut className="h-3.5 w-3.5" aria-hidden />
                  Cambiar
                </button>
              </div>

              {/* Selección granular de permisos MCP */}
              <div>
                <p className="text-xs font-semibold uppercase tracking-wider text-zinc-500">
                  Permisos solicitados ({selectedScopes.length})
                </p>
                <div className="mt-2.5 flex flex-col gap-2">
                  {meta.availableScopes.map((scope) => {
                    const checked = selectedScopes.includes(scope);
                    const info = SCOPE_DESCRIPTIONS[scope] ?? { title: scope, detail: "" };
                    return (
                      <button
                        key={scope}
                        type="button"
                        onClick={() => toggleScope(scope)}
                        className={`flex items-start gap-3 rounded-2xl border p-3 text-left transition ${
                          checked
                            ? "border-brand-300 bg-brand-50/60"
                            : "border-zinc-200 bg-white opacity-70 hover:opacity-100"
                        }`}
                      >
                        <span
                          className={`mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-md border text-xs ${
                            checked
                              ? "border-brand-600 bg-brand-600 text-white"
                              : "border-zinc-300 bg-white text-transparent"
                          }`}
                        >
                          <LuCheck className="h-3.5 w-3.5" aria-hidden />
                        </span>
                        <span className="min-w-0 flex-1">
                          <span className="flex items-center gap-2">
                            <span className="text-sm font-semibold text-zinc-900">{info.title}</span>
                            <code className="rounded bg-zinc-100 px-1.5 py-0.5 text-[10px] text-zinc-600">{scope}</code>
                          </span>
                          {info.detail && <span className="mt-0.5 block text-xs text-zinc-500">{info.detail}</span>}
                        </span>
                      </button>
                    );
                  })}
                </div>
              </div>

              <p className="text-xs leading-5 text-zinc-500">
                Podrá revocar este acceso en cualquier momento desde <strong>Cuenta → Acceso MCP</strong> dentro del editor de Misiva.
              </p>

              <div className="grid grid-cols-2 gap-3 pt-1">
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void submitDecision(false)}
                  className="rounded-xl border border-zinc-200 bg-white px-4 py-2.5 text-sm font-semibold text-zinc-700 transition hover:bg-zinc-50 disabled:opacity-50"
                >
                  Cancelar
                </button>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void submitDecision(true)}
                  className="inline-flex items-center justify-center gap-2 rounded-xl bg-gradient-to-b from-brand-500 to-brand-600 px-4 py-2.5 text-sm font-semibold text-white shadow-[0_8px_24px_rgba(0,143,85,0.25)] transition hover:brightness-105 disabled:opacity-50"
                >
                  {busy && <LuLoaderCircle className="animate-spin" aria-hidden />}
                  Autorizar acceso
                </button>
              </div>
            </div>
          )}
        </div>
      </section>
    </main>
  );
}

function ConsentInput({
  icon,
  value,
  onChange,
  ...props
}: {
  icon: React.ReactNode;
  value: string;
  onChange: (value: string) => void;
} & Omit<React.InputHTMLAttributes<HTMLInputElement>, "value" | "onChange">) {
  return (
    <span className="relative block">
      <span className="pointer-events-none absolute inset-y-0 left-3 flex items-center text-zinc-400">{icon}</span>
      <input
        {...props}
        className={`${inputCls} py-2.5 pl-10`}
        value={value}
        onChange={(e) => onChange(e.target.value)}
      />
    </span>
  );
}
