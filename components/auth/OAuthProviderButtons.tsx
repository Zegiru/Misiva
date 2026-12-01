"use client";

import { LuKeyRound } from "react-icons/lu";

export type OAuthProviderInfo = {
  id: string;
  name: string;
};

export function translateOAuthError(code: string | null): string {
  switch (code) {
    case "oauth_cancelled":
      return "Se canceló el inicio de sesión con el proveedor externo.";
    case "oauth_provider_disabled":
      return "Ese proveedor OAuth no está habilitado en este servidor.";
    case "oauth_state_invalid":
      return "La solicitud OAuth expiró o no es válida. Intente iniciar sesión nuevamente.";
    case "oauth_exchange_failed":
      return "No se pudo completar el intercambio OAuth con el proveedor.";
    case "oauth_profile_failed":
      return "No se pudo obtener el perfil de usuario desde el proveedor OAuth.";
    case "oauth_unverified_email":
      return "Su cuenta externa debe tener un correo electrónico verificado.";
    case "account_suspended":
      return "Esta cuenta ha sido suspendida por un administrador.";
    case "oauth_rate_limited":
      return "Demasiados intentos seguidos. Espere unos minutos antes de reintentar.";
    case "oauth_internal_error":
      return "Ocurrió un error interno al iniciar la sesión OAuth.";
    default:
      return "";
  }
}

export function OAuthProviderButtons({
  providers,
  nextPath = "/",
}: {
  providers?: OAuthProviderInfo[];
  nextPath?: string;
}) {
  if (!providers || providers.length === 0) return null;

  return (
    <div className="mt-6 flex flex-col gap-2.5">
      {providers.map((provider) => {
        const href = `/api/auth/oauth/${encodeURIComponent(provider.id)}?next=${encodeURIComponent(nextPath)}`;
        return (
          <a
            key={provider.id}
            href={href}
            className="inline-flex items-center justify-center gap-2.5 rounded-xl border border-zinc-200 bg-white px-4 py-2.5 text-sm font-semibold text-zinc-800 shadow-2xs transition hover:border-zinc-300 hover:bg-zinc-50"
          >
            <ProviderIcon id={provider.id} />
            <span>Continuar con {provider.name}</span>
          </a>
        );
      })}
      <div className="relative my-2 flex items-center">
        <div className="grow border-t border-zinc-200" />
        <span className="mx-3 shrink text-xs font-medium uppercase tracking-wider text-zinc-400">o con correo</span>
        <div className="grow border-t border-zinc-200" />
      </div>
    </div>
  );
}

function ProviderIcon({ id }: { id: string }) {
  if (id === "google") {
    return (
      <svg className="h-4 w-4" viewBox="0 0 24 24" aria-hidden="true">
        <path
          fill="#4285F4"
          d="M23.49 12.27c0-.79-.07-1.54-.19-2.27H12v4.51h6.47c-.29 1.48-1.14 2.73-2.4 3.58v2.98h3.86c2.26-2.09 3.56-5.17 3.56-8.8Z"
        />
        <path
          fill="#34A853"
          d="M12 24c3.24 0 5.95-1.08 7.93-2.91l-3.86-2.98c-1.08.72-2.45 1.16-4.07 1.16-3.13 0-5.78-2.11-6.73-4.96H1.29v3.09C3.26 21.3 7.31 24 12 24Z"
        />
        <path
          fill="#FBBC05"
          d="M5.27 14.31c-.24-.72-.38-1.49-.38-2.31s.14-1.59.38-2.31V6.6H1.29C.47 8.24 0 10.06 0 12s.47 3.76 1.29 5.4l3.98-3.09Z"
        />
        <path
          fill="#EA4335"
          d="M12 4.75c1.77 0 3.35.61 4.6 1.8l3.42-3.42C17.95 1.19 15.24 0 12 0 7.31 0 3.26 2.7 1.29 6.6l3.98 3.09c.95-2.85 3.6-4.94 6.73-4.94Z"
        />
      </svg>
    );
  }

  if (id === "github") {
    return (
      <svg className="h-4 w-4 fill-zinc-900" viewBox="0 0 24 24" aria-hidden="true">
        <path d="M12 .3a12 12 0 0 0-3.79 23.39c.6.11.82-.26.82-.58v-2.04c-3.34.73-4.04-1.61-4.04-1.61-.55-1.39-1.34-1.76-1.34-1.76-1.09-.75.08-.73.08-.73 1.2.09 1.84 1.24 1.84 1.24 1.07 1.83 2.81 1.3 3.5 1 .11-.78.42-1.3.76-1.6-2.67-.3-5.47-1.33-5.47-5.93 0-1.31.47-2.38 1.24-3.22-.13-.3-.54-1.52.12-3.18 0 0 1-.32 3.3 1.23a11.5 11.5 0 0 1 6.02 0c2.28-1.55 3.29-1.23 3.29-1.23.66 1.66.25 2.88.12 3.18.77.84 1.24 1.91 1.24 3.22 0 4.61-2.81 5.63-5.48 5.92.43.37.81 1.1.81 2.22v3.29c0 .32.21.7.82.58A12 12 0 0 0 12 .3Z" />
      </svg>
    );
  }

  return <LuKeyRound className="h-4 w-4 text-brand-700" aria-hidden />;
}
