import type { Metadata } from "next";
import OAuthConsentScreen from "@/components/auth/OAuthConsentScreen";

export const metadata: Metadata = {
  title: "Autorizar cliente MCP · Misiva",
  description: "Autorización OAuth 2.1 con PKCE S256 para conectar asistentes MCP a Misiva.",
};

export default function OAuthAuthorizePage() {
  return <OAuthConsentScreen />;
}
