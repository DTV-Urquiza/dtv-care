/**
 * Configuración corporativa, metadatos de marca y URLs web de DTV Care.
 * Única fuente de verdad en el frontend.
 */
export interface BrandingConfig {
  readonly appName: string;
  readonly subtitle: string;
  readonly version: string;
  readonly identifier: string;
  readonly company: string;
  readonly author: string;
  readonly specialty: string;
  readonly address: string;
  readonly website: string;
  readonly phoneDisplay: string;
  readonly phoneHref: string;
  readonly whatsapp: string;
  readonly repository: string;
  readonly license: string;
  readonly dtvApiBaseUrl: string;
  readonly dtvLinkPortalUrl: string;
  readonly googleClientId: string;
}

const envApiBase =
  (import.meta.env.VITE_DTV_API_BASE_URL as string | undefined)?.trim() ||
  "https://dtvurquiza.com";

const envGoogleClientId =
  (import.meta.env.VITE_GOOGLE_CLIENT_ID as string | undefined)?.trim() || "";

export const BRANDING: BrandingConfig = Object.freeze({
  appName: "DTV Care",
  subtitle: "Antivirus y Mantenimiento Inteligente",
  version: "2.1.0",
  identifier: "com.dtvurquiza.dtvcare",
  company: "DTV Urquiza S.L.",
  author: "José Guerrero — DTV Urquiza S.L.",
  specialty: "Servicio Técnico de Informática y Electrónica",
  address: "Calle Urquiza, 3, Local 1, 41003, Sevilla",
  website: "https://dtvurquiza.com",
  phoneDisplay: "657 914 376",
  phoneHref: "tel:+34657914376",
  whatsapp: "https://wa.me/34657914376",
  repository: "https://github.com/DTV-Urquiza/dtv-care",
  license: "GNU GPLv3",
  dtvApiBaseUrl: envApiBase,
  dtvLinkPortalUrl: "https://dtvurquiza.com/mi-cuenta/vincular-dtv-care",
  googleClientId: envGoogleClientId,
} as const);
