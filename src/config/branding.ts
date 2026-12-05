/**
 * Configuración corporativa y metadatos de marca de DTV Care.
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
  readonly whatsapp: string;
  readonly repository: string;
  readonly license: string;
}

export const BRANDING: BrandingConfig = Object.freeze({
  appName: "DTV Care",
  subtitle: "Antivirus y Mantenimiento Inteligente",
  version: "1.0.1",
  identifier: "com.dtvurquiza.dtvcare",
  company: "DTV Urquiza S.L.",
  author: "José Guerrero — DTV Urquiza S.L.",
  specialty: "Servicio Técnico de Informática y Electrónica",
  address: "Calle Urquiza, 3, Local 1, 41003, Sevilla",
  website: "https://dtvurquiza.com",
  whatsapp: "https://wa.me/34657914376",
  repository: "https://github.com/DTV-Urquiza/dtv-care",
  license: "GNU GPLv3",
} as const);
