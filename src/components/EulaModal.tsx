import { useEffect, useState } from "react";
import {
  CheckCircle2,
  EyeOff,
  FileCheck2,
  Globe,
  HardDrive,
  Lock,
  LogOut,
  Scale,
  ShieldCheck,
  UserCheck,
  X,
} from "lucide-react";
import logoUrl from "../assets/logo.png";
import { BRANDING } from "../config/branding";

interface EulaModalProps {
  open: boolean;
  mode: "onboarding" | "review";
  acceptedAt?: string | null;
  eulaVersion: string;
  onAccept: () => Promise<void> | void;
  onExit: () => Promise<void> | void;
  onClose?: () => void;
}

/**
 * Pantalla obligatoria de primera apertura y consulta de Licencia (GNU GPLv3) y Privacidad 100 % Local (v2.1.0).
 */
export function EulaModal({
  open,
  mode,
  acceptedAt,
  eulaVersion,
  onAccept,
  onExit,
  onClose,
}: EulaModalProps) {
  const [checked, setChecked] = useState(false);
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    if (!open) {
      setChecked(false);
      setSubmitting(false);
      return;
    }
    if (mode !== "review" || !onClose) return;
    const handleKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", handleKey);
    return () => window.removeEventListener("keydown", handleKey);
  }, [open, mode, onClose]);

  if (!open) return null;

  const isOnboarding = mode === "onboarding";

  const handleConfirmAccept = async () => {
    if (!checked || submitting) return;
    setSubmitting(true);
    try {
      await onAccept();
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/75 p-3 backdrop-blur-sm sm:p-5"
      onClick={!isOnboarding ? onClose : undefined}
      role="dialog"
      aria-modal="true"
      aria-labelledby="eula-modal-title"
    >
      <div
        className="flex max-h-[92vh] w-full max-w-2xl flex-col overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-2xl dark:border-slate-800 dark:bg-slate-900"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Cabecera corporativa */}
        <div className="flex items-start justify-between gap-4 border-b border-slate-200 bg-gradient-to-r from-blue-50 via-white to-emerald-50/40 px-5 py-4 dark:border-slate-800 dark:from-blue-500/10 dark:via-slate-900 dark:to-emerald-500/5 sm:px-6">
          <div className="flex items-center gap-3.5">
            <img
              src={logoUrl}
              alt={BRANDING.company}
              className="h-12 w-12 shrink-0 rounded-2xl border border-slate-200 bg-white object-contain p-0.5 shadow-xs dark:border-slate-700"
            />
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <span className="inline-flex items-center gap-1 rounded-full border border-emerald-500/35 bg-emerald-500/10 px-2.5 py-0.5 text-[11px] font-semibold text-emerald-700 dark:text-emerald-300">
                  <Lock className="h-3 w-3" />
                  100 % Local
                </span>
                <span className="inline-flex items-center gap-1 rounded-full border border-blue-500/30 bg-blue-500/10 px-2.5 py-0.5 text-[11px] font-semibold text-blue-700 dark:text-blue-300">
                  SHA-256 · {BRANDING.license} · v{eulaVersion}
                </span>
              </div>
              <h2
                id="eula-modal-title"
                className="mt-1.5 text-base font-extrabold tracking-tight text-slate-900 dark:text-white sm:text-lg"
              >
                {BRANDING.appName} v{BRANDING.version} — {BRANDING.company}
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                {isOnboarding
                  ? "Antes de activar el Piloto Automático, revisa nuestro compromiso de privacidad local y licencia gratuita."
                  : "Condiciones de uso bajo GNU GPLv3, verificación SHA-256 y garantía de privacidad local."}
              </p>
            </div>
          </div>

          {!isOnboarding && onClose && (
            <button
              type="button"
              onClick={onClose}
              aria-label="Cerrar ventana de licencia y privacidad"
              className="rounded-lg p-1.5 text-slate-400 transition hover:bg-slate-100 hover:text-slate-700 dark:hover:bg-slate-800 dark:hover:text-slate-200"
            >
              <X className="h-5 w-5" />
            </button>
          )}
        </div>

        {/* Contenido desplazable */}
        <div className="flex-1 space-y-4 overflow-y-auto px-5 py-5 text-xs leading-relaxed sm:px-6">
          <section className="rounded-2xl border border-emerald-500/30 bg-emerald-50/70 p-4 dark:bg-emerald-500/[0.07]">
            <div className="flex items-center gap-2">
              <ShieldCheck className="h-5 w-5 shrink-0 text-emerald-600 dark:text-emerald-400" />
              <h3 className="text-sm font-bold text-slate-900 dark:text-white">
                Protección Cero Configuración y Privacidad Total
              </h3>
            </div>

            <div className="mt-3 space-y-2.5 text-slate-700 dark:text-slate-200">
              <div className="flex items-start gap-2.5 rounded-xl border border-emerald-500/20 bg-white p-3 dark:bg-slate-950/60">
                <HardDrive className="mt-0.5 h-4 w-4 shrink-0 text-emerald-600 dark:text-emerald-400" />
                <p>
                  Al aceptar, el <strong>Escudo en Tiempo Real</strong> protege automáticamente
                  tus carpetas personales, discos secundarios y USB; además se ejecuta{" "}
                  <strong>chequeo de hardware</strong>, limpieza segura y cuarentena{" "}
                  <code className="font-mono">.dtvq</code> — todo <strong>100 % en local</strong>.
                </p>
              </div>

              <div className="flex items-start gap-2.5 rounded-xl border border-emerald-500/20 bg-white p-3 dark:bg-slate-950/60">
                <EyeOff className="mt-0.5 h-4 w-4 shrink-0 text-emerald-600 dark:text-emerald-400" />
                <p>
                  <strong>
                    DTV Care NO recopila telemetría, NO sube tus documentos personales ni lee
                    contraseñas.
                  </strong>{" "}
                  Los controladores críticos (GPU, almacenamiento y BIOS/UEFI) permanecen
                  bloqueados por la barrera anti-pantallazos azules.
                </p>
              </div>

              <div className="flex items-start gap-2.5 rounded-xl border border-emerald-500/20 bg-white p-3 dark:bg-slate-950/60">
                <UserCheck className="mt-0.5 h-4 w-4 shrink-0 text-emerald-600 dark:text-emerald-400" />
                <p>
                  <strong>Cuenta Google / dtvurquiza.com 100 % opcional:</strong> funciona sin
                  iniciar sesión. Solo si vinculas tu cuenta (OAuth 2.0 + PKCE con llavero
                  cifrado) podrás sincronizar preferencias o enviar informes manualmente.
                </p>
              </div>

              <div className="flex items-start gap-2.5 rounded-xl border border-emerald-500/20 bg-white p-3 dark:bg-slate-950/60">
                <Globe className="mt-0.5 h-4 w-4 shrink-0 text-emerald-600 dark:text-emerald-400" />
                <div>
                  <p className="font-semibold text-slate-900 dark:text-white">
                    Únicas conexiones externas transparentes (Piloto Automático):
                  </p>
                  <ul className="mt-1 list-disc space-y-0.5 pl-4 text-slate-600 dark:text-slate-300">
                    <li>
                      Actualización silenciosa de firmas ClamAV (
                      <span className="font-mono">database.clamav.net</span>) cada 6 horas.
                    </li>
                    <li>
                      Comprobación HTTPS en GitHub (
                      <span className="font-mono">DTV-Urquiza/dtv-care</span>) y descarga de
                      actualizaciones <strong>verificadas por SHA-256</strong> frente a{" "}
                      <span className="font-mono">SHA256SUMS.txt</span>.
                    </li>
                    <li>
                      Fuentes oficiales de programas/drivers del SO (<span className="font-mono">winget</span>,{" "}
                      <span className="font-mono">flatpak</span>, Windows Update WHQL y LVFS).
                    </li>
                  </ul>
                </div>
              </div>
            </div>
          </section>

          <section className="rounded-2xl border border-slate-200 bg-slate-50 p-4 dark:border-slate-800 dark:bg-slate-950/60">
            <div className="flex items-center gap-2">
              <Scale className="h-5 w-5 shrink-0 text-slate-600 dark:text-slate-300" />
              <h3 className="text-sm font-bold text-slate-900 dark:text-white">
                Acuerdo de Licencia de Usuario Final (GNU GPLv3)
              </h3>
            </div>

            <ul className="mt-3 space-y-2 text-slate-600 dark:text-slate-300">
              <li className="flex items-start gap-2">
                <FileCheck2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-600 dark:text-emerald-400" />
                <span>
                  Software gratuito distribuido bajo <strong>GNU GPLv3</strong> por{" "}
                  <strong>{BRANDING.company}</strong> ({BRANDING.address} · Tel.{" "}
                  <strong>{BRANDING.phoneDisplay}</strong>).
                </span>
              </li>
              <li className="flex items-start gap-2">
                <FileCheck2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-600 dark:text-emerald-400" />
                <span>
                  Se entrega <em>«tal cual»</em> (<strong>AS-IS</strong>) y convive en espacio
                  de usuario con <strong>Microsoft Windows Defender</strong> sin desactivarlo.
                </span>
              </li>
              <li className="flex items-start gap-2">
                <FileCheck2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-600 dark:text-emerald-400" />
                <span>
                  En Windows, antes de instalar cualquier driver seguro, se crea un Punto de
                  Restauración obligatorio. Si falla, la operación se cancela automáticamente.
                </span>
              </li>
            </ul>
          </section>
        </div>

        {/* Pie fijo */}
        <div className="border-t border-slate-200 bg-slate-50 px-5 py-4 dark:border-slate-800 dark:bg-slate-950/80 sm:px-6">
          {isOnboarding ? (
            <div className="space-y-3.5">
              <label className="flex cursor-pointer items-start gap-2.5 rounded-xl border border-slate-200 bg-white px-3.5 py-2.5 text-xs font-medium text-slate-700 transition hover:border-blue-400 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-200">
                <input
                  type="checkbox"
                  checked={checked}
                  onChange={(e) => setChecked(e.target.checked)}
                  className="mt-0.5 h-4 w-4 shrink-0 rounded accent-blue-600"
                />
                <span>
                  He leído y acepto el <strong>Acuerdo de Licencia (GNU GPLv3)</strong> y la{" "}
                  <strong>Política de Privacidad 100 % local (v{BRANDING.version})</strong>.
                </span>
              </label>

              <div className="flex flex-col-reverse gap-2.5 sm:flex-row sm:items-center sm:justify-end">
                <button
                  type="button"
                  disabled={submitting}
                  onClick={() => void onExit()}
                  className="inline-flex items-center justify-center gap-2 rounded-xl border border-slate-300 bg-white px-4 py-2.5 text-xs font-semibold text-slate-700 transition hover:bg-slate-100 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
                >
                  <LogOut className="h-4 w-4" />
                  Salir
                </button>
                <button
                  type="button"
                  disabled={!checked || submitting}
                  onClick={() => void handleConfirmAccept()}
                  className="inline-flex items-center justify-center gap-2 rounded-xl bg-blue-600 px-5 py-2.5 text-xs font-bold text-white shadow-sm transition hover:bg-blue-500 disabled:cursor-not-allowed disabled:opacity-45"
                >
                  <CheckCircle2 className="h-4 w-4" />
                  {submitting ? "Activando..." : "Aceptar y activar protección"}
                </button>
              </div>
            </div>
          ) : (
            <div className="flex flex-wrap items-center justify-between gap-3">
              <span className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-700 dark:text-emerald-300">
                <CheckCircle2 className="h-4 w-4 shrink-0" />
                {acceptedAt
                  ? `Acuerdo v${eulaVersion} aceptado el ${acceptedAt}`
                  : `Acuerdo v${eulaVersion} vigente`}
              </span>
              {onClose && (
                <button
                  type="button"
                  onClick={onClose}
                  className="inline-flex items-center justify-center rounded-xl bg-blue-600 px-5 py-2 text-xs font-bold text-white transition hover:bg-blue-500"
                >
                  Cerrar
                </button>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
