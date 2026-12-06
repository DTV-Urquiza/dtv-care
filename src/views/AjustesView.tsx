import { useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  ExternalLink,
  FlaskConical,
  Lock,
  Minimize2,
  Moon,
  RefreshCw,
  Scale,
  ShieldCheck,
  Sun,
  Usb,
} from "lucide-react";
import { TrafficBadge } from "../components/TrafficBadge";
import { BRANDING } from "../config/branding";
import { openExternalUrl } from "../services/dtvApi";
import type {
  AppReleaseInfo,
  AppSettings,
  EicarTestResult,
  ThemeMode,
} from "../types";

interface AjustesViewProps {
  settings: AppSettings;
  appRelease: AppReleaseInfo | null;
  onChangeTheme: (theme: ThemeMode) => void;
  onToggleUsbShield: () => void;
  onToggleMinimizeToTray: () => void;
  onCheckAppRelease: () => Promise<AppReleaseInfo | null>;
  onRunEicarTest: () => Promise<EicarTestResult | null> | EicarTestResult | null | void;
  onOpenEulaReview: () => void;
}

/** Vista de Ajustes con tema persistente, interruptores de protección, licencia/privacidad y test EICAR. */
export function AjustesView({
  settings,
  appRelease,
  onChangeTheme,
  onToggleUsbShield,
  onToggleMinimizeToTray,
  onCheckAppRelease,
  onRunEicarTest,
  onOpenEulaReview,
}: AjustesViewProps) {
  const [checkingVersion, setCheckingVersion] = useState(false);
  const [versionError, setVersionError] = useState<string | null>(null);
  const [eicarRunning, setEicarRunning] = useState(false);
  const [eicarResult, setEicarResult] = useState<EicarTestResult | null>(null);
  const [eicarError, setEicarError] = useState<string | null>(null);

  const handleCheckVersion = async () => {
    setCheckingVersion(true);
    setVersionError(null);
    try {
      await onCheckAppRelease();
    } catch (err) {
      setVersionError(err instanceof Error ? err.message : String(err));
    } finally {
      setCheckingVersion(false);
    }
  };

  const handleEicar = async () => {
    setEicarRunning(true);
    setEicarError(null);
    setEicarResult(null);
    try {
      const res = await onRunEicarTest();
      if (res) {
        setEicarResult(res);
      }
    } catch (err) {
      setEicarError(
        err instanceof Error ? err.message : String(err)
      );
    } finally {
      setEicarRunning(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Tema claro / oscuro */}
      <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs dark:border-slate-800 dark:bg-slate-900/80">
        <h2 className="text-base font-bold text-slate-900 dark:text-white">
          Apariencia de la aplicación
        </h2>
        <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
          Elige el aspecto que te resulte más cómodo. Tu preferencia se recuerda automáticamente.
        </p>

        <div className="mt-4 grid gap-3 sm:grid-cols-2">
          <button
            type="button"
            onClick={() => onChangeTheme("dark")}
            className={`flex items-center gap-3 rounded-xl border p-4 text-left transition ${
              settings.theme === "dark"
                ? "border-emerald-500 bg-emerald-500/10 ring-1 ring-emerald-500/40"
                : "border-slate-200 bg-slate-50 hover:bg-slate-100 dark:border-slate-800 dark:bg-slate-950/60 dark:hover:bg-slate-800"
            }`}
          >
            <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-slate-900 text-emerald-400">
              <Moon className="h-5 w-5" />
            </div>
            <div>
              <p className="text-sm font-bold text-slate-900 dark:text-white">
                Modo oscuro (por defecto)
              </p>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Descansa la vista con tonos oscuros y alto contraste.
              </p>
            </div>
          </button>

          <button
            type="button"
            onClick={() => onChangeTheme("light")}
            className={`flex items-center gap-3 rounded-xl border p-4 text-left transition ${
              settings.theme === "light"
                ? "border-emerald-500 bg-emerald-500/10 ring-1 ring-emerald-500/40"
                : "border-slate-200 bg-slate-50 hover:bg-slate-100 dark:border-slate-800 dark:bg-slate-950/60 dark:hover:bg-slate-800"
            }`}
          >
            <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-amber-100 text-amber-600">
              <Sun className="h-5 w-5" />
            </div>
            <div>
              <p className="text-sm font-bold text-slate-900 dark:text-white">Modo claro</p>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Fondo claro pensado para entornos muy iluminados.
              </p>
            </div>
          </button>
        </div>
      </section>

      {/* Escudo USB y Minimizar a bandeja */}
      <section className="divide-y divide-slate-200 rounded-2xl border border-slate-200 bg-white shadow-xs dark:divide-slate-800 dark:border-slate-800 dark:bg-slate-900/80">
        <div className="flex items-center justify-between gap-4 p-5">
          <div className="flex items-start gap-3">
            <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-emerald-500/15 text-emerald-600 dark:text-emerald-400">
              <Usb className="h-5 w-5" />
            </div>
            <div>
              <h3 className="text-sm font-bold text-slate-900 dark:text-white">Escudo USB</h3>
              <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                Analiza automáticamente cada pendrive o disco externo nada más conectarlo al equipo.
              </p>
            </div>
          </div>

          <button
            type="button"
            role="switch"
            aria-checked={settings.usbShield}
            onClick={onToggleUsbShield}
            className={`relative inline-flex h-7 w-13 shrink-0 items-center rounded-full transition ${
              settings.usbShield ? "bg-emerald-600" : "bg-slate-300 dark:bg-slate-700"
            }`}
          >
            <span
              className={`inline-block h-5 w-5 transform rounded-full bg-white shadow-sm transition ${
                settings.usbShield ? "translate-x-7" : "translate-x-1"
              }`}
            />
          </button>
        </div>

        <div className="flex items-center justify-between gap-4 p-5">
          <div className="flex items-start gap-3">
            <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-slate-100 text-slate-600 dark:bg-slate-800 dark:text-slate-300">
              <Minimize2 className="h-5 w-5" />
            </div>
            <div>
              <h3 className="text-sm font-bold text-slate-900 dark:text-white">
                Minimizar a la bandeja del sistema
              </h3>
              <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                Al cerrar la ventana, {BRANDING.appName} sigue vigilando en segundo plano junto al
                reloj.
              </p>
            </div>
          </div>

          <button
            type="button"
            role="switch"
            aria-checked={settings.minimizeToTray}
            onClick={onToggleMinimizeToTray}
            className={`relative inline-flex h-7 w-13 shrink-0 items-center rounded-full transition ${
              settings.minimizeToTray ? "bg-emerald-600" : "bg-slate-300 dark:bg-slate-700"
            }`}
          >
            <span
              className={`inline-block h-5 w-5 transform rounded-full bg-white shadow-sm transition ${
                settings.minimizeToTray ? "translate-x-7" : "translate-x-1"
              }`}
            />
          </button>
        </div>
      </section>

      {/* Comprobador de versión y prueba segura EICAR */}
      <div className="grid gap-5 lg:grid-cols-2">
        {/* Comprobador de versión */}
        <section className="flex flex-col justify-between rounded-2xl border border-slate-200 bg-white p-5 shadow-xs dark:border-slate-800 dark:bg-slate-900/80">
          <div>
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <ShieldCheck className="h-5 w-5 text-emerald-500" />
                <h3 className="text-sm font-bold text-slate-900 dark:text-white">
                  Versión de {BRANDING.appName}
                </h3>
              </div>
              <TrafficBadge
                level={appRelease?.updateAvailable ? "amber" : "emerald"}
                label={
                  appRelease?.updateAvailable
                    ? `v${BRANDING.version} · Nueva v${appRelease.latestVersion}`
                    : `v${BRANDING.version}`
                }
              />
            </div>

            <p className="mt-2 text-xs leading-relaxed text-slate-500 dark:text-slate-400">
              Desarrollado por {BRANDING.author} · Licencia {BRANDING.license}.
            </p>

            {appRelease && !versionError && (
              <div
                className={`mt-3 rounded-lg border px-3 py-2 text-xs ${
                  appRelease.updateAvailable
                    ? "border-amber-500/35 bg-amber-500/10 text-amber-800 dark:text-amber-200"
                    : "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300"
                }`}
              >
                <p className="flex items-start gap-1.5 font-medium">
                  {appRelease.updateAvailable ? (
                    <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
                  ) : (
                    <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" />
                  )}
                  <span>{appRelease.statusMessage}</span>
                </p>
                {appRelease.updateAvailable && appRelease.notesPreview && (
                  <p className="mt-1.5 whitespace-pre-line text-[11px] opacity-90">
                    {appRelease.notesPreview}
                  </p>
                )}
                {appRelease.updateAvailable && (
                  <button
                    type="button"
                    onClick={() => openExternalUrl(appRelease.releaseUrl)}
                    className="mt-2 inline-flex items-center gap-1 font-bold underline"
                  >
                    Descargar v{appRelease.latestVersion} en GitHub
                    <ExternalLink className="h-3 w-3" />
                  </button>
                )}
              </div>
            )}

            {versionError && (
              <p className="mt-3 flex items-start gap-1.5 rounded-lg border border-rose-500/35 bg-rose-500/10 px-3 py-2 text-xs text-rose-700 dark:text-rose-300">
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
                <span>{versionError}</span>
              </p>
            )}
          </div>

          <div className="mt-4 flex flex-wrap items-center justify-between gap-2">
            <button
              type="button"
              disabled={checkingVersion}
              onClick={handleCheckVersion}
              className="inline-flex items-center gap-1.5 rounded-xl border border-slate-300 bg-slate-50 px-3.5 py-2 text-xs font-semibold text-slate-800 transition hover:bg-slate-100 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100 dark:hover:bg-slate-700"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${checkingVersion ? "animate-spin" : ""}`} />
              {checkingVersion ? "Comprobando..." : "Buscar actualizaciones"}
            </button>

            <button
              type="button"
              onClick={() => openExternalUrl(BRANDING.repository)}
              className="inline-flex items-center gap-1 text-xs font-semibold text-emerald-600 hover:underline dark:text-emerald-400"
            >
              Repositorio GitHub
              <ExternalLink className="h-3.5 w-3.5" />
            </button>
          </div>
        </section>

        {/* Prueba segura de antivirus (EICAR) */}
        <section className="flex flex-col justify-between rounded-2xl border border-slate-200 bg-white p-5 shadow-xs dark:border-slate-800 dark:bg-slate-900/80">
          <div>
            <div className="flex items-center gap-2">
              <FlaskConical className="h-5 w-5 text-amber-500" />
              <h3 className="text-sm font-bold text-slate-900 dark:text-white">
                Verificación del motor antivirus
              </h3>
            </div>
            <p className="mt-2 text-xs leading-relaxed text-slate-500 dark:text-slate-400">
              Genera un archivo estándar inofensivo (firma de prueba EICAR) para comprobar que el
              antivirus lo detecta y lo envía automáticamente a Cuarentena sin ningún peligro para tu
              equipo.
            </p>

            {eicarResult && (
              <p
                className={`mt-3 flex items-start gap-1.5 rounded-lg border px-3 py-2 text-xs ${
                  eicarResult.detected
                    ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300"
                    : "border-amber-500/35 bg-amber-500/10 text-amber-800 dark:text-amber-300"
                }`}
              >
                {eicarResult.detected ? (
                  <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" />
                ) : (
                  <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
                )}
                <span>{eicarResult.message}</span>
              </p>
            )}

            {eicarError && (
              <p className="mt-3 flex items-start gap-1.5 rounded-lg border border-rose-500/35 bg-rose-500/10 px-3 py-2 text-xs text-rose-700 dark:text-rose-300">
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
                <span>{eicarError}</span>
              </p>
            )}
          </div>

          <div className="mt-4">
            <button
              type="button"
              disabled={eicarRunning}
              onClick={handleEicar}
              className="inline-flex w-full items-center justify-center gap-2 rounded-xl border border-amber-500/40 bg-amber-500/10 px-4 py-2.5 text-xs font-bold text-amber-700 transition hover:bg-amber-500/20 disabled:opacity-50 dark:text-amber-300"
            >
              {eicarRunning ? (
                <RefreshCw className="h-4 w-4 animate-spin" />
              ) : (
                <FlaskConical className="h-4 w-4" />
              )}
              {eicarRunning
                ? "Verificando motor ClamAV..."
                : "Prueba segura de antivirus (EICAR)"}
            </button>
          </div>
        </section>
      </div>

      {/* Licencia GNU GPLv3 y Privacidad 100 % Local */}
      <section className="flex flex-col justify-between gap-4 rounded-2xl border border-emerald-500/30 bg-white p-5 shadow-xs sm:flex-row sm:items-center dark:bg-slate-900/80">
        <div className="flex items-start gap-3">
          <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-emerald-500/15 text-emerald-600 dark:text-emerald-400">
            <Lock className="h-5 w-5" />
          </div>
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h3 className="text-sm font-bold text-slate-900 dark:text-white">
                Licencia y Privacidad 100 % Local
              </h3>
              <TrafficBadge level="emerald" label="Sin telemetría" />
            </div>
            <p className="mt-1 text-xs leading-relaxed text-slate-500 dark:text-slate-400">
              Software gratuito bajo licencia {BRANDING.license}. Tus archivos y diagnósticos se
              procesan íntegramente en este equipo
              {settings.eulaAcceptedAt
                ? ` · Acuerdo v${settings.eulaVersion} aceptado el ${settings.eulaAcceptedAt}.`
                : "."}
            </p>
          </div>
        </div>

        <button
          type="button"
          onClick={onOpenEulaReview}
          className="inline-flex shrink-0 items-center justify-center gap-2 rounded-xl border border-slate-300 bg-slate-50 px-4 py-2 text-xs font-semibold text-slate-800 transition hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100 dark:hover:bg-slate-700"
        >
          <Scale className="h-4 w-4 text-emerald-500" />
          Ver Licencia y Privacidad
        </button>
      </section>
    </div>
  );
}
