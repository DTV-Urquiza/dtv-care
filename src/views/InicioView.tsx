import { useState } from "react";
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Cpu,
  Download,
  Headphones,
  MessageCircle,
  Phone,
  RefreshCw,
  ScanSearch,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Trash2,
  Wrench,
} from "lucide-react";
import { TrafficBadge } from "../components/TrafficBadge";
import { BRANDING } from "../config/branding";
import { openExternalUrl, WHATSAPP_DISK_ALERT_URL } from "../services/dtvApi";
import type {
  DependencyStatus,
  DoctorPcTab,
  DriverUpdatesReport,
  FreshclamUiState,
  HardwareCheckReport,
  HealthLevel,
  NavTab,
  OneClickCheckState,
  RealtimeShieldStatus,
  SecurityAuditReport,
  SecurityOverview,
} from "../types";
import { useMetrics } from "../state/telemetry";

interface InicioViewProps {
  security: SecurityOverview;
  securityAudit: SecurityAuditReport | null;
  realtimeStatus: RealtimeShieldStatus;
  hardwareReport: HardwareCheckReport | null;
  driverReport: DriverUpdatesReport | null;
  autopilotEnabled: boolean;
  dependencies: DependencyStatus[];
  platform: string;
  freshclamState: FreshclamUiState;
  installingDeps: boolean;
  oneClickState: OneClickCheckState;
  onRunOneClickCheck: () => void;
  onToggleRealtimeShield: () => void;
  onQuickAuditAction: (actionId: string) => Promise<void> | void;
  onRecheckDependencies: () => Promise<void> | void;
  onInstallMissingDependencies: () => Promise<void> | void;
  onUpdateSignatures: () => Promise<void> | void;
  onRetryInitialSetup: () => void;
  onNavigate: (tab: NavTab, subTab?: DoctorPcTab) => void;
  onOpenSupport: () => void;
}

const SCORE_COLORS: Record<HealthLevel, { ring: string; bg: string; text: string }> = {
  emerald: {
    ring: "stroke-emerald-600 dark:stroke-emerald-500",
    bg: "bg-emerald-500/10 text-emerald-700 dark:text-emerald-300",
    text: "text-emerald-700 dark:text-emerald-400",
  },
  amber: {
    ring: "stroke-amber-500",
    bg: "bg-amber-500/12 text-amber-700 dark:text-amber-300",
    text: "text-amber-700 dark:text-amber-400",
  },
  rose: {
    ring: "stroke-rose-600 dark:stroke-rose-500",
    bg: "bg-rose-500/12 text-rose-700 dark:text-rose-300",
    text: "text-rose-700 dark:text-rose-400",
  },
};

function ProtectionGauge({ score, level }: { score: number; level: HealthLevel }) {
  const clamped = Math.max(0, Math.min(100, score));
  const r = 48;
  const circumference = 2 * Math.PI * r;
  const offset = circumference - (clamped / 100) * circumference;

  return (
    <div className="relative flex h-32 w-32 shrink-0 items-center justify-center">
      <svg className="h-32 w-32 -rotate-90" viewBox="0 0 120 120" aria-hidden="true">
        <circle
          cx="60"
          cy="60"
          r={r}
          fill="none"
          strokeWidth="10"
          className="stroke-slate-200 dark:stroke-slate-800"
        />
        <circle
          cx="60"
          cy="60"
          r={r}
          fill="none"
          strokeWidth="10"
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={offset}
          className={`transition-all duration-700 ease-out ${SCORE_COLORS[level].ring}`}
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span className="text-3xl font-black tracking-tight text-slate-900 dark:text-white">
          {clamped}
        </span>
        <span className="text-[10px] font-bold uppercase tracking-wider text-slate-500 dark:text-slate-400">
          de 100
        </span>
      </div>
    </div>
  );
}

const SMART_SCAN_PHASES = [
  { id: 1, label: "Virus y amenazas" },
  { id: 2, label: "Basura y velocidad" },
  { id: 3, label: "Hardware y drivers" },
  { id: 4, label: "Red y seguridad" },
];

/** Dashboard de Inicio de nivel comercial (estilo Bitdefender / Malwarebytes v5 / Windows Security). */
export function InicioView({
  security,
  securityAudit,
  realtimeStatus,
  hardwareReport,
  driverReport,
  autopilotEnabled,
  dependencies,
  platform,
  freshclamState,
  installingDeps,
  oneClickState,
  onRunOneClickCheck,
  onToggleRealtimeShield,
  onQuickAuditAction,
  onRecheckDependencies,
  onInstallMissingDependencies,
  onUpdateSignatures,
  onRetryInitialSetup,
  onNavigate,
  onOpenSupport,
}: InicioViewProps) {
  const metrics = useMetrics();
  const [checkingDeps, setCheckingDeps] = useState(false);
  const [busyActionId, setBusyActionId] = useState<string | null>(null);

  const hasMissingDeps = dependencies.some((d) => !d.installed);
  const hasFreshclam = dependencies.some((d) => d.id === "freshclam" && d.installed);
  const showLinuxAutoInstall = platform === "linux" && hasMissingDeps;
  const showInitialSetupBanner =
    freshclamState.running ||
    (Boolean(freshclamState.isInitialSetup) && Boolean(freshclamState.error));

  const score = securityAudit?.score ?? (security.level === "emerald" ? 96 : security.level === "amber" ? 72 : 45);
  const pendingItems = (securityAudit?.items ?? []).filter((i) => i.pointsEarned < i.pointsMax);
  const overallLevel: HealthLevel =
    hardwareReport?.overallLevel === "rose" || metrics.smartSummaryLevel === "rose" || security.level === "rose"
      ? "rose"
      : hardwareReport?.overallLevel === "amber" ||
          metrics.smartSummaryLevel === "amber" ||
          security.level === "amber" ||
          pendingItems.length > 0
        ? "amber"
        : "emerald";

  const heroHeadline =
    overallLevel === "emerald"
      ? "Tu equipo está protegido"
      : overallLevel === "rose"
        ? "Hay un problema importante por revisar"
        : pendingItems.length > 0
          ? `Hay ${pendingItems.length} detalle${pendingItems.length > 1 ? "s" : ""} por revisar`
          : "Revisa un aviso en tu equipo";

  const handleRecheck = async () => {
    setCheckingDeps(true);
    try {
      await onRecheckDependencies();
    } finally {
      setCheckingDeps(false);
    }
  };

  const handleQuickAction = async (actionId: string) => {
    setBusyActionId(actionId);
    try {
      await onQuickAuditAction(actionId);
    } finally {
      setBusyActionId(null);
    }
  };

  const showHardwareAlert =
    Boolean(hardwareReport?.hasIssues) || metrics.smartSummaryLevel !== "emerald";
  const isCritAlert =
    hardwareReport?.overallLevel === "rose" || metrics.smartSummaryLevel === "rose";

  const protectedUnits = Math.max(
    realtimeStatus.protectedUnitsCount || 0,
    realtimeStatus.watchedFolders.length + realtimeStatus.usbWatchedFolders.length
  );

  return (
    <div className="space-y-5">
      {/* Banner urgente de hardware o disco */}
      {showHardwareAlert && (
        <section
          className={`flex flex-col gap-3 rounded-2xl border p-4 shadow-xs lg:flex-row lg:items-center lg:justify-between ${
            isCritAlert
              ? "border-rose-300 bg-rose-50 dark:border-rose-500/40 dark:bg-rose-500/12"
              : "border-amber-300 bg-amber-50 dark:border-amber-500/40 dark:bg-amber-500/12"
          }`}
        >
          <div className="flex items-start gap-3">
            <AlertTriangle
              className={`mt-0.5 h-5 w-5 shrink-0 ${
                isCritAlert ? "text-rose-600 dark:text-rose-400" : "text-amber-600 dark:text-amber-400"
              }`}
            />
            <div>
              <h2 className="text-sm font-extrabold text-slate-900 dark:text-white">
                {hardwareReport?.ctaTitle ??
                  (isCritAlert
                    ? "Hemos detectado un problema en tu equipo — Llámanos para revisarlo"
                    : "Un componente muestra signos de desgaste — Consúltanos sin compromiso")}
              </h2>
              <p className="mt-0.5 text-xs text-slate-700 dark:text-slate-200">
                {hardwareReport?.hasIssues
                  ? hardwareReport.issuesList.join(" · ")
                  : metrics.smartSummaryText}
              </p>
            </div>
          </div>

          <div className="flex shrink-0 flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => void openExternalUrl(BRANDING.phoneHref)}
              className="inline-flex items-center gap-1.5 rounded-xl bg-blue-600 px-3 py-2 text-xs font-bold text-white transition hover:bg-blue-500"
            >
              <Phone className="h-3.5 w-3.5" />
              Llamar {BRANDING.phoneDisplay}
            </button>
            <button
              type="button"
              onClick={() =>
                void openExternalUrl(
                  hardwareReport?.whatsappAlertUrl ?? WHATSAPP_DISK_ALERT_URL
                )
              }
              className="inline-flex items-center gap-1.5 rounded-xl bg-emerald-600 px-3 py-2 text-xs font-bold text-white transition hover:bg-emerald-500"
            >
              <MessageCircle className="h-3.5 w-3.5" />
              WhatsApp
            </button>
            <button
              type="button"
              onClick={() => onNavigate("mantenimiento", "hardware")}
              className="rounded-xl border border-slate-300 bg-white px-3 py-2 text-xs font-semibold text-slate-800 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
            >
              Ver detalles
            </button>
          </div>
        </section>
      )}

      {/* Aviso de configuración inicial ClamAV */}
      {showInitialSetupBanner && (
        <section
          className={`flex flex-col gap-3 rounded-2xl border p-4 sm:flex-row sm:items-center sm:justify-between ${
            freshclamState.error
              ? "border-amber-300 bg-amber-50 dark:border-amber-500/35 dark:bg-amber-500/10"
              : "border-blue-200 bg-blue-50 dark:border-blue-500/30 dark:bg-blue-500/10"
          }`}
        >
          <div className="flex items-start gap-3">
            <Download
              className={`mt-0.5 h-5 w-5 shrink-0 ${
                freshclamState.error ? "text-amber-600" : "animate-pulse text-blue-600"
              }`}
            />
            <div>
              <h3 className="text-sm font-bold text-slate-900 dark:text-white">
                {freshclamState.error
                  ? "No se pudo completar la descarga inicial de firmas"
                  : "Configurando firmas antivirus por primera vez"}
              </h3>
              <p className="mt-0.5 text-xs text-slate-600 dark:text-slate-300">
                {freshclamState.message}
              </p>
            </div>
          </div>
          {freshclamState.error && (
            <button
              type="button"
              onClick={onRetryInitialSetup}
              className="shrink-0 rounded-xl bg-amber-600 px-3.5 py-2 text-xs font-bold text-white hover:bg-amber-500"
            >
              Reintentar ahora
            </button>
          )}
        </section>
      )}

      {/* Aviso de dependencias en Linux/Windows */}
      {hasMissingDeps && (
        <section className="dtv-card flex flex-col gap-3 border-amber-300 bg-amber-50/70 p-4 dark:border-amber-500/35 dark:bg-amber-500/10 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex items-start gap-3">
            <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-amber-600 dark:text-amber-400" />
            <div>
              <h3 className="text-sm font-bold text-slate-900 dark:text-white">
                Faltan herramientas nativas ({dependencies.filter((d) => !d.installed).map((d) => d.id).join(", ")})
              </h3>
              <p className="mt-0.5 text-xs text-slate-600 dark:text-slate-300">
                Necesarias para análisis antivirus y lectura física S.M.A.R.T.
              </p>
            </div>
          </div>
          <div className="flex shrink-0 flex-wrap gap-2">
            {showLinuxAutoInstall && (
              <button
                type="button"
                disabled={installingDeps}
                onClick={() => void onInstallMissingDependencies()}
                className="inline-flex items-center gap-1.5 rounded-xl bg-blue-600 px-3.5 py-2 text-xs font-bold text-white hover:bg-blue-500 disabled:opacity-50"
              >
                {installingDeps ? (
                  <RefreshCw className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <Download className="h-3.5 w-3.5" />
                )}
                {installingDeps ? "Instalando..." : "Instalar automáticamente"}
              </button>
            )}
            <button
              type="button"
              disabled={checkingDeps}
              onClick={() => void handleRecheck()}
              className="rounded-xl border border-slate-300 bg-white px-3 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200"
            >
              Comprobar de nuevo
            </button>
          </div>
        </section>
      )}

      {/* Hero principal: Medidor circular animado + CTA Revisión Inteligente */}
      <section className="dtv-card overflow-hidden bg-gradient-to-br from-white via-white to-slate-50 p-6 dark:from-slate-900 dark:via-slate-900 dark:to-slate-950/90">
        <div className="flex flex-col gap-6 lg:flex-row lg:items-center lg:justify-between">
          <div className="flex flex-col items-start gap-5 sm:flex-row sm:items-center">
            <ProtectionGauge score={score} level={overallLevel} />
            <div className="space-y-1.5">
              <div className="flex flex-wrap items-center gap-2">
                <span
                  className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-[11px] font-bold ${SCORE_COLORS[overallLevel].bg}`}
                >
                  {overallLevel === "emerald" ? (
                    <ShieldCheck className="h-3.5 w-3.5" />
                  ) : (
                    <ShieldAlert className="h-3.5 w-3.5" />
                  )}
                  {overallLevel === "emerald"
                    ? "Protección óptima"
                    : overallLevel === "amber"
                      ? "Atención recomendada"
                      : "Revisión urgente"}
                </span>
                <span className="inline-flex items-center gap-1.5 rounded-full border border-slate-200 bg-slate-50 px-2.5 py-0.5 text-[11px] font-semibold text-slate-600 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-300">
                  <span
                    className={`h-2 w-2 rounded-full ${
                      autopilotEnabled ? "bg-emerald-500 animate-pulse" : "bg-slate-400"
                    }`}
                  />
                  {autopilotEnabled
                    ? "Firmas, App y Escudo al día"
                    : "Piloto automático en pausa"}
                </span>
              </div>

              <h2 className="text-2xl font-black tracking-tight text-slate-900 dark:text-white">
                {heroHeadline}
              </h2>
              <p className="max-w-xl text-xs leading-relaxed text-slate-600 dark:text-slate-300">
                {securityAudit?.summary ?? security.description} · Firmas v{security.signaturesVersion} ·{" "}
                {protectedUnits} ubicación(es) vigilada(s) en segundo plano.
              </p>

              {pendingItems.length > 0 && (
                <div className="flex flex-wrap gap-2 pt-1">
                  {pendingItems.slice(0, 2).map((item) =>
                    item.quickActionId ? (
                      <button
                        key={item.id}
                        type="button"
                        disabled={busyActionId === item.quickActionId}
                        onClick={() => void handleQuickAction(item.quickActionId!)}
                        className="inline-flex items-center gap-1 rounded-lg bg-amber-500/15 px-2.5 py-1 text-[11px] font-bold text-amber-800 transition hover:bg-amber-500/25 dark:text-amber-300"
                      >
                        <Sparkles className="h-3 w-3" />
                        {busyActionId === item.quickActionId
                          ? "Aplicando..."
                          : item.quickActionLabel ?? item.title}
                      </button>
                    ) : null
                  )}
                </div>
              )}
            </div>
          </div>

          <div className="flex shrink-0 flex-col items-stretch gap-2.5 sm:items-end">
            <button
              type="button"
              disabled={oneClickState.running}
              onClick={onRunOneClickCheck}
              className="inline-flex items-center justify-center gap-2.5 rounded-2xl bg-blue-600 px-6 py-3.5 text-sm font-extrabold text-white shadow-lg shadow-blue-600/20 transition hover:bg-blue-500 disabled:opacity-65 active:scale-[0.99]"
            >
              {oneClickState.running ? (
                <RefreshCw className="h-5 w-5 animate-spin" />
              ) : (
                <Sparkles className="h-5 w-5" />
              )}
              {oneClickState.running
                ? `Analizando (${oneClickState.progress} %)...`
                : "Revisión Inteligente en 1 Clic"}
            </button>

            {hasFreshclam && (
              <button
                type="button"
                disabled={freshclamState.running}
                onClick={() => void onUpdateSignatures()}
                className="inline-flex items-center justify-center gap-1.5 text-[11px] font-semibold text-slate-500 transition hover:text-blue-600 dark:text-slate-400 dark:hover:text-blue-400"
              >
                <RefreshCw
                  className={`h-3 w-3 ${freshclamState.running ? "animate-spin" : ""}`}
                />
                {freshclamState.running
                  ? "Actualizando firmas..."
                  : "Actualizar firmas ClamAV ahora"}
              </button>
            )}
          </div>
        </div>

        {/* Stepper visual de 4 fases durante o al terminar la Revisión Inteligente */}
        {(oneClickState.running || oneClickState.lastResult) && (
          <div className="mt-6 rounded-2xl border border-slate-200 bg-slate-50 p-4 dark:border-slate-800 dark:bg-slate-950/70">
            <div className="mb-3 flex flex-wrap items-center justify-between gap-2 text-xs">
              <span className="font-bold text-slate-800 dark:text-slate-100">
                {oneClickState.running
                  ? oneClickState.currentStep || "Ejecutando Revisión Inteligente..."
                  : `Última revisión completada (${oneClickState.lastCompletedAt ?? ""})`}
              </span>
              <span className="font-mono text-[11px] font-bold text-blue-600 dark:text-blue-400">
                {oneClickState.running ? `${oneClickState.progress} %` : "100 %"}
              </span>
            </div>

            <div className="mb-4 h-2 overflow-hidden rounded-full bg-slate-200 dark:bg-slate-800">
              <div
                className="h-full rounded-full bg-blue-600 transition-all duration-500"
                style={{
                  width: `${oneClickState.running ? oneClickState.progress : 100}%`,
                }}
              />
            </div>

            <div className="grid grid-cols-2 gap-2.5 lg:grid-cols-4">
              {SMART_SCAN_PHASES.map((phase) => {
                const current = oneClickState.running ? oneClickState.stepIndex ?? 1 : 5;
                const done = current > phase.id;
                const active = oneClickState.running && current === phase.id;
                return (
                  <div
                    key={phase.id}
                    className={`flex items-center gap-2 rounded-xl border px-3 py-2 text-xs font-semibold transition ${
                      done
                        ? "border-emerald-200 bg-emerald-50 text-emerald-800 dark:border-emerald-500/30 dark:bg-emerald-500/10 dark:text-emerald-300"
                        : active
                          ? "border-blue-300 bg-blue-50 text-blue-800 dark:border-blue-500/40 dark:bg-blue-500/15 dark:text-blue-200"
                          : "border-slate-200 bg-white text-slate-500 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-400"
                    }`}
                  >
                    {done ? (
                      <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-600 dark:text-emerald-400" />
                    ) : active ? (
                      <RefreshCw className="h-4 w-4 shrink-0 animate-spin text-blue-600 dark:text-blue-400" />
                    ) : (
                      <span className="flex h-4 w-4 shrink-0 items-center justify-center rounded-full bg-slate-200 text-[10px] font-bold text-slate-600 dark:bg-slate-800 dark:text-slate-300">
                        {phase.id}
                      </span>
                    )}
                    <span className="truncate">{phase.label}</span>
                  </div>
                );
              })}
            </div>

            {!oneClickState.running && oneClickState.lastResult && (
              <div className="mt-3 flex flex-wrap items-center justify-between gap-2 border-t border-slate-200 pt-3 text-xs dark:border-slate-800">
                <p className="text-slate-700 dark:text-slate-200">
                  {oneClickState.lastResult.summary}
                </p>
                <div className="flex flex-wrap gap-2">
                  {oneClickState.lastResult.cleanupReport.totalSizeMb > 0 && (
                    <button
                      type="button"
                      onClick={() => onNavigate("mantenimiento", "cleanup")}
                      className="rounded-lg bg-blue-600 px-3 py-1 font-bold text-white hover:bg-blue-500"
                    >
                      Liberar {oneClickState.lastResult.cleanupReport.totalSizeMb.toFixed(1)} MB
                    </button>
                  )}
                  {oneClickState.lastResult.hardwareReport.hasIssues && (
                    <button
                      type="button"
                      onClick={() => onNavigate("mantenimiento", "hardware")}
                      className="rounded-lg bg-amber-600 px-3 py-1 font-bold text-white hover:bg-amber-500"
                    >
                      Revisar hardware
                    </button>
                  )}
                </div>
              </div>
            )}
          </div>
        )}
      </section>

      {/* Cuadrícula Bento (2x3 / 3x2) */}
      <section className="grid grid-cols-1 gap-4 md:grid-cols-2 lg:grid-cols-3">
        {/* 1. Escudo en Tiempo Real */}
        <div className="dtv-card dtv-card-interactive flex flex-col justify-between p-5">
          <div>
            <div className="flex items-start justify-between gap-3">
              <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-emerald-500/12 text-emerald-600 dark:text-emerald-400">
                <ShieldCheck className="h-5 w-5" />
              </div>
              <button
                type="button"
                role="switch"
                aria-checked={realtimeStatus.enabled}
                onClick={onToggleRealtimeShield}
                className={`relative h-6 w-11 shrink-0 rounded-full transition ${
                  realtimeStatus.enabled ? "bg-emerald-600" : "bg-slate-300 dark:bg-slate-700"
                }`}
              >
                <span
                  className={`absolute top-0.5 h-5 w-5 rounded-full bg-white shadow transition-all ${
                    realtimeStatus.enabled ? "left-5" : "left-0.5"
                  }`}
                />
              </button>
            </div>
            <h3 className="mt-3.5 text-sm font-extrabold text-slate-900 dark:text-white">
              Escudo en Tiempo Real
            </h3>
            <p className="mt-1 text-xs text-slate-600 dark:text-slate-300">
              {realtimeStatus.enabled
                ? `${protectedUnits} ubicación(es) protegida(s) · ${realtimeStatus.filesProtectedToday} archivo(s) revisado(s) hoy.`
                : "Pausado temporalmente. Actívalo para vigilancia continua."}
            </p>
          </div>
          <button
            type="button"
            onClick={() => onNavigate("proteccion")}
            className="mt-4 inline-flex items-center gap-1 text-xs font-bold text-blue-600 hover:underline dark:text-blue-400"
          >
            Gestionar protección <ArrowRight className="h-3.5 w-3.5" />
          </button>
        </div>

        {/* 2. Análisis Antivirus */}
        <div
          onClick={() => onNavigate("proteccion")}
          className="dtv-card dtv-card-interactive flex cursor-pointer flex-col justify-between p-5"
        >
          <div>
            <div className="flex items-start justify-between gap-3">
              <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-blue-500/12 text-blue-600 dark:text-blue-400">
                <ScanSearch className="h-5 w-5" />
              </div>
              <TrafficBadge
                level={security.level}
                label={security.level === "emerald" ? "Al día" : "Revisar"}
              />
            </div>
            <h3 className="mt-3.5 text-sm font-extrabold text-slate-900 dark:text-white">
              Análisis Antivirus
            </h3>
            <p className="mt-1 text-xs text-slate-600 dark:text-slate-300">
              Rápido, completo o arrastrando cualquier archivo. Último: {security.lastScanAt}.
            </p>
          </div>
          <span className="mt-4 inline-flex items-center gap-1 text-xs font-bold text-blue-600 dark:text-blue-400">
            Abrir escáner <ArrowRight className="h-3.5 w-3.5" />
          </span>
        </div>

        {/* 3. Chequeo de Hardware */}
        <div
          onClick={() => onNavigate("mantenimiento", "hardware")}
          className="dtv-card dtv-card-interactive flex cursor-pointer flex-col justify-between p-5"
        >
          <div>
            <div className="flex items-start justify-between gap-3">
              <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-indigo-500/12 text-indigo-600 dark:text-indigo-400">
                <Cpu className="h-5 w-5" />
              </div>
              <TrafficBadge
                level={hardwareReport?.overallLevel ?? metrics.smartSummaryLevel}
                label={
                  hardwareReport
                    ? hardwareReport.hasIssues
                      ? `${hardwareReport.issuesList.length} aviso(s)`
                      : "Óptimo"
                    : "Listo"
                }
              />
            </div>
            <h3 className="mt-3.5 text-sm font-extrabold text-slate-900 dark:text-white">
              Chequeo de Hardware
            </h3>
            <p className="mt-1 text-xs text-slate-600 dark:text-slate-300">
              {hardwareReport
                ? hardwareReport.hasIssues
                  ? hardwareReport.issuesList[0]
                  : "CPU, RAM, discos, batería, temperaturas, GPU y periféricos OK."
                : "Revisa 7 componentes físicos en menos de 5 segundos."}
            </p>
          </div>
          <span className="mt-4 inline-flex items-center gap-1 text-xs font-bold text-blue-600 dark:text-blue-400">
            Analizar componentes <ArrowRight className="h-3.5 w-3.5" />
          </span>
        </div>

        {/* 4. Drivers Seguros */}
        <div
          onClick={() => onNavigate("mantenimiento", "drivers")}
          className="dtv-card dtv-card-interactive flex cursor-pointer flex-col justify-between p-5"
        >
          <div>
            <div className="flex items-start justify-between gap-3">
              <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-amber-500/12 text-amber-600 dark:text-amber-400">
                <Wrench className="h-5 w-5" />
              </div>
              <span className="rounded-full bg-emerald-500/12 px-2 py-0.5 text-[10px] font-bold text-emerald-700 dark:text-emerald-300">
                Anti-BSOD
              </span>
            </div>
            <h3 className="mt-3.5 text-sm font-extrabold text-slate-900 dark:text-white">
              Drivers Seguros
            </h3>
            <p className="mt-1 text-xs text-slate-600 dark:text-slate-300">
              {driverReport
                ? driverReport.summary
                : "Solo controladores oficiales firmados y Punto de Restauración previo."}
            </p>
          </div>
          <span className="mt-4 inline-flex items-center gap-1 text-xs font-bold text-blue-600 dark:text-blue-400">
            Comprobar drivers <ArrowRight className="h-3.5 w-3.5" />
          </span>
        </div>

        {/* 5. Limpieza y Programas */}
        <div
          onClick={() => onNavigate("mantenimiento", "cleanup")}
          className="dtv-card dtv-card-interactive flex cursor-pointer flex-col justify-between p-5"
        >
          <div>
            <div className="flex items-start justify-between gap-3">
              <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-sky-500/12 text-sky-600 dark:text-sky-400">
                <Trash2 className="h-5 w-5" />
              </div>
              <span className="font-mono text-[11px] font-bold text-slate-500 dark:text-slate-400">
                RAM {metrics.ramUsedGb}/{metrics.ramTotalGb} GB
              </span>
            </div>
            <h3 className="mt-3.5 text-sm font-extrabold text-slate-900 dark:text-white">
              Limpieza y Programas
            </h3>
            <p className="mt-1 text-xs text-slate-600 dark:text-slate-300">
              Temporales seguros sin tocar tus fotos ni contraseñas + apps al día.
            </p>
          </div>
          <span className="mt-4 inline-flex items-center gap-1 text-xs font-bold text-blue-600 dark:text-blue-400">
            Optimizar equipo <ArrowRight className="h-3.5 w-3.5" />
          </span>
        </div>

        {/* 6. Soporte Taller DTV */}
        <div
          onClick={onOpenSupport}
          className="dtv-card dtv-card-interactive flex cursor-pointer flex-col justify-between border-blue-200/80 bg-gradient-to-br from-blue-50/70 to-white p-5 dark:border-blue-500/25 dark:from-blue-500/10 dark:to-slate-900"
        >
          <div>
            <div className="flex items-start justify-between gap-3">
              <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-blue-600 text-white shadow-xs">
                <Headphones className="h-5 w-5" />
              </div>
              <span className="rounded-full bg-blue-600/10 px-2.5 py-0.5 text-[11px] font-extrabold text-blue-700 dark:bg-blue-500/20 dark:text-blue-300">
                {BRANDING.phoneDisplay}
              </span>
            </div>
            <h3 className="mt-3.5 text-sm font-extrabold text-slate-900 dark:text-white">
              Soporte Taller DTV
            </h3>
            <p className="mt-1 text-xs text-slate-600 dark:text-slate-300">
              Servicio Técnico en Sevilla. Atención telefónica, WhatsApp o informe técnico `.txt`.
            </p>
          </div>
          <span className="mt-4 inline-flex items-center gap-1 text-xs font-bold text-blue-600 dark:text-blue-400">
            Contactar ahora <ArrowRight className="h-3.5 w-3.5" />
          </span>
        </div>
      </section>
    </div>
  );
}
