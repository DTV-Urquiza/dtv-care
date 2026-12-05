import { useState } from "react";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Cpu,
  Download,
  HardDrive,
  MemoryStick,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Usb,
} from "lucide-react";
import { TrafficBadge } from "../components/TrafficBadge";
import type {
  DependencyStatus,
  FreshclamUiState,
  HealthLevel,
  NavTab,
  OneClickCheckState,
  SecurityOverview,
  SystemMetrics,
} from "../types";

interface InicioViewProps {
  security: SecurityOverview;
  metrics: SystemMetrics;
  dependencies: DependencyStatus[];
  usbShield: boolean;
  platform: string;
  freshclamState: FreshclamUiState;
  installingDeps: boolean;
  oneClickState: OneClickCheckState;
  onRunOneClickCheck: () => void;
  onRecheckDependencies: () => Promise<void> | void;
  onInstallMissingDependencies: () => Promise<void> | void;
  onRetryInitialSetup: () => void;
  onNavigate: (tab: NavTab) => void;
}

const LEVEL_STYLES: Record<
  HealthLevel,
  { border: string; iconBg: string; label: string }
> = {
  emerald: {
    border: "border-emerald-500/30",
    iconBg: "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400",
    label: "Protección activa",
  },
  amber: {
    border: "border-amber-500/35",
    iconBg: "bg-amber-500/15 text-amber-600 dark:text-amber-400",
    label: "Requiere atención",
  },
  rose: {
    border: "border-rose-500/35",
    iconBg: "bg-rose-500/15 text-rose-600 dark:text-rose-400",
    label: "Acción urgente",
  },
};

/** Vista de inicio con semáforo doble, revisión en 1 clic y estado de dependencias. */
export function InicioView({
  security,
  metrics,
  dependencies,
  usbShield,
  platform,
  freshclamState,
  installingDeps,
  oneClickState,
  onRunOneClickCheck,
  onRecheckDependencies,
  onInstallMissingDependencies,
  onRetryInitialSetup,
  onNavigate,
}: InicioViewProps) {
  const [checkingDeps, setCheckingDeps] = useState(false);

  const hasMissingDeps = dependencies.some((d) => !d.installed);
  const showLinuxAutoInstall = platform === "linux" && hasMissingDeps;
  const showInitialSetupBanner =
    freshclamState.running ||
    (Boolean(freshclamState.isInitialSetup) && Boolean(freshclamState.error));

  const ramPercent =
    metrics.ramTotalGb > 0
      ? Math.min(100, Math.round((metrics.ramUsedGb / metrics.ramTotalGb) * 100))
      : 0;
  const diskPercent =
    metrics.diskTotalGb > 0
      ? Math.min(100, Math.round((metrics.diskUsedGb / metrics.diskTotalGb) * 100))
      : 0;

  const equipmentLevel: HealthLevel =
    metrics.smartSummaryLevel === "rose" || metrics.cpuPercent > 88 || diskPercent > 92
      ? "rose"
      : metrics.smartSummaryLevel === "amber" || ramPercent > 85 || diskPercent > 82
        ? "amber"
        : "emerald";

  const secStyle = LEVEL_STYLES[security.level];
  const eqStyle = LEVEL_STYLES[equipmentLevel];

  const handleRecheckDeps = async () => {
    setCheckingDeps(true);
    try {
      await onRecheckDependencies();
    } finally {
      setCheckingDeps(false);
    }
  };

  const formatVersionBadge = (version: string) =>
    /^\d/.test(version) ? `v${version}` : version;

  return (
    <div className="space-y-6">
      {showInitialSetupBanner && (
        <section
          className={`rounded-2xl border p-5 shadow-xs ${
            freshclamState.running
              ? "border-emerald-500/35 bg-emerald-500/10"
              : "border-amber-500/35 bg-amber-500/10"
          }`}
        >
          {freshclamState.running ? (
            <div>
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex items-center gap-3">
                  <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-emerald-500/20 text-emerald-700 dark:text-emerald-300">
                    <RefreshCw className="h-5 w-5 animate-spin" />
                  </div>
                  <div>
                    <h3 className="text-sm font-bold text-slate-900 dark:text-white">
                      {freshclamState.isInitialSetup
                        ? "Preparando protección inicial por primera vez..."
                        : "Actualizando base de firmas antivirus..."}
                    </h3>
                    <p className="mt-0.5 text-xs text-slate-600 dark:text-slate-300">
                      {freshclamState.message ||
                        "Conectando con los servidores oficiales de ClamAV..."}
                    </p>
                  </div>
                </div>
                <span className="font-mono text-xs font-bold text-emerald-700 dark:text-emerald-300">
                  {freshclamState.progress} %
                </span>
              </div>

              <div className="mt-3 h-2.5 overflow-hidden rounded-full bg-slate-200 dark:bg-slate-800">
                <div
                  className="h-full rounded-full bg-emerald-500 transition-all duration-300"
                  style={{ width: `${freshclamState.progress}%` }}
                />
              </div>

              {freshclamState.isInitialSetup && (
                <p className="mt-2.5 text-[11px] text-slate-600 dark:text-slate-300">
                  Esto solo ocurre la primera vez que abres DTV Care. Puedes seguir usando la
                  aplicación mientras termina.
                </p>
              )}
            </div>
          ) : (
            <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
              <div className="flex items-start gap-3">
                <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-amber-500/20 text-amber-700 dark:text-amber-300">
                  <AlertTriangle className="h-5 w-5" />
                </div>
                <div>
                  <h3 className="text-sm font-bold text-slate-900 dark:text-white">
                    No se pudo completar la descarga inicial de firmas
                  </h3>
                  <p className="mt-0.5 text-xs text-slate-600 dark:text-slate-300">
                    {freshclamState.error}
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={onRetryInitialSetup}
                className="inline-flex shrink-0 items-center gap-1.5 rounded-xl bg-amber-600 px-3.5 py-2 text-xs font-bold text-white transition hover:bg-amber-500"
              >
                <RefreshCw className="h-3.5 w-3.5" />
                Reintentar descarga de firmas
              </button>
            </div>
          )}
        </section>
      )}

      {/* Semáforo doble: Estado de Seguridad + Salud del Equipo */}
      <div className="grid gap-5 lg:grid-cols-2">
        {/* Tarjeta 1: Estado de Seguridad */}
        <section
          className={`flex flex-col justify-between rounded-2xl border bg-white p-5 shadow-xs dark:bg-slate-900/80 ${secStyle.border}`}
        >
          <div>
            <div className="flex items-start justify-between gap-3">
              <div className="flex items-center gap-3">
                <div
                  className={`flex h-12 w-12 items-center justify-center rounded-xl ${secStyle.iconBg}`}
                >
                  {security.level === "emerald" ? (
                    <ShieldCheck className="h-6 w-6" />
                  ) : (
                    <ShieldAlert className="h-6 w-6" />
                  )}
                </div>
                <div>
                  <p className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                    Estado de Seguridad
                  </p>
                  <h2 className="text-lg font-bold text-slate-900 dark:text-white">
                    {security.headline}
                  </h2>
                </div>
              </div>
              <TrafficBadge level={security.level} label={secStyle.label} />
            </div>

            <p className="mt-3 text-sm leading-relaxed text-slate-600 dark:text-slate-300">
              {security.description}
            </p>

            <div className="mt-4 grid grid-cols-2 gap-3 text-xs">
              <div className="rounded-xl border border-slate-200 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-950/60">
                <p className="text-slate-500 dark:text-slate-400">Firmas antivirus</p>
                <p className="mt-1 font-semibold text-slate-900 dark:text-slate-100">
                  {formatVersionBadge(security.signaturesVersion)} · {security.signaturesUpdatedAt}
                </p>
              </div>
              <div className="rounded-xl border border-slate-200 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-950/60">
                <p className="text-slate-500 dark:text-slate-400">Última revisión</p>
                <p className="mt-1 font-semibold text-slate-900 dark:text-slate-100">
                  {security.lastScanAt}
                </p>
              </div>
            </div>
          </div>

          <div className="mt-4 flex flex-wrap items-center justify-between gap-2 border-t border-slate-100 pt-3 dark:border-slate-800">
            <span className="inline-flex items-center gap-1.5 text-xs text-slate-600 dark:text-slate-300">
              <Usb className="h-4 w-4 text-emerald-500" />
              Escudo USB: <strong>{usbShield ? "Activado" : "Desactivado"}</strong>
            </span>
            <button
              type="button"
              onClick={() => onNavigate("antivirus")}
              className="text-xs font-semibold text-emerald-600 hover:underline dark:text-emerald-400"
            >
              Ir a Antivirus →
            </button>
          </div>
        </section>

        {/* Tarjeta 2: Salud del Equipo */}
        <section
          className={`flex flex-col justify-between rounded-2xl border bg-white p-5 shadow-xs dark:bg-slate-900/80 ${eqStyle.border}`}
        >
          <div>
            <div className="flex items-start justify-between gap-3">
              <div className="flex items-center gap-3">
                <div
                  className={`flex h-12 w-12 items-center justify-center rounded-xl ${eqStyle.iconBg}`}
                >
                  <Activity className="h-6 w-6" />
                </div>
                <div>
                  <p className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                    Salud del Equipo
                  </p>
                  <h2 className="text-lg font-bold text-slate-900 dark:text-white">
                    {equipmentLevel === "emerald"
                      ? "Rendimiento estable"
                      : "Revisión de disco recomendada"}
                  </h2>
                </div>
              </div>
              <TrafficBadge
                level={equipmentLevel}
                label={
                  equipmentLevel === "emerald"
                    ? "Salud óptima"
                    : equipmentLevel === "amber"
                      ? "Aviso preventivo"
                      : "Revisar pronto"
                }
              />
            </div>

            <div className="mt-4 space-y-3 text-xs">
              {/* CPU */}
              <div>
                <div className="mb-1 flex items-center justify-between">
                  <span className="inline-flex items-center gap-1.5 font-medium text-slate-700 dark:text-slate-300">
                    <Cpu className="h-3.5 w-3.5 text-slate-400" />
                    Procesador (CPU)
                  </span>
                  <span className="font-semibold text-slate-900 dark:text-white">
                    {metrics.cpuPercent} %
                  </span>
                </div>
                <div className="h-2 overflow-hidden rounded-full bg-slate-200 dark:bg-slate-800">
                  <div
                    className="h-full rounded-full bg-emerald-500 transition-all"
                    style={{ width: `${metrics.cpuPercent}%` }}
                  />
                </div>
              </div>

              {/* RAM */}
              <div>
                <div className="mb-1 flex items-center justify-between">
                  <span className="inline-flex items-center gap-1.5 font-medium text-slate-700 dark:text-slate-300">
                    <MemoryStick className="h-3.5 w-3.5 text-slate-400" />
                    Memoria (RAM)
                  </span>
                  <span className="font-semibold text-slate-900 dark:text-white">
                    {metrics.ramUsedGb} / {metrics.ramTotalGb} GB ({ramPercent} %)
                  </span>
                </div>
                <div className="h-2 overflow-hidden rounded-full bg-slate-200 dark:bg-slate-800">
                  <div
                    className="h-full rounded-full bg-emerald-500 transition-all"
                    style={{ width: `${ramPercent}%` }}
                  />
                </div>
              </div>

              {/* Disco */}
              <div>
                <div className="mb-1 flex items-center justify-between">
                  <span className="inline-flex items-center gap-1.5 font-medium text-slate-700 dark:text-slate-300">
                    <HardDrive className="h-3.5 w-3.5 text-slate-400" />
                    Espacio en Disco
                  </span>
                  <span className="font-semibold text-slate-900 dark:text-white">
                    {metrics.diskUsedGb} / {metrics.diskTotalGb} GB ({diskPercent} %)
                  </span>
                </div>
                <div className="h-2 overflow-hidden rounded-full bg-slate-200 dark:bg-slate-800">
                  <div
                    className={`h-full rounded-full transition-all ${
                      diskPercent > 85 ? "bg-amber-500" : "bg-emerald-500"
                    }`}
                    style={{ width: `${diskPercent}%` }}
                  />
                </div>

                {metrics.volumes && metrics.volumes.length > 0 && (
                  <div className="mt-2.5 grid gap-1.5 sm:grid-cols-2">
                    {metrics.volumes.slice(0, 4).map((vol) => (
                      <div
                        key={vol.mountPoint}
                        className="flex items-center justify-between gap-2 rounded-lg border border-slate-200/80 bg-slate-50 px-2.5 py-1.5 text-[11px] dark:border-slate-800 dark:bg-slate-950/60"
                      >
                        <span
                          className="truncate font-mono font-semibold text-slate-700 dark:text-slate-300"
                          title={`${vol.mountPoint} (${vol.fileSystem})`}
                        >
                          {vol.mountPoint}
                        </span>
                        <span className="shrink-0 text-slate-500 dark:text-slate-400">
                          {vol.freeGb} GB libres · {vol.usagePercent} %
                        </span>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          </div>

          <div className="mt-4 flex flex-wrap items-center justify-between gap-2 border-t border-slate-100 pt-3 dark:border-slate-800">
            <span className="inline-flex items-center gap-2 text-xs text-slate-600 dark:text-slate-300">
              <TrafficBadge level={metrics.smartSummaryLevel} label="S.M.A.R.T." />
              <span>{metrics.smartSummaryText}</span>
            </span>
            <button
              type="button"
              onClick={() => onNavigate("doctor-pc")}
              className="text-xs font-semibold text-emerald-600 hover:underline dark:text-emerald-400"
            >
              Abrir Doctor PC →
            </button>
          </div>
        </section>
      </div>

      {/* Acción principal: Revisión Completa en 1 Clic */}
      <section className="rounded-2xl border border-emerald-500/30 bg-gradient-to-br from-emerald-500/10 via-white to-white p-6 shadow-xs dark:from-emerald-500/10 dark:via-slate-900 dark:to-slate-900">
        <div className="flex flex-col gap-4 md:flex-row md:items-center md:justify-between">
          <div className="max-w-xl">
            <div className="inline-flex items-center gap-1.5 rounded-full bg-emerald-500/15 px-3 py-1 text-xs font-semibold text-emerald-700 dark:text-emerald-300">
              <Sparkles className="h-3.5 w-3.5" />
              Mantenimiento guiado
            </div>
            <h3 className="mt-2 text-xl font-bold text-slate-900 dark:text-white">
              Mantén tu ordenador limpio, rápido y seguro
            </h3>
            <p className="mt-1 text-sm text-slate-600 dark:text-slate-300">
              Comprueba en un solo paso las firmas antivirus, busca archivos sospechosos, revisa
              la salud física de tus discos y localiza espacio recuperable.
            </p>
          </div>

          <button
            type="button"
            disabled={oneClickState.running}
            onClick={onRunOneClickCheck}
            className="inline-flex shrink-0 items-center justify-center gap-2.5 rounded-xl bg-emerald-600 px-6 py-3.5 text-sm font-bold text-white shadow-lg shadow-emerald-900/20 transition hover:bg-emerald-500 disabled:cursor-not-allowed disabled:opacity-60"
          >
            {oneClickState.running ? (
              <>
                <RefreshCw className="h-4 w-4 animate-spin" />
                Revisando ({oneClickState.progress} %)...
              </>
            ) : (
              <>
                <ShieldCheck className="h-5 w-5" />
                Revisión Completa en 1 Clic
              </>
            )}
          </button>
        </div>

        {(oneClickState.running || oneClickState.progress > 0) && (
          <div className="mt-5 rounded-xl border border-slate-200 bg-white/80 p-4 dark:border-slate-800 dark:bg-slate-950/70">
            <div className="mb-2 flex items-center justify-between text-xs">
              <span className="font-medium text-slate-700 dark:text-slate-200">
                {oneClickState.currentStep}
              </span>
              <span className="font-mono font-semibold text-emerald-600 dark:text-emerald-400">
                {oneClickState.progress} %
              </span>
            </div>
            <div className="h-2.5 overflow-hidden rounded-full bg-slate-200 dark:bg-slate-800">
              <div
                className="h-full rounded-full bg-emerald-500 transition-all duration-300"
                style={{ width: `${oneClickState.progress}%` }}
              />
            </div>

            {!oneClickState.running && oneClickState.summary && (
              <p className="mt-3 flex items-center gap-2 text-xs text-emerald-700 dark:text-emerald-300">
                <CheckCircle2 className="h-4 w-4 shrink-0" />
                <span>
                  {oneClickState.summary}
                  {oneClickState.lastCompletedAt
                    ? ` (completado: ${oneClickState.lastCompletedAt})`
                    : ""}
                </span>
              </p>
            )}
          </div>
        )}
      </section>

      {/* Tarjeta de estado de dependencias del sistema */}
      <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs dark:border-slate-800 dark:bg-slate-900/80">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="text-base font-bold text-slate-900 dark:text-white">
              Estado de dependencias del sistema
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Herramientas internas que DTV Care utiliza para proteger y diagnosticar tu equipo.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {showLinuxAutoInstall && (
              <button
                type="button"
                disabled={installingDeps || checkingDeps}
                onClick={onInstallMissingDependencies}
                className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3.5 py-1.5 text-xs font-bold text-white shadow-xs transition hover:bg-emerald-500 disabled:cursor-not-allowed disabled:opacity-60"
              >
                {installingDeps ? (
                  <>
                    <RefreshCw className="h-3.5 w-3.5 animate-spin" />
                    Instalando componentes...
                  </>
                ) : (
                  <>
                    <Download className="h-3.5 w-3.5" />
                    Instalar componentes automáticamente
                  </>
                )}
              </button>
            )}
            <button
              type="button"
              disabled={checkingDeps || installingDeps}
              onClick={handleRecheckDeps}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-slate-50 px-3 py-1.5 text-xs font-semibold text-slate-700 transition hover:bg-slate-100 disabled:cursor-not-allowed disabled:opacity-60 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${checkingDeps ? "animate-spin" : ""}`} />
              Volver a comprobar
            </button>
          </div>
        </div>

        {showLinuxAutoInstall && (
          <p className="mt-3 rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-3.5 py-2.5 text-xs text-slate-700 dark:text-slate-200">
            En Linux (`.AppImage`), pulsa <strong>Instalar componentes automáticamente</strong> y
            DTV Care abrirá la ventana gráfica de contraseña del sistema para instalar{" "}
            <code className="font-mono">clamav</code> y{" "}
            <code className="font-mono">smartmontools</code> sin necesidad de abrir la terminal.
          </p>
        )}

        <div className="mt-4 grid gap-3 md:grid-cols-3">
          {dependencies.map((dep) => (
            <div
              key={dep.id}
              className="rounded-xl border border-slate-200 bg-slate-50/80 p-4 dark:border-slate-800 dark:bg-slate-950/60"
            >
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono text-sm font-bold text-slate-900 dark:text-white">
                  {dep.name}
                </span>
                <TrafficBadge
                  level={dep.installed ? "emerald" : "rose"}
                  label={dep.installed ? formatVersionBadge(dep.version) : "No disponible"}
                />
              </div>
              <p className="mt-1.5 text-xs font-medium text-slate-700 dark:text-slate-300">
                {dep.role}
              </p>
              <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">{dep.detail}</p>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
