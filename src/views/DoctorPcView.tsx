import { useEffect, useState } from "react";
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  Download,
  HardDrive,
  Info,
  MessageCircle,
  Package,
  RefreshCw,
  Search,
  ShieldAlert,
  Sparkles,
  Terminal,
  Trash2,
} from "lucide-react";
import { TechLogAccordion } from "../components/TechLogAccordion";
import { TrafficBadge } from "../components/TrafficBadge";
import { BRANDING } from "../config/branding";
import { openExternalUrl, WHATSAPP_DISK_ALERT_URL } from "../services/dtvApi";
import type {
  AppsScanReport,
  CleanupCategory,
  CleanupExecutionReport,
  DiskSmartInfo,
  HealthLevel,
  NetworkDiagReport,
  SecurityAuditReport,
  SmartReport,
  StartupListReport,
  UpdatableApp,
} from "../types";

interface DoctorPcViewProps {
  disks: DiskSmartInfo[];
  smartReport: SmartReport | null;
  cleanupCategories: CleanupCategory[];
  cleanupAnalyzed: boolean;
  updatableApps: UpdatableApp[];
  appsReport: AppsScanReport | null;
  appsLoading: boolean;
  techLogs: string[];
  onRefreshSmart: () => Promise<void> | void;
  onAnalyzeCleanup: () => Promise<void> | void;
  onToggleCleanupCategory: (id: string) => void;
  onExecuteCleanup: () => Promise<CleanupExecutionReport | null> | CleanupExecutionReport | null;
  onRefreshApps: () => Promise<void> | void;
  onUpdateSingleApp: (id: string) => Promise<void> | void;
  onUpdateSelectedApps: (ids: string[]) => Promise<void> | void;
  onUpdateAllApps: () => Promise<void> | void;
  historicalFreedMb: number;
  totalCleanupsCount: number;
  startupReport: StartupListReport | null;
  startupLoading: boolean;
  onRefreshStartup: () => Promise<void> | void;
  onToggleStartupItem: (id: string, enabled: boolean) => Promise<void> | void;
  networkReport: NetworkDiagReport | null;
  networkLoading: boolean;
  onRunNetworkDiag: () => Promise<void> | void;
  securityAudit: SecurityAuditReport | null;
  auditLoading: boolean;
  onRefreshAudit: () => Promise<void> | void;
  onQuickAuditAction: (actionId: string) => Promise<void> | void;
  activeSubTab?: DoctorPcTab;
  onChangeSubTab?: (tab: DoctorPcTab) => void;
}

export type DoctorPcTab = "smart" | "cleanup" | "updater" | "startup" | "network";

const DOCTOR_TABS: { id: DoctorPcTab; label: string }[] = [
  { id: "smart", label: "Discos S.M.A.R.T." },
  { id: "cleanup", label: "Limpieza Segura" },
  { id: "updater", label: "Actualizador" },
  { id: "startup", label: "Inicio del PC" },
  { id: "network", label: "Red y Seguridad" },
];

const SMART_LABEL: Record<HealthLevel, string> = {
  emerald: "Verde · Óptimo",
  amber: "Ámbar · Precaución",
  rose: "Rojo · Crítico",
};

/** Vista Doctor PC con 3 bloques reales: S.M.A.R.T., limpieza segura en 2 pasos y actualizador. */
export function DoctorPcView({
  disks,
  smartReport,
  cleanupCategories,
  cleanupAnalyzed,
  updatableApps,
  appsReport,
  appsLoading,
  techLogs,
  onRefreshSmart,
  onAnalyzeCleanup,
  onToggleCleanupCategory,
  onExecuteCleanup,
  onRefreshApps,
  onUpdateSingleApp,
  onUpdateSelectedApps,
  onUpdateAllApps,
  historicalFreedMb,
  totalCleanupsCount,
  startupReport,
  startupLoading,
  onRefreshStartup,
  onToggleStartupItem,
  networkReport,
  networkLoading,
  onRunNetworkDiag,
  securityAudit,
  auditLoading,
  onRefreshAudit,
  onQuickAuditAction,
  activeSubTab,
  onChangeSubTab,
}: DoctorPcViewProps) {
  const [localTab, setLocalTab] = useState<DoctorPcTab>("smart");
  const tab = activeSubTab ?? localTab;
  const setTab = (t: DoctorPcTab) => {
    setLocalTab(t);
    onChangeSubTab?.(t);
  };
  const [refreshingSmart, setRefreshingSmart] = useState(false);
  const [analyzingCleanup, setAnalyzingCleanup] = useState(false);
  const [cleaningNow, setCleaningNow] = useState(false);
  const [lastCleanupResult, setLastCleanupResult] =
    useState<CleanupExecutionReport | null>(null);
  const [selectedAppIds, setSelectedAppIds] = useState<Set<string>>(() => new Set());
  const [copiedCommand, setCopiedCommand] = useState(false);

  // Sincroniza la selección de aplicaciones cuando cambia la lista de pendientes.
  useEffect(() => {
    setSelectedAppIds((prev) => {
      const pendingIds = new Set(
        updatableApps.filter((a) => a.status === "pending").map((a) => a.id)
      );
      const next = new Set<string>();
      for (const id of prev) {
        if (pendingIds.has(id)) next.add(id);
      }
      return next;
    });
  }, [updatableApps]);

  const alertDisks = disks.filter((d) => d.status !== "emerald");
  const selectedCleanupMb = cleanupCategories
    .filter((c) => c.selected)
    .reduce((acc, c) => acc + c.sizeMb, 0);
  const totalCleanupMb = cleanupCategories.reduce((acc, c) => acc + c.sizeMb, 0);
  const pendingApps = updatableApps.filter((a) => a.status === "pending");
  const pendingAppsCount = pendingApps.length;
  const anyUpdating = updatableApps.some((a) => a.status === "updating");
  const selectedPendingCount = pendingApps.filter((a) =>
    selectedAppIds.has(a.id)
  ).length;

  const handleRefreshSmart = async () => {
    setRefreshingSmart(true);
    try {
      await onRefreshSmart();
    } finally {
      setRefreshingSmart(false);
    }
  };

  const handleAnalyzeCleanup = async () => {
    setAnalyzingCleanup(true);
    setLastCleanupResult(null);
    try {
      await onAnalyzeCleanup();
    } finally {
      setAnalyzingCleanup(false);
    }
  };

  const handleCleanNow = async () => {
    setCleaningNow(true);
    try {
      const res = await onExecuteCleanup();
      if (res) {
        setLastCleanupResult(res);
      }
    } finally {
      setCleaningNow(false);
    }
  };

  const handleToggleAppSelection = (id: string) => {
    setSelectedAppIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) {
        next.delete(id);
      } else {
        next.add(id);
      }
      return next;
    });
  };

  const handleUpdateSelected = async () => {
    const ids = pendingApps
      .filter((a) => selectedAppIds.has(a.id))
      .map((a) => a.id);
    if (ids.length === 0) return;
    await onUpdateSelectedApps(ids);
  };

  const handleCopyAssistedCommand = async () => {
    if (!appsReport?.assistedCommand) return;
    try {
      await navigator.clipboard.writeText(appsReport.assistedCommand);
      setCopiedCommand(true);
      window.setTimeout(() => setCopiedCommand(false), 1800);
    } catch {
      // Sin acceso al portapapeles
    }
  };

  return (
    <div className="space-y-6">
      <nav className="flex flex-wrap gap-1 rounded-xl border border-slate-200 bg-white p-1 dark:border-slate-800 dark:bg-slate-900/80">
        {DOCTOR_TABS.map((t) => (
          <button key={t.id} type="button" onClick={() => setTab(t.id)}
            className={`rounded-lg px-3.5 py-2 text-sm font-medium transition ${tab === t.id ? "bg-emerald-600 text-white shadow-xs" : "text-slate-600 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800"}`}>
            {t.label}
          </button>
        ))}
      </nav>
      {/* BLOQUE (a): Salud S.M.A.R.T. por disco */}
      {tab === "smart" && (
      <section className="space-y-4 rounded-2xl border border-slate-200 bg-white p-5 shadow-xs dark:border-slate-800 dark:bg-slate-900/80">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-bold text-slate-900 dark:text-white">
              1. Salud S.M.A.R.T. por disco
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Vigila el desgaste físico y la temperatura de tus discos NVMe y SATA para evitar
              pérdidas de datos.
            </p>
          </div>
          <button
            type="button"
            disabled={refreshingSmart}
            onClick={handleRefreshSmart}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-slate-50 px-3 py-1.5 text-xs font-semibold text-slate-700 transition hover:bg-slate-100 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${refreshingSmart ? "animate-spin" : ""}`} />
            {refreshingSmart
              ? "Leyendo sensores..."
              : smartReport
                ? "Volver a comprobar discos"
                : "Analizar salud S.M.A.R.T."}
          </button>
        </div>

        {smartReport?.readAt && (
          <p className="text-[11px] text-slate-500 dark:text-slate-400">
            Última lectura: {smartReport.readAt}
            {smartReport.elevatedRead ? " · con permiso puntual para leer discos" : ""}
          </p>
        )}

        {/* Aviso claro si faltan permisos o smartctl */}
        {smartReport?.notice && (
          <div
            className={`flex flex-col gap-3 rounded-xl border p-4 text-xs sm:flex-row sm:items-center sm:justify-between ${
              smartReport.requiresElevation
                ? "border-amber-500/40 bg-amber-500/10 text-amber-900 dark:text-amber-200"
                : "border-slate-300 bg-slate-50 text-slate-700 dark:border-slate-700 dark:bg-slate-950/60 dark:text-slate-300"
            }`}
          >
            <div className="flex items-start gap-2.5">
              {smartReport.requiresElevation ? (
                <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-amber-600 dark:text-amber-400" />
              ) : (
                <Info className="mt-0.5 h-4 w-4 shrink-0 text-slate-500 dark:text-slate-400" />
              )}
              <div>
                <p className="font-semibold">{smartReport.notice}</p>
                {smartReport.fallbackUsed && (
                  <p className="mt-0.5 opacity-85">
                    Las unidades siguen operativas usando información básica del sistema (sysinfo).
                  </p>
                )}
              </div>
            </div>

          </div>
        )}

        {disks.length === 0 ? (
          <div className="rounded-xl border border-dashed border-slate-300 bg-slate-50/70 p-5 text-center text-xs text-slate-500 dark:border-slate-700 dark:bg-slate-950/50 dark:text-slate-400">
            Pulsa «Analizar salud S.M.A.R.T.» para consultar los discos. Si hacen falta permisos, se pedirá la contraseña una sola vez y solo para leer los discos.
          </div>
        ) : (
          <div className="grid gap-4 lg:grid-cols-2">
            {disks.map((disk) => (
              <article
                key={disk.id}
                className={`rounded-xl border p-4 ${
                  disk.status === "rose"
                    ? "border-rose-500/40 bg-rose-500/5"
                    : disk.status === "amber"
                      ? "border-amber-500/40 bg-amber-500/5"
                      : "border-slate-200 bg-slate-50/70 dark:border-slate-800 dark:bg-slate-950/50"
                }`}
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="flex min-w-0 items-center gap-2.5">
                    <HardDrive className="h-5 w-5 shrink-0 text-slate-500 dark:text-slate-400" />
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <h3 className="truncate text-sm font-bold text-slate-900 dark:text-white">
                          {disk.model}
                        </h3>
                        {disk.isBasicFallback && (
                          <span className="rounded bg-slate-200 px-1.5 py-0.5 text-[10px] font-semibold text-slate-600 dark:bg-slate-800 dark:text-slate-300">
                            Modo básico
                          </span>
                        )}
                      </div>
                      <p className="truncate font-mono text-[11px] text-slate-500 dark:text-slate-400">
                        {disk.interfaceType} · {disk.capacityGb} GB · {disk.devicePath}
                      </p>
                    </div>
                  </div>
                  <TrafficBadge level={disk.status} label={SMART_LABEL[disk.status]} />
                </div>

                <div className="mt-3">
                  <div className="mb-1 flex items-center justify-between text-xs">
                    <span className="text-slate-600 dark:text-slate-300">
                      {disk.isBasicFallback ? "Estado del volumen" : "Vida útil estimada"}
                    </span>
                    <span className="font-bold text-slate-900 dark:text-white">
                      {disk.healthPercent} %
                    </span>
                  </div>
                  <div className="h-2 overflow-hidden rounded-full bg-slate-200 dark:bg-slate-800">
                    <div
                      className={`h-full rounded-full ${
                        disk.status === "rose"
                          ? "bg-rose-500"
                          : disk.status === "amber"
                            ? "bg-amber-500"
                            : "bg-emerald-500"
                      }`}
                      style={{ width: `${disk.healthPercent}%` }}
                    />
                  </div>
                </div>

                <p className="mt-3 text-xs leading-relaxed text-slate-600 dark:text-slate-300">
                  {disk.friendlySummary}
                </p>

                <div className="mt-3 grid grid-cols-2 gap-2 text-xs">
                  {disk.attributes.map((attr) => (
                    <div
                      key={attr.id}
                      className="flex items-center justify-between rounded-lg border border-slate-200/80 bg-white/70 px-2.5 py-1.5 dark:border-slate-800 dark:bg-slate-900/70"
                    >
                      <span className="truncate text-slate-500 dark:text-slate-400">
                        {attr.name}
                      </span>
                      <span className="ml-2 shrink-0 font-semibold text-slate-900 dark:text-slate-100">
                        {attr.value}
                      </span>
                    </div>
                  ))}
                </div>
              </article>
            ))}
          </div>
        )}

        {/* Tarjeta comercial DTV Urquiza con enlace exacto a WhatsApp si algún disco está en Ámbar o Rojo */}
        {alertDisks.length > 0 && (
          <div className="flex flex-col gap-4 rounded-xl border border-amber-500/40 bg-amber-500/10 p-4 sm:flex-row sm:items-center sm:justify-between">
            <div className="flex items-start gap-3">
              <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-amber-600 dark:text-amber-400" />
              <div>
                <h4 className="text-sm font-bold text-amber-900 dark:text-amber-200">
                  Aviso preventivo de {BRANDING.company}: protege tus datos antes de que falle
                </h4>
                <p className="mt-1 text-xs leading-relaxed text-amber-800 dark:text-amber-300/90">
                  Tu disco <strong>{alertDisks[0].model}</strong> muestra una alerta (
                  {SMART_LABEL[alertDisks[0].status]}). Podemos revisarlo o clonar tu sistema a un
                  SSD nuevo sin perder información en nuestro taller de Sevilla ({BRANDING.address}
                  ).
                </p>
              </div>
            </div>

            <button
              type="button"
              onClick={() => openExternalUrl(WHATSAPP_DISK_ALERT_URL)}
              className="inline-flex shrink-0 items-center justify-center gap-2 rounded-xl bg-emerald-600 px-4 py-2.5 text-xs font-bold text-white shadow-sm transition hover:bg-emerald-500"
            >
              <MessageCircle className="h-4 w-4" />
              Pedir revisión por WhatsApp
            </button>
          </div>
        )}
      </section>
      )}

      {/* BLOQUE (b): Limpieza segura en 2 pasos (Analizar -> Limpiar) */}
      {tab === "cleanup" && (
      <section className="space-y-4 rounded-2xl border border-slate-200 bg-white p-5 shadow-xs dark:border-slate-800 dark:bg-slate-900/80">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-bold text-slate-900 dark:text-white">
              2. Limpieza segura en 2 pasos
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Primero analizamos temporales, miniaturas, papelera y cachés seguras sin borrar nada.
              Nunca se tocan contraseñas, cookies, sesiones ni documentos.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={analyzingCleanup || cleaningNow}
              onClick={handleAnalyzeCleanup}
              className="inline-flex items-center gap-1.5 rounded-xl border border-slate-300 bg-slate-50 px-4 py-2 text-xs font-bold text-slate-800 transition hover:bg-slate-100 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100 dark:hover:bg-slate-700"
            >
              {analyzingCleanup ? (
                <RefreshCw className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <Search className="h-3.5 w-3.5" />
              )}
              {analyzingCleanup ? "Analizando..." : "1. Analizar equipo"}
            </button>

            <button
              type="button"
              disabled={!cleanupAnalyzed || selectedCleanupMb <= 0 || cleaningNow}
              onClick={handleCleanNow}
              className="inline-flex items-center gap-1.5 rounded-xl bg-emerald-600 px-4 py-2 text-xs font-bold text-white transition hover:bg-emerald-500 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {cleaningNow ? (
                <RefreshCw className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <Trash2 className="h-3.5 w-3.5" />
              )}
              {cleaningNow
                ? "Limpiando..."
                : `2. Limpiar seleccionados (${selectedCleanupMb.toLocaleString("es-ES", {
                    maximumFractionDigits: 1,
                  })} MB)`}
            </button>
          </div>
        </div>

        {!cleanupAnalyzed ? (
          <div className="rounded-xl border border-dashed border-slate-300 bg-slate-50/70 p-5 text-center dark:border-slate-700 dark:bg-slate-950/50">
            <Sparkles className="mx-auto h-6 w-6 text-emerald-500" />
            <p className="mt-2 text-sm font-medium text-slate-700 dark:text-slate-200">
              Pulsa «1. Analizar equipo» para calcular el espacio recuperable
            </p>
            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
              Omitimos enlaces simbólicos y archivos en uso; tus documentos y sesiones quedan
              intactos.
            </p>
          </div>
        ) : (
          <div className="space-y-2.5">
            <div className="flex items-center justify-between rounded-lg bg-slate-100 px-3 py-2 text-xs dark:bg-slate-950/70">
              <span className="text-slate-600 dark:text-slate-300">
                Total localizado:{" "}
                <strong>
                  {totalCleanupMb.toLocaleString("es-ES", { maximumFractionDigits: 1 })} MB
                </strong>
              </span>
              <span className="font-semibold text-emerald-600 dark:text-emerald-400">
                Marcado para limpiar:{" "}
                {selectedCleanupMb.toLocaleString("es-ES", { maximumFractionDigits: 1 })} MB
              </span>
            </div>

            <div className="grid gap-2.5 md:grid-cols-2">
              {cleanupCategories.map((cat) => (
                <label
                  key={cat.id}
                  className={`flex cursor-pointer items-start gap-3 rounded-xl border p-3.5 transition ${
                    cat.selected
                      ? "border-emerald-500/40 bg-emerald-500/5"
                      : "border-slate-200 bg-slate-50/60 dark:border-slate-800 dark:bg-slate-950/40"
                  }`}
                >
                  <input
                    type="checkbox"
                    checked={cat.selected}
                    disabled={cat.filesCount === 0 && cat.sizeMb === 0}
                    onChange={() => onToggleCleanupCategory(cat.id)}
                    className="mt-0.5 h-4 w-4 rounded accent-emerald-600"
                  />
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-sm font-semibold text-slate-900 dark:text-white">
                        {cat.name}
                      </span>
                      <span className="shrink-0 font-mono text-xs font-bold text-slate-700 dark:text-slate-200">
                        {cat.sizeMb.toLocaleString("es-ES", { maximumFractionDigits: 1 })} MB
                      </span>
                    </div>
                    <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                      {cat.description}
                    </p>
                    <p className="mt-1 text-[11px] font-medium text-emerald-700 dark:text-emerald-400">
                      {cat.safeNote} ({cat.filesCount.toLocaleString("es-ES")} archivos)
                    </p>
                  </div>
                </label>
              ))}
            </div>
          </div>
        )}

        {lastCleanupResult && (
          <div className="flex items-center gap-2 rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-4 py-2.5 text-xs font-medium text-emerald-700 dark:text-emerald-300">
            <CheckCircle2 className="h-4 w-4 shrink-0" />
            <span>
              Limpieza completada: liberados{" "}
              <strong>
                {lastCleanupResult.freedMb.toLocaleString("es-ES", {
                  maximumFractionDigits: 1,
                })}{" "}
                MB
              </strong>{" "}
              ({lastCleanupResult.deletedFiles.toLocaleString("es-ES")} archivos eliminados
              {lastCleanupResult.skippedFiles > 0
                ? ` · ${lastCleanupResult.skippedFiles.toLocaleString("es-ES")} en uso omitidos sin error`
                : ""}
              ).
            </span>
          </div>
        )}
      </section>
      )}

      {/* BLOQUE (c): Actualizador de programas */}
      {tab === "updater" && (
      <section className="space-y-4 rounded-2xl border border-slate-200 bg-white p-5 shadow-xs dark:border-slate-800 dark:bg-slate-900/80">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-bold text-slate-900 dark:text-white">
              3. Actualizador de programas
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Detecta actualizaciones pendientes con winget en Windows o apt/dnf/flatpak en Linux.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={appsLoading || anyUpdating}
              onClick={onRefreshApps}
              className="inline-flex items-center gap-1.5 rounded-xl border border-slate-300 bg-slate-50 px-3.5 py-2 text-xs font-semibold text-slate-800 transition hover:bg-slate-100 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100 dark:hover:bg-slate-700"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${appsLoading ? "animate-spin" : ""}`} />
              {appsLoading ? "Buscando..." : "Comprobar"}
            </button>

            {selectedPendingCount > 0 && (
              <button
                type="button"
                disabled={anyUpdating || appsLoading}
                onClick={handleUpdateSelected}
                className="inline-flex items-center gap-1.5 rounded-xl border border-emerald-500/40 bg-emerald-500/10 px-3.5 py-2 text-xs font-bold text-emerald-700 transition hover:bg-emerald-500/20 disabled:opacity-50 dark:text-emerald-300"
              >
                <Download className="h-3.5 w-3.5" />
                Actualizar seleccionados ({selectedPendingCount})
              </button>
            )}

            <button
              type="button"
              disabled={pendingAppsCount === 0 || anyUpdating || appsLoading}
              onClick={onUpdateAllApps}
              className="inline-flex items-center gap-2 rounded-xl bg-emerald-600 px-4 py-2 text-xs font-bold text-white transition hover:bg-emerald-500 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {anyUpdating ? (
                <RefreshCw className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <Download className="h-3.5 w-3.5" />
              )}
              {pendingAppsCount === 0
                ? "Todo actualizado"
                : `Actualizar todo (${pendingAppsCount})`}
            </button>
          </div>
        </div>

        {appsReport?.notice && (
          <div className="flex items-start gap-2 rounded-xl border border-slate-200 bg-slate-50 px-3.5 py-2.5 text-xs text-slate-600 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-300">
            <Info className="mt-0.5 h-4 w-4 shrink-0 text-slate-400" />
            <span>{appsReport.notice}</span>
          </div>
        )}

        {appsReport?.assistedCommand && (
          <div className="rounded-xl border border-amber-500/35 bg-amber-500/10 p-3.5 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="inline-flex items-center gap-1.5 font-bold text-amber-900 dark:text-amber-200">
                <Terminal className="h-4 w-4" />
                Actualización asistida en Linux
              </span>
              <button
                type="button"
                onClick={handleCopyAssistedCommand}
                className="inline-flex items-center gap-1 rounded-lg border border-amber-500/40 bg-white/80 px-2.5 py-1 text-[11px] font-semibold text-amber-900 transition hover:bg-white dark:bg-slate-900 dark:text-amber-200 dark:hover:bg-slate-800"
              >
                {copiedCommand ? (
                  <>
                    <Check className="h-3.5 w-3.5 text-emerald-500" />
                    Copiado
                  </>
                ) : (
                  <>
                    <Copy className="h-3.5 w-3.5" />
                    Copiar comando
                  </>
                )}
              </button>
            </div>
            <pre className="mt-2 overflow-x-auto rounded-lg bg-slate-950 p-2.5 font-mono text-[11px] text-emerald-300">
              {appsReport.assistedCommand}
            </pre>
          </div>
        )}

        {updatableApps.length === 0 ? (
          <div className="rounded-xl border border-dashed border-slate-300 bg-slate-50/70 p-5 text-center text-xs text-slate-500 dark:border-slate-700 dark:bg-slate-950/50 dark:text-slate-400">
            {appsLoading
              ? "Consultando programas instalados..."
              : "No hay actualizaciones pendientes en este momento."}
          </div>
        ) : (
          <div className="divide-y divide-slate-200 overflow-hidden rounded-xl border border-slate-200 dark:divide-slate-800 dark:border-slate-800">
            {updatableApps.map((app) => (
              <div
                key={`${app.source}-${app.id}`}
                className="flex flex-col gap-3 bg-slate-50/50 px-4 py-3 sm:flex-row sm:items-center sm:justify-between dark:bg-slate-950/40"
              >
                <div className="flex items-center gap-3">
                  {app.status === "pending" && (
                    <input
                      type="checkbox"
                      checked={selectedAppIds.has(app.id)}
                      onChange={() => handleToggleAppSelection(app.id)}
                      aria-label={`Seleccionar ${app.name}`}
                      className="h-4 w-4 rounded accent-emerald-600"
                    />
                  )}
                  <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-slate-200/70 text-slate-600 dark:bg-slate-800 dark:text-slate-300">
                    <Package className="h-4 w-4" />
                  </div>
                  <div className="min-w-0">
                    <p className="truncate text-sm font-semibold text-slate-900 dark:text-white">
                      {app.name}
                    </p>
                    <p className="text-xs text-slate-500 dark:text-slate-400">
                      {app.publisher} · <span className="font-mono">{app.currentVersion}</span> →{" "}
                      <span className="font-mono font-semibold text-emerald-600 dark:text-emerald-400">
                        {app.latestVersion}
                      </span>{" "}
                      ({app.source})
                    </p>
                    {app.status === "error" && app.errorMessage && (
                      <p className="mt-0.5 text-[11px] text-rose-600 dark:text-rose-400">
                        {app.errorMessage}
                      </p>
                    )}
                  </div>
                </div>

                <div className="flex items-center gap-2">
                  {app.status === "updated" && (
                    <TrafficBadge level="emerald" label="Al día" />
                  )}
                  {app.status === "updating" && (
                    <TrafficBadge level="amber" label="Actualizando..." />
                  )}
                  {app.status === "error" && (
                    <TrafficBadge level="rose" label="Requiere revisión" />
                  )}
                  {app.status === "pending" && (
                    <button
                      type="button"
                      disabled={anyUpdating}
                      onClick={() => onUpdateSingleApp(app.id)}
                      className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-700 transition hover:bg-slate-100 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
                    >
                      Actualizar
                    </button>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}

        <TechLogAccordion logs={techLogs} title="Ver detalles técnicos" />
      </section>
      )}
      {tab === "cleanup" && (
        <section className="rounded-2xl border border-emerald-200 bg-emerald-50 p-4 text-sm text-emerald-900 dark:border-emerald-900/50 dark:bg-emerald-950/30 dark:text-emerald-200">
          Espacio liberado acumulado: <strong>{historicalFreedMb.toFixed(1)} MB</strong> en {totalCleanupsCount} limpiezas.
        </section>
      )}

      {tab === "startup" && (
        <section className="space-y-4 rounded-2xl border border-slate-200 bg-white p-5 shadow-xs dark:border-slate-800 dark:bg-slate-900/80">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-lg font-semibold text-slate-900 dark:text-slate-100">Programas al inicio del PC</h2>
              <p className="text-sm text-slate-500">{startupReport ? `${startupReport.enabledCount} activos de ${startupReport.totalCount}. ${startupReport.safetyNote}` : "Revisa qué se ejecuta al encender el equipo."}</p>
            </div>
            <button type="button" onClick={() => void onRefreshStartup()} disabled={startupLoading} className="rounded-lg border border-slate-300 px-3 py-2 text-sm font-medium text-slate-700 hover:bg-slate-100 disabled:opacity-50 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800">
              {startupLoading ? "Leyendo…" : "Actualizar lista"}
            </button>
          </div>
          <ul className="divide-y divide-slate-200 dark:divide-slate-800">
            {(startupReport?.items ?? []).map((it) => (
              <li key={it.id} className="flex items-center justify-between gap-3 py-3">
                <div className="min-w-0">
                  <p className="truncate font-medium text-slate-900 dark:text-slate-100">{it.name}
                    {it.isDtvCare && <span className="ml-2 rounded-full bg-emerald-500/15 px-2 py-0.5 text-xs text-emerald-700 dark:text-emerald-300">DTV Care</span>}
                    {it.isProtected && <span className="ml-2 rounded-full bg-slate-500/15 px-2 py-0.5 text-xs text-slate-600 dark:text-slate-300">Protegido</span>}
                  </p>
                  <p className="truncate text-xs text-slate-500" title={it.command}>{it.locationLabel} · Impacto: {it.impactLabel}</p>
                </div>
                <button type="button" role="switch" aria-checked={it.enabled} disabled={it.isProtected}
                  onClick={() => void onToggleStartupItem(it.id, !it.enabled)}
                  className={`relative h-6 w-11 shrink-0 rounded-full transition disabled:opacity-40 ${it.enabled ? "bg-emerald-600" : "bg-slate-300 dark:bg-slate-700"}`}>
                  <span className={`absolute top-0.5 h-5 w-5 rounded-full bg-white shadow transition-all ${it.enabled ? "left-5" : "left-0.5"}`} />
                </button>
              </li>
            ))}
          </ul>
        </section>
      )}

      {tab === "network" && (
        <>
          <section className="space-y-4 rounded-2xl border border-slate-200 bg-white p-5 shadow-xs dark:border-slate-800 dark:bg-slate-900/80">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="text-lg font-semibold text-slate-900 dark:text-slate-100">Diagnóstico de red</h2>
                <p className="text-sm text-slate-500">{networkReport ? networkReport.summary : "Comprueba Internet, latencia y DNS."}</p>
              </div>
              <div className="flex items-center gap-3">
                {networkReport && <TrafficBadge level={networkReport.level} label={networkReport.statusLabel} />}
                <button type="button" onClick={() => void onRunNetworkDiag()} disabled={networkLoading} className="rounded-lg bg-emerald-600 px-3 py-2 text-sm font-semibold text-white hover:bg-emerald-500 disabled:opacity-50">
                  {networkLoading ? "Comprobando…" : "Diagnosticar red"}
                </button>
              </div>
            </div>
            {networkReport && (
              <>
                <div className="grid grid-cols-1 gap-3 text-sm sm:grid-cols-3">
                  <div className="rounded-xl border border-slate-200 p-3 dark:border-slate-800"><p className="text-xs text-slate-500">IP local</p><p className="font-medium">{networkReport.localIp ?? "—"}</p></div>
                  <div className="rounded-xl border border-slate-200 p-3 dark:border-slate-800"><p className="text-xs text-slate-500">Puerta de enlace</p><p className="font-medium">{networkReport.gateway ?? "—"}</p></div>
                  <div className="rounded-xl border border-slate-200 p-3 dark:border-slate-800"><p className="text-xs text-slate-500">DNS</p><p className="font-medium">{networkReport.dnsOk ? `OK${networkReport.dnsResolveMs != null ? ` (${networkReport.dnsResolveMs} ms)` : ""}` : "Con fallos"}</p></div>
                </div>
                <ul className="space-y-2 text-sm">
                  {networkReport.targets.map((t) => (
                    <li key={t.id} className="flex items-center justify-between rounded-xl border border-slate-200 px-3 py-2 dark:border-slate-800">
                      <span>{t.name} <span className="text-xs text-slate-500">({t.host})</span></span>
                      <span className="flex items-center gap-2"><span className="text-slate-600 dark:text-slate-300">{t.latencyMs != null ? `${t.latencyMs} ms` : t.detail}</span><TrafficBadge level={t.level} /></span>
                    </li>
                  ))}
                </ul>
                <ul className="list-disc space-y-1 pl-5 text-sm text-slate-600 dark:text-slate-300">
                  {networkReport.advice.map((a, i) => <li key={i}>{a}</li>)}
                </ul>
              </>
            )}
          </section>

          <section className="space-y-4 rounded-2xl border border-slate-200 bg-white p-5 shadow-xs dark:border-slate-800 dark:bg-slate-900/80">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="text-lg font-semibold text-slate-900 dark:text-slate-100">Auditoría de seguridad</h2>
                <p className="text-sm text-slate-500">{securityAudit ? securityAudit.summary : "Puntuación de Protección (solo lectura)."}</p>
              </div>
              <div className="flex items-center gap-3">
                {securityAudit && <span className="text-3xl font-bold text-slate-900 dark:text-slate-100">{securityAudit.score}<span className="text-base text-slate-500">/100</span></span>}
                <button type="button" onClick={() => void onRefreshAudit()} disabled={auditLoading} className="rounded-lg border border-slate-300 px-3 py-2 text-sm font-medium text-slate-700 hover:bg-slate-100 disabled:opacity-50 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800">
                  {auditLoading ? "Analizando…" : "Repetir auditoría"}
                </button>
              </div>
            </div>
            <ul className="space-y-2 text-sm">
              {(securityAudit?.items ?? []).map((it) => (
                <li key={it.id} className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-slate-200 px-3 py-2 dark:border-slate-800">
                  <div className="min-w-0">
                    <p className="font-medium text-slate-900 dark:text-slate-100">{it.title} · {it.statusLabel} <span className="text-xs text-slate-500">({it.pointsEarned}/{it.pointsMax})</span></p>
                    <p className="text-xs text-slate-500">{it.detail}</p>
                  </div>
                  <div className="flex items-center gap-2">
                    <TrafficBadge level={it.level} />
                    {it.quickActionId && (
                      <button type="button" onClick={() => void onQuickAuditAction(it.quickActionId as string)} className="rounded-lg bg-emerald-600 px-2.5 py-1.5 text-xs font-semibold text-white hover:bg-emerald-500">
                        {it.quickActionLabel ?? "Corregir"}
                      </button>
                    )}
                  </div>
                </li>
              ))}
            </ul>
          </section>
        </>
      )}
    </div>
  );
}
