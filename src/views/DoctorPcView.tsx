import { useEffect, useState } from "react";
import {
  AlertTriangle,
  BatteryCharging,
  Check,
  CheckCircle2,
  Copy,
  Cpu,
  Download,
  FileText,
  HardDrive,
  Info,
  Lock,
  MemoryStick,
  MessageCircle,
  Monitor,
  Package,
  Phone,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Terminal,
  Thermometer,
  Trash2,
  Volume2,
  Wifi,
  Wrench,
} from "lucide-react";
import { TechLogAccordion } from "../components/TechLogAccordion";
import { TrafficBadge } from "../components/TrafficBadge";
import { BRANDING } from "../config/branding";
import {
  buildWhatsAppUrl,
  openExternalUrl,
  playSpeakerTestChime,
  WHATSAPP_DISK_ALERT_URL,
} from "../services/dtvApi";
import type {
  AppsScanReport,
  CleanupCategory,
  CleanupExecutionReport,
  DiskSmartInfo,
  DoctorPcTab,
  DriverInstallResult,
  DriverUpdatesReport,
  HardwareCheckReport,
  HardwareComponentLevel,
  HealthLevel,
  NetworkDiagReport,
  SecurityAuditReport,
  SmartReport,
  StartupListReport,
  UpdatableApp,
} from "../types";

export type { DoctorPcTab };

interface DoctorPcViewProps {
  hardwareReport: HardwareCheckReport | null;
  hardwareLoading: boolean;
  onRunHardwareCheck: () => Promise<void> | void;
  onExportReport: () => Promise<void> | void;
  driverReport: DriverUpdatesReport | null;
  driverLoading: boolean;
  driverInstalling: boolean;
  driverResult: DriverInstallResult | null;
  technicianUnlockCriticalDrivers: boolean;
  onCheckDrivers: () => Promise<void> | void;
  onInstallDrivers: (ids: string[], includeCritical: boolean) => Promise<void> | void;
  onOpenSystemRestore: () => Promise<void> | void;
  disks: DiskSmartInfo[];
  smartReport: SmartReport | null;
  cleanupCategories: CleanupCategory[];
  cleanupAnalyzed: boolean;
  updatableApps: UpdatableApp[];
  appsReport: AppsScanReport | null;
  appsLoading: boolean;
  lastAutoMaintenanceSummary: string | null;
  onRunWeeklyMaintenance: () => Promise<void> | void;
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

const DOCTOR_TABS: { id: DoctorPcTab; label: string }[] = [
  { id: "hardware", label: "Chequeo de Hardware" },
  { id: "smart", label: "Discos (Salud)" },
  { id: "drivers", label: "Drivers Seguros" },
  { id: "cleanup", label: "Limpieza y Programas" },
  { id: "startup", label: "Inicio del PC" },
  { id: "network", label: "Red y Seguridad" },
];

const SMART_LABEL: Record<HealthLevel, string> = {
  emerald: "Verde · Óptimo",
  amber: "Ámbar · Precaución",
  rose: "Rojo · Crítico",
};

function ComponentIcon({ id }: { id: string }) {
  switch (id) {
    case "cpu":
      return <Cpu className="h-5 w-5" />;
    case "ram":
      return <MemoryStick className="h-5 w-5" />;
    case "disks":
      return <HardDrive className="h-5 w-5" />;
    case "battery":
      return <BatteryCharging className="h-5 w-5" />;
    case "thermals":
      return <Thermometer className="h-5 w-5" />;
    case "gpu":
      return <Monitor className="h-5 w-5" />;
    default:
      return <Wifi className="h-5 w-5" />;
  }
}

function HardwareLevelBadge({ level, label }: { level: HardwareComponentLevel; label: string }) {
  if (level === "neutral") {
    return (
      <span className="inline-flex items-center rounded-full border border-slate-200 bg-slate-100 px-2.5 py-0.5 text-[11px] font-semibold text-slate-600 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-300">
        {label}
      </span>
    );
  }
  return <TrafficBadge level={level} label={label} />;
}

/** Mantenimiento y Hardware: 6 sub-pestañas modernas con Chequeo de Hardware y Drivers Seguros anti-BSOD. */
export function DoctorPcView(props: DoctorPcViewProps) {
  const {
    hardwareReport,
    hardwareLoading,
    onRunHardwareCheck,
    onExportReport,
    driverReport,
    driverLoading,
    driverInstalling,
    driverResult,
    technicianUnlockCriticalDrivers,
    onCheckDrivers,
    onInstallDrivers,
    onOpenSystemRestore,
    disks,
    smartReport,
    cleanupCategories,
    cleanupAnalyzed,
    updatableApps,
    appsReport,
    appsLoading,
    lastAutoMaintenanceSummary,
    onRunWeeklyMaintenance,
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
  } = props;

  const [localTab, setLocalTab] = useState<DoctorPcTab>("hardware");
  const tab = activeSubTab ?? localTab;
  const setTab = (t: DoctorPcTab) => {
    setLocalTab(t);
    onChangeSubTab?.(t);
  };

  const [refreshingSmart, setRefreshingSmart] = useState(false);
  const [analyzingCleanup, setAnalyzingCleanup] = useState(false);
  const [cleaningNow, setCleaningNow] = useState(false);
  const [maintRunning, setMaintRunning] = useState(false);
  const [speakerBusy, setSpeakerBusy] = useState(false);
  const [speakerError, setSpeakerError] = useState<string | null>(null);
  const [lastCleanupResult, setLastCleanupResult] =
    useState<CleanupExecutionReport | null>(null);
  const [selectedAppIds, setSelectedAppIds] = useState<Set<string>>(() => new Set());
  const [selectedDriverIds, setSelectedDriverIds] = useState<Set<string>>(() => new Set());
  const [selectedCriticalIds, setSelectedCriticalIds] = useState<Set<string>>(() => new Set());
  const [copiedCommand, setCopiedCommand] = useState(false);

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

  useEffect(() => {
    if (!driverReport) return;
    setSelectedDriverIds(new Set(driverReport.safeDrivers.map((d) => d.id)));
    setSelectedCriticalIds(new Set());
  }, [driverReport]);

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

  const handleSpeakerTest = async () => {
    setSpeakerError(null);
    setSpeakerBusy(true);
    try {
      await playSpeakerTestChime();
    } catch (err) {
      setSpeakerError(err instanceof Error ? err.message : String(err));
    } finally {
      setSpeakerBusy(false);
    }
  };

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
      if (res) setLastCleanupResult(res);
    } finally {
      setCleaningNow(false);
    }
  };

  const handleRunMaint = async () => {
    setMaintRunning(true);
    try {
      await onRunWeeklyMaintenance();
    } finally {
      setMaintRunning(false);
    }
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

  const toggleDriver = (id: string, isCritical: boolean) => {
    if (isCritical) {
      setSelectedCriticalIds((prev) => {
        const next = new Set(prev);
        if (next.has(id)) next.delete(id);
        else next.add(id);
        return next;
      });
    } else {
      setSelectedDriverIds((prev) => {
        const next = new Set(prev);
        if (next.has(id)) next.delete(id);
        else next.add(id);
        return next;
      });
    }
  };

  const totalSelectedDrivers =
    selectedDriverIds.size + (technicianUnlockCriticalDrivers ? selectedCriticalIds.size : 0);

  return (
    <div className="space-y-5">
      {/* Navegación por píldoras (6 sub-pestañas) */}
      <nav
        className="flex flex-wrap gap-1.5 rounded-2xl border border-slate-200 bg-white p-1.5 shadow-xs dark:border-slate-800 dark:bg-slate-900"
        aria-label="Secciones de mantenimiento y hardware"
      >
        {DOCTOR_TABS.map((t) => (
          <button
            key={t.id}
            type="button"
            onClick={() => setTab(t.id)}
            className={`rounded-xl px-3.5 py-2 text-xs font-bold transition ${
              tab === t.id
                ? "bg-blue-600 text-white shadow-xs"
                : "text-slate-600 hover:bg-slate-100 hover:text-slate-900 dark:text-slate-300 dark:hover:bg-slate-800 dark:hover:text-white"
            }`}
          >
            {t.label}
          </button>
        ))}
      </nav>

      {/* 1. CHEQUEO COMPLETO DE HARDWARE */}
      {tab === "hardware" && (
        <div className="space-y-4">
          {hardwareReport?.hasIssues && (
            <section
              className={`rounded-2xl border p-5 shadow-xs ${
                hardwareReport.overallLevel === "rose"
                  ? "border-rose-300 bg-rose-50 dark:border-rose-500/40 dark:bg-rose-500/12"
                  : "border-amber-300 bg-amber-50 dark:border-amber-500/40 dark:bg-amber-500/12"
              }`}
            >
              <div className="flex flex-col gap-4 lg:flex-row lg:items-start lg:justify-between">
                <div className="space-y-2">
                  <div className="flex items-start gap-2.5">
                    <AlertTriangle
                      className={`mt-0.5 h-5 w-5 shrink-0 ${
                        hardwareReport.overallLevel === "rose"
                          ? "text-rose-600 dark:text-rose-400"
                          : "text-amber-600 dark:text-amber-400"
                      }`}
                    />
                    <h2 className="text-base font-extrabold text-slate-900 dark:text-white">
                      {hardwareReport.ctaTitle ??
                        (hardwareReport.overallLevel === "rose"
                          ? "Hemos detectado un problema en tu equipo — Llámanos para revisarlo"
                          : "Un componente muestra signos de desgaste — Consúltanos sin compromiso")}
                    </h2>
                  </div>

                  <p className="text-xs font-semibold text-slate-800 dark:text-slate-100">
                    {hardwareReport.issuesList.map((iss) => `• ${iss}`).join(" · ")}
                  </p>

                  <p className="text-[11px] text-slate-600 dark:text-slate-300">
                    {BRANDING.company} — {BRANDING.address}
                  </p>
                </div>

                <div className="flex shrink-0 flex-wrap gap-2">
                  <button
                    type="button"
                    onClick={() => void openExternalUrl(BRANDING.phoneHref)}
                    className="inline-flex items-center gap-1.5 rounded-xl bg-blue-600 px-3.5 py-2.5 text-xs font-bold text-white shadow-xs transition hover:bg-blue-500"
                  >
                    <Phone className="h-3.5 w-3.5" />
                    Llamar al {BRANDING.phoneDisplay}
                  </button>
                  <button
                    type="button"
                    onClick={() => void openExternalUrl(hardwareReport.whatsappAlertUrl)}
                    className="inline-flex items-center gap-1.5 rounded-xl bg-emerald-600 px-3.5 py-2.5 text-xs font-bold text-white shadow-xs transition hover:bg-emerald-500"
                  >
                    <MessageCircle className="h-3.5 w-3.5" />
                    Enviar diagnóstico por WhatsApp
                  </button>
                  <button
                    type="button"
                    onClick={() => void onExportReport()}
                    className="inline-flex items-center gap-1.5 rounded-xl border border-slate-300 bg-white px-3.5 py-2.5 text-xs font-bold text-slate-800 transition hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
                  >
                    <FileText className="h-3.5 w-3.5" />
                    Guardar Informe (.txt)
                  </button>
                </div>
              </div>
            </section>
          )}

          <section className="dtv-card space-y-5 p-6">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="text-base font-extrabold text-slate-900 dark:text-white">
                  Chequeo Completo de Hardware (7 bloques)
                </h2>
                <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                  CPU, test rápido seguro de RAM (64 MB), discos S.M.A.R.T., batería real, temperaturas, GPU y periféricos.
                </p>
              </div>
              <button
                type="button"
                disabled={hardwareLoading}
                onClick={() => void onRunHardwareCheck()}
                className="inline-flex items-center gap-2 rounded-xl bg-blue-600 px-4 py-2.5 text-xs font-bold text-white shadow-sm transition hover:bg-blue-500 disabled:opacity-55"
              >
                <RefreshCw className={`h-4 w-4 ${hardwareLoading ? "animate-spin" : ""}`} />
                {hardwareLoading
                  ? "Analizando hardware..."
                  : hardwareReport
                    ? "Repetir chequeo completo"
                    : "Analizar hardware en 1 clic"}
              </button>
            </div>

            {speakerError && (
              <p className="rounded-xl border border-amber-300 bg-amber-50 px-3 py-2 text-xs text-amber-800 dark:border-amber-500/35 dark:bg-amber-500/10 dark:text-amber-300">
                {speakerError}
              </p>
            )}

            {!hardwareReport ? (
              <div className="rounded-2xl border border-dashed border-slate-300 bg-slate-50/70 p-8 text-center dark:border-slate-700 dark:bg-slate-950/50">
                <Cpu className="mx-auto h-7 w-7 text-blue-600 dark:text-blue-400" />
                <p className="mt-2 text-sm font-bold text-slate-800 dark:text-slate-100">
                  Pulsa «Analizar hardware en 1 clic» para comprobar todos los componentes
                </p>
                <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                  100 % local, sin reiniciar el equipo ni instalar utilidades externas.
                </p>
              </div>
            ) : (
              <>
                <div className="grid gap-3.5 md:grid-cols-2">
                  {hardwareReport.components.map((comp) => (
                    <article
                      key={comp.id}
                      className={`rounded-2xl border p-4 ${
                        comp.level === "rose"
                          ? "border-rose-300 bg-rose-50/50 dark:border-rose-500/35 dark:bg-rose-500/10"
                          : comp.level === "amber"
                            ? "border-amber-300 bg-amber-50/50 dark:border-amber-500/35 dark:bg-amber-500/10"
                            : "border-slate-200 bg-slate-50/60 dark:border-slate-800 dark:bg-slate-950/50"
                      }`}
                    >
                      <div className="flex items-start justify-between gap-2">
                        <div className="flex items-center gap-2.5">
                          <div
                            className={`flex h-9 w-9 shrink-0 items-center justify-center rounded-xl ${
                              comp.level === "rose"
                                ? "bg-rose-500/15 text-rose-600 dark:text-rose-400"
                                : comp.level === "amber"
                                  ? "bg-amber-500/15 text-amber-600 dark:text-amber-400"
                                  : comp.level === "neutral"
                                    ? "bg-slate-200/80 text-slate-600 dark:bg-slate-800 dark:text-slate-300"
                                    : "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400"
                            }`}
                          >
                            <ComponentIcon id={comp.id} />
                          </div>
                          <div>
                            <h3 className="text-sm font-bold text-slate-900 dark:text-white">
                              {comp.name}
                            </h3>
                          </div>
                        </div>
                        <HardwareLevelBadge level={comp.level} label={comp.statusLabel} />
                      </div>

                      <p className="mt-2.5 text-xs leading-relaxed text-slate-600 dark:text-slate-300">
                        {comp.summary}
                      </p>

                      {comp.metrics.length > 0 && (
                        <ul className="mt-2.5 space-y-1 text-[11px] text-slate-600 dark:text-slate-400">
                          {comp.metrics.map((m, idx) => (
                            <li
                              key={idx}
                              className="rounded-lg border border-slate-200/70 bg-white/80 px-2.5 py-1 font-mono dark:border-slate-800 dark:bg-slate-900/80"
                            >
                              {m}
                            </li>
                          ))}
                        </ul>
                      )}

                      {comp.supportsSpeakerTest && (
                        <button
                          type="button"
                          disabled={speakerBusy}
                          onClick={() => void handleSpeakerTest()}
                          className="mt-3 inline-flex items-center gap-1.5 rounded-xl border border-blue-200 bg-blue-50 px-3 py-1.5 text-xs font-bold text-blue-700 transition hover:bg-blue-100 disabled:opacity-50 dark:border-blue-500/35 dark:bg-blue-500/15 dark:text-blue-300"
                        >
                          <Volume2 className="h-3.5 w-3.5" />
                          {speakerBusy ? "Reproduciendo tono..." : "Probar altavoces"}
                        </button>
                      )}
                    </article>
                  ))}
                </div>
                <p className="text-[11px] text-slate-500 dark:text-slate-400">
                  Último chequeo: {hardwareReport.checkedAt}
                </p>
              </>
            )}
          </section>
        </div>
      )}

      {/* 2. DISCOS (SALUD S.M.A.R.T.) */}
      {tab === "smart" && (
        <section className="dtv-card space-y-4 p-6">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-base font-extrabold text-slate-900 dark:text-white">
                Salud física de Discos (S.M.A.R.T.)
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Desgaste, sectores reasignados y temperatura en SSD NVMe, SATA y discos mecánicos.
              </p>
            </div>
            <button
              type="button"
              disabled={refreshingSmart}
              onClick={() => void handleRefreshSmart()}
              className="inline-flex items-center gap-1.5 rounded-xl bg-blue-600 px-3.5 py-2 text-xs font-bold text-white transition hover:bg-blue-500 disabled:opacity-50"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${refreshingSmart ? "animate-spin" : ""}`} />
              {refreshingSmart ? "Leyendo sensores..." : "Analizar salud S.M.A.R.T."}
            </button>
          </div>

          {smartReport?.readAt && (
            <p className="text-[11px] text-slate-500 dark:text-slate-400">
              Última lectura: {smartReport.readAt}
              {smartReport.elevatedRead ? " · lectura autorizada" : ""}
            </p>
          )}

          {smartReport?.notice && (
            <div className="flex items-start gap-2.5 rounded-xl border border-amber-300 bg-amber-50 p-3.5 text-xs text-amber-900 dark:border-amber-500/35 dark:bg-amber-500/10 dark:text-amber-200">
              <Info className="mt-0.5 h-4 w-4 shrink-0" />
              <span>{smartReport.notice}</span>
            </div>
          )}

          {disks.length === 0 ? (
            <div className="rounded-2xl border border-dashed border-slate-300 bg-slate-50/70 p-6 text-center text-xs text-slate-500 dark:border-slate-700 dark:bg-slate-950/50 dark:text-slate-400">
              Pulsa «Analizar salud S.M.A.R.T.» para comprobar los discos de este ordenador.
            </div>
          ) : (
            <div className="grid gap-4 lg:grid-cols-2">
              {disks.map((disk) => (
                <article
                  key={disk.id}
                  className={`rounded-2xl border p-4 ${
                    disk.status === "rose"
                      ? "border-rose-300 bg-rose-50/40 dark:border-rose-500/35 dark:bg-rose-500/10"
                      : disk.status === "amber"
                        ? "border-amber-300 bg-amber-50/40 dark:border-amber-500/35 dark:bg-amber-500/10"
                        : "border-slate-200 bg-slate-50/60 dark:border-slate-800 dark:bg-slate-950/50"
                  }`}
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="flex min-w-0 items-center gap-2.5">
                      <HardDrive className="h-5 w-5 shrink-0 text-slate-500 dark:text-slate-400" />
                      <div className="min-w-0">
                        <h3 className="truncate text-sm font-bold text-slate-900 dark:text-white">
                          {disk.model}
                        </h3>
                        <p className="truncate font-mono text-[11px] text-slate-500 dark:text-slate-400">
                          {disk.interfaceType} · {disk.capacityGb} GB · {disk.devicePath}
                        </p>
                      </div>
                    </div>
                    <TrafficBadge level={disk.status} label={SMART_LABEL[disk.status]} />
                  </div>

                  <div className="mt-3">
                    <div className="mb-1 flex justify-between text-xs">
                      <span className="text-slate-600 dark:text-slate-300">Vida útil estimada</span>
                      <span className="font-bold text-slate-900 dark:text-white">
                        {disk.healthPercent} %
                      </span>
                    </div>
                    <div className="h-2 overflow-hidden rounded-full bg-slate-200 dark:bg-slate-800">
                      <div
                        className={`h-full rounded-full ${
                          disk.status === "rose"
                            ? "bg-rose-600"
                            : disk.status === "amber"
                              ? "bg-amber-500"
                              : "bg-emerald-600"
                        }`}
                        style={{ width: `${disk.healthPercent}%` }}
                      />
                    </div>
                  </div>

                  <p className="mt-3 text-xs text-slate-600 dark:text-slate-300">
                    {disk.friendlySummary}
                  </p>

                  <div className="mt-3 grid grid-cols-2 gap-2 text-xs">
                    {disk.attributes.map((attr) => (
                      <div
                        key={attr.id}
                        className="flex items-center justify-between rounded-lg border border-slate-200/80 bg-white px-2.5 py-1.5 dark:border-slate-800 dark:bg-slate-900"
                      >
                        <span className="truncate text-slate-500 dark:text-slate-400">
                          {attr.name}
                        </span>
                        <span className="ml-2 shrink-0 font-bold text-slate-900 dark:text-slate-100">
                          {attr.value}
                        </span>
                      </div>
                    ))}
                  </div>
                </article>
              ))}
            </div>
          )}

          {alertDisks.length > 0 && (
            <div className="flex flex-col gap-3 rounded-2xl border border-amber-300 bg-amber-50 p-4 sm:flex-row sm:items-center sm:justify-between dark:border-amber-500/40 dark:bg-amber-500/10">
              <div className="flex items-start gap-3">
                <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-amber-600" />
                <div>
                  <h4 className="text-sm font-bold text-slate-900 dark:text-white">
                    Aviso preventivo de {BRANDING.company}: protege tus datos
                  </h4>
                  <p className="mt-0.5 text-xs text-slate-700 dark:text-slate-200">
                    Tu disco <strong>{alertDisks[0].model}</strong> requiere revisión. Taller en {BRANDING.address}.
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => void openExternalUrl(WHATSAPP_DISK_ALERT_URL)}
                className="inline-flex shrink-0 items-center gap-2 rounded-xl bg-emerald-600 px-4 py-2 text-xs font-bold text-white hover:bg-emerald-500"
              >
                <MessageCircle className="h-4 w-4" />
                Pedir revisión por WhatsApp
              </button>
            </div>
          )}
        </section>
      )}

      {/* 3. DRIVERS SEGUROS (ANTI-BSOD) */}
      {tab === "drivers" && (
        <section className="dtv-card space-y-5 p-6">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="text-base font-extrabold text-slate-900 dark:text-white">
                  Drivers Seguros (Protección anti-pantallazos azules)
                </h2>
                <span className="inline-flex items-center gap-1 rounded-full bg-emerald-500/12 px-2.5 py-0.5 text-[11px] font-bold text-emerald-700 dark:text-emerald-300">
                  <ShieldCheck className="h-3.5 w-3.5" />
                  Solo fuentes oficiales
                </span>
              </div>
              <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                Nunca descargamos controladores de terceros. Los drivers críticos (GPU, almacenamiento NVMe/SATA/RAID y BIOS/UEFI) se bloquean automáticamente para evitar pantallazos azules.
              </p>
            </div>

            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                disabled={driverLoading}
                onClick={() => void onCheckDrivers()}
                className="inline-flex items-center gap-1.5 rounded-xl bg-blue-600 px-3.5 py-2 text-xs font-bold text-white transition hover:bg-blue-500 disabled:opacity-50"
              >
                <RefreshCw className={`h-3.5 w-3.5 ${driverLoading ? "animate-spin" : ""}`} />
                {driverLoading ? "Consultando..." : "Buscar drivers oficiales"}
              </button>
              <button
                type="button"
                onClick={() => void onOpenSystemRestore()}
                className="inline-flex items-center gap-1.5 rounded-xl border border-slate-300 bg-white px-3.5 py-2 text-xs font-bold text-slate-700 transition hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200"
              >
                <RotateCcw className="h-3.5 w-3.5" />
                Deshacer cambios / Restaurar sistema
              </button>
            </div>
          </div>

          {driverResult && (
            <div
              className={`rounded-xl border px-4 py-3 text-xs font-medium ${
                driverResult.success
                  ? "border-emerald-300 bg-emerald-50 text-emerald-800 dark:border-emerald-500/35 dark:bg-emerald-500/10 dark:text-emerald-200"
                  : "border-amber-300 bg-amber-50 text-amber-900 dark:border-amber-500/35 dark:bg-amber-500/10 dark:text-amber-200"
              }`}
            >
              {driverResult.message}
            </div>
          )}

          {!driverReport ? (
            <div className="rounded-2xl border border-dashed border-slate-300 bg-slate-50/70 p-6 text-center dark:border-slate-700 dark:bg-slate-950/50">
              <Wrench className="mx-auto h-6 w-6 text-blue-600 dark:text-blue-400" />
              <p className="mt-2 text-sm font-bold text-slate-800 dark:text-slate-100">
                Comprueba actualizaciones oficiales firmadas del sistema operativo
              </p>
              <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                En Windows crea un Punto de Restauración obligatorio antes de instalar cualquier driver.
              </p>
            </div>
          ) : (
            <div className="space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-slate-200 bg-slate-50 px-4 py-2.5 text-xs dark:border-slate-800 dark:bg-slate-950/60">
                <span className="font-semibold text-slate-700 dark:text-slate-200">
                  {driverReport.officialSourceLabel} · {driverReport.summary}
                </span>
                {driverReport.acConnected === false && (
                  <span className="font-bold text-amber-700 dark:text-amber-300">
                    Conecta el cargador antes de actualizar firmware
                  </span>
                )}
              </div>

              {/* Drivers Seguros (Verde) */}
              <div className="space-y-2.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h3 className="text-sm font-extrabold text-emerald-700 dark:text-emerald-400">
                    Drivers Seguros ({driverReport.safeDrivers.length})
                  </h3>
                  {driverReport.safeDrivers.length > 0 && (
                    <button
                      type="button"
                      disabled={driverInstalling || totalSelectedDrivers === 0}
                      onClick={() =>
                        void onInstallDrivers(
                          [
                            ...Array.from(selectedDriverIds),
                            ...(technicianUnlockCriticalDrivers
                              ? Array.from(selectedCriticalIds)
                              : []),
                          ],
                          technicianUnlockCriticalDrivers && selectedCriticalIds.size > 0
                        )
                      }
                      className="inline-flex items-center gap-1.5 rounded-xl bg-emerald-600 px-4 py-2 text-xs font-bold text-white transition hover:bg-emerald-500 disabled:opacity-50"
                    >
                      <Download className="h-3.5 w-3.5" />
                      {driverInstalling
                        ? "Instalando con copia de seguridad..."
                        : `Instalar seleccionados (${totalSelectedDrivers})`}
                    </button>
                  )}
                </div>

                {driverReport.safeDrivers.length === 0 ? (
                  <p className="rounded-xl border border-slate-200 bg-slate-50/70 px-4 py-3 text-xs text-slate-500 dark:border-slate-800 dark:bg-slate-950/50">
                    Todos los controladores seguros (audio, Wi-Fi, Bluetooth, impresoras, cámara y periféricos) están al día.
                  </p>
                ) : (
                  <div className="divide-y divide-slate-200 overflow-hidden rounded-2xl border border-emerald-200 dark:divide-slate-800 dark:border-emerald-500/30">
                    {driverReport.safeDrivers.map((d) => (
                      <label
                        key={d.id}
                        className="flex cursor-pointer items-start gap-3 bg-emerald-50/35 px-4 py-3 dark:bg-emerald-500/5"
                      >
                        <input
                          type="checkbox"
                          checked={selectedDriverIds.has(d.id)}
                          onChange={() => toggleDriver(d.id, false)}
                          className="mt-0.5 h-4 w-4 rounded accent-emerald-600"
                        />
                        <div className="min-w-0 flex-1">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="text-sm font-bold text-slate-900 dark:text-white">
                              {d.name}
                            </span>
                            <TrafficBadge level="emerald" label={d.category} />
                          </div>
                          <p className="mt-0.5 text-xs text-slate-600 dark:text-slate-300">
                            {d.reason} · Fuente: {d.source}
                          </p>
                        </div>
                      </label>
                    ))}
                  </div>
                )}
              </div>

              {/* Drivers Críticos (Ámbar — bloqueados anti-BSOD) */}
              {driverReport.criticalDrivers.length > 0 && (
                <div className="space-y-2.5">
                  <div className="flex items-center gap-2">
                    <Lock className="h-4 w-4 text-amber-600 dark:text-amber-400" />
                    <h3 className="text-sm font-extrabold text-amber-800 dark:text-amber-300">
                      Drivers Críticos — Bloqueados anti-BSOD ({driverReport.criticalDrivers.length})
                    </h3>
                  </div>

                  <div className="divide-y divide-amber-200 overflow-hidden rounded-2xl border border-amber-300 bg-amber-50/60 dark:divide-amber-500/25 dark:border-amber-500/35 dark:bg-amber-500/10">
                    {driverReport.criticalDrivers.map((d) => (
                      <div
                        key={d.id}
                        className="flex flex-col gap-3 px-4 py-3.5 sm:flex-row sm:items-center sm:justify-between"
                      >
                        <div className="flex items-start gap-3">
                          {technicianUnlockCriticalDrivers ? (
                            <input
                              type="checkbox"
                              checked={selectedCriticalIds.has(d.id)}
                              onChange={() => toggleDriver(d.id, true)}
                              className="mt-0.5 h-4 w-4 rounded accent-amber-600"
                            />
                          ) : (
                            <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-amber-600 dark:text-amber-400" />
                          )}
                          <div>
                            <div className="flex flex-wrap items-center gap-2">
                              <span className="text-sm font-bold text-slate-900 dark:text-white">
                                {d.name}
                              </span>
                              <TrafficBadge level="amber" label={d.category} />
                            </div>
                            <p className="mt-0.5 text-xs font-semibold text-amber-900 dark:text-amber-200">
                              {d.warningLabel ??
                                "Actualización delicada — Recomendamos revisarlo con DTV Urquiza"}
                            </p>
                            <p className="mt-0.5 text-[11px] text-slate-600 dark:text-slate-300">
                              {d.reason}
                            </p>
                          </div>
                        </div>

                        <div className="flex shrink-0 flex-wrap gap-2">
                          <button
                            type="button"
                            onClick={() => void openExternalUrl(BRANDING.phoneHref)}
                            className="inline-flex items-center gap-1 rounded-xl bg-blue-600 px-3 py-1.5 text-[11px] font-bold text-white hover:bg-blue-500"
                          >
                            <Phone className="h-3 w-3" />
                            {BRANDING.phoneDisplay}
                          </button>
                          <button
                            type="button"
                            onClick={() =>
                              void openExternalUrl(
                                buildWhatsAppUrl(
                                  `Hola DTV Urquiza, DTV Care me avisa de un controlador delicado pendiente: "${d.name}" (${d.category}). ¿Me ayudáis a revisarlo?`
                                )
                              )
                            }
                            className="inline-flex items-center gap-1 rounded-xl bg-emerald-600 px-3 py-1.5 text-[11px] font-bold text-white hover:bg-emerald-500"
                          >
                            <MessageCircle className="h-3 w-3" />
                            WhatsApp
                          </button>
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {driverReport.deviceIssues.length > 0 && (
                <div className="space-y-2 rounded-2xl border border-slate-200 bg-slate-50 p-4 dark:border-slate-800 dark:bg-slate-950/60">
                  <h4 className="text-xs font-bold uppercase tracking-wide text-slate-500">
                    Dispositivos con incidencia detectada
                  </h4>
                  <ul className="space-y-1 text-xs text-slate-700 dark:text-slate-200">
                    {driverReport.deviceIssues.map((iss, i) => (
                      <li key={i}>
                        • <strong>{iss.name}</strong> ({iss.className}): {iss.detail}
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          )}
        </section>
      )}

      {/* 4. LIMPIEZA Y PROGRAMAS (combinado) */}
      {tab === "cleanup" && (
        <div className="space-y-5">
          {/* Resumen acumulado y mantenimiento semanal */}
          <section className="dtv-card flex flex-wrap items-center justify-between gap-3 border-emerald-200 bg-emerald-50/70 p-4 dark:border-emerald-500/30 dark:bg-emerald-500/10">
            <div className="text-xs text-emerald-950 dark:text-emerald-100">
              <p className="font-bold">
                Espacio liberado acumulado: {historicalFreedMb.toFixed(1)} MB en {totalCleanupsCount} limpieza(s)
              </p>
              <p className="mt-0.5 text-emerald-800 dark:text-emerald-300">
                {lastAutoMaintenanceSummary ??
                  "El Piloto Automático actualiza programas seguros y limpia temporales una vez por semana."}
              </p>
            </div>
            <button
              type="button"
              disabled={maintRunning}
              onClick={() => void handleRunMaint()}
              className="inline-flex items-center gap-1.5 rounded-xl bg-emerald-600 px-3.5 py-2 text-xs font-bold text-white hover:bg-emerald-500 disabled:opacity-50"
            >
              <Sparkles className={`h-3.5 w-3.5 ${maintRunning ? "animate-spin" : ""}`} />
              {maintRunning ? "Ejecutando..." : "Ejecutar mantenimiento ahora"}
            </button>
          </section>

          {/* Limpieza segura en 2 pasos */}
          <section className="dtv-card space-y-4 p-6">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="text-base font-extrabold text-slate-900 dark:text-white">
                  Limpieza segura en 2 pasos
                </h2>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Nunca toca contraseñas, cookies, sesiones ni documentos personales.
                </p>
              </div>
              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  disabled={analyzingCleanup || cleaningNow}
                  onClick={() => void handleAnalyzeCleanup()}
                  className="inline-flex items-center gap-1.5 rounded-xl border border-slate-300 bg-white px-4 py-2 text-xs font-bold text-slate-800 hover:bg-slate-50 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
                >
                  <Search className={`h-3.5 w-3.5 ${analyzingCleanup ? "animate-pulse" : ""}`} />
                  {analyzingCleanup ? "Analizando..." : "1. Analizar espacio"}
                </button>
                <button
                  type="button"
                  disabled={!cleanupAnalyzed || selectedCleanupMb <= 0 || cleaningNow}
                  onClick={() => void handleCleanNow()}
                  className="inline-flex items-center gap-1.5 rounded-xl bg-blue-600 px-4 py-2 text-xs font-bold text-white hover:bg-blue-500 disabled:opacity-50"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                  {cleaningNow
                    ? "Limpiando..."
                    : `2. Limpiar (${selectedCleanupMb.toLocaleString("es-ES", {
                        maximumFractionDigits: 1,
                      })} MB)`}
                </button>
              </div>
            </div>

            {!cleanupAnalyzed ? (
              <div className="rounded-2xl border border-dashed border-slate-300 bg-slate-50/70 p-6 text-center text-xs text-slate-500 dark:border-slate-700 dark:bg-slate-950/50">
                Pulsa «1. Analizar espacio» para calcular cuántos megabytes seguros puedes recuperar.
              </div>
            ) : (
              <div className="space-y-3">
                <div className="flex justify-between rounded-xl bg-slate-100 px-3.5 py-2 text-xs dark:bg-slate-950">
                  <span>
                    Total detectado:{" "}
                    <strong>
                      {totalCleanupMb.toLocaleString("es-ES", { maximumFractionDigits: 1 })} MB
                    </strong>
                  </span>
                  <span className="font-bold text-blue-600 dark:text-blue-400">
                    Seleccionado: {selectedCleanupMb.toLocaleString("es-ES", { maximumFractionDigits: 1 })} MB
                  </span>
                </div>
                <div className="grid gap-2.5 md:grid-cols-2">
                  {cleanupCategories.map((cat) => (
                    <label
                      key={cat.id}
                      className={`flex cursor-pointer items-start gap-3 rounded-xl border p-3.5 transition ${
                        cat.selected
                          ? "border-blue-400/60 bg-blue-50/50 dark:bg-blue-500/10"
                          : "border-slate-200 bg-slate-50/60 dark:border-slate-800 dark:bg-slate-950/40"
                      }`}
                    >
                      <input
                        type="checkbox"
                        checked={cat.selected}
                        disabled={cat.filesCount === 0 && cat.sizeMb === 0}
                        onChange={() => onToggleCleanupCategory(cat.id)}
                        className="mt-0.5 h-4 w-4 rounded accent-blue-600"
                      />
                      <div className="min-w-0 flex-1">
                        <div className="flex justify-between gap-2">
                          <span className="text-sm font-bold text-slate-900 dark:text-white">
                            {cat.name}
                          </span>
                          <span className="font-mono text-xs font-bold">
                            {cat.sizeMb.toLocaleString("es-ES", { maximumFractionDigits: 1 })} MB
                          </span>
                        </div>
                        <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                          {cat.description}
                        </p>
                      </div>
                    </label>
                  ))}
                </div>
              </div>
            )}

            {lastCleanupResult && (
              <div className="flex items-center gap-2 rounded-xl border border-emerald-300 bg-emerald-50 px-4 py-2.5 text-xs font-semibold text-emerald-800 dark:border-emerald-500/35 dark:bg-emerald-500/10 dark:text-emerald-200">
                <CheckCircle2 className="h-4 w-4 shrink-0" />
                Liberados {lastCleanupResult.freedMb.toFixed(1)} MB ({lastCleanupResult.deletedFiles} archivos).
              </div>
            )}
          </section>

          {/* Actualizador de programas */}
          <section className="dtv-card space-y-4 p-6">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="text-base font-extrabold text-slate-900 dark:text-white">
                  Actualizador de programas
                </h2>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Mantiene al día tus aplicaciones con winget en Windows o apt/dnf/flatpak en Linux.
                </p>
              </div>
              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  disabled={appsLoading || anyUpdating}
                  onClick={() => void onRefreshApps()}
                  className="inline-flex items-center gap-1.5 rounded-xl border border-slate-300 bg-white px-3.5 py-2 text-xs font-bold text-slate-700 hover:bg-slate-50 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200"
                >
                  <RefreshCw className={`h-3.5 w-3.5 ${appsLoading ? "animate-spin" : ""}`} />
                  {appsLoading ? "Buscando..." : "Comprobar"}
                </button>
                {selectedPendingCount > 0 && (
                  <button
                    type="button"
                    disabled={anyUpdating || appsLoading}
                    onClick={() => {
                      const ids = pendingApps
                        .filter((a) => selectedAppIds.has(a.id))
                        .map((a) => a.id);
                      if (ids.length > 0) void onUpdateSelectedApps(ids);
                    }}
                    className="rounded-xl border border-blue-200 bg-blue-50 px-3.5 py-2 text-xs font-bold text-blue-700 dark:border-blue-500/35 dark:bg-blue-500/15 dark:text-blue-300"
                  >
                    Actualizar ({selectedPendingCount})
                  </button>
                )}
                <button
                  type="button"
                  disabled={pendingAppsCount === 0 || anyUpdating || appsLoading}
                  onClick={() => void onUpdateAllApps()}
                  className="inline-flex items-center gap-1.5 rounded-xl bg-blue-600 px-4 py-2 text-xs font-bold text-white hover:bg-blue-500 disabled:opacity-50"
                >
                  <Download className="h-3.5 w-3.5" />
                  {pendingAppsCount === 0
                    ? "Todo actualizado"
                    : `Actualizar todo (${pendingAppsCount})`}
                </button>
              </div>
            </div>

            {appsReport?.assistedCommand && (
              <div className="rounded-xl border border-amber-300 bg-amber-50 p-3.5 text-xs dark:border-amber-500/35 dark:bg-amber-500/10">
                <div className="flex items-center justify-between gap-2">
                  <span className="inline-flex items-center gap-1.5 font-bold text-amber-900 dark:text-amber-200">
                    <Terminal className="h-4 w-4" />
                    Actualización asistida en Linux
                  </span>
                  <button
                    type="button"
                    onClick={() => void handleCopyAssistedCommand()}
                    className="inline-flex items-center gap-1 rounded-lg border border-amber-400/50 bg-white px-2.5 py-1 text-[11px] font-semibold text-amber-900 dark:bg-slate-900 dark:text-amber-200"
                  >
                    {copiedCommand ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
                    {copiedCommand ? "Copiado" : "Copiar"}
                  </button>
                </div>
                <pre className="mt-2 overflow-x-auto rounded-lg bg-slate-950 p-2.5 font-mono text-[11px] text-emerald-300">
                  {appsReport.assistedCommand}
                </pre>
              </div>
            )}

            {updatableApps.length === 0 ? (
              <p className="rounded-2xl border border-dashed border-slate-300 bg-slate-50/70 p-5 text-center text-xs text-slate-500 dark:border-slate-700 dark:bg-slate-950/50">
                {appsLoading ? "Consultando aplicaciones..." : "No hay actualizaciones pendientes."}
              </p>
            ) : (
              <div className="divide-y divide-slate-200 overflow-hidden rounded-2xl border border-slate-200 dark:divide-slate-800 dark:border-slate-800">
                {updatableApps.map((app) => (
                  <div
                    key={`${app.source}-${app.id}`}
                    className="flex flex-col gap-2 bg-slate-50/50 px-4 py-3 sm:flex-row sm:items-center sm:justify-between dark:bg-slate-950/40"
                  >
                    <div className="flex items-center gap-3">
                      {app.status === "pending" && (
                        <input
                          type="checkbox"
                          checked={selectedAppIds.has(app.id)}
                          onChange={() =>
                            setSelectedAppIds((prev) => {
                              const next = new Set(prev);
                              if (next.has(app.id)) next.delete(app.id);
                              else next.add(app.id);
                              return next;
                            })
                          }
                          className="h-4 w-4 rounded accent-blue-600"
                        />
                      )}
                      <Package className="h-4 w-4 text-slate-500" />
                      <div>
                        <p className="text-sm font-bold text-slate-900 dark:text-white">{app.name}</p>
                        <p className="text-xs text-slate-500">
                          {app.currentVersion} → {app.latestVersion} ({app.source})
                        </p>
                      </div>
                    </div>
                    {app.status === "pending" ? (
                      <button
                        type="button"
                        disabled={anyUpdating}
                        onClick={() => void onUpdateSingleApp(app.id)}
                        className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-700 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200"
                      >
                        Actualizar
                      </button>
                    ) : (
                      <TrafficBadge
                        level={
                          app.status === "updated"
                            ? "emerald"
                            : app.status === "updating"
                              ? "amber"
                              : "rose"
                        }
                        label={
                          app.status === "updated"
                            ? "Al día"
                            : app.status === "updating"
                              ? "Actualizando"
                              : "Error"
                        }
                      />
                    )}
                  </div>
                ))}
              </div>
            )}

            <TechLogAccordion logs={techLogs} title="Ver registro técnico" />
          </section>
        </div>
      )}

      {/* 5. INICIO DEL PC */}
      {tab === "startup" && (
        <section className="dtv-card space-y-4 p-6">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-base font-extrabold text-slate-900 dark:text-white">
                Programas al inicio del equipo
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                {startupReport
                  ? `${startupReport.enabledCount} activos de ${startupReport.totalCount}. ${startupReport.safetyNote}`
                  : "Controla qué se abre automáticamente al encender tu ordenador."}
              </p>
            </div>
            <button
              type="button"
              onClick={() => void onRefreshStartup()}
              disabled={startupLoading}
              className="rounded-xl border border-slate-300 bg-white px-3.5 py-2 text-xs font-bold text-slate-700 hover:bg-slate-50 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200"
            >
              {startupLoading ? "Leyendo..." : "Actualizar lista"}
            </button>
          </div>
          <ul className="divide-y divide-slate-200 dark:divide-slate-800">
            {(startupReport?.items ?? []).map((it) => (
              <li key={it.id} className="flex items-center justify-between gap-3 py-3">
                <div className="min-w-0">
                  <p className="truncate text-sm font-bold text-slate-900 dark:text-slate-100">
                    {it.name}
                    {it.isDtvCare && (
                      <span className="ml-2 rounded-full bg-blue-500/12 px-2 py-0.5 text-[10px] font-bold text-blue-700 dark:text-blue-300">
                        DTV Care
                      </span>
                    )}
                    {it.isProtected && (
                      <span className="ml-2 rounded-full bg-slate-500/15 px-2 py-0.5 text-[10px] font-semibold text-slate-600 dark:text-slate-300">
                        Protegido
                      </span>
                    )}
                  </p>
                  <p className="truncate text-xs text-slate-500" title={it.command}>
                    {it.locationLabel} · Impacto: {it.impactLabel}
                  </p>
                </div>
                <button
                  type="button"
                  role="switch"
                  aria-checked={it.enabled}
                  disabled={it.isProtected}
                  onClick={() => void onToggleStartupItem(it.id, !it.enabled)}
                  className={`relative h-6 w-11 shrink-0 rounded-full transition disabled:opacity-40 ${
                    it.enabled ? "bg-emerald-600" : "bg-slate-300 dark:bg-slate-700"
                  }`}
                >
                  <span
                    className={`absolute top-0.5 h-5 w-5 rounded-full bg-white shadow transition-all ${
                      it.enabled ? "left-5" : "left-0.5"
                    }`}
                  />
                </button>
              </li>
            ))}
          </ul>
        </section>
      )}

      {/* 6. RED Y SEGURIDAD */}
      {tab === "network" && (
        <div className="space-y-4">
          <section className="dtv-card space-y-4 p-6">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="text-base font-extrabold text-slate-900 dark:text-white">
                  Diagnóstico de red
                </h2>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  {networkReport ? networkReport.summary : "Comprueba salida a Internet, DNS y latencias."}
                </p>
              </div>
              <div className="flex items-center gap-2.5">
                {networkReport && (
                  <TrafficBadge level={networkReport.level} label={networkReport.statusLabel} />
                )}
                <button
                  type="button"
                  onClick={() => void onRunNetworkDiag()}
                  disabled={networkLoading}
                  className="rounded-xl bg-blue-600 px-3.5 py-2 text-xs font-bold text-white hover:bg-blue-500 disabled:opacity-50"
                >
                  {networkLoading ? "Comprobando..." : "Diagnosticar red"}
                </button>
              </div>
            </div>

            {networkReport && (
              <>
                <div className="grid grid-cols-1 gap-3 text-xs sm:grid-cols-3">
                  <div className="rounded-xl border border-slate-200 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-950/60">
                    <p className="text-slate-500">IP local</p>
                    <p className="mt-0.5 font-mono font-bold">{networkReport.localIp ?? "—"}</p>
                  </div>
                  <div className="rounded-xl border border-slate-200 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-950/60">
                    <p className="text-slate-500">Puerta de enlace</p>
                    <p className="mt-0.5 font-mono font-bold">{networkReport.gateway ?? "—"}</p>
                  </div>
                  <div className="rounded-xl border border-slate-200 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-950/60">
                    <p className="text-slate-500">DNS</p>
                    <p className="mt-0.5 font-mono font-bold">
                      {networkReport.dnsOk
                        ? `OK${networkReport.dnsResolveMs != null ? ` (${networkReport.dnsResolveMs} ms)` : ""}`
                        : "Con errores"}
                    </p>
                  </div>
                </div>
                <ul className="space-y-2 text-xs">
                  {networkReport.targets.map((t) => (
                    <li
                      key={t.id}
                      className="flex items-center justify-between rounded-xl border border-slate-200 px-3.5 py-2.5 dark:border-slate-800"
                    >
                      <span className="font-semibold">
                        {t.name} <span className="text-slate-500">({t.host})</span>
                      </span>
                      <span className="flex items-center gap-2">
                        <span className="font-mono">
                          {t.latencyMs != null ? `${t.latencyMs} ms` : t.detail}
                        </span>
                        <TrafficBadge level={t.level} />
                      </span>
                    </li>
                  ))}
                </ul>
              </>
            )}
          </section>

          <section className="dtv-card space-y-4 p-6">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="text-base font-extrabold text-slate-900 dark:text-white">
                  Auditoría de seguridad (solo lectura)
                </h2>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  {securityAudit ? securityAudit.summary : "Evalúa cortafuegos, firmas y escudo local."}
                </p>
              </div>
              <div className="flex items-center gap-3">
                {securityAudit && (
                  <span className="text-2xl font-black text-slate-900 dark:text-white">
                    {securityAudit.score}
                    <span className="text-xs font-bold text-slate-500">/100</span>
                  </span>
                )}
                <button
                  type="button"
                  onClick={() => void onRefreshAudit()}
                  disabled={auditLoading}
                  className="rounded-xl border border-slate-300 bg-white px-3.5 py-2 text-xs font-bold text-slate-700 hover:bg-slate-50 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200"
                >
                  {auditLoading ? "Analizando..." : "Repetir auditoría"}
                </button>
              </div>
            </div>
            <ul className="space-y-2 text-xs">
              {(securityAudit?.items ?? []).map((it) => (
                <li
                  key={it.id}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-slate-200 px-3.5 py-2.5 dark:border-slate-800"
                >
                  <div className="min-w-0">
                    <p className="font-bold text-slate-900 dark:text-white">
                      {it.title} · {it.statusLabel}{" "}
                      <span className="font-normal text-slate-500">
                        ({it.pointsEarned}/{it.pointsMax})
                      </span>
                    </p>
                    <p className="text-slate-500">{it.detail}</p>
                  </div>
                  <div className="flex items-center gap-2">
                    <TrafficBadge level={it.level} />
                    {it.quickActionId && (
                      <button
                        type="button"
                        onClick={() => void onQuickAuditAction(it.quickActionId!)}
                        className="rounded-lg bg-blue-600 px-2.5 py-1 text-[11px] font-bold text-white hover:bg-blue-500"
                      >
                        {it.quickActionLabel ?? "Corregir"}
                      </button>
                    )}
                  </div>
                </li>
              ))}
            </ul>
          </section>
        </div>
      )}
    </div>
  );
}
