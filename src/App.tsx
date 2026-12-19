import { useCallback, useEffect, useRef, useState } from "react";
import {
  ArrowUpCircle,
  Moon,
  Phone,
  ScanSearch,
  Sun,
  Usb,
  X,
} from "lucide-react";
import { EulaModal } from "./components/EulaModal";
import { Sidebar } from "./components/Sidebar";
import { SupportModal } from "./components/SupportModal";
import { BRANDING } from "./config/branding";
import { getMetricsSnapshot, setMetrics } from "./state/telemetry";
import {
  analyzeCleanup,
  applyVerifiedUpdate,
  cancelScan,
  checkAppRelease,
  checkDependencies,
  checkDriverUpdates,
  deleteQuarantineItem,
  downloadAndVerifyAppUpdate,
  executeCleanup,
  exitApp,
  exportTechnicianReport,
  formatCurrentTimestamp,
  getAccountStatus,
  getAppUpdateStatus,
  getCachedHardwareReport,
  getCachedSmartReport,
  getHistory,
  getRealtimeShieldStatus,
  getSecurityAudit,
  getSettings,
  getSmartHealth,
  getSystemMetrics,
  installMissingDependencies,
  installSafeDrivers,
  isTauriRuntime,
  listQuarantine,
  listStartupItems,
  listUpgradableApps,
  onAppUpdateStatus,
  onAuthStateChanged,
  onAutopilotStatusChanged,
  onFreshclamProgress,
  onOneClickProgress,
  onRealtimeShieldStatus,
  onRealtimeThreatDetected,
  onScanProgress,
  onTrayQuickCheck,
  onTrayShieldToggled,
  onUsbDetected,
  openSystemRestore,
  restoreQuarantineItem,
  runEicarVerification,
  runHardwareCheck,
  runNetworkDiagnostics,
  runOneClickCheck,
  runWeeklyMaintenanceNow,
  saveSettings,
  setAutostartEnabled,
  setRealtimeShieldEnabled,
  setStartupItemEnabled,
  setUsbShield,
  startScan,
  updateClamavSignatures,
  upgradeApps,
} from "./services/dtvApi";
import type {
  AccountStatus,
  ActividadTab,
  AppReleaseInfo,
  AppSettings,
  AppsScanReport,
  CleanupCategory,
  CleanupExecutionReport,
  DependenciesReport,
  DependencyStatus,
  DiskSmartInfo,
  DoctorPcTab,
  DriverInstallResult,
  DriverUpdatesReport,
  EicarTestResult,
  FreshclamUiState,
  HardwareCheckReport,
  HealthLevel,
  HistoryEntry,
  NavTab,
  NetworkDiagReport,
  OneClickCheckState,
  QuarantineItem,
  RealtimeShieldStatus,
  ScanMode,
  ScanState,
  SecurityAuditReport,
  SecurityOverview,
  SmartReport,
  StartupListReport,
  ThemeMode,
  UpdatableApp,
  UsbDetectedEvent,
} from "./types";
import { ActividadView } from "./views/ActividadView";
import { AjustesView } from "./views/AjustesView";
import { AntivirusView } from "./views/AntivirusView";
import { DoctorPcView } from "./views/DoctorPcView";
import { InicioView } from "./views/InicioView";

const THEME_STORAGE_KEY = "dtv-care-theme";
const SETTINGS_STORAGE_KEY = "dtv-care-settings";
const MAX_LOG_LINES = 200;

const TAB_HEADER: Record<NavTab, { title: string; subtitle: string }> = {
  inicio: {
    title: "Inicio",
    subtitle: "Resumen de protección, hardware y Piloto Automático",
  },
  proteccion: {
    title: "Protección",
    subtitle: "Escudo en Tiempo Real cero configuración y análisis antivirus",
  },
  mantenimiento: {
    title: "Mantenimiento y Hardware",
    subtitle: "Chequeo completo, discos S.M.A.R.T., Drivers Seguros y limpieza",
  },
  actividad: {
    title: "Actividad y Cuarentena",
    subtitle: "Registro automático y archivos aislados (.dtvq)",
  },
  ajustes: {
    title: "Ajustes",
    subtitle: "Control sencillo diario y opciones avanzadas para técnicos",
  },
};

const EMPTY_REALTIME: RealtimeShieldStatus = {
  enabled: false,
  activeWatching: false,
  engine: "unavailable",
  actionMode: "quarantine",
  watchedFolders: [],
  usbWatchedFolders: [],
  protectedUnitsCount: 0,
  degradedFolders: [],
  exclusionsCount: 0,
  filesProtectedToday: 0,
  threatsBlockedToday: 0,
  threatsBlockedTotal: 0,
  lastScannedFile: null,
  lastScannedAt: null,
  queueDepth: 0,
  recentEvents: [],
};

const DEFAULT_SETTINGS: AppSettings = {
  theme: "light",
  autoStartEnabled: true,
  startMinimized: true,
  usbShield: true,
  minimizeToTray: true,
  notificationsEnabled: true,
  realtimeShieldEnabled: true,
  realtimeAction: "quarantine",
  realtimeWatchedDirs: [],
  exclusions: [],
  deviceName: "",
  googleClientIdOverride: null,
  totalFreedBytes: 0,
  totalCleanupsCount: 0,
  eulaAccepted: false,
  eulaVersion: BRANDING.version,
  eulaAcceptedAt: null,
  autopilotEnabled: true,
  autoUpdateApp: true,
  autoUpdateSignatures: true,
  autoWeeklyMaintenance: true,
  lastAutoMaintenanceAt: null,
  lastAutoMaintenanceSummary: null,
  technicianUnlockCriticalDrivers: false,
};

function normalizeTheme(value: unknown): ThemeMode {
  return value === "dark" || value === "system" ? value : "light";
}

function normalizeSettings(raw: Partial<AppSettings>): AppSettings {
  return {
    ...DEFAULT_SETTINGS,
    ...raw,
    theme: normalizeTheme(raw.theme),
    realtimeAction: raw.realtimeAction === "alert" ? "alert" : "quarantine",
    realtimeWatchedDirs: raw.realtimeWatchedDirs ?? [],
    exclusions: raw.exclusions ?? [],
    eulaVersion: raw.eulaVersion || BRANDING.version,
    eulaAcceptedAt: raw.eulaAcceptedAt ?? null,
    autopilotEnabled: raw.autopilotEnabled ?? true,
    autoUpdateApp: raw.autoUpdateApp ?? true,
    autoUpdateSignatures: raw.autoUpdateSignatures ?? true,
    autoWeeklyMaintenance: raw.autoWeeklyMaintenance ?? true,
    lastAutoMaintenanceAt: raw.lastAutoMaintenanceAt ?? null,
    lastAutoMaintenanceSummary: raw.lastAutoMaintenanceSummary ?? null,
    technicianUnlockCriticalDrivers: raw.technicianUnlockCriticalDrivers ?? false,
  };
}

function loadInitialSettings(): AppSettings {
  try {
    const savedTheme = localStorage.getItem(THEME_STORAGE_KEY);
    const savedRaw = localStorage.getItem(SETTINGS_STORAGE_KEY);
    const parsed = savedRaw ? (JSON.parse(savedRaw) as Partial<AppSettings>) : {};
    return normalizeSettings({
      ...parsed,
      theme: normalizeTheme(savedTheme ?? parsed.theme),
    });
  } catch {
    return { ...DEFAULT_SETTINGS };
  }
}

function appendLimitedLogs(prev: string[], incoming: string[]): string[] {
  if (incoming.length === 0) return prev;
  const combined = [...prev, ...incoming];
  return combined.length > MAX_LOG_LINES
    ? combined.slice(combined.length - MAX_LOG_LINES)
    : combined;
}

function buildSecurityFromReport(
  report: DependenciesReport,
  historyEntries: HistoryEntry[],
  quarantineCount: number
): SecurityOverview {
  const clamscan = report.dependencies.find((d) => d.id === "clamscan");
  const lastScanEntry = historyEntries.find(
    (h) => h.type === "scan" || h.type === "eicar" || h.type === "one-click"
  );

  let level: HealthLevel = "emerald";
  let headline = "Tu equipo está protegido";
  let description =
    "Motor ClamAV y base de firmas listos. La protección preventiva funciona en local.";

  if (!clamscan?.installed) {
    level = "amber";
    headline = "Motor antivirus no detectado";
    description = "Instala ClamAV para habilitar el análisis antivirus completo.";
  } else if (!report.signaturesAvailable) {
    level = "amber";
    headline = "Firmas antivirus pendientes";
    description = "Pulsa «Actualizar firmas» para descargar la base de amenazas.";
  } else if (report.usingSystemFallback) {
    level = "emerald";
    headline = "Protección activa (respaldo del sistema)";
    description = "Escáner operativo usando la base del sistema mientras sincronizas la copia local.";
  }

  return {
    level,
    headline,
    description,
    signaturesUpdatedAt: report.signaturesUpdatedAt,
    signaturesVersion: report.signaturesVersion,
    usingSystemFallback: Boolean(report.usingSystemFallback),
    lastScanAt: lastScanEntry ? lastScanEntry.date : "Sin análisis aún",
    threatsBlockedCount: quarantineCount,
  };
}

/** Componente raíz de DTV Care v2.1.0. */
export function App() {
  const inTauri = isTauriRuntime();

  const [activeTab, setActiveTab] = useState<NavTab>("inicio");
  const [doctorTab, setDoctorTab] = useState<DoctorPcTab>("hardware");
  const [actividadTab, setActividadTab] = useState<ActividadTab>("historial");
  const [expandAdvancedSettings, setExpandAdvancedSettings] = useState(false);
  const [supportOpen, setSupportOpen] = useState(false);
  const [eulaReviewOpen, setEulaReviewOpen] = useState(false);

  const [settings, setSettings] = useState<AppSettings>(loadInitialSettings);
  const [settingsLoaded, setSettingsLoaded] = useState(!inTauri);
  const [lastDepsReport, setLastDepsReport] = useState<DependenciesReport | null>(null);
  const [realtimeStatus, setRealtimeStatus] = useState<RealtimeShieldStatus | null>(null);
  const [securityAudit, setSecurityAudit] = useState<SecurityAuditReport | null>(null);
  const [auditLoading, setAuditLoading] = useState(false);
  const [accountStatus, setAccountStatus] = useState<AccountStatus | null>(null);
  const [startupReport, setStartupReport] = useState<StartupListReport | null>(null);
  const [startupLoading, setStartupLoading] = useState(false);
  const [networkReport, setNetworkReport] = useState<NetworkDiagReport | null>(null);
  const [networkLoading, setNetworkLoading] = useState(false);

  const [hardwareReport, setHardwareReport] = useState<HardwareCheckReport | null>(null);
  const [hardwareLoading, setHardwareLoading] = useState(false);
  const [driverReport, setDriverReport] = useState<DriverUpdatesReport | null>(null);
  const [driverLoading, setDriverLoading] = useState(false);
  const [driverInstalling, setDriverInstalling] = useState(false);
  const [driverResult, setDriverResult] = useState<DriverInstallResult | null>(null);

  const [security, setSecurity] = useState<SecurityOverview>({
    level: "amber",
    headline: "Comprobando protección...",
    description: "Verificando motor ClamAV y firmas locales.",
    signaturesUpdatedAt: "Comprobando...",
    signaturesVersion: "Comprobando",
    lastScanAt: "Sin análisis aún",
    threatsBlockedCount: 0,
  });
  const [dependencies, setDependencies] = useState<DependencyStatus[]>([]);
  const [disks, setDisks] = useState<DiskSmartInfo[]>([]);
  const [smartReport, setSmartReport] = useState<SmartReport | null>(null);
  const [cleanupCategories, setCleanupCategories] = useState<CleanupCategory[]>([]);
  const [cleanupAnalyzed, setCleanupAnalyzed] = useState(false);
  const [updatableApps, setUpdatableApps] = useState<UpdatableApp[]>([]);
  const [appsReport, setAppsReport] = useState<AppsScanReport | null>(null);
  const [appsLoading, setAppsLoading] = useState(false);
  const [doctorLogs, setDoctorLogs] = useState<string[]>([]);
  const [quarantine, setQuarantine] = useState<QuarantineItem[]>([]);
  const [history, setHistory] = useState<HistoryEntry[]>([]);
  const [appRelease, setAppRelease] = useState<AppReleaseInfo | null>(null);
  const [releaseBannerDismissed, setReleaseBannerDismissed] = useState(false);
  const [toastMessage, setToastMessage] = useState<string | null>(null);
  const [detectedUsb, setDetectedUsb] = useState<UsbDetectedEvent | null>(null);
  const [isDarkDom, setIsDarkDom] = useState(false);

  const [freshclamState, setFreshclamState] = useState<FreshclamUiState>({
    running: false,
    progress: 0,
    message: "",
    error: null,
    isInitialSetup: false,
  });
  const [platform, setPlatform] = useState<string>(() =>
    typeof navigator !== "undefined" &&
    navigator.userAgent.toLowerCase().includes("linux")
      ? "linux"
      : "windows"
  );
  const [installingDeps, setInstallingDeps] = useState(false);

  const [oneClickState, setOneClickState] = useState<OneClickCheckState>({
    running: false,
    progress: 0,
    currentStep: "",
    stepIndex: 0,
    totalSteps: 4,
    lastCompletedAt: null,
    summary: null,
    lastResult: null,
  });

  const [scanState, setScanState] = useState<ScanState>({
    status: "idle",
    mode: null,
    progress: 0,
    scannedFiles: 0,
    totalEstimatedFiles: 0,
    currentFile: "",
    threatsFound: 0,
    rawLogs: [],
    customPaths: [],
    errorMessage: null,
  });

  const toastTimerRef = useRef<number | null>(null);
  const oneClickHandlerRef = useRef<() => void>(() => {});
  const autoInitialFreshclamTriggeredRef = useRef(false);
  const releaseCheckedRef = useRef(false);
  const historyRef = useRef(history);
  historyRef.current = history;
  const quarantineRef = useRef(quarantine);
  quarantineRef.current = quarantine;

  const showToast = useCallback((msg: string) => {
    setToastMessage(msg);
    if (toastTimerRef.current !== null) window.clearTimeout(toastTimerRef.current);
    toastTimerRef.current = window.setTimeout(() => setToastMessage(null), 4000);
  }, []);

  const applyDependenciesReport = useCallback(
    (
      report: DependenciesReport,
      entries: HistoryEntry[] = historyRef.current,
      qCount: number = quarantineRef.current.length
    ) => {
      if (report.platform) setPlatform(report.platform);
      setLastDepsReport(report);
      setDependencies(report.dependencies);
      setSecurity(buildSecurityFromReport(report, entries, qCount));
    },
    []
  );

  const runInitialSignaturesSetup = useCallback(async () => {
    if (!inTauri) return;
    setFreshclamState({
      running: true,
      progress: 5,
      message: "Descargando firmas antivirus iniciales (ClamAV)...",
      error: null,
      isInitialSetup: true,
    });
    try {
      const report = await updateClamavSignatures();
      const latestHistory = await getHistory().catch(() => historyRef.current);
      setHistory(latestHistory);
      applyDependenciesReport(report, latestHistory);
      setFreshclamState({
        running: false,
        progress: 100,
        message: `Firmas listas (v${report.signaturesVersion}).`,
        error: null,
        isInitialSetup: false,
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setFreshclamState({
        running: false,
        progress: 0,
        message: msg,
        error: msg,
        isInitialSetup: true,
      });
      showToast(`Firmas iniciales pendientes: ${msg}`);
    }
  }, [inTauri, applyDependenciesReport, showToast]);

  // Tema claro por defecto / oscuro / sistema
  useEffect(() => {
    const root = document.documentElement;
    const media = window.matchMedia("(prefers-color-scheme: dark)");
    const apply = () => {
      const dark =
        settings.theme === "dark" || (settings.theme === "system" && media.matches);
      root.classList.toggle("dark", dark);
      setIsDarkDom(dark);
    };
    apply();
    if (settings.theme === "system") media.addEventListener("change", apply);
    try {
      localStorage.setItem(THEME_STORAGE_KEY, settings.theme);
      localStorage.setItem(SETTINGS_STORAGE_KEY, JSON.stringify(settings));
    } catch {
      // Sin almacenamiento local
    }
    return () => media.removeEventListener("change", apply);
  }, [settings]);

  useEffect(() => {
    return () => {
      if (toastTimerRef.current !== null) window.clearTimeout(toastTimerRef.current);
    };
  }, []);

  // Hidratación inicial y suscripción a eventos Tauri v2
  useEffect(() => {
    if (!inTauri) return;
    let disposed = false;

    const hydrate = async () => {
      const [
        settingsRes,
        quarantineRes,
        historyRes,
        depsRes,
        metricsRes,
        smartRes,
        hwRes,
        realtimeRes,
        auditRes,
        accountRes,
        updRes,
      ] = await Promise.allSettled([
        getSettings(),
        listQuarantine(),
        getHistory(),
        checkDependencies(),
        getSystemMetrics(),
        getCachedSmartReport(),
        getCachedHardwareReport(),
        getRealtimeShieldStatus(),
        getSecurityAudit(),
        getAccountStatus(),
        getAppUpdateStatus(),
      ]);

      if (disposed) return;
      if (settingsRes.status === "fulfilled") {
        setSettings(normalizeSettings(settingsRes.value));
      }
      setSettingsLoaded(true);

      const loadedQ = quarantineRes.status === "fulfilled" ? quarantineRes.value : [];
      if (quarantineRes.status === "fulfilled") setQuarantine(loadedQ);

      const loadedH = historyRes.status === "fulfilled" ? historyRes.value : [];
      if (historyRes.status === "fulfilled") setHistory(loadedH);

      if (depsRes.status === "fulfilled") {
        applyDependenciesReport(depsRes.value, loadedH, loadedQ.length);
      }
      if (metricsRes.status === "fulfilled") setMetrics(metricsRes.value);
      if (realtimeRes.status === "fulfilled") setRealtimeStatus(realtimeRes.value);
      if (auditRes.status === "fulfilled") setSecurityAudit(auditRes.value);
      if (accountRes.status === "fulfilled") setAccountStatus(accountRes.value);
      if (hwRes.status === "fulfilled" && hwRes.value) setHardwareReport(hwRes.value);
      if (updRes.status === "fulfilled" && updRes.value) setAppRelease(updRes.value);

      if (smartRes.status === "fulfilled" && smartRes.value) {
        const rep = smartRes.value;
        setSmartReport(rep);
        setDisks(rep.disks);
        setDoctorLogs((prev) => appendLimitedLogs(prev, rep.rawLogs));
        setMetrics((prev) => ({
          ...prev,
          smartSummaryLevel: rep.overallLevel,
          smartSummaryText: rep.summaryText,
        }));
      }
    };

    let metricsInterval: number | null = null;
    const pollMetrics = () => {
      void getSystemMetrics()
        .then((m) => {
          if (!disposed) setMetrics(m);
        })
        .catch(() => {});
    };
    const stopMetrics = () => {
      if (metricsInterval !== null) {
        window.clearInterval(metricsInterval);
        metricsInterval = null;
      }
    };
    const startMetrics = () => {
      if (metricsInterval !== null || document.hidden) return;
      pollMetrics();
      metricsInterval = window.setInterval(pollMetrics, 4000);
    };
    const onVisibility = () => {
      if (document.hidden) stopMetrics();
      else startMetrics();
    };
    document.addEventListener("visibilitychange", onVisibility);
    startMetrics();

    const unlisteners: Array<() => void> = [];
    const register = async () => {
      const fns = await Promise.all([
        onScanProgress((ev) => {
          if (disposed) return;
          setScanState((prev) => ({
            ...prev,
            status: ev.status,
            mode: ev.mode,
            progress: ev.progress,
            scannedFiles: ev.scannedFiles,
            totalEstimatedFiles: ev.totalEstimatedFiles,
            currentFile: ev.currentFile,
            threatsFound: ev.threatsFound,
            rawLogs: appendLimitedLogs(prev.rawLogs, ev.logLines),
            errorMessage: ev.status === "error" ? ev.summary : null,
          }));
          if (ev.quarantinedItems.length > 0) {
            setQuarantine((prev) => {
              const seen = new Set(prev.map((q) => q.id));
              return [...ev.quarantinedItems.filter((q) => !seen.has(q.id)), ...prev];
            });
          }
          if (ev.status !== "running") {
            void getHistory().then((h) => !disposed && setHistory(h)).catch(() => {});
            void listQuarantine().then((q) => !disposed && setQuarantine(q)).catch(() => {});
            if (ev.summary) showToast(ev.summary);
          }
        }),
        onFreshclamProgress((ev) => {
          if (disposed) return;
          setFreshclamState((prev) => ({
            ...prev,
            running: ev.stage === "starting" || ev.stage === "downloading",
            progress: ev.progress,
            message: ev.message,
            error: ev.stage === "error" ? ev.message : null,
          }));
          if (ev.stage === "completed") {
            setSecurity((prev) => ({
              ...prev,
              signaturesVersion: ev.signaturesVersion ?? prev.signaturesVersion,
              signaturesUpdatedAt: ev.signaturesUpdatedAt ?? prev.signaturesUpdatedAt,
              usingSystemFallback: false,
            }));
            void getHistory().then((h) => !disposed && setHistory(h)).catch(() => {});
          }
        }),
        onAppUpdateStatus((info) => {
          if (!disposed) {
            setAppRelease(info);
            if (info.updateAvailable) setReleaseBannerDismissed(false);
          }
        }),
        onAutopilotStatusChanged((summary) => {
          if (!disposed) {
            setSettings((prev) => ({ ...prev, lastAutoMaintenanceSummary: summary }));
            void getHistory().then((h) => !disposed && setHistory(h)).catch(() => {});
            showToast(summary);
          }
        }),
        onUsbDetected((ev) => {
          if (!disposed) {
            setDetectedUsb(ev);
            showToast(`USB detectado: ${ev.name} (protegiendo automáticamente)`);
          }
        }),
        onOneClickProgress((ev) => {
          if (!disposed) {
            setOneClickState((prev) => ({
              ...prev,
              running: ev.running,
              progress: ev.progress,
              currentStep: ev.currentStep,
              stepIndex: ev.stepIndex,
              totalSteps: ev.totalSteps,
            }));
          }
        }),
        onTrayQuickCheck(() => {
          if (!disposed) {
            setActiveTab("inicio");
            oneClickHandlerRef.current();
          }
        }),
        onRealtimeShieldStatus((st) => {
          if (!disposed) setRealtimeStatus(st);
        }),
        onRealtimeThreatDetected((ev) => {
          if (!disposed) {
            showToast(`Amenaza aislada automáticamente (${ev.threatName}).`);
            void getHistory().then((h) => !disposed && setHistory(h)).catch(() => {});
            void listQuarantine().then((q) => !disposed && setQuarantine(q)).catch(() => {});
          }
        }),
        onTrayShieldToggled(() => {
          if (!disposed) {
            void getRealtimeShieldStatus()
              .then((st) => !disposed && setRealtimeStatus(st))
              .catch(() => {});
          }
        }),
        onAuthStateChanged((st) => {
          if (!disposed) setAccountStatus(st);
        }),
      ]);
      if (disposed) {
        fns.forEach((u) => u());
        return;
      }
      unlisteners.push(...fns);
    };

    void register().then(() => {
      if (!disposed) void hydrate();
    });

    return () => {
      disposed = true;
      stopMetrics();
      document.removeEventListener("visibilitychange", onVisibility);
      unlisteners.forEach((u) => u());
    };
  }, [inTauri, applyDependenciesReport, showToast]);

  // Comprobación inicial de release & firmas solo tras aceptar EULA
  useEffect(() => {
    if (!inTauri || !settingsLoaded || !settings.eulaAccepted) return;
    if (!releaseCheckedRef.current) {
      releaseCheckedRef.current = true;
      void checkAppRelease().then((r) => setAppRelease(r)).catch(() => {});
    }
    if (!lastDepsReport || autoInitialFreshclamTriggeredRef.current) return;
    const hasClam = lastDepsReport.dependencies.some((d) => d.id === "clamscan" && d.installed);
    const hasFresh = lastDepsReport.dependencies.some((d) => d.id === "freshclam" && d.installed);
    if (
      hasClam &&
      hasFresh &&
      (lastDepsReport.localSignaturesAvailable === false || !lastDepsReport.signaturesAvailable)
    ) {
      autoInitialFreshclamTriggeredRef.current = true;
      void runInitialSignaturesSetup();
    }
  }, [inTauri, settingsLoaded, settings.eulaAccepted, lastDepsReport, runInitialSignaturesSetup]);

  const persistSettingsUpdate = async (next: AppSettings) => {
    setSettings(next);
    if (inTauri) {
      try {
        await saveSettings(next);
      } catch (err) {
        showToast(`Error guardando ajustes: ${err instanceof Error ? err.message : String(err)}`);
      }
    }
  };

  const handleChangeTheme = (theme: ThemeMode) => {
    void persistSettingsUpdate({ ...settings, theme });
  };

  const handleUpdateSettingField = (patch: Partial<AppSettings>) => {
    void persistSettingsUpdate({ ...settings, ...patch });
  };

  const handleToggleUsbShield = () => {
    const nextEnabled = !settings.usbShield;
    setSettings({ ...settings, usbShield: nextEnabled });
    if (inTauri) {
      void setUsbShield(nextEnabled)
        .then((saved) => {
          setSettings(normalizeSettings(saved));
          showToast(`Escudo USB ${nextEnabled ? "activado" : "desactivado"}.`);
        })
        .catch((err) =>
          showToast(`Error Escudo USB: ${err instanceof Error ? err.message : String(err)}`)
        );
    }
  };

  const handleToggleRealtimeShield = async () => {
    const next = !(realtimeStatus?.enabled ?? settings.realtimeShieldEnabled);
    if (!inTauri) {
      setSettings((p) => ({ ...p, realtimeShieldEnabled: next }));
      return;
    }
    try {
      const st = await setRealtimeShieldEnabled(next);
      setRealtimeStatus(st);
      setSettings((p) => ({ ...p, realtimeShieldEnabled: next }));
      showToast(`Escudo en Tiempo Real ${next ? "activado" : "pausado"}.`);
    } catch (err) {
      showToast(`Error cambiando Escudo: ${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const handleNavigate = (tab: NavTab, subTab?: DoctorPcTab) => {
    setActiveTab(tab);
    if (tab === "mantenimiento" && subTab) {
      setDoctorTab(subTab);
      if (subTab === "startup" && !startupReport) void handleRefreshStartup();
      if (subTab === "network") {
        if (!networkReport) void handleRunNetworkDiag();
        if (!securityAudit) void handleRefreshAudit();
      }
      if (subTab === "drivers" && !driverReport) void handleCheckDrivers();
    }
  };

  const handleRefreshAudit = async () => {
    if (!inTauri) return;
    setAuditLoading(true);
    try {
      setSecurityAudit(await getSecurityAudit());
    } catch (err) {
      showToast(`Error en auditoría: ${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setAuditLoading(false);
    }
  };

  const handleRunHardwareCheck = async () => {
    if (!inTauri) return;
    setHardwareLoading(true);
    try {
      const rep = await runHardwareCheck(false);
      setHardwareReport(rep);
      void getHistory().then(setHistory).catch(() => {});
      void getCachedSmartReport().then((s) => {
        if (s) {
          setSmartReport(s);
          setDisks(s.disks);
        }
      }).catch(() => {});
      showToast(
        rep.hasIssues
          ? `Chequeo completado con ${rep.issuesList.length} aviso(s).`
          : "Hardware verificado: los 7 bloques están correctos."
      );
    } catch (err) {
      showToast(`Error en chequeo de hardware: ${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setHardwareLoading(false);
    }
  };

  const handleCheckDrivers = async () => {
    if (!inTauri) return;
    setDriverLoading(true);
    setDriverResult(null);
    try {
      const rep = await checkDriverUpdates();
      setDriverReport(rep);
      setDoctorLogs((prev) => appendLimitedLogs(prev, rep.rawLogs));
    } catch (err) {
      showToast(`Error consultando drivers: ${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setDriverLoading(false);
    }
  };

  const handleInstallDrivers = async (ids: string[], includeCritical: boolean) => {
    if (!inTauri || ids.length === 0) return;
    setDriverInstalling(true);
    setDriverResult(null);
    try {
      const res = await installSafeDrivers(ids, includeCritical);
      setDriverResult(res);
      setDoctorLogs((prev) => appendLimitedLogs(prev, res.rawLogs));
      showToast(res.message);
      void getHistory().then(setHistory).catch(() => {});
      void checkDriverUpdates().then(setDriverReport).catch(() => {});
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setDriverResult({
        success: false,
        restorePointCreated: false,
        installedIds: [],
        blockedIds: [],
        message: msg,
        rawLogs: [],
      });
      showToast(msg);
    } finally {
      setDriverInstalling(false);
    }
  };

  const handleOpenSystemRestore = async () => {
    if (!inTauri) return;
    try {
      showToast(await openSystemRestore());
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err));
    }
  };

  const handleRunWeeklyMaintenance = async () => {
    if (!inTauri) return;
    try {
      const summary = await runWeeklyMaintenanceNow();
      if (summary) {
        setSettings((p) => ({ ...p, lastAutoMaintenanceSummary: summary }));
        void getHistory().then(setHistory).catch(() => {});
        showToast(summary);
      }
    } catch (err) {
      showToast(`Error en mantenimiento: ${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const handleExportReport = async () => {
    if (!inTauri) return;
    try {
      const res = await exportTechnicianReport();
      if (res.saved && res.path) showToast(`Informe guardado en ${res.path}`);
    } catch (err) {
      showToast(`Error exportando informe: ${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const handleQuickAuditAction = async (actionId: string) => {
    switch (actionId) {
      case "enable_realtime_shield":
        if (!realtimeStatus?.enabled) await handleToggleRealtimeShield();
        break;
      case "enable_usb_shield":
        if (!settings.usbShield) handleToggleUsbShield();
        break;
      case "update_signatures":
        await handleUpdateSignatures();
        break;
      case "install_dependencies":
        await handleInstallMissingDependencies();
        break;
      case "run_quick_scan":
        setActiveTab("proteccion");
        await handleStartScan("quick");
        break;
      default:
        break;
    }
    await handleRefreshAudit();
  };

  const handleRefreshStartup = async () => {
    if (!inTauri) return;
    setStartupLoading(true);
    try {
      setStartupReport(await listStartupItems());
    } catch (err) {
      showToast(`Error leyendo inicio: ${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setStartupLoading(false);
    }
  };

  const handleToggleStartupItem = async (id: string, enabled: boolean) => {
    try {
      setStartupReport(await setStartupItemEnabled(id, enabled));
    } catch (err) {
      showToast(`Error actualizando inicio: ${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const handleRunNetworkDiag = async () => {
    if (!inTauri) return;
    setNetworkLoading(true);
    try {
      setNetworkReport(await runNetworkDiagnostics());
    } catch (err) {
      showToast(`Error diagnóstico de red: ${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setNetworkLoading(false);
    }
  };

  const handleAcceptEula = async () => {
    const nextSettings: AppSettings = {
      ...settings,
      autoStartEnabled: true,
      startMinimized: true,
      eulaAccepted: true,
      eulaVersion: BRANDING.version,
      eulaAcceptedAt: formatCurrentTimestamp(),
    };
    await persistSettingsUpdate(nextSettings);
    if (inTauri) {
      try {
        setSettings(normalizeSettings(await setAutostartEnabled(true)));
      } catch {
        // Configurable después en Ajustes
      }
    }
    showToast("Protección automática activada.");
  };

  const handleRunOneClickCheck = useCallback(async () => {
    if (oneClickState.running || !inTauri) return;
    setOneClickState({
      running: true,
      progress: 5,
      currentStep: "Fase 1/4 · Virus y amenazas...",
      stepIndex: 1,
      totalSteps: 4,
      lastCompletedAt: null,
      summary: null,
      lastResult: null,
    });
    try {
      const result = await runOneClickCheck();
      setMetrics(result.metrics);
      setSmartReport(result.smartReport);
      setDisks(result.smartReport.disks);
      setCleanupCategories(result.cleanupReport.categories);
      setCleanupAnalyzed(true);
      setHardwareReport(result.hardwareReport);
      setNetworkReport(result.networkReport);
      setSecurityAudit(result.auditReport);
      setDoctorLogs((prev) =>
        appendLimitedLogs(prev, [
          ...result.smartReport.rawLogs,
          ...result.cleanupReport.rawLogs,
        ])
      );
      void getHistory().then(setHistory).catch(() => {});
      void listQuarantine().then((q) => {
        setQuarantine(q);
        setSecurity((prev) => ({
          ...prev,
          lastScanAt: result.completedAt,
          threatsBlockedCount: q.length,
        }));
      }).catch(() => {});

      setOneClickState({
        running: false,
        progress: 100,
        currentStep: "Revisión completada",
        stepIndex: 4,
        totalSteps: 4,
        lastCompletedAt: result.completedAt,
        summary: result.summary,
        lastResult: result,
      });
      showToast("Revisión Inteligente completada.");
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setOneClickState((prev) => ({ ...prev, running: false, currentStep: msg }));
      showToast(msg);
    }
  }, [oneClickState.running, inTauri, showToast]);

  oneClickHandlerRef.current = () => {
    void handleRunOneClickCheck();
  };

  const handleRecheckDependencies = async () => {
    if (!inTauri) return;
    try {
      applyDependenciesReport(await checkDependencies());
      showToast("Herramientas verificadas.");
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err));
    }
  };

  const handleInstallMissingDependencies = async () => {
    if (installingDeps || !inTauri) return;
    setInstallingDeps(true);
    try {
      const res = await installMissingDependencies();
      const latestH = await getHistory().catch(() => historyRef.current);
      setHistory(latestH);
      applyDependenciesReport(res.report, latestH);
      showToast(res.message);
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err));
    } finally {
      setInstallingDeps(false);
    }
  };

  const handleStartScan = async (mode: ScanMode, customPaths?: string[]) => {
    if (!inTauri) return;
    const targets =
      customPaths && customPaths.length > 0 ? customPaths : scanState.customPaths;
    setScanState((prev) => ({
      ...prev,
      status: "running",
      mode,
      progress: 2,
      scannedFiles: 0,
      totalEstimatedFiles: 0,
      currentFile: "Cargando firmas antivirus...",
      threatsFound: 0,
      errorMessage: null,
    }));
    try {
      await startScan(mode, targets);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setScanState((prev) => ({
        ...prev,
        status: "error",
        progress: 0,
        errorMessage: msg,
      }));
      showToast(msg);
    }
  };

  const handleCancelScan = async () => {
    if (!inTauri) return;
    try {
      await cancelScan();
      showToast("Deteniendo análisis...");
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err));
    }
  };

  const handleUpdateSignatures = async () => {
    if (!inTauri) return;
    setFreshclamState({
      running: true,
      progress: 5,
      message: "Sincronizando firmas antivirus...",
      error: null,
      isInitialSetup: false,
    });
    try {
      const report = await updateClamavSignatures();
      const latestH = await getHistory().catch(() => historyRef.current);
      setHistory(latestH);
      applyDependenciesReport(report, latestH);
      setFreshclamState({
        running: false,
        progress: 100,
        message: `Firmas actualizadas (v${report.signaturesVersion}).`,
        error: null,
        isInitialSetup: false,
      });
      showToast(`Firmas actualizadas (v${report.signaturesVersion}).`);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setFreshclamState({ running: false, progress: 0, message: msg, error: msg });
      showToast(msg);
    }
  };

  const handleRefreshSmart = async () => {
    if (!inTauri) return;
    try {
      const rep = await getSmartHealth(true);
      setSmartReport(rep);
      setDisks(rep.disks);
      setDoctorLogs((prev) => appendLimitedLogs(prev, rep.rawLogs));
      setMetrics((prev) => ({
        ...prev,
        smartSummaryLevel: rep.overallLevel,
        smartSummaryText: rep.summaryText,
      }));
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err));
    }
  };

  const handleAnalyzeCleanup = async () => {
    if (!inTauri) return;
    try {
      const rep = await analyzeCleanup();
      setCleanupCategories(rep.categories);
      setCleanupAnalyzed(true);
      setDoctorLogs((prev) => appendLimitedLogs(prev, rep.rawLogs));
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err));
    }
  };

  const handleExecuteCleanup = async (): Promise<CleanupExecutionReport | null> => {
    if (!inTauri) return null;
    const ids = cleanupCategories.filter((c) => c.selected).map((c) => c.id);
    if (ids.length === 0) return null;
    try {
      const res = await executeCleanup(ids);
      setCleanupCategories(res.categories);
      setDoctorLogs((prev) => appendLimitedLogs(prev, res.rawLogs));
      void getSystemMetrics().then(setMetrics).catch(() => {});
      void getHistory().then(setHistory).catch(() => {});
      showToast(`Liberados ${res.freedMb.toFixed(1)} MB.`);
      return res;
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err));
      return null;
    }
  };

  const handleRefreshApps = async () => {
    if (!inTauri) return;
    setAppsLoading(true);
    try {
      const rep = await listUpgradableApps();
      setAppsReport(rep);
      setUpdatableApps(rep.apps);
      setDoctorLogs((prev) => appendLimitedLogs(prev, rep.rawLogs));
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err));
    } finally {
      setAppsLoading(false);
    }
  };

  const runAppsUpgrade = async (ids: string[], upgradeAll: boolean) => {
    if (!inTauri || ids.length === 0) return;
    const set = new Set(ids);
    setUpdatableApps((prev) =>
      prev.map((a) => (set.has(a.id) ? { ...a, status: "updating", errorMessage: null } : a))
    );
    try {
      const res = await upgradeApps(ids, upgradeAll);
      const okSet = new Set(res.upgradedIds);
      const failSet = new Set(res.failedIds);
      setUpdatableApps((prev) =>
        prev.map((a) =>
          okSet.has(a.id)
            ? { ...a, currentVersion: a.latestVersion, status: "updated" }
            : failSet.has(a.id)
              ? { ...a, status: res.requiresManualAction ? "pending" : "error", errorMessage: res.message }
              : a
        )
      );
      if (res.assistedCommand) {
        setAppsReport((prev) =>
          prev ? { ...prev, assistedCommand: res.assistedCommand } : prev
        );
      }
      setDoctorLogs((prev) => appendLimitedLogs(prev, res.rawLogs));
      void getHistory().then(setHistory).catch(() => {});
      showToast(res.message);
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err));
    }
  };

  const handleCheckAppRelease = async (): Promise<AppReleaseInfo | null> => {
    if (!inTauri) return null;
    const info = await checkAppRelease();
    setAppRelease(info);
    setReleaseBannerDismissed(false);
    showToast(info.statusMessage);
    return info;
  };

  const handleDownloadAndVerifyUpdate = async (): Promise<AppReleaseInfo | null> => {
    if (!inTauri) return null;
    const info = await downloadAndVerifyAppUpdate();
    setAppRelease(info);
    showToast(info.statusMessage);
    return info;
  };

  const handleApplyVerifiedUpdate = async (): Promise<string | null> => {
    if (!inTauri) return null;
    const msg = await applyVerifiedUpdate(true);
    showToast(msg);
    return msg;
  };

  const handleRestoreQuarantine = async (id: string) => {
    if (!inTauri) return;
    try {
      const restored = await restoreQuarantineItem(id);
      setQuarantine((prev) => prev.filter((item) => item.id !== id));
      showToast(`"${restored.fileName}" restaurado.`);
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err));
    }
  };

  const handleDeleteQuarantine = async (id: string) => {
    if (!inTauri) return;
    try {
      const deleted = await deleteQuarantineItem(id);
      setQuarantine((prev) => prev.filter((item) => item.id !== id));
      showToast(`"${deleted.fileName}" eliminado definitivamente.`);
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err));
    }
  };

  const handleRunEicarTest = async (): Promise<EicarTestResult | null> => {
    if (!inTauri) return null;
    const result = await runEicarVerification();
    setScanState((prev) => ({
      ...prev,
      rawLogs: appendLimitedLogs(prev.rawLogs, result.rawLogs),
    }));
    void listQuarantine().then(setQuarantine).catch(() => {});
    void getHistory().then(setHistory).catch(() => {});
    showToast(result.message);
    return result;
  };

  const hardwareAlertLevel: HealthLevel =
    hardwareReport?.overallLevel === "rose" || smartReport?.overallLevel === "rose"
      ? "rose"
      : hardwareReport?.overallLevel === "amber" || smartReport?.overallLevel === "amber"
        ? "amber"
        : "emerald";

  const currentHeader = TAB_HEADER[activeTab];
  const showOnboardingEula = settingsLoaded && !settings.eulaAccepted;

  return (
    <div className="flex h-screen overflow-hidden bg-[#F8FAFC] text-slate-900 dark:bg-slate-950 dark:text-slate-100">
      <Sidebar
        activeTab={activeTab}
        onSelectTab={(t) => {
          setActiveTab(t);
          if (t === "ajustes") setExpandAdvancedSettings(false);
        }}
        quarantineCount={quarantine.length}
        hardwareAlertLevel={hardwareAlertLevel}
        realtimeActive={realtimeStatus?.enabled ?? false}
        accountStatus={accountStatus}
        onOpenAccountSettings={() => {
          setExpandAdvancedSettings(false);
          setActiveTab("ajustes");
        }}
        onOpenSupport={() => setSupportOpen(true)}
        onOpenPrivacy={() => setEulaReviewOpen(true)}
      />

      <div className="flex min-w-0 flex-1 flex-col">
        {/* Barra superior fina y contextual */}
        <header className="flex shrink-0 items-center justify-between gap-4 border-b border-slate-200/90 bg-white/90 px-6 py-3 backdrop-blur-xs dark:border-slate-800/90 dark:bg-slate-900/85">
          <div className="min-w-0">
            <h2 className="truncate text-base font-extrabold tracking-tight text-slate-900 dark:text-white">
              {currentHeader.title}
            </h2>
            <p className="truncate text-[11px] text-slate-500 dark:text-slate-400">
              {currentHeader.subtitle}
            </p>
          </div>

          <div className="flex shrink-0 items-center gap-2">
            {/* Pastilla en vivo de Piloto Automático */}
            <div className="hidden items-center gap-1.5 rounded-full border border-emerald-200 bg-emerald-50 px-3 py-1.5 text-[11px] font-bold text-emerald-700 sm:inline-flex dark:border-emerald-500/30 dark:bg-emerald-500/10 dark:text-emerald-300">
              <span
                className={`h-2 w-2 rounded-full ${
                  settings.autopilotEnabled
                    ? "bg-emerald-500 animate-pulse"
                    : "bg-slate-400"
                }`}
              />
              {settings.autopilotEnabled ? "Piloto Automático" : "Manual"}
            </div>

            {/* Botón directo de ayuda y teléfono */}
            <button
              type="button"
              onClick={() => setSupportOpen(true)}
              className="inline-flex items-center gap-1.5 rounded-full border border-blue-200 bg-blue-50 px-3 py-1.5 text-[11px] font-bold text-blue-700 transition hover:bg-blue-100 dark:border-blue-500/35 dark:bg-blue-500/15 dark:text-blue-300"
            >
              <Phone className="h-3.5 w-3.5" />
              <span className="hidden md:inline">¿Necesitas ayuda?</span> {BRANDING.phoneDisplay}
            </button>

            <button
              type="button"
              onClick={() => handleChangeTheme(isDarkDom ? "light" : "dark")}
              aria-label="Cambiar tema claro u oscuro"
              className="flex h-8 w-8 items-center justify-center rounded-full border border-slate-200 bg-slate-100 text-slate-600 transition hover:bg-slate-200 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200"
            >
              {isDarkDom ? <Sun className="h-4 w-4 text-amber-400" /> : <Moon className="h-4 w-4" />}
            </button>
          </div>
        </header>

        <main className="flex-1 overflow-y-auto p-6">
          <div className="mx-auto max-w-5xl space-y-5">
            {/* Aviso discreto de actualización verificada por SHA-256 */}
            {appRelease?.updateAvailable && !releaseBannerDismissed && (
              <div className="flex flex-col gap-3 rounded-2xl border border-blue-200 bg-blue-50 p-3.5 shadow-xs sm:flex-row sm:items-center sm:justify-between dark:border-blue-500/35 dark:bg-blue-500/12">
                <div className="flex items-center gap-3">
                  <ArrowUpCircle className="h-5 w-5 shrink-0 text-blue-600 dark:text-blue-400" />
                  <p className="text-xs font-semibold text-slate-800 dark:text-slate-100">
                    {appRelease.updateStatus === "ready"
                      ? `DTV Care v${appRelease.latestVersion} descargada y verificada por SHA-256. Lista para instalar.`
                      : `Nueva versión disponible: DTV Care v${appRelease.latestVersion} (con verificación SHA-256).`}
                  </p>
                </div>
                <div className="flex shrink-0 items-center gap-2">
                  {appRelease.updateStatus === "ready" ? (
                    <button
                      type="button"
                      onClick={() => void handleApplyVerifiedUpdate()}
                      className="rounded-xl bg-blue-600 px-3 py-1.5 text-xs font-bold text-white hover:bg-blue-500"
                    >
                      Actualizar ahora
                    </button>
                  ) : (
                    <button
                      type="button"
                      onClick={() => void handleDownloadAndVerifyUpdate()}
                      className="rounded-xl bg-blue-600 px-3 py-1.5 text-xs font-bold text-white hover:bg-blue-500"
                    >
                      Descargar y verificar
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={() => setReleaseBannerDismissed(true)}
                    aria-label="Ocultar aviso"
                    className="rounded-lg p-1 text-slate-500 hover:bg-slate-200/70 dark:hover:bg-slate-800"
                  >
                    <X className="h-4 w-4" />
                  </button>
                </div>
              </div>
            )}

            {/* Aviso USB conectado */}
            {detectedUsb && (
              <div className="flex flex-col gap-3 rounded-2xl border border-emerald-200 bg-emerald-50 p-3.5 sm:flex-row sm:items-center sm:justify-between dark:border-emerald-500/35 dark:bg-emerald-500/12">
                <div className="flex items-center gap-3">
                  <Usb className="h-5 w-5 shrink-0 text-emerald-600 dark:text-emerald-400" />
                  <p className="text-xs font-semibold text-slate-800 dark:text-slate-100">
                    USB conectado: <strong>{detectedUsb.name}</strong> ({detectedUsb.mountPoint})
                  </p>
                </div>
                <div className="flex shrink-0 items-center gap-2">
                  <button
                    type="button"
                    onClick={() => {
                      const p = detectedUsb.mountPoint;
                      setDetectedUsb(null);
                      setActiveTab("proteccion");
                      setScanState((prev) => ({
                        ...prev,
                        customPaths: Array.from(new Set([...prev.customPaths, p])),
                      }));
                      void handleStartScan("custom", [p]);
                    }}
                    className="inline-flex items-center gap-1 rounded-xl bg-emerald-600 px-3 py-1.5 text-xs font-bold text-white hover:bg-emerald-500"
                  >
                    <ScanSearch className="h-3.5 w-3.5" />
                    Escanear ahora
                  </button>
                  <button
                    type="button"
                    onClick={() => setDetectedUsb(null)}
                    className="rounded-lg p-1 text-slate-500 hover:bg-slate-200/70"
                  >
                    <X className="h-4 w-4" />
                  </button>
                </div>
              </div>
            )}

            {activeTab === "inicio" && (
              <InicioView
                security={security}
                securityAudit={securityAudit}
                realtimeStatus={realtimeStatus ?? EMPTY_REALTIME}
                hardwareReport={hardwareReport}
                driverReport={driverReport}
                autopilotEnabled={settings.autopilotEnabled}
                dependencies={dependencies}
                platform={platform}
                freshclamState={freshclamState}
                installingDeps={installingDeps}
                oneClickState={oneClickState}
                onRunOneClickCheck={() => void handleRunOneClickCheck()}
                onToggleRealtimeShield={() => void handleToggleRealtimeShield()}
                onQuickAuditAction={handleQuickAuditAction}
                onRecheckDependencies={handleRecheckDependencies}
                onInstallMissingDependencies={handleInstallMissingDependencies}
                onUpdateSignatures={handleUpdateSignatures}
                onRetryInitialSetup={() => void runInitialSignaturesSetup()}
                onNavigate={handleNavigate}
                onOpenSupport={() => setSupportOpen(true)}
              />
            )}

            {activeTab === "proteccion" && (
              <AntivirusView
                security={security}
                scanState={scanState}
                freshclamState={freshclamState}
                onStartScan={handleStartScan}
                onCancelScan={handleCancelScan}
                onUpdateSignatures={handleUpdateSignatures}
                onAddCustomPaths={(paths) =>
                  setScanState((prev) => ({
                    ...prev,
                    customPaths: Array.from(new Set([...prev.customPaths, ...paths])),
                  }))
                }
                onRemoveCustomPath={(p) =>
                  setScanState((prev) => ({
                    ...prev,
                    customPaths: prev.customPaths.filter((item) => item !== p),
                  }))
                }
                onClearCustomPaths={() =>
                  setScanState((prev) => ({ ...prev, customPaths: [] }))
                }
                realtimeStatus={realtimeStatus}
                onToggleRealtimeShield={() => void handleToggleRealtimeShield()}
                onOpenAdvancedSettings={() => {
                  setExpandAdvancedSettings(true);
                  setActiveTab("ajustes");
                }}
              />
            )}

            {activeTab === "mantenimiento" && (
              <DoctorPcView
                hardwareReport={hardwareReport}
                hardwareLoading={hardwareLoading}
                onRunHardwareCheck={handleRunHardwareCheck}
                onExportReport={handleExportReport}
                driverReport={driverReport}
                driverLoading={driverLoading}
                driverInstalling={driverInstalling}
                driverResult={driverResult}
                technicianUnlockCriticalDrivers={settings.technicianUnlockCriticalDrivers}
                onCheckDrivers={handleCheckDrivers}
                onInstallDrivers={handleInstallDrivers}
                onOpenSystemRestore={handleOpenSystemRestore}
                disks={disks}
                smartReport={smartReport}
                cleanupCategories={cleanupCategories}
                cleanupAnalyzed={cleanupAnalyzed}
                updatableApps={updatableApps}
                appsReport={appsReport}
                appsLoading={appsLoading}
                lastAutoMaintenanceSummary={settings.lastAutoMaintenanceSummary}
                onRunWeeklyMaintenance={handleRunWeeklyMaintenance}
                techLogs={doctorLogs}
                onRefreshSmart={handleRefreshSmart}
                onAnalyzeCleanup={handleAnalyzeCleanup}
                onToggleCleanupCategory={(id) =>
                  setCleanupCategories((prev) =>
                    prev.map((c) => (c.id === id ? { ...c, selected: !c.selected } : c))
                  )
                }
                onExecuteCleanup={handleExecuteCleanup}
                onRefreshApps={handleRefreshApps}
                onUpdateSingleApp={(id) => runAppsUpgrade([id], false)}
                onUpdateSelectedApps={(ids) => runAppsUpgrade(ids, false)}
                onUpdateAllApps={() =>
                  runAppsUpgrade(
                    updatableApps.filter((a) => a.status === "pending").map((a) => a.id),
                    true
                  )
                }
                historicalFreedMb={settings.totalFreedBytes / (1024 * 1024)}
                totalCleanupsCount={settings.totalCleanupsCount}
                startupReport={startupReport}
                startupLoading={startupLoading}
                onRefreshStartup={handleRefreshStartup}
                onToggleStartupItem={handleToggleStartupItem}
                networkReport={networkReport}
                networkLoading={networkLoading}
                onRunNetworkDiag={handleRunNetworkDiag}
                securityAudit={securityAudit}
                auditLoading={auditLoading}
                onRefreshAudit={handleRefreshAudit}
                onQuickAuditAction={handleQuickAuditAction}
                activeSubTab={doctorTab}
                onChangeSubTab={(t) => handleNavigate("mantenimiento", t)}
              />
            )}

            {activeTab === "actividad" && (
              <ActividadView
                activeSubTab={actividadTab}
                onChangeSubTab={setActividadTab}
                entries={history}
                quarantineItems={quarantine}
                onRestoreQuarantine={handleRestoreQuarantine}
                onDeleteQuarantine={handleDeleteQuarantine}
              />
            )}

            {activeTab === "ajustes" && (
              <AjustesView
                key={expandAdvancedSettings ? "adv-open" : "adv-closed"}
                settings={settings}
                appRelease={appRelease}
                accountStatus={accountStatus}
                realtimeStatus={realtimeStatus}
                initialExpandAdvanced={expandAdvancedSettings}
                onChangeTheme={handleChangeTheme}
                onSettingsChanged={(st) => setSettings(normalizeSettings(st))}
                onAccountChanged={setAccountStatus}
                onUpdateSettingField={handleUpdateSettingField}
                onToggleUsbShield={handleToggleUsbShield}
                onToggleRealtimeShield={() => void handleToggleRealtimeShield()}
                onCheckAppRelease={handleCheckAppRelease}
                onDownloadAndVerifyUpdate={handleDownloadAndVerifyUpdate}
                onApplyVerifiedUpdate={handleApplyVerifiedUpdate}
                onRunWeeklyMaintenance={handleRunWeeklyMaintenance}
                onRunEicarTest={handleRunEicarTest}
                onUpdateSignatures={handleUpdateSignatures}
                onOpenEulaReview={() => setEulaReviewOpen(true)}
              />
            )}
          </div>
        </main>
      </div>

      <EulaModal
        open={showOnboardingEula || eulaReviewOpen}
        mode={showOnboardingEula ? "onboarding" : "review"}
        acceptedAt={settings.eulaAcceptedAt}
        eulaVersion={settings.eulaVersion || BRANDING.version}
        onAccept={handleAcceptEula}
        onExit={exitApp}
        onClose={() => setEulaReviewOpen(false)}
      />

      <SupportModal
        open={supportOpen}
        onClose={() => setSupportOpen(false)}
        reportData={{
          security,
          metrics: getMetricsSnapshot(),
          dependencies,
          disks,
          quarantine,
          history,
          usbShield: settings.usbShield,
          securityAudit,
          realtimeStatus,
          networkReport,
          startupReport,
          accountStatus,
          hardwareReport,
          driverReport,
        }}
        accountStatus={accountStatus}
        onOpenAccountTab={() => {
          setSupportOpen(false);
          setExpandAdvancedSettings(false);
          setActiveTab("ajustes");
        }}
      />

      {toastMessage && (
        <div
          role="status"
          className="fixed right-6 bottom-6 z-40 rounded-2xl border border-slate-700 bg-slate-900 px-4 py-3 text-xs font-semibold text-white shadow-xl"
        >
          {toastMessage}
        </div>
      )}
    </div>
  );
}

export default App;
