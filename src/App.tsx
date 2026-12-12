import { useCallback, useEffect, useRef, useState } from "react";
import { ArrowUpCircle, Moon, ScanSearch, Sun, Usb, X } from "lucide-react";
import { EulaModal } from "./components/EulaModal";
import { Sidebar } from "./components/Sidebar";
import { SupportModal } from "./components/SupportModal";
import { BRANDING } from "./config/branding";
import { getMetricsSnapshot, setMetrics } from "./state/telemetry";
import {
  addHistoryEntry,
  analyzeCleanup,
  cancelScan,
  checkAppRelease,
  checkDependencies,
  deleteQuarantineItem,
  executeCleanup,
  exitApp,
  formatCurrentTimestamp,
  getAccountStatus,
  getHistory,
  getRealtimeShieldStatus,
  getSecurityAudit,
  listStartupItems,
  onAuthStateChanged,
  onRealtimeShieldStatus,
  onRealtimeThreatDetected,
  onTrayShieldToggled,
  runNetworkDiagnostics,
  setAutostartEnabled,
  setRealtimeShieldEnabled,
  setStartupItemEnabled,
  getSettings,
  getSmartHealth,
  getCachedSmartReport,
  getSystemMetrics,
  installMissingDependencies,
  isTauriRuntime,
  listQuarantine,
  listUpgradableApps,
  onFreshclamProgress,
  onOneClickProgress,
  onScanProgress,
  onTrayQuickCheck,
  onUsbDetected,
  openExternalUrl,
  restoreQuarantineItem,
  runEicarVerification,
  runOneClickCheck,
  saveSettings,
  setUsbShield,
  startScan,
  updateClamavSignatures,
  upgradeApps,
} from "./services/dtvApi";
import type {
  AccountStatus,
  AppReleaseInfo,
  AppSettings,
  AppsScanReport,
  CleanupCategory,
  CleanupExecutionReport,
  DependenciesReport,
  DependencyStatus,
  DiskSmartInfo,
  EicarTestResult,
  FreshclamUiState,
  HealthLevel,
  HistoryEntry,
  NavTab,
  NetworkDiagReport,
  RealtimeShieldStatus,
  SecurityAuditReport,
  StartupListReport,
  OneClickCheckState,
  QuarantineItem,
  ScanMode,
  ScanState,
  SecurityOverview,
  SmartReport,
  ThemeMode,
  UpdatableApp,
  UsbDetectedEvent,
} from "./types";
import { AjustesView, type SettingsTab } from "./views/AjustesView";
import { AntivirusView } from "./views/AntivirusView";
import { CuarentenaView } from "./views/CuarentenaView";
import { DoctorPcView, type DoctorPcTab } from "./views/DoctorPcView";
import { HistorialView } from "./views/HistorialView";
import { InicioView } from "./views/InicioView";

const THEME_STORAGE_KEY = "dtv-care-theme";
const SETTINGS_STORAGE_KEY = "dtv-care-settings";
const MAX_LOG_LINES = 200;

const TAB_HEADER: Record<NavTab, { title: string; subtitle: string }> = {
  inicio: {
    title: "Inicio",
    subtitle: "Resumen general de seguridad y salud de tu ordenador",
  },
  antivirus: {
    title: "Antivirus",
    subtitle: "Protección frente a virus, descargas peligrosas y memorias USB",
  },
  "doctor-pc": {
    title: "Doctor PC",
    subtitle: "Salud física de discos, limpieza segura y programas al día",
  },
  cuarentena: {
    title: "Cuarentena",
    subtitle: "Archivos sospechosos aislados de forma segura (.dtvq)",
  },
  historial: {
    title: "Historial",
    subtitle: "Registro de revisiones, análisis y limpiezas realizadas",
  },
  ajustes: {
    title: "Ajustes",
    subtitle: `Preferencias, protección en segundo plano y versión de ${BRANDING.appName}`,
  },
};

const EMPTY_REALTIME: RealtimeShieldStatus = {
  enabled: false,
  activeWatching: false,
  engine: "unavailable",
  actionMode: "quarantine",
  watchedFolders: [],
  usbWatchedFolders: [],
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
  let headline = "Tu ordenador está protegido";
  let description =
    "Motor ClamAV y base de firmas activos. La protección preventiva funciona con normalidad.";

  if (!clamscan?.installed) {
    level = "amber";
    headline = "Motor ClamAV no detectado";
    description =
      "Instala clamscan o inclúyelo en los recursos de la aplicación para ejecutar análisis antivirus reales.";
  } else if (!report.signaturesAvailable) {
    level = "amber";
    headline = "Base de firmas pendiente";
    description =
      "Pulsa «Actualizar firmas» en la pestaña Antivirus para descargar la base de amenazas ClamAV.";
  } else if (report.usingSystemFallback) {
    level = "emerald";
    headline = "Protección activa (respaldo del sistema)";
    description =
      "Escáner operativo desde el minuto 1 usando /var/lib/clamav mientras sincronizas tu copia local.";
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

/** Componente raíz de DTV Care: coordina navegación, estado real Tauri v2 y eventos en vivo. */
export function App() {
  const inTauri = isTauriRuntime();

  const [activeTab, setActiveTab] = useState<NavTab>("inicio");
  const [supportOpen, setSupportOpen] = useState(false);
  const [settingsTab, setSettingsTab] = useState<SettingsTab>("account");
  const [doctorTab, setDoctorTab] = useState<DoctorPcTab>("smart");
  const [realtimeStatus, setRealtimeStatus] = useState<RealtimeShieldStatus | null>(null);
  const [securityAudit, setSecurityAudit] = useState<SecurityAuditReport | null>(null);
  const [auditLoading, setAuditLoading] = useState(false);
  const [accountStatus, setAccountStatus] = useState<AccountStatus | null>(null);
  const [startupReport, setStartupReport] = useState<StartupListReport | null>(null);
  const [startupLoading, setStartupLoading] = useState(false);
  const [networkReport, setNetworkReport] = useState<NetworkDiagReport | null>(null);
  const [networkLoading, setNetworkLoading] = useState(false);
  const [eulaReviewOpen, setEulaReviewOpen] = useState(false);
  const [settings, setSettings] = useState<AppSettings>(loadInitialSettings);
  const [settingsLoaded, setSettingsLoaded] = useState(!inTauri);
  const [lastDepsReport, setLastDepsReport] = useState<DependenciesReport | null>(null);

  const [security, setSecurity] = useState<SecurityOverview>({
    level: "amber",
    headline: "Comprobando estado de protección...",
    description: "Verificando herramientas nativas y base de firmas ClamAV.",
    signaturesUpdatedAt: "Comprobando...",
    signaturesVersion: "Comprobando",
    lastScanAt: "Sin análisis aún",
    threatsBlockedCount: 0,
  });
  const [dependencies, setDependencies] = useState<DependencyStatus[]>(() =>
    []
  );
  const [disks, setDisks] = useState<DiskSmartInfo[]>(() =>
    []
  );
  const [smartReport, setSmartReport] = useState<SmartReport | null>(null);
  const [cleanupCategories, setCleanupCategories] = useState<CleanupCategory[]>(() =>
    []
  );
  const [cleanupAnalyzed, setCleanupAnalyzed] = useState(false);
  const [updatableApps, setUpdatableApps] = useState<UpdatableApp[]>(() =>
    []
  );
  const [appsReport, setAppsReport] = useState<AppsScanReport | null>(null);
  const [appsLoading, setAppsLoading] = useState(false);
  const [doctorLogs, setDoctorLogs] = useState<string[]>(() =>
    []
  );
  const [quarantine, setQuarantine] = useState<QuarantineItem[]>(() =>
    []
  );
  const [history, setHistory] = useState<HistoryEntry[]>(() =>
    []
  );
  const [appRelease, setAppRelease] = useState<AppReleaseInfo | null>(null);
  const [releaseBannerDismissed, setReleaseBannerDismissed] = useState(false);
  const [toastMessage, setToastMessage] = useState<string | null>(null);
  const [detectedUsb, setDetectedUsb] = useState<UsbDetectedEvent | null>(null);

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
    lastCompletedAt: null,
    summary: null,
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

  const scanTimerRef = useRef<number | null>(null);
  const oneClickTimerRef = useRef<number | null>(null);
  const toastTimerRef = useRef<number | null>(null);
  const updateTimerRef = useRef<number | null>(null);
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
    toastTimerRef.current = window.setTimeout(() => setToastMessage(null), 3500);
  }, []);

  const applyDependenciesReport = useCallback(
    (
      report: DependenciesReport,
      entries: HistoryEntry[] = historyRef.current,
      qCount: number = quarantineRef.current.length
    ) => {
      if (report.platform) {
        setPlatform(report.platform);
      }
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
      message: "Descargando base inicial de firmas de virus (ClamAV)...",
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
        message: `Protección inicial lista (firmas v${report.signaturesVersion}).`,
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
      showToast(`No se pudieron descargar las firmas iniciales: ${msg}`);
    }
  }, [inTauri, applyDependenciesReport, showToast]);

  // Sincronizar tema oscuro/claro en <html> y caché local
  useEffect(() => {
    const root = document.documentElement;
    const media = window.matchMedia("(prefers-color-scheme: dark)");
    const apply = () => {
      const dark =
        settings.theme === "dark" || (settings.theme === "system" && media.matches);
      root.classList.toggle("dark", dark);
    };
    apply();
    if (settings.theme === "system") media.addEventListener("change", apply);
    try {
      localStorage.setItem(THEME_STORAGE_KEY, settings.theme);
      localStorage.setItem(SETTINGS_STORAGE_KEY, JSON.stringify(settings));
    } catch {
      // Sin acceso a almacenamiento local
    }
    return () => media.removeEventListener("change", apply);
  }, [settings]);

  // Limpieza segura de temporizadores al desmontar
  useEffect(() => {
    return () => {
      if (scanTimerRef.current !== null) window.clearInterval(scanTimerRef.current);
      if (oneClickTimerRef.current !== null)
        window.clearInterval(oneClickTimerRef.current);
      if (toastTimerRef.current !== null) window.clearTimeout(toastTimerRef.current);
      if (updateTimerRef.current !== null) window.clearInterval(updateTimerRef.current);
    };
  }, []);

  // Hidratación inicial, polling de métricas en vivo y suscripción a eventos Tauri v2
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
        realtimeRes,
        auditRes,
        accountRes,
      ] = await Promise.allSettled([
        getSettings(),
        listQuarantine(),
        getHistory(),
        checkDependencies(),
        getSystemMetrics(),
        getCachedSmartReport(),
        getRealtimeShieldStatus(),
        getSecurityAudit(),
        getAccountStatus(),
      ]);

      if (disposed) return;

      if (settingsRes.status === "fulfilled") {
        setSettings(normalizeSettings(settingsRes.value));
      }
      setSettingsLoaded(true);

      const loadedQuarantine =
        quarantineRes.status === "fulfilled" ? quarantineRes.value : [];
      if (quarantineRes.status === "fulfilled") {
        setQuarantine(loadedQuarantine);
      }

      const loadedHistory =
        historyRes.status === "fulfilled" ? historyRes.value : [];
      if (historyRes.status === "fulfilled") {
        setHistory(loadedHistory);
      }

      if (depsRes.status === "fulfilled") {
        applyDependenciesReport(
          depsRes.value,
          loadedHistory,
          loadedQuarantine.length
        );
      }

      if (metricsRes.status === "fulfilled") {
        setMetrics(metricsRes.value);
      }

      if (realtimeRes.status === "fulfilled") setRealtimeStatus(realtimeRes.value);
      if (auditRes.status === "fulfilled") setSecurityAudit(auditRes.value);
      if (accountRes.status === "fulfilled") setAccountStatus(accountRes.value);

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

    // CPU/RAM: refresco cada 4 s solo en primer plano; detenido por completo con la ventana oculta.
    let metricsInterval: number | null = null;
    const pollMetrics = () => {
      void getSystemMetrics()
        .then((m) => {
          if (!disposed) setMetrics(m);
        })
        .catch(() => {});
    };
    const stopMetricsPolling = () => {
      if (metricsInterval !== null) {
        window.clearInterval(metricsInterval);
        metricsInterval = null;
      }
    };
    const startMetricsPolling = () => {
      if (metricsInterval !== null || document.hidden) return;
      pollMetrics();
      metricsInterval = window.setInterval(pollMetrics, 4000);
    };
    const onVisibilityChange = () => {
      if (document.hidden) stopMetricsPolling();
      else startMetricsPolling();
    };
    document.addEventListener("visibilitychange", onVisibilityChange);
    window.addEventListener("blur", onVisibilityChange);
    window.addEventListener("focus", onVisibilityChange);
    startMetricsPolling();

    const unlisteners: Array<() => void> = [];

    const registerListeners = async () => {
      const u1 = await onScanProgress((ev) => {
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
            const existingIds = new Set(prev.map((q) => q.id));
            const additions = ev.quarantinedItems.filter(
              (q) => !existingIds.has(q.id)
            );
            const next = [...additions, ...prev];
            setSecurity((sec) => ({
              ...sec,
              threatsBlockedCount: next.length,
            }));
            return next;
          });
        }

        if (
          ev.status === "completed" ||
          ev.status === "cancelled" ||
          ev.status === "error"
        ) {
          void Promise.allSettled([getHistory(), listQuarantine()]).then(
            ([hRes, qRes]) => {
              if (disposed) return;
              if (hRes.status === "fulfilled") setHistory(hRes.value);
              if (qRes.status === "fulfilled") {
                setQuarantine(qRes.value);
                setSecurity((sec) => ({
                  ...sec,
                  lastScanAt: formatCurrentTimestamp(),
                  threatsBlockedCount: qRes.value.length,
                }));
              } else {
                setSecurity((sec) => ({
                  ...sec,
                  lastScanAt: formatCurrentTimestamp(),
                }));
              }
            }
          );

          if (ev.summary) {
            showToast(ev.summary);
          }
        }
      });

      if (disposed) {
        u1();
        return;
      }
      unlisteners.push(u1);

      const u2 = await onFreshclamProgress((ev) => {
        if (disposed) return;
        setFreshclamState((prev) => ({
          ...prev,
          running: ev.stage === "starting" || ev.stage === "downloading",
          progress: ev.progress,
          message: ev.message,
          error: ev.stage === "error" ? ev.message : null,
        }));

        if (ev.logLine) {
          setScanState((prev) => ({
            ...prev,
            rawLogs: appendLimitedLogs(prev.rawLogs, [ev.logLine!]),
          }));
        }

        if (ev.stage === "completed") {
          setSecurity((prev) => ({
            ...prev,
            signaturesVersion: ev.signaturesVersion ?? prev.signaturesVersion,
            signaturesUpdatedAt:
              ev.signaturesUpdatedAt ?? prev.signaturesUpdatedAt,
            usingSystemFallback: false,
          }));
          void getHistory()
            .then((entries) => {
              if (!disposed) setHistory(entries);
            })
            .catch(() => {});
          showToast(ev.message);
        }
      });

      if (disposed) {
        u2();
        return;
      }
      unlisteners.push(u2);

      const u3 = await onUsbDetected((ev) => {
        if (disposed) return;
        setDetectedUsb(ev);
        showToast(`Unidad USB detectada: ${ev.name} (${ev.mountPoint})`);
      });

      if (disposed) {
        u3();
        return;
      }
      unlisteners.push(u3);

      const u4 = await onOneClickProgress((ev) => {
        if (disposed) return;
        setOneClickState((prev) => ({
          ...prev,
          running: ev.running,
          progress: ev.progress,
          currentStep: ev.currentStep,
        }));
      });

      if (disposed) {
        u4();
        return;
      }
      unlisteners.push(u4);

      const u5 = await onTrayQuickCheck(() => {
        if (disposed) return;
        setActiveTab("inicio");
        oneClickHandlerRef.current();
      });

      if (disposed) {
        u5();
        return;
      }
      unlisteners.push(u5);

      const u6 = await onRealtimeShieldStatus((st) => {
        if (!disposed) setRealtimeStatus(st);
      });
      if (disposed) {
        u6();
        return;
      }
      unlisteners.push(u6);

      const u7 = await onRealtimeThreatDetected((ev) => {
        if (disposed) return;
        showToast(`Escudo en Tiempo Real: amenaza bloqueada (${ev.threatName}).`);
        void getHistory().then((h) => !disposed && setHistory(h)).catch(() => {});
        void listQuarantine().then((q) => !disposed && setQuarantine(q)).catch(() => {});
      });
      if (disposed) {
        u7();
        return;
      }
      unlisteners.push(u7);

      const u8 = await onTrayShieldToggled(() => {
        if (disposed) return;
        void getRealtimeShieldStatus().then((st) => !disposed && setRealtimeStatus(st)).catch(() => {});
      });
      if (disposed) {
        u8();
        return;
      }
      unlisteners.push(u8);

      const u9 = await onAuthStateChanged((st) => {
        if (!disposed) setAccountStatus(st);
      });
      if (disposed) {
        u9();
        return;
      }
      unlisteners.push(u9);
    };

    const boot = async () => {
      await registerListeners();
      if (!disposed) {
        await hydrate();
      }
    };

    void boot();

    return () => {
      disposed = true;
      stopMetricsPolling();
      document.removeEventListener("visibilitychange", onVisibilityChange);
      window.removeEventListener("blur", onVisibilityChange);
      window.removeEventListener("focus", onVisibilityChange);
      for (const unlisten of unlisteners) {
        unlisten();
      }
    };
  }, [inTauri, applyDependenciesReport, showToast]);

  // Solo realiza conexiones externas iniciales (freshclam / GitHub) una vez aceptado el EULA
  useEffect(() => {
    if (!inTauri || !settingsLoaded || !settings.eulaAccepted) return;

    if (!releaseCheckedRef.current) {
      releaseCheckedRef.current = true;
      checkAppRelease()
        .then((rel) => setAppRelease(rel))
        .catch(() => {});
    }

    if (!lastDepsReport || autoInitialFreshclamTriggeredRef.current) return;

    const hasClamscan = lastDepsReport.dependencies.some(
      (d) => d.id === "clamscan" && d.installed
    );
    const hasFreshclam = lastDepsReport.dependencies.some(
      (d) => d.id === "freshclam" && d.installed
    );
    const needsLocalSignatures =
      lastDepsReport.localSignaturesAvailable === false ||
      !lastDepsReport.signaturesAvailable;

    if (hasClamscan && hasFreshclam && needsLocalSignatures) {
      autoInitialFreshclamTriggeredRef.current = true;
      void runInitialSignaturesSetup();
    }
  }, [
    inTauri,
    settingsLoaded,
    settings.eulaAccepted,
    lastDepsReport,
    runInitialSignaturesSetup,
  ]);

  const pushHistory = async (entry: Omit<HistoryEntry, "id" | "date">) => {
    if (inTauri) {
      try {
        const updated = await addHistoryEntry({
          entryType: entry.type,
          title: entry.title,
          summary: entry.summary,
          result: entry.result,
          durationLabel: entry.durationLabel,
        });
        setHistory(updated);
        return;
      } catch {
        // Respaldo en memoria si falla escritura puntual
      }
    }
    setHistory((prev) => [
      {
        ...entry,
        id: `h-${Date.now()}`,
        date: formatCurrentTimestamp(),
      },
      ...prev,
    ]);
  };

  const worstSmartLevel: HealthLevel = smartReport
    ? smartReport.overallLevel
    : disks.some((d) => d.status === "rose")
      ? "rose"
      : disks.some((d) => d.status === "amber")
        ? "amber"
        : "emerald";

  const persistSettingsUpdate = async (next: AppSettings) => {
    setSettings(next);
    if (inTauri) {
      try {
        await saveSettings(next);
      } catch (err) {
        showToast(
          `No se pudieron guardar los ajustes: ${
            err instanceof Error ? err.message : String(err)
          }`
        );
      }
    }
  };

  const handleChangeTheme = (theme: ThemeMode) => {
    void persistSettingsUpdate({ ...settings, theme });
  };

  const handleToggleUsbShield = () => {
    const nextEnabled = !settings.usbShield;
    const nextSettings = { ...settings, usbShield: nextEnabled };
    setSettings(nextSettings);
    if (inTauri) {
      void setUsbShield(nextEnabled)
        .then((saved) => {
          setSettings(normalizeSettings(saved));
          showToast(`Escudo USB ${nextEnabled ? "activado" : "desactivado"}.`);
        })
        .catch((err) => {
          showToast(
            `Error actualizando Escudo USB: ${
              err instanceof Error ? err.message : String(err)
            }`
          );
        });
    } else {
      showToast(`Escudo USB ${nextEnabled ? "activado" : "desactivado"}.`);
    }
  };

  const handleUpdateSettingField = (patch: Partial<AppSettings>) => {
    void persistSettingsUpdate({ ...settings, ...patch });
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
      showToast(`No se pudo cambiar el Escudo: ${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const handleRefreshAudit = async () => {
    if (!inTauri) return;
    setAuditLoading(true);
    try {
      setSecurityAudit(await getSecurityAudit());
    } catch (err) {
      showToast(`No se pudo completar la auditoría: ${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setAuditLoading(false);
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
        setActiveTab("antivirus");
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
      showToast(`No se pudo leer el inicio del PC: ${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setStartupLoading(false);
    }
  };

  const handleToggleStartupItem = async (id: string, enabled: boolean) => {
    try {
      setStartupReport(await setStartupItemEnabled(id, enabled));
    } catch (err) {
      showToast(`No se pudo cambiar el programa: ${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const handleRunNetworkDiag = async () => {
    if (!inTauri) return;
    setNetworkLoading(true);
    try {
      setNetworkReport(await runNetworkDiagnostics());
    } catch (err) {
      showToast(`Error en el diagnóstico de red: ${err instanceof Error ? err.message : String(err)}`);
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
        // El inicio automático puede configurarse más tarde desde Ajustes
      }
    }
    showToast("Licencia y Política de Privacidad aceptadas.");
  };

  const handleExitFromEula = async () => {
    await exitApp();
  };

  const handleRunOneClickCheck = useCallback(async () => {
    if (oneClickState.running) return;

    if (inTauri) {
      setOneClickState({
        running: true,
        progress: 4,
        currentStep: "Iniciando Revisión Completa en 1 Clic...",
        lastCompletedAt: null,
        summary: null,
      });
      try {
        const result = await runOneClickCheck();
        setMetrics(result.metrics);
        setSmartReport(result.smartReport);
        setDisks(result.smartReport.disks);
        setCleanupCategories(result.cleanupReport.categories);
        setCleanupAnalyzed(true);
        setDoctorLogs((prev) =>
          appendLimitedLogs(prev, [
            ...result.smartReport.rawLogs,
            ...result.cleanupReport.rawLogs,
          ])
        );

        const [hRes, qRes] = await Promise.allSettled([
          getHistory(),
          listQuarantine(),
        ]);
        if (hRes.status === "fulfilled") setHistory(hRes.value);
        if (qRes.status === "fulfilled") {
          setQuarantine(qRes.value);
          setSecurity((prev) => ({
            ...prev,
            lastScanAt: result.completedAt,
            threatsBlockedCount: qRes.value.length,
          }));
        } else {
          setSecurity((prev) => ({
            ...prev,
            lastScanAt: result.completedAt,
          }));
        }

        setOneClickState({
          running: false,
          progress: 100,
          currentStep: "Revisión completada",
          lastCompletedAt: result.completedAt,
          summary: result.summary,
        });
        showToast("Revisión Completa en 1 Clic finalizada.");
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        setOneClickState((prev) => ({
          ...prev,
          running: false,
          currentStep: msg,
        }));
        showToast(msg);
      }
      return;
    }

    showToast("Función disponible solo en la aplicación de escritorio DTV Care.");
  }, [oneClickState.running, inTauri, showToast]);

  oneClickHandlerRef.current = () => {
    void handleRunOneClickCheck();
  };

  const handleRecheckDependencies = async () => {
    if (inTauri) {
      try {
        const report = await checkDependencies();
        applyDependenciesReport(report);
        showToast("Dependencias verificadas correctamente.");
      } catch (err) {
        showToast(
          `Error al comprobar dependencias: ${
            err instanceof Error ? err.message : String(err)
          }`
        );
      }
      return;
    }

    setDependencies((prev) =>
      prev.map((dep) => ({
        ...dep,
        installed: true,
      }))
    );
    showToast("Dependencias verificadas: clamscan, freshclam y smartctl operativos.");
  };

  const handleInstallMissingDependencies = async () => {
    if (installingDeps) return;

    if (inTauri) {
      setInstallingDeps(true);
      try {
        const res = await installMissingDependencies();
        const latestHistory = await getHistory().catch(() => historyRef.current);
        setHistory(latestHistory);
        applyDependenciesReport(res.report, latestHistory);
        showToast(res.message);

        const hasClamscan = res.report.dependencies.some(
          (d) => d.id === "clamscan" && d.installed
        );
        const hasFreshclam = res.report.dependencies.some(
          (d) => d.id === "freshclam" && d.installed
        );
        if (
          hasClamscan &&
          hasFreshclam &&
          settings.eulaAccepted &&
          (res.report.localSignaturesAvailable === false || !res.report.signaturesAvailable) &&
          !autoInitialFreshclamTriggeredRef.current
        ) {
          autoInitialFreshclamTriggeredRef.current = true;
          void runInitialSignaturesSetup();
        }
      } catch (err) {
        showToast(
          `No se pudieron instalar los componentes: ${
            err instanceof Error ? err.message : String(err)
          }`
        );
      } finally {
        setInstallingDeps(false);
      }
      return;
    }

    showToast("Función disponible solo en la aplicación de escritorio DTV Care.");
  };

  const handleStartScan = async (mode: ScanMode, customPaths?: string[]) => {
    const targets =
      customPaths && customPaths.length > 0 ? customPaths : scanState.customPaths;

    if (inTauri) {
      setScanState((prev) => ({
        ...prev,
        status: "running",
        mode,
        progress: 2,
        scannedFiles: 0,
        totalEstimatedFiles: 0,
        currentFile: "Cargando base de firmas en memoria (puede tardar unos segundos)...",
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
          mode,
          progress: 0,
          errorMessage: msg,
          rawLogs: appendLimitedLogs(prev.rawLogs, [
            `[${new Date().toLocaleTimeString("es-ES")}] ERROR: ${msg}`,
          ]),
        }));
        showToast(msg);
      }
      return;
    }

    showToast("Función disponible solo en la aplicación de escritorio DTV Care.");
  };

  const handleCancelScan = async () => {
    if (inTauri) {
      try {
        const stopped = await cancelScan();
        if (stopped) {
          showToast("Deteniendo análisis antivirus...");
        }
      } catch (err) {
        showToast(
          `No se pudo cancelar el análisis: ${
            err instanceof Error ? err.message : String(err)
          }`
        );
      }
      return;
    }

    if (scanTimerRef.current !== null) {
      window.clearInterval(scanTimerRef.current);
      scanTimerRef.current = null;
    }
    setScanState((prev) => ({
      ...prev,
      status: "cancelled",
      rawLogs: [
        ...prev.rawLogs,
        `[${new Date().toLocaleTimeString("es-ES")}] Proceso clamscan cancelado manualmente por el usuario.`,
      ],
    }));
    showToast("Análisis antivirus cancelado.");
  };

  const handleUpdateSignatures = async () => {
    if (inTauri) {
      setFreshclamState({
        running: true,
        progress: 5,
        message: "Iniciando freshclam...",
        error: null,
        isInitialSetup: false,
      });
      try {
        const report = await updateClamavSignatures();
        const latestHistory = await getHistory().catch(() => historyRef.current);
        setHistory(latestHistory);
        applyDependenciesReport(report, latestHistory);
        setFreshclamState({
          running: false,
          progress: 100,
          message: `Firmas actualizadas (v${report.signaturesVersion}).`,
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
          isInitialSetup: false,
        });
        showToast(`Error al actualizar firmas: ${msg}`);
      }
      return;
    }

    const nextVersion = String(Number(security.signaturesVersion) + 1);
    const now = formatCurrentTimestamp();
    setSecurity((prev) => ({
      ...prev,
      signaturesVersion: nextVersion,
      signaturesUpdatedAt: now,
    }));
    setScanState((prev) => ({
      ...prev,
      rawLogs: [
        ...prev.rawLogs,
        `[${new Date().toLocaleTimeString("es-ES")}] freshclam: daily.cvd actualizado a versión ${nextVersion}`,
      ],
    }));
    showToast(`Firmas actualizadas a la versión ${nextVersion}.`);
  };

  const handleAddCustomPaths = (paths: string[]) => {
    setScanState((prev) => ({
      ...prev,
      customPaths: Array.from(new Set([...prev.customPaths, ...paths])),
    }));
  };

  const handleRemoveCustomPath = (pathToRemove: string) => {
    setScanState((prev) => ({
      ...prev,
      customPaths: prev.customPaths.filter((p) => p !== pathToRemove),
    }));
  };

  const handleClearCustomPaths = () => {
    setScanState((prev) => ({
      ...prev,
      customPaths: [],
    }));
  };

  const handleScanDetectedUsb = () => {
    if (!detectedUsb) return;
    const usbPath = detectedUsb.mountPoint;
    setDetectedUsb(null);
    setActiveTab("antivirus");
    handleAddCustomPaths([usbPath]);
    void handleStartScan("custom", [usbPath]);
  };

  const handleRefreshSmart = async () => {
    if (inTauri) {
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
        showToast("Lectura S.M.A.R.T. actualizada.");
      } catch (err) {
        showToast(
          `Error leyendo S.M.A.R.T.: ${
            err instanceof Error ? err.message : String(err)
          }`
        );
      }
      return;
    }

    showToast("Lectura S.M.A.R.T. no disponible fuera de la aplicación de escritorio.");
  };

  const handleAnalyzeCleanup = async () => {
    if (inTauri) {
      try {
        const rep = await analyzeCleanup();
        setCleanupCategories(rep.categories);
        setCleanupAnalyzed(true);
        setDoctorLogs((prev) => appendLimitedLogs(prev, rep.rawLogs));
        showToast(
          `Análisis completado: ${rep.totalSizeMb.toLocaleString("es-ES", {
            maximumFractionDigits: 1,
          })} MB recuperables.`
        );
      } catch (err) {
        showToast(
          `Error analizando temporales: ${
            err instanceof Error ? err.message : String(err)
          }`
        );
      }
      return;
    }

    setCleanupAnalyzed(true);
    setDoctorLogs((prev) => [
      ...prev,
      `[${new Date().toLocaleTimeString("es-ES")}] optimizer: análisis de temporales finalizado sin modificar archivos.`,
    ]);
  };

  const handleToggleCleanupCategory = (id: string) => {
    setCleanupCategories((prev) =>
      prev.map((cat) => (cat.id === id ? { ...cat, selected: !cat.selected } : cat))
    );
  };

  const handleExecuteCleanup = async (): Promise<CleanupExecutionReport | null> => {
    const selectedIds = cleanupCategories.filter((c) => c.selected).map((c) => c.id);
    if (selectedIds.length === 0) return null;

    if (inTauri) {
      try {
        const res = await executeCleanup(selectedIds);
        setCleanupCategories(res.categories);
        setDoctorLogs((prev) => appendLimitedLogs(prev, res.rawLogs));
        const [mRes, hRes] = await Promise.allSettled([
          getSystemMetrics(),
          getHistory(),
        ]);
        if (mRes.status === "fulfilled") setMetrics(mRes.value);
        if (hRes.status === "fulfilled") setHistory(hRes.value);
        showToast(
          `Limpieza completada: ${res.freedMb.toLocaleString("es-ES", {
            maximumFractionDigits: 1,
          })} MB liberados.`
        );
        return res;
      } catch (err) {
        showToast(
          `Error en la limpieza segura: ${
            err instanceof Error ? err.message : String(err)
          }`
        );
        return null;
      }
    }

    return null;
  };

  const handleRefreshApps = async () => {
    if (!inTauri) {
      showToast("Lista de aplicaciones actualizada.");
      return;
    }
    setAppsLoading(true);
    try {
      const rep = await listUpgradableApps();
      setAppsReport(rep);
      setUpdatableApps(rep.apps);
      setDoctorLogs((prev) => appendLimitedLogs(prev, rep.rawLogs));
      showToast(
        rep.apps.length > 0
          ? `${rep.apps.length} actualización(es) pendiente(s).`
          : "Programas comprobados: todo al día."
      );
    } catch (err) {
      showToast(
        `No se pudieron comprobar programas: ${
          err instanceof Error ? err.message : String(err)
        }`
      );
    } finally {
      setAppsLoading(false);
    }
  };

  const runTauriAppsUpgrade = async (ids: string[], upgradeAll: boolean) => {
    if (ids.length === 0) return;
    const targetSet = new Set(ids);
    setUpdatableApps((prev) =>
      prev.map((app) =>
        targetSet.has(app.id) ? { ...app, status: "updating", errorMessage: null } : app
      )
    );
    try {
      const res = await upgradeApps(ids, upgradeAll);
      const upgradedSet = new Set(res.upgradedIds);
      const failedSet = new Set(res.failedIds);

      setUpdatableApps((prev) =>
        prev.map((app) => {
          if (upgradedSet.has(app.id)) {
            return { ...app, currentVersion: app.latestVersion, status: "updated" };
          }
          if (failedSet.has(app.id)) {
            return {
              ...app,
              status: res.requiresManualAction ? "pending" : "error",
              errorMessage: res.requiresManualAction ? null : res.message,
            };
          }
          return app;
        })
      );
      if (res.assistedCommand) {
        setAppsReport((prev) =>
          prev
            ? { ...prev, assistedCommand: res.assistedCommand }
            : {
                apps: updatableApps,
                detectedManagers: [],
                platform: "linux",
                assistedCommand: res.assistedCommand,
                notice: null,
                rawLogs: [],
              }
        );
      }
      setDoctorLogs((prev) => appendLimitedLogs(prev, res.rawLogs));
      void getHistory()
        .then((entries) => setHistory(entries))
        .catch(() => {});
      showToast(res.message);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setUpdatableApps((prev) =>
        prev.map((app) =>
          targetSet.has(app.id) ? { ...app, status: "error", errorMessage: msg } : app
        )
      );
      showToast(`Error al actualizar programas: ${msg}`);
    }
  };

  const handleUpdateSingleApp = async (id: string) => {
    if (inTauri) {
      await runTauriAppsUpgrade([id], false);
      return;
    }

    showToast("Función disponible solo en la aplicación de escritorio DTV Care.");
  };

  const handleUpdateSelectedApps = async (ids: string[]) => {
    if (ids.length === 0) return;
    if (inTauri) {
      await runTauriAppsUpgrade(ids, false);
      return;
    }
    for (const id of ids) {
      await handleUpdateSingleApp(id);
    }
  };

  const handleUpdateAllApps = async () => {
    const pendingIds = updatableApps
      .filter((a) => a.status === "pending")
      .map((a) => a.id);
    if (pendingIds.length === 0) return;

    if (inTauri) {
      await runTauriAppsUpgrade(pendingIds, true);
      return;
    }

    showToast("Función disponible solo en la aplicación de escritorio DTV Care.");
  };

  const handleCheckAppRelease = async (): Promise<AppReleaseInfo | null> => {
    if (inTauri) {
      const info = await checkAppRelease();
      setAppRelease(info);
      setReleaseBannerDismissed(false);
      showToast(info.statusMessage);
      return info;
    }

    showToast("La comprobación de versión solo está disponible en la aplicación de escritorio.");
    return null;
  };

  const handleRestoreQuarantine = async (id: string) => {
    if (inTauri) {
      try {
        const restored = await restoreQuarantineItem(id);
        setQuarantine((prev) => {
          const next = prev.filter((item) => item.id !== id);
          setSecurity((sec) => ({ ...sec, threatsBlockedCount: next.length }));
          return next;
        });
        showToast(`Archivo "${restored.fileName}" restaurado a su ruta original.`);
      } catch (err) {
        showToast(
          `No se pudo restaurar el archivo: ${
            err instanceof Error ? err.message : String(err)
          }`
        );
      }
      return;
    }

    const target = quarantine.find((item) => item.id === id);
    if (!target) return;
    setQuarantine((prev) => prev.filter((item) => item.id !== id));
    showToast(`Archivo "${target.fileName}" restaurado a su ruta original.`);
  };

  const handleDeleteQuarantine = async (id: string) => {
    if (inTauri) {
      try {
        const deleted = await deleteQuarantineItem(id);
        setQuarantine((prev) => {
          const next = prev.filter((item) => item.id !== id);
          setSecurity((sec) => ({ ...sec, threatsBlockedCount: next.length }));
          return next;
        });
        showToast(`Archivo "${deleted.fileName}" eliminado definitivamente.`);
      } catch (err) {
        showToast(
          `No se pudo eliminar el archivo: ${
            err instanceof Error ? err.message : String(err)
          }`
        );
      }
      return;
    }

    const target = quarantine.find((item) => item.id === id);
    if (!target) return;
    setQuarantine((prev) => prev.filter((item) => item.id !== id));
    showToast(`Archivo "${target.fileName}" eliminado definitivamente.`);
  };

  const handleRunEicarTest = async (): Promise<EicarTestResult | null> => {
    if (inTauri) {
      const result = await runEicarVerification();
      setScanState((prev) => ({
        ...prev,
        rawLogs: appendLimitedLogs(prev.rawLogs, result.rawLogs),
      }));

      const [qRes, hRes] = await Promise.allSettled([
        listQuarantine(),
        getHistory(),
      ]);
      if (qRes.status === "fulfilled") {
        setQuarantine(qRes.value);
        setSecurity((sec) => ({
          ...sec,
          lastScanAt: formatCurrentTimestamp(),
          threatsBlockedCount: qRes.value.length,
        }));
      }
      if (hRes.status === "fulfilled") {
        setHistory(hRes.value);
      }
      showToast(result.message);
      return result;
    }

    const now = formatCurrentTimestamp();
    const eicarItem: QuarantineItem = {
      id: `q-eicar-${Date.now()}`,
      fileName: "eicar_com_test.txt",
      quarantineFile: `${Date.now()}_eicar_com_test.dtvq`,
      threatName: "Eicar-Signature (Prueba segura)",
      quarantinedAt: now,
      originalPath: "/tmp/dtv-care-eicar/eicar_com_test.txt",
      sha256: "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
      sizeKb: 1,
    };
    setQuarantine((prev) => [eicarItem, ...prev]);
    setSecurity((prev) => ({
      ...prev,
      threatsBlockedCount: prev.threatsBlockedCount + 1,
    }));
    void pushHistory({
      type: "eicar",
      title: "Prueba segura de antivirus (EICAR)",
      summary: "Firma de prueba detectada y enviada a Cuarentena (.dtvq)",
      result: "emerald",
      durationLabel: "1 s",
    });
    showToast("Prueba EICAR superada: archivo enviado a Cuarentena.");
    return {
      detected: true,
      threatName: eicarItem.threatName,
      quarantineItem: eicarItem,
      testFilePath: eicarItem.originalPath,
      message: "Prueba completada: firma Eicar-Signature detectada y aislada en Cuarentena (.dtvq).",
      rawLogs: [],
    };
  };

  const currentHeader = TAB_HEADER[activeTab];
  const showOnboardingEula = settingsLoaded && !settings.eulaAccepted;

  return (
    <div className="flex h-screen overflow-hidden bg-slate-50 text-slate-900 dark:bg-slate-950 dark:text-slate-100">
      <Sidebar
        activeTab={activeTab}
        onSelectTab={setActiveTab}
        quarantineCount={quarantine.length}
        smartAlertLevel={worstSmartLevel}
        realtimeActive={realtimeStatus?.enabled ?? false}
        accountStatus={accountStatus}
        onOpenAccountSettings={() => {
          setSettingsTab("account");
          setActiveTab("ajustes");
        }}
        onOpenSupport={() => setSupportOpen(true)}
        onOpenPrivacy={() => setEulaReviewOpen(true)}
      />

      <div className="flex min-w-0 flex-1 flex-col">
        {/* Barra superior de vista y cambio rápido de tema */}
        <header className="flex shrink-0 items-center justify-between gap-4 border-b border-slate-200 bg-white/80 px-6 py-4 backdrop-blur-xs dark:border-slate-800/80 dark:bg-slate-950/80">
          <div>
            <h2 className="text-lg font-bold tracking-tight text-slate-900 dark:text-white">
              {currentHeader.title}
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              {currentHeader.subtitle}
            </p>
          </div>

          <button
            type="button"
            onClick={() =>
              handleChangeTheme(document.documentElement.classList.contains("dark") ? "light" : "dark")
            }
            aria-label="Cambiar entre modo oscuro y claro"
            className="inline-flex items-center gap-2 rounded-xl border border-slate-200 bg-slate-100 px-3 py-2 text-xs font-semibold text-slate-700 transition hover:bg-slate-200 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
          >
            {document.documentElement.classList.contains("dark") ? (
              <>
                <Sun className="h-4 w-4 text-amber-400" />
                <span>Modo claro</span>
              </>
            ) : (
              <>
                <Moon className="h-4 w-4 text-slate-600" />
                <span>Modo oscuro</span>
              </>
            )}
          </button>
        </header>

        {/* Contenido principal con desplazamiento independiente */}
        <main className="flex-1 overflow-y-auto p-6">
          <div className="mx-auto max-w-5xl space-y-5">
            {appRelease?.updateAvailable && !releaseBannerDismissed && (
              <div className="flex flex-col gap-3 rounded-2xl border border-amber-500/40 bg-amber-500/10 p-4 shadow-xs sm:flex-row sm:items-center sm:justify-between">
                <div className="flex items-start gap-3">
                  <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-amber-500/20 text-amber-700 dark:text-amber-300">
                    <ArrowUpCircle className="h-5 w-5" />
                  </div>
                  <div>
                    <p className="text-sm font-bold text-slate-900 dark:text-white">
                      Nueva versión disponible: {BRANDING.appName} v{appRelease.latestVersion}
                    </p>
                    <p className="mt-0.5 text-xs text-slate-600 dark:text-slate-300">
                      {appRelease.statusMessage}
                    </p>
                  </div>
                </div>

                <div className="flex shrink-0 items-center gap-2">
                  <button
                    type="button"
                    onClick={() => openExternalUrl(appRelease.releaseUrl)}
                    className="inline-flex items-center gap-1.5 rounded-xl bg-amber-600 px-3.5 py-2 text-xs font-bold text-white transition hover:bg-amber-500"
                  >
                    Ver en GitHub
                  </button>
                  <button
                    type="button"
                    onClick={() => setReleaseBannerDismissed(true)}
                    aria-label="Cerrar aviso de actualización"
                    className="inline-flex items-center gap-1 rounded-xl border border-slate-300 bg-white px-3 py-2 text-xs font-semibold text-slate-700 transition hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
                  >
                    <X className="h-3.5 w-3.5" />
                    Ocultar
                  </button>
                </div>
              </div>
            )}

            {detectedUsb && (
              <div className="flex flex-col gap-3 rounded-2xl border border-emerald-500/40 bg-emerald-500/10 p-4 shadow-xs sm:flex-row sm:items-center sm:justify-between">
                <div className="flex items-start gap-3">
                  <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-emerald-500/20 text-emerald-700 dark:text-emerald-300">
                    <Usb className="h-5 w-5" />
                  </div>
                  <div>
                    <p className="text-sm font-bold text-slate-900 dark:text-white">
                      Nueva unidad extraíble detectada: {detectedUsb.name}
                    </p>
                    <p className="mt-0.5 text-xs text-slate-600 dark:text-slate-300">
                      Ruta <span className="font-mono">{detectedUsb.mountPoint}</span> ·{" "}
                      {detectedUsb.fileSystem} · {detectedUsb.totalGb} GB ({detectedUsb.detectedAt})
                    </p>
                  </div>
                </div>

                <div className="flex shrink-0 items-center gap-2">
                  <button
                    type="button"
                    onClick={handleScanDetectedUsb}
                    className="inline-flex items-center gap-1.5 rounded-xl bg-emerald-600 px-3.5 py-2 text-xs font-bold text-white transition hover:bg-emerald-500"
                  >
                    <ScanSearch className="h-3.5 w-3.5" />
                    Escanear USB ahora
                  </button>
                  <button
                    type="button"
                    onClick={() => setDetectedUsb(null)}
                    aria-label="Ignorar aviso USB"
                    className="inline-flex items-center gap-1 rounded-xl border border-slate-300 bg-white px-3 py-2 text-xs font-semibold text-slate-700 transition hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
                  >
                    <X className="h-3.5 w-3.5" />
                    Ignorar
                  </button>
                </div>
              </div>
            )}

            {activeTab === "inicio" && (
              <InicioView
                security={security}
                securityAudit={securityAudit}
                realtimeStatus={realtimeStatus ?? EMPTY_REALTIME}
                onToggleRealtimeShield={handleToggleRealtimeShield}
                onQuickAuditAction={handleQuickAuditAction}
                dependencies={dependencies}
                usbShield={settings.usbShield}
                platform={platform}
                freshclamState={freshclamState}
                installingDeps={installingDeps}
                oneClickState={oneClickState}
                onRunOneClickCheck={handleRunOneClickCheck}
                onRecheckDependencies={handleRecheckDependencies}
                onInstallMissingDependencies={handleInstallMissingDependencies}
                onUpdateSignatures={handleUpdateSignatures}
                onRetryInitialSetup={() => void runInitialSignaturesSetup()}
                onNavigate={setActiveTab}
              />
            )}

            {activeTab === "antivirus" && (
              <AntivirusView
                security={security}
                scanState={scanState}
                freshclamState={freshclamState}
                onStartScan={handleStartScan}
                onCancelScan={handleCancelScan}
                onUpdateSignatures={handleUpdateSignatures}
                onAddCustomPaths={handleAddCustomPaths}
                onRemoveCustomPath={handleRemoveCustomPath}
                onClearCustomPaths={handleClearCustomPaths}
                realtimeStatus={realtimeStatus}
                onToggleRealtimeShield={handleToggleRealtimeShield}
                onOpenRealtimeSettings={() => {
                  setSettingsTab("realtime");
                  setActiveTab("ajustes");
                }}
              />
            )}

            {activeTab === "doctor-pc" && (
              <DoctorPcView
                disks={disks}
                smartReport={smartReport}
                cleanupCategories={cleanupCategories}
                cleanupAnalyzed={cleanupAnalyzed}
                updatableApps={updatableApps}
                appsReport={appsReport}
                appsLoading={appsLoading}
                techLogs={doctorLogs}
                onRefreshSmart={handleRefreshSmart}
                onAnalyzeCleanup={handleAnalyzeCleanup}
                onToggleCleanupCategory={handleToggleCleanupCategory}
                onExecuteCleanup={handleExecuteCleanup}
                onRefreshApps={handleRefreshApps}
                onUpdateSingleApp={handleUpdateSingleApp}
                onUpdateSelectedApps={handleUpdateSelectedApps}
                onUpdateAllApps={handleUpdateAllApps}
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
                onChangeSubTab={(t) => {
                  setDoctorTab(t);
                  if (t === "startup" && !startupReport) void handleRefreshStartup();
                  if (t === "network") {
                    if (!networkReport) void handleRunNetworkDiag();
                    if (!securityAudit) void handleRefreshAudit();
                  }
                }}
              />
            )}

            {activeTab === "cuarentena" && (
              <CuarentenaView
                items={quarantine}
                onRestore={handleRestoreQuarantine}
                onDelete={handleDeleteQuarantine}
              />
            )}

            {activeTab === "historial" && <HistorialView entries={history} />}

            {activeTab === "ajustes" && (
              <AjustesView
                settings={settings}
                appRelease={appRelease}
                accountStatus={accountStatus}
                realtimeStatus={realtimeStatus}
                activeSubTab={settingsTab}
                onChangeSubTab={setSettingsTab}
                onChangeTheme={handleChangeTheme}
                onSettingsChanged={(st) => setSettings(normalizeSettings(st))}
                onAccountChanged={setAccountStatus}
                onUpdateSettingField={handleUpdateSettingField}
                onToggleUsbShield={handleToggleUsbShield}
                onToggleRealtimeShield={handleToggleRealtimeShield}
                onUpdateSignatures={handleUpdateSignatures}
                onCheckAppRelease={handleCheckAppRelease}
                onRunEicarTest={handleRunEicarTest}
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
        onExit={handleExitFromEula}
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
        }}
        accountStatus={accountStatus}
        onOpenAccountTab={() => {
          setSupportOpen(false);
          setSettingsTab("account");
          setActiveTab("ajustes");
        }}
      />

      {toastMessage && (
        <div
          role="status"
          className="fixed right-6 bottom-6 z-40 rounded-xl border border-emerald-500/40 bg-slate-900 px-4 py-3 text-xs font-medium text-emerald-300 shadow-xl"
        >
          {toastMessage}
        </div>
      )}
    </div>
  );
}

export default App;
