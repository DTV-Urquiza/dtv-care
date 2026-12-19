import { BRANDING } from "../config/branding";
import type {
  AccountStatus,
  AppReleaseInfo,
  AppSettings,
  AppsScanReport,
  AppsUpgradeResult,
  CleanupAnalysisReport,
  CleanupExecutionReport,
  DependenciesReport,
  DependencyStatus,
  DiskSmartInfo,
  DriverInstallResult,
  DriverUpdatesReport,
  EicarTestResult,
  ExportReportResult,
  FreshclamProgressEvent,
  HardwareCheckReport,
  HistoryEntry,
  InstallDependenciesResult,
  NetworkDiagReport,
  OneClickCheckResult,
  OneClickProgressEvent,
  QuarantineItem,
  RealtimeShieldStatus,
  RealtimeThreatEvent,
  ScanMode,
  ScanProgressEvent,
  SecurityAuditReport,
  SecurityOverview,
  SendReportResult,
  SmartReport,
  StartupListReport,
  SystemMetrics,
  UsbDetectedEvent,
} from "../types";

export const WHATSAPP_DISK_ALERT_URL =
  "https://wa.me/34657914376?text=Hola%20DTV%20Urquiza,%20DTV%20Care%20me%20marca%20un%20aviso%20en%20el%20disco%20duro%20y%20me%20gustar%C3%ADa%20revisarlo";

export type UnlistenFn = () => void;

/** Detecta si la interfaz se está ejecutando dentro del contenedor nativo de Tauri v2. */
export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

/** Lista blanca estricta alineada con `src-tauri/capabilities/default.json`. */
export function isAllowedExternalUrl(rawUrl: string): boolean {
  const trimmed = rawUrl.trim();
  if (trimmed === "tel:+34657914376") return true;
  if (
    trimmed === "https://dtvurquiza.com" ||
    trimmed.startsWith("https://dtvurquiza.com/")
  ) {
    return true;
  }
  if (
    trimmed === "https://wa.me/34657914376" ||
    trimmed.startsWith("https://wa.me/34657914376?") ||
    trimmed.startsWith("https://wa.me/34657914376/")
  ) {
    return true;
  }
  if (
    trimmed === "https://github.com/DTV-Urquiza/dtv-care" ||
    trimmed.startsWith("https://github.com/DTV-Urquiza/dtv-care/")
  ) {
    return true;
  }
  if (trimmed.startsWith("https://accounts.google.com/")) {
    return true;
  }
  return false;
}

async function tauriInvoke<T>(
  command: string,
  args?: Record<string, unknown>
): Promise<T> {
  const { invoke } = await import("@tauri-apps/api/core");
  return invoke<T>(command, args);
}

/**
 * Abre una URL externa validada contra lista blanca usando el plugin opener en Tauri v2
 * o una nueva pestaña segura cuando se ejecuta en navegador web.
 */
export async function openExternalUrl(url: string): Promise<void> {
  if (!isAllowedExternalUrl(url)) {
    throw new Error("Enlace externo bloqueado por la política de seguridad de DTV Care.");
  }
  if (isTauriRuntime()) {
    const { openUrl } = await import("@tauri-apps/plugin-opener");
    await openUrl(url);
    return;
  }
  if (url.startsWith("tel:")) {
    window.location.href = url;
    return;
  }
  window.open(url, "_blank", "noopener,noreferrer");
}

/** Reproduce un tono suave y agradable mediante Web Audio API para probar altavoces. */
export async function playSpeakerTestChime(): Promise<void> {
  const AudioCtx =
    window.AudioContext ||
    (window as unknown as { webkitAudioContext?: typeof AudioContext }).webkitAudioContext;
  if (!AudioCtx) {
    throw new Error("Este entorno no dispone de salida Web Audio para la prueba.");
  }
  const ctx = new AudioCtx();
  try {
    if (ctx.state === "suspended") {
      await ctx.resume();
    }
    const now = ctx.currentTime;
    const notes = [
      { freq: 523.25, start: 0, dur: 0.22 }, // Do5
      { freq: 659.25, start: 0.24, dur: 0.34 }, // Mi5
    ];
    for (const note of notes) {
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.type = "sine";
      osc.frequency.setValueAtTime(note.freq, now + note.start);
      gain.gain.setValueAtTime(0.0001, now + note.start);
      gain.gain.exponentialRampToValueAtTime(0.12, now + note.start + 0.04);
      gain.gain.exponentialRampToValueAtTime(0.0001, now + note.start + note.dur);
      osc.connect(gain);
      gain.connect(ctx.destination);
      osc.start(now + note.start);
      osc.stop(now + note.start + note.dur + 0.04);
    }
    await new Promise<void>((resolve) => window.setTimeout(resolve, 750));
  } finally {
    await ctx.close().catch(() => {});
  }
}

/** Carga las preferencias persistentes desde `settings.json`. */
export async function getSettings(): Promise<AppSettings> {
  return tauriInvoke<AppSettings>("get_settings");
}

/** Guarda las preferencias en `settings.json` y sincroniza todos los servicios. */
export async function saveSettings(settings: AppSettings): Promise<AppSettings> {
  return tauriInvoke<AppSettings>("save_settings", { settings });
}

/** Restablece los ajustes predeterminados conservando la licencia aceptada. */
export async function resetDefaultSettings(): Promise<AppSettings> {
  return tauriInvoke<AppSettings>("reset_default_settings");
}

/** Cierra la aplicación limpiamente desde el backend Tauri. */
export async function exitApp(): Promise<void> {
  if (isTauriRuntime()) {
    await tauriInvoke<void>("exit_app");
    return;
  }
  window.close();
}

/** Activa o desactiva el Escudo USB en segundo plano. */
export async function setUsbShield(enabled: boolean): Promise<AppSettings> {
  return tauriInvoke<AppSettings>("set_usb_shield", { enabled });
}

/** Consulta el estado del inicio automático en el SO (`tauri-plugin-autostart`). */
export async function getAutostartStatus(): Promise<boolean> {
  if (!isTauriRuntime()) return true;
  try {
    const { isEnabled } = await import("@tauri-apps/plugin-autostart");
    return await isEnabled();
  } catch {
    return tauriInvoke<boolean>("get_autostart_status");
  }
}

/** Activa o desactiva el inicio automático (`--minimized`) en el sistema y `settings.json`. */
export async function setAutostartEnabled(enabled: boolean): Promise<AppSettings> {
  return tauriInvoke<AppSettings>("set_autostart_enabled", { enabled });
}

/** Devuelve el estado y contadores en vivo del Escudo en Tiempo Real. */
export async function getRealtimeShieldStatus(): Promise<RealtimeShieldStatus> {
  return tauriInvoke<RealtimeShieldStatus>("get_realtime_shield_status");
}

/** Activa o pausa en caliente el Escudo en Tiempo Real. */
export async function setRealtimeShieldEnabled(
  enabled: boolean
): Promise<RealtimeShieldStatus> {
  return tauriInvoke<RealtimeShieldStatus>("set_realtime_shield_enabled", { enabled });
}

/** Añade una carpeta extra vigilada por el Escudo en Tiempo Real. */
export async function addRealtimeWatchedDir(path: string): Promise<AppSettings> {
  return tauriInvoke<AppSettings>("add_realtime_watched_dir", { path });
}

/** Quita una carpeta adicional de la vigilancia del Escudo en Tiempo Real. */
export async function removeRealtimeWatchedDir(path: string): Promise<AppSettings> {
  return tauriInvoke<AppSettings>("remove_realtime_watched_dir", { path });
}

/** Añade una ruta o extensión a la lista de Exclusiones. */
export async function addExclusion(pattern: string): Promise<AppSettings> {
  return tauriInvoke<AppSettings>("add_exclusion", { pattern });
}

/** Elimina una regla de la lista de Exclusiones. */
export async function removeExclusion(pattern: string): Promise<AppSettings> {
  return tauriInvoke<AppSettings>("remove_exclusion", { pattern });
}

/** Lista los programas configurados en el arranque del usuario. */
export async function listStartupItems(): Promise<StartupListReport> {
  return tauriInvoke<StartupListReport>("list_startup_items");
}

/** Activa o desactiva una entrada de programa al inicio de usuario. */
export async function setStartupItemEnabled(
  id: string,
  enabled: boolean
): Promise<StartupListReport> {
  return tauriInvoke<StartupListReport>("set_startup_item_enabled", { id, enabled });
}

/** Ejecuta el diagnóstico completo de red (latencias, DNS, IP local, puerta de enlace). */
export async function runNetworkDiagnostics(): Promise<NetworkDiagReport> {
  return tauriInvoke<NetworkDiagReport>("run_network_diagnostics");
}

/** Ejecuta la auditoría de seguridad en solo lectura del equipo (Puntuación 0–100). */
export async function getSecurityAudit(): Promise<SecurityAuditReport> {
  return tauriInvoke<SecurityAuditReport>("get_security_audit");
}

/** Obtiene el estado de la cuenta vinculada Google / `dtvurquiza.com`. */
export async function getAccountStatus(): Promise<AccountStatus> {
  return tauriInvoke<AccountStatus>("get_account_status");
}

/** Inicia el flujo OAuth 2.0 + PKCE con Google en el navegador del sistema. */
export async function startGoogleLogin(): Promise<AccountStatus> {
  return tauriInvoke<AccountStatus>("start_google_login");
}

/** Cancela un inicio de sesión con Google pendiente en el navegador. */
export async function cancelGoogleLogin(): Promise<boolean> {
  return tauriInvoke<boolean>("cancel_google_login");
}

/** Vincula el equipo con el código temporal de 6 dígitos generado en `dtvurquiza.com`. */
export async function linkAccountWithCode(code: string): Promise<AccountStatus> {
  return tauriInvoke<AccountStatus>("link_account_with_code", { code });
}

/** Sincroniza nombre del equipo y preferencias con `dtvurquiza.com`. */
export async function syncAccountPreferences(): Promise<AccountStatus> {
  return tauriInvoke<AccountStatus>("sync_account_preferences");
}

/** Envía el informe técnico `.txt` enriquecido a la cuenta del cliente en `dtvurquiza.com`. */
export async function sendReportToDtvAccount(): Promise<SendReportResult> {
  return tauriInvoke<SendReportResult>("send_report_to_dtv_account");
}

/** Cierra la sesión local borrando tokens del keyring / bóveda cifrada. */
export async function logoutAccount(): Promise<AccountStatus> {
  return tauriInvoke<AccountStatus>("logout_account");
}

/** Desvincula este equipo tanto en `dtvurquiza.com` como en local. */
export async function unlinkDevice(): Promise<AccountStatus> {
  return tauriInvoke<AccountStatus>("unlink_device");
}

/** Obtiene el historial persistido en `history.json`. */
export async function getHistory(): Promise<HistoryEntry[]> {
  return tauriInvoke<HistoryEntry[]>("get_history");
}

/** Añade una entrada nueva al historial en `history.json`. */
export async function addHistoryEntry(input: {
  entryType: HistoryEntry["type"];
  title: string;
  summary: string;
  result: HistoryEntry["result"];
  durationLabel: string;
}): Promise<HistoryEntry[]> {
  return tauriInvoke<HistoryEntry[]>("add_history_entry", input);
}

/** Detecta `clamscan`, `freshclam`, `smartctl` y el estado real de las firmas locales. */
export async function checkDependencies(): Promise<DependenciesReport> {
  return tauriInvoke<DependenciesReport>("check_dependencies");
}

/** Instala automáticamente ClamAV y smartmontools en Linux vía pkexec y re-comprueba dependencias. */
export async function installMissingDependencies(): Promise<InstallDependenciesResult> {
  return tauriInvoke<InstallDependenciesResult>("install_missing_dependencies");
}

/** Ejecuta `freshclam` en el backend emitiendo eventos de progreso en tiempo real. */
export async function updateClamavSignatures(): Promise<DependenciesReport> {
  return tauriInvoke<DependenciesReport>("update_clamav_signatures");
}

/** Inicia un análisis antivirus (`quick`, `full` o `custom`) con streaming por eventos. */
export async function startScan(
  mode: ScanMode,
  customPaths: string[] = []
): Promise<void> {
  return tauriInvoke<void>("start_scan", { mode, customPaths });
}

/** Cancela en tiempo real el proceso `clamscan` activo mediante `child.kill()`. */
export async function cancelScan(): Promise<boolean> {
  return tauriInvoke<boolean>("cancel_scan");
}

/** Crea el archivo temporal estándar EICAR. */
export async function createEicarTestFile(): Promise<string> {
  return tauriInvoke<string>("create_eicar_test_file");
}

/** Elimina el archivo temporal estándar EICAR si existe. */
export async function deleteEicarTestFile(): Promise<boolean> {
  return tauriInvoke<boolean>("delete_eicar_test_file");
}

/** Ejecuta la prueba segura EICAR con `clamscan` y envía la detección a Cuarentena. */
export async function runEicarVerification(): Promise<EicarTestResult> {
  return tauriInvoke<EicarTestResult>("run_eicar_verification");
}

/** Lista los elementos aislados en cuarentena (`.dtvq`). */
export async function listQuarantine(): Promise<QuarantineItem[]> {
  return tauriInvoke<QuarantineItem[]>("list_quarantine");
}

/** Aísla manualmente un archivo en cuarentena `.dtvq`. */
export async function quarantineFile(
  sourcePath: string,
  threatName: string
): Promise<QuarantineItem> {
  return tauriInvoke<QuarantineItem>("quarantine_file", {
    sourcePath,
    threatName,
  });
}

/** Restaura un archivo desde cuarentena `.dtvq` verificando SHA-256. */
export async function restoreQuarantineItem(
  id: string
): Promise<QuarantineItem> {
  return tauriInvoke<QuarantineItem>("restore_quarantine_item", { id });
}

/** Elimina definitivamente un archivo de cuarentena `.dtvq`. */
export async function deleteQuarantineItem(id: string): Promise<QuarantineItem> {
  return tauriInvoke<QuarantineItem>("delete_quarantine_item", { id });
}

/** Obtiene métricas en vivo de CPU, RAM y espacio por unidad mediante `sysinfo`. */
export async function getSystemMetrics(): Promise<SystemMetrics> {
  return tauriInvoke<SystemMetrics>("get_system_metrics");
}

/** Última lectura S.M.A.R.T. guardada en memoria (sin ejecutar `smartctl` ni pedir permisos). */
export async function getCachedSmartReport(): Promise<SmartReport | null> {
  return tauriInvoke<SmartReport | null>("get_cached_smart_report");
}

/** Lee S.M.A.R.T. bajo demanda. */
export async function getSmartHealth(refresh = false): Promise<SmartReport> {
  return tauriInvoke<SmartReport>("get_smart_health", { refresh });
}

/** Ejecuta el chequeo completo de los 7 bloques de hardware. */
export async function runHardwareCheck(
  allowSmartElevation = false
): Promise<HardwareCheckReport> {
  return tauriInvoke<HardwareCheckReport>("run_hardware_check", {
    allowSmartElevation,
  });
}

/** Devuelve el último chequeo de hardware en caché sin ejecutar sondas. */
export async function getCachedHardwareReport(): Promise<HardwareCheckReport | null> {
  return tauriInvoke<HardwareCheckReport | null>("get_cached_hardware_report");
}

/** Consulta controladores oficiales (Windows Update WHQL / Linux LVFS + repos) sin elevación. */
export async function checkDriverUpdates(): Promise<DriverUpdatesReport> {
  return tauriInvoke<DriverUpdatesReport>("check_driver_updates");
}

/** Instala controladores seguros con doble barrera anti-BSOD y Punto de Restauración obligatorio en Windows. */
export async function installSafeDrivers(
  driverIds: string[],
  includeCriticalTechMode = false
): Promise<DriverInstallResult> {
  return tauriInvoke<DriverInstallResult>("install_safe_drivers", {
    driverIds,
    includeCriticalTechMode,
  });
}

/** Abre Restaurar Sistema de Windows (`rstrui.exe`) para deshacer cambios de drivers. */
export async function openSystemRestore(): Promise<string> {
  return tauriInvoke<string>("open_system_restore");
}

/** Analiza espacio recuperable de forma segura (paso 1 sin borrar nada). */
export async function analyzeCleanup(): Promise<CleanupAnalysisReport> {
  return tauriInvoke<CleanupAnalysisReport>("analyze_cleanup");
}

/** Limpia de forma segura las categorías elegidas omitiendo symlinks y bloqueados (paso 2). */
export async function executeCleanup(
  categoryIds: string[]
): Promise<CleanupExecutionReport> {
  return tauriInvoke<CleanupExecutionReport>("execute_cleanup", { categoryIds });
}

/** Ejecuta el mantenimiento automático semanal ahora mismo (actualización segura + limpieza temporal). */
export async function runWeeklyMaintenanceNow(): Promise<string | null> {
  return tauriInvoke<string | null>("run_weekly_maintenance_now");
}

/** Lista programas pendientes de actualizar (`winget`, `apt`, `dnf` o `flatpak`). */
export async function listUpgradableApps(): Promise<AppsScanReport> {
  return tauriInvoke<AppsScanReport>("list_upgradable_apps");
}

/** Actualiza los programas seleccionados o todos según plataforma. */
export async function upgradeApps(
  appIds: string[],
  upgradeAll: boolean
): Promise<AppsUpgradeResult> {
  return tauriInvoke<AppsUpgradeResult>("upgrade_apps", { appIds, upgradeAll });
}

/** Ejecuta la Revisión Inteligente en 1 Clic (4 fases: virus, basura, hardware/drivers, red/seguridad). */
export async function runOneClickCheck(): Promise<OneClickCheckResult> {
  return tauriInvoke<OneClickCheckResult>("run_one_click_check");
}

/** Genera y guarda el informe técnico `.txt` mediante el diálogo nativo de Tauri. */
export async function exportTechnicianReport(): Promise<ExportReportResult> {
  return tauriInvoke<ExportReportResult>("export_technician_report");
}

/** Consulta GitHub Releases (`DTV-Urquiza/dtv-care`) para detectar versiones nuevas. */
export async function checkAppRelease(): Promise<AppReleaseInfo> {
  return tauriInvoke<AppReleaseInfo>("check_app_release");
}

/** Devuelve el estado cacheado de la última comprobación/descarga SHA-256 de actualización. */
export async function getAppUpdateStatus(): Promise<AppReleaseInfo | null> {
  return tauriInvoke<AppReleaseInfo | null>("get_app_update_status");
}

/** Descarga el instalador oficial y verifica su SHA-256 byte a byte frente a `SHA256SUMS.txt`. */
export async function downloadAndVerifyAppUpdate(): Promise<AppReleaseInfo> {
  return tauriInvoke<AppReleaseInfo>("download_and_verify_app_update");
}

/** Aplica una actualización previamente descargada y verificada por SHA-256. */
export async function applyVerifiedUpdate(relaunch = true): Promise<string> {
  return tauriInvoke<string>("apply_verified_update", { relaunch });
}

/** Suscripción a eventos en vivo del análisis antivirus (`scan-progress`). */
export async function onScanProgress(
  handler: (event: ScanProgressEvent) => void
): Promise<UnlistenFn> {
  const { listen } = await import("@tauri-apps/api/event");
  return listen<ScanProgressEvent>("scan-progress", (e) => handler(e.payload));
}

/** Suscripción a eventos de actualización de firmas (`freshclam-progress`). */
export async function onFreshclamProgress(
  handler: (event: FreshclamProgressEvent) => void
): Promise<UnlistenFn> {
  const { listen } = await import("@tauri-apps/api/event");
  return listen<FreshclamProgressEvent>("freshclam-progress", (e) =>
    handler(e.payload)
  );
}

/** Suscripción a eventos de estado de autoactualización verificada por SHA-256. */
export async function onAppUpdateStatus(
  handler: (info: AppReleaseInfo) => void
): Promise<UnlistenFn> {
  const { listen } = await import("@tauri-apps/api/event");
  return listen<AppReleaseInfo>("app-update-status", (e) => handler(e.payload));
}

/** Suscripción a eventos de resumen del Piloto Automático en segundo plano. */
export async function onAutopilotStatusChanged(
  handler: (summary: string) => void
): Promise<UnlistenFn> {
  const { listen } = await import("@tauri-apps/api/event");
  return listen<string>("autopilot-status-changed", (e) => handler(e.payload));
}

/** Suscripción a eventos de nuevas unidades extraíbles (`usb-detected`). */
export async function onUsbDetected(
  handler: (event: UsbDetectedEvent) => void
): Promise<UnlistenFn> {
  const { listen } = await import("@tauri-apps/api/event");
  return listen<UsbDetectedEvent>("usb-detected", (e) => handler(e.payload));
}

/** Suscripción al progreso unificado de Revisión Inteligente en 1 Clic (4 fases). */
export async function onOneClickProgress(
  handler: (event: OneClickProgressEvent) => void
): Promise<UnlistenFn> {
  const { listen } = await import("@tauri-apps/api/event");
  return listen<OneClickProgressEvent>("one-click-progress", (e) =>
    handler(e.payload)
  );
}

/** Suscripción al menú "Revisión Rápida" del System Tray. */
export async function onTrayQuickCheck(handler: () => void): Promise<UnlistenFn> {
  const { listen } = await import("@tauri-apps/api/event");
  return listen("tray-quick-check", () => handler());
}

/** Suscripción a cambios del Escudo en Tiempo Real desde la bandeja del sistema. */
export async function onTrayShieldToggled(
  handler: (enabled: boolean) => void
): Promise<UnlistenFn> {
  const { listen } = await import("@tauri-apps/api/event");
  return listen<boolean>("tray-shield-toggled", (e) => handler(e.payload));
}

/** Suscripción a actualizaciones en vivo del estado del Escudo en Tiempo Real. */
export async function onRealtimeShieldStatus(
  handler: (status: RealtimeShieldStatus) => void
): Promise<UnlistenFn> {
  const { listen } = await import("@tauri-apps/api/event");
  return listen<RealtimeShieldStatus>("realtime-shield-status", (e) =>
    handler(e.payload)
  );
}

/** Suscripción a alertas inmediatas de amenazas bloqueadas en tiempo real. */
export async function onRealtimeThreatDetected(
  handler: (event: RealtimeThreatEvent) => void
): Promise<UnlistenFn> {
  const { listen } = await import("@tauri-apps/api/event");
  return listen<RealtimeThreatEvent>("realtime-threat-detected", (e) =>
    handler(e.payload)
  );
}

/** Suscripción a cambios de sesión / vinculación de cuenta. */
export async function onAuthStateChanged(
  handler: (status: AccountStatus) => void
): Promise<UnlistenFn> {
  const { listen } = await import("@tauri-apps/api/event");
  return listen<AccountStatus>("auth-state-changed", (e) => handler(e.payload));
}

/** Abre el diálogo nativo de Tauri v2 para seleccionar archivos o carpetas reales. */
export async function pickNativePaths(
  directory: boolean,
  multiple = true,
  customTitle?: string
): Promise<string[]> {
  if (!isTauriRuntime()) return [];
  const { open } = await import("@tauri-apps/plugin-dialog");
  const selected = await open({
    multiple,
    directory,
    title:
      customTitle ??
      (directory
        ? "Seleccionar carpetas para analizar"
        : "Seleccionar archivos para analizar"),
  });
  if (!selected) return [];
  return Array.isArray(selected) ? selected : [selected];
}

export type NativeDragDropPayload =
  | { type: "enter"; paths: string[] }
  | { type: "over" }
  | { type: "drop"; paths: string[] }
  | { type: "leave" };

/** Escucha eventos nativos de arrastrar y soltar archivos/carpetas sobre la ventana Tauri. */
export async function onNativeDragDrop(
  handler: (payload: NativeDragDropPayload) => void
): Promise<UnlistenFn> {
  const { getCurrentWebview } = await import("@tauri-apps/api/webview");
  return getCurrentWebview().onDragDropEvent((event) => {
    const p = event.payload;
    if (p.type === "enter") {
      handler({ type: "enter", paths: p.paths });
    } else if (p.type === "drop") {
      handler({ type: "drop", paths: p.paths });
    } else if (p.type === "over") {
      handler({ type: "over" });
    } else {
      handler({ type: "leave" });
    }
  });
}

/** Construye un enlace directo a WhatsApp de DTV Urquiza con un texto pre-rellenado. */
export function buildWhatsAppUrl(message: string): string {
  return `${BRANDING.whatsapp}?text=${encodeURIComponent(message)}`;
}

/** Devuelve fecha y hora local formateada al estilo español (dd/mm/aaaa, HH:mm). */
export function formatCurrentTimestamp(): string {
  const now = new Date();
  const datePart = now.toLocaleDateString("es-ES", {
    day: "2-digit",
    month: "2-digit",
    year: "numeric",
  });
  const timePart = now.toLocaleTimeString("es-ES", {
    hour: "2-digit",
    minute: "2-digit",
  });
  return `${datePart}, ${timePart}`;
}

export interface TechnicianReportInput {
  security: SecurityOverview;
  metrics: SystemMetrics;
  dependencies: DependencyStatus[];
  disks: DiskSmartInfo[];
  quarantine: QuarantineItem[];
  history: HistoryEntry[];
  usbShield: boolean;
  securityAudit?: SecurityAuditReport | null;
  realtimeStatus?: RealtimeShieldStatus | null;
  networkReport?: NetworkDiagReport | null;
  startupReport?: StartupListReport | null;
  accountStatus?: AccountStatus | null;
  hardwareReport?: HardwareCheckReport | null;
  driverReport?: DriverUpdatesReport | null;
}

/** Genera el contenido del informe técnico .txt para enviar al taller de DTV Urquiza. */
export function generateTechnicianReport(input: TechnicianReportInput): string {
  const now = formatCurrentTimestamp();
  const sep = "=".repeat(64);
  const sub = "-".repeat(64);

  const depsLines = input.dependencies
    .map(
      (d) =>
        `  - ${d.name} (${d.version}): ${d.installed ? "INSTALADO" : "NO DETECTADO"} | ${d.detail}`
    )
    .join("\n");

  const disksLines =
    input.disks.length === 0
      ? "  (Sin lectura S.M.A.R.T. cargada todavía)"
      : input.disks
          .map(
            (disk) =>
              `  - ${disk.model} [${disk.interfaceType} · ${disk.devicePath}]\n` +
              `    Salud: ${disk.healthPercent}% (${disk.status.toUpperCase()}) | Temp: ${disk.temperatureC} °C | ` +
              `Horas: ${disk.powerOnHours} h | Sectores reasignados: ${disk.reallocatedSectors}\n` +
              `    Resumen: ${disk.friendlySummary}`
          )
          .join("\n");

  const hardwareLines = !input.hardwareReport
    ? "  (Chequeo de hardware aún no ejecutado en esta sesión)"
    : [
        `  Estado general : ${input.hardwareReport.overallLevel.toUpperCase()} (${input.hardwareReport.checkedAt})`,
        ...(input.hardwareReport.hasIssues
          ? [`  Avisos         : ${input.hardwareReport.issuesList.join(" · ")}`]
          : []),
        ...input.hardwareReport.components.map(
          (c) => `  - [${c.level.toUpperCase()}] ${c.name}: ${c.statusLabel} — ${c.summary}`
        ),
      ].join("\n");

  const driversLines = !input.driverReport
    ? "  (Revisión de drivers aún no ejecutada en esta sesión)"
    : [
        `  Fuente oficial : ${input.driverReport.officialSourceLabel}`,
        `  Resumen        : ${input.driverReport.summary}`,
        ...input.driverReport.safeDrivers.map(
          (d) => `  - [SEGURO] ${d.name} (${d.category})`
        ),
        ...input.driverReport.criticalDrivers.map(
          (d) => `  - [CRÍTICO/BLOQUEADO] ${d.name} (${d.category})`
        ),
      ].join("\n");

  const quarantineLines =
    input.quarantine.length === 0
      ? "  (Sin archivos en cuarentena)"
      : input.quarantine
          .map(
            (q) =>
              `  - ${q.fileName} -> ${q.quarantineFile}\n` +
              `    Amenaza: ${q.threatName} | Fecha: ${q.quarantinedAt}\n` +
              `    Origen: ${q.originalPath}\n` +
              `    SHA-256: ${q.sha256}`
          )
          .join("\n");

  const historyLines =
    input.history.length === 0
      ? "  (Sin eventos previos)"
      : input.history
          .slice(0, 8)
          .map((h) => `  - [${h.date}] ${h.title}: ${h.summary} (${h.durationLabel})`)
          .join("\n");

  const auditLine = input.securityAudit
    ? `  Puntuación       : ${input.securityAudit.score}/100 (${input.securityAudit.headline})`
    : "  Puntuación       : Pendiente";

  const realtimeLine = input.realtimeStatus
    ? `  Escudo Tiempo R. : ${input.realtimeStatus.enabled ? "ACTIVO" : "PAUSADO"} (${input.realtimeStatus.protectedUnitsCount} unidades · ${input.realtimeStatus.filesProtectedToday} hoy)`
    : "  Escudo Tiempo R. : N/D";

  const netLine = input.networkReport
    ? `  Red              : ${input.networkReport.statusLabel} (DNS: ${input.networkReport.dnsOk ? "OK" : "Error"})`
    : "  Red              : Sin comprobar aún";

  const accountLine = input.accountStatus?.linked
    ? `  Cuenta DTV       : Vinculada (${input.accountStatus.email ?? input.accountStatus.deviceName})`
    : "  Cuenta DTV       : No vinculada (100 % local)";

  return [
    sep,
    `INFORME TÉCNICO PARA SAT — ${BRANDING.appName.toUpperCase()} v${BRANDING.version}`,
    sep,
    `Empresa SAT   : ${BRANDING.company}`,
    `Especialidad  : ${BRANDING.specialty}`,
    `Dirección     : ${BRANDING.address}`,
    `Teléfono SAT  : ${BRANDING.phoneDisplay}`,
    `Web / Contacto: ${BRANDING.website} | ${BRANDING.whatsapp}`,
    `Fecha informe : ${now}`,
    "",
    "1. RESUMEN DEL EQUIPO Y SEGURIDAD",
    sub,
    auditLine,
    realtimeLine,
    `  Estado seguridad : ${input.security.headline} (${input.security.level.toUpperCase()})`,
    `  Firmas antivirus : ${input.security.signaturesVersion} (${input.security.signaturesUpdatedAt})`,
    `  Último análisis  : ${input.security.lastScanAt}`,
    `  Escudo USB       : ${input.usbShield ? "Activado" : "Desactivado"}`,
    `  CPU / RAM / Disco: ${input.metrics.cpuPercent}% CPU | ${input.metrics.ramUsedGb}/${input.metrics.ramTotalGb} GB RAM | ${input.metrics.diskUsedGb}/${input.metrics.diskTotalGb} GB Disco`,
    `  Salud S.M.A.R.T. : ${input.metrics.smartSummaryText}`,
    netLine,
    accountLine,
    "",
    "2. DEPENDENCIAS DEL SISTEMA",
    sub,
    depsLines,
    "",
    "3. DIAGNÓSTICO S.M.A.R.T. POR DISCO",
    sub,
    disksLines,
    "",
    "4. CHEQUEO COMPLETO DE HARDWARE",
    sub,
    hardwareLines,
    "",
    "5. DRIVERS OFICIALES Y BARRERA ANTI-BSOD",
    sub,
    driversLines,
    "",
    `6. CUARENTENA (.dtvq) — ${input.quarantine.length} elemento(s)`,
    sub,
    quarantineLines,
    "",
    "7. ÚLTIMOS EVENTOS REGISTRADOS",
    sub,
    historyLines,
    "",
    sep,
    `Generado automáticamente por ${BRANDING.appName} (${BRANDING.identifier})`,
    sep,
  ].join("\n");
}

/** Dispara la descarga local del archivo .txt con el informe técnico y devuelve su nombre. */
export function downloadTechnicianReport(content: string): string {
  const now = new Date();
  const pad = (n: number) => String(n).padStart(2, "0");
  const fileName = `dtv-care-informe-tecnico-${now.getFullYear()}${pad(
    now.getMonth() + 1
  )}${pad(now.getDate())}-${pad(now.getHours())}${pad(now.getMinutes())}.txt`;

  const blob = new Blob([content], { type: "text/plain;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = fileName;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);

  return fileName;
}
