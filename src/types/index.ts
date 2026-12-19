/**
 * Tipos compartidos de la interfaz de DTV Care v2.1.0 enlazados con los comandos IPC de Tauri v2.
 */

export type NavTab =
  | "inicio"
  | "proteccion"
  | "mantenimiento"
  | "actividad"
  | "ajustes";

export type DoctorPcTab =
  | "hardware"
  | "smart"
  | "drivers"
  | "cleanup"
  | "startup"
  | "network";

export type ActividadTab = "historial" | "cuarentena";

export type ThemeMode = "light" | "dark" | "system";

export type RealtimeActionMode = "quarantine" | "alert";

/** Semáforo de estado utilizado en seguridad, salud del equipo, red, hardware y discos S.M.A.R.T. */
export type HealthLevel = "emerald" | "amber" | "rose";

/** Nivel semafórico ampliado para componentes que pueden ser neutrales (ej. PC de sobremesa sin batería). */
export type HardwareComponentLevel = HealthLevel | "neutral";

/** Estado de disponibilidad de las herramientas nativas del sistema. */
export interface DependencyStatus {
  id: "clamscan" | "freshclam" | "smartctl";
  name: string;
  role: string;
  installed: boolean;
  version: string;
  detail: string;
  binaryPath?: string | null;
}

/** Informe completo de dependencias nativas y base de firmas ClamAV. */
export interface DependenciesReport {
  dependencies: DependencyStatus[];
  signaturesAvailable: boolean;
  localSignaturesAvailable?: boolean;
  usingSystemFallback?: boolean;
  signaturesVersion: string;
  signaturesUpdatedAt: string;
  databaseDir: string;
  freshclamConfPath: string;
  platform?: string;
}

/** Resultado de instalar automáticamente componentes faltantes en Linux. */
export interface InstallDependenciesResult {
  success: boolean;
  packageManager: string | null;
  message: string;
  report: DependenciesReport;
}

/** Evento de progreso en tiempo real de `freshclam`. */
export interface FreshclamProgressEvent {
  stage: "starting" | "downloading" | "completed" | "error";
  progress: number;
  message: string;
  logLine: string | null;
  signaturesVersion: string | null;
  signaturesUpdatedAt: string | null;
}

/** Estado de la UI durante la actualización de firmas ClamAV. */
export interface FreshclamUiState {
  running: boolean;
  progress: number;
  message: string;
  error: string | null;
  isInitialSetup?: boolean;
}

/** Espacio libre y uso por volumen montado en el equipo. */
export interface VolumeMetric {
  name: string;
  mountPoint: string;
  fileSystem: string;
  usedGb: number;
  freeGb: number;
  totalGb: number;
  usagePercent: number;
  isRemovable: boolean;
}

/** Métricas en tiempo real del equipo para la tarjeta de salud general. */
export interface SystemMetrics {
  cpuPercent: number;
  ramUsedGb: number;
  ramTotalGb: number;
  diskUsedGb: number;
  diskTotalGb: number;
  diskFreeGb?: number;
  volumes?: VolumeMetric[];
  smartSummaryLevel: HealthLevel;
  smartSummaryText: string;
  uptimeLabel: string;
  osName: string;
  hostname?: string;
  cpuModel?: string;
}

/** Resumen del estado de protección antivirus mostrado en Inicio y Protección. */
export interface SecurityOverview {
  level: HealthLevel;
  headline: string;
  description: string;
  signaturesUpdatedAt: string;
  signaturesVersion: string;
  usingSystemFallback?: boolean;
  lastScanAt: string;
  threatsBlockedCount: number;
}

/** Amenaza detectada por el Escudo en Tiempo Real. */
export interface RealtimeThreatEvent {
  id: string;
  detectedAt: string;
  filePath: string;
  fileName: string;
  threatName: string;
  actionTaken: "quarantined" | "alert_only" | "quarantine_failed";
  quarantineItem: QuarantineItem | null;
  detail: string;
}

/** Estado en vivo del Escudo en Tiempo Real (`realtime_shield.rs`). */
export interface RealtimeShieldStatus {
  enabled: boolean;
  activeWatching: boolean;
  engine: "clamd" | "clamscan" | "unavailable";
  actionMode: RealtimeActionMode;
  watchedFolders: string[];
  usbWatchedFolders: string[];
  protectedUnitsCount: number;
  degradedFolders: string[];
  exclusionsCount: number;
  filesProtectedToday: number;
  threatsBlockedToday: number;
  threatsBlockedTotal: number;
  lastScannedFile: string | null;
  lastScannedAt: string | null;
  queueDepth: number;
  recentEvents: RealtimeThreatEvent[];
}

/** Diagnóstico individual de uno de los 7 bloques de hardware (`hardware_check.rs`). */
export interface HardwareComponentStatus {
  id: "cpu" | "ram" | "disks" | "battery" | "thermals" | "gpu" | "peripherals" | string;
  name: string;
  level: HardwareComponentLevel;
  statusLabel: string;
  summary: string;
  metrics: string[];
  issueLabel: string | null;
  supportsSpeakerTest: boolean;
}

/** Informe completo del Chequeo de Hardware en 1 Clic. */
export interface HardwareCheckReport {
  overallLevel: HealthLevel;
  hasIssues: boolean;
  ctaTitle: string | null;
  issuesList: string[];
  whatsappAlertUrl: string;
  components: HardwareComponentStatus[];
  ramTestPassed: boolean;
  batteryPercent: number | null;
  maxTempC: number | null;
  checkedAt: string;
}

/** Clasificación anti-BSOD de un controlador o actualización de firmware. */
export type DriverRisk = "safe" | "critical";

/** Controlador o actualización oficial detectada (`driver_updater.rs`). */
export interface DriverUpdateItem {
  id: string;
  name: string;
  category: string;
  currentVersion: string | null;
  latestVersion: string | null;
  source: string;
  risk: DriverRisk;
  blockedByAntiBsod: boolean;
  warningLabel: string | null;
  reason: string;
  selected: boolean;
}

/** Dispositivo de hardware con estado anómalo (solo informativo). */
export interface DeviceIssueItem {
  name: string;
  className: string;
  status: string;
  detail: string;
}

/** Informe completo de controladores oficiales y barrera anti-BSOD. */
export interface DriverUpdatesReport {
  platform: string;
  safeDrivers: DriverUpdateItem[];
  criticalDrivers: DriverUpdateItem[];
  deviceIssues: DeviceIssueItem[];
  acConnected: boolean | null;
  restoreSupported: boolean;
  officialSourceLabel: string;
  summary: string;
  checkedAt: string;
  rawLogs: string[];
}

/** Resultado al instalar drivers seguros (o técnicos autorizados). */
export interface DriverInstallResult {
  success: boolean;
  restorePointCreated: boolean;
  installedIds: string[];
  blockedIds: string[];
  message: string;
  rawLogs: string[];
}

/** Programa configurado en el arranque del usuario. */
export interface StartupItem {
  id: string;
  name: string;
  description: string;
  command: string;
  source: "hkcu_run" | "startup_folder" | "xdg_autostart";
  locationLabel: string;
  enabled: boolean;
  isDtvCare: boolean;
  isProtected: boolean;
  impactLabel: string;
}

/** Listado completo de programas al inicio del equipo. */
export interface StartupListReport {
  items: StartupItem[];
  totalCount: number;
  enabledCount: number;
  platform: string;
  safetyNote: string;
}

/** Resultado individual de latencia TCP en diagnóstico de red. */
export interface LatencyTargetResult {
  id: string;
  name: string;
  host: string;
  reachable: boolean;
  latencyMs: number | null;
  level: HealthLevel;
  detail: string;
}

/** Interfaz de red activa. */
export interface NetworkInterfaceInfo {
  name: string;
  ipv4: string | null;
  kind: string;
}

/** Diagnóstico completo de red. */
export interface NetworkDiagReport {
  level: HealthLevel;
  statusLabel: "Óptima" | "Lenta" | "Sin conexión";
  headline: string;
  summary: string;
  internetConnected: boolean;
  dnsOk: boolean;
  dnsResolveMs: number | null;
  resolvedDtvIp: string | null;
  localIp: string | null;
  gateway: string | null;
  activeInterfaces: NetworkInterfaceInfo[];
  targets: LatencyTargetResult[];
  averageLatencyMs: number | null;
  advice: string[];
  checkedAt: string;
}

/** Elemento individual de la auditoría de seguridad (0–100). */
export interface SecurityAuditItem {
  id: string;
  title: string;
  statusLabel: string;
  detail: string;
  level: HealthLevel;
  pointsEarned: number;
  pointsMax: number;
  quickActionId: string | null;
  quickActionLabel: string | null;
}

/** Informe de auditoría de seguridad y Puntuación de Protección (0–100). */
export interface SecurityAuditReport {
  score: number;
  level: HealthLevel;
  headline: string;
  summary: string;
  firewallStatus: string;
  defenderStatus: string | null;
  realtimeEnabled: boolean;
  signaturesAgeDays: number | null;
  lastScanDays: number | null;
  items: SecurityAuditItem[];
  checkedAt: string;
}

/** Estado público de la cuenta Google / `dtvurquiza.com`. */
export interface AccountStatus {
  linked: boolean;
  linkedWithWeb: boolean;
  provider: "google" | "code" | null;
  email: string | null;
  name: string | null;
  avatarUrl: string | null;
  googleSub: string | null;
  deviceUuid: string;
  deviceName: string;
  linkedAt: string | null;
  lastSyncedAt: string | null;
  storageBackend: "keyring" | "encrypted_vault" | "none";
  googleOauthConfigured: boolean;
  apiBaseUrl: string;
  linkPortalUrl: string;
  syncNotice: string | null;
}

/** Resultado al enviar el informe técnico a `dtvurquiza.com`. */
export interface SendReportResult {
  sent: boolean;
  reportId: string | null;
  message: string;
  sentAt: string;
}

/** Progreso de la acción principal "Revisión Inteligente en 1 Clic" (4 fases). */
export interface OneClickCheckState {
  running: boolean;
  progress: number;
  currentStep: string;
  stepIndex?: number;
  totalSteps?: number;
  lastCompletedAt: string | null;
  summary: string | null;
  lastResult?: OneClickCheckResult | null;
}

/** Evento de progreso unificado emitido durante la Revisión Inteligente en 1 Clic. */
export interface OneClickProgressEvent {
  running: boolean;
  progress: number;
  currentStep: string;
  stepIndex: number;
  totalSteps: number;
}

export type ScanMode = "quick" | "full" | "custom";

/** Estado vivo de ejecución y registros de un análisis antivirus. */
export interface ScanState {
  status: "idle" | "running" | "completed" | "cancelled" | "error";
  mode: ScanMode | null;
  progress: number;
  scannedFiles: number;
  totalEstimatedFiles: number;
  currentFile: string;
  threatsFound: number;
  rawLogs: string[];
  customPaths: string[];
  errorMessage?: string | null;
}

/** Evento emitido por `clamscan` durante un análisis en tiempo real. */
export interface ScanProgressEvent {
  status: "running" | "completed" | "cancelled" | "error";
  mode: ScanMode;
  progress: number;
  scannedFiles: number;
  totalEstimatedFiles: number;
  currentFile: string;
  threatsFound: number;
  logLines: string[];
  quarantinedItems: QuarantineItem[];
  summary: string | null;
  durationLabel: string | null;
}

/** Resultado de la prueba estándar inofensiva EICAR con ClamAV. */
export interface EicarTestResult {
  detected: boolean;
  threatName: string | null;
  quarantineItem: QuarantineItem | null;
  testFilePath: string;
  message: string;
  rawLogs: string[];
}

/** Evento de nueva unidad extraíble detectada por el Escudo USB. */
export interface UsbDetectedEvent {
  name: string;
  mountPoint: string;
  fileSystem: string;
  totalGb: number;
  detectedAt: string;
}

/** Clasificación semántica S.M.A.R.T. devuelta por el backend. */
export type SmartHealthStatus = "optimal" | "warning" | "critical";

export interface SmartAttribute {
  id: string;
  name: string;
  value: string;
  status: HealthLevel;
}

/** Diagnóstico S.M.A.R.T. individual por unidad de almacenamiento. */
export interface DiskSmartInfo {
  id: string;
  model: string;
  devicePath: string;
  interfaceType: "NVMe" | "SATA SSD" | "HDD";
  capacityGb: number;
  healthPercent: number;
  temperatureC: number;
  powerOnHours: number;
  healthStatus?: SmartHealthStatus;
  status: HealthLevel;
  friendlySummary: string;
  reallocatedSectors: number;
  wearLevelPercent: number;
  mediaErrors?: number;
  pendingSectors?: number;
  uncorrectableErrors?: number;
  isBasicFallback?: boolean;
  attributes: SmartAttribute[];
}

/** Informe completo S.M.A.R.T. del sistema con aviso de permisos o respaldo básico. */
export interface SmartReport {
  disks: DiskSmartInfo[];
  overallHealth: SmartHealthStatus;
  overallLevel: HealthLevel;
  summaryText: string;
  requiresElevation: boolean;
  smartctlAvailable: boolean;
  fallbackUsed: boolean;
  notice: string | null;
  rawLogs: string[];
  readAt: string;
  elevatedRead: boolean;
}

/** Categoría de archivos temporales candidatos a limpieza segura. */
export interface CleanupCategory {
  id: string;
  name: string;
  description: string;
  safeNote: string;
  sizeMb: number;
  sizeBytes?: number;
  filesCount: number;
  selected: boolean;
}

/** Resultado del paso 1 de limpieza segura (análisis sin borrado). */
export interface CleanupAnalysisReport {
  categories: CleanupCategory[];
  totalSizeMb: number;
  totalFiles: number;
  historicalFreedMb: number;
  historicalFreedBytes: number;
  totalCleanupsCount: number;
  friendlyMessage: string;
  rawLogs: string[];
}

/** Resultado del paso 2 de limpieza segura (ejecución de borrado). */
export interface CleanupExecutionReport {
  freedMb: number;
  freedBytes: number;
  deletedFiles: number;
  skippedFiles: number;
  historicalFreedMb: number;
  historicalFreedBytes: number;
  totalCleanupsCount: number;
  friendlyMessage: string;
  categories: CleanupCategory[];
  rawLogs: string[];
}

/** Aplicación instalada con actualización pendiente o completada. */
export interface UpdatableApp {
  id: string;
  name: string;
  publisher: string;
  currentVersion: string;
  latestVersion: string;
  source: "winget" | "flatpak" | "apt" | "dnf";
  status: "pending" | "updating" | "updated" | "error";
  errorMessage?: string | null;
}

/** Resultado de listar actualizaciones pendientes de aplicaciones. */
export interface AppsScanReport {
  apps: UpdatableApp[];
  detectedManagers: string[];
  platform: string;
  assistedCommand: string | null;
  notice: string | null;
  rawLogs: string[];
}

/** Resultado de actualizar programas seleccionados o todos. */
export interface AppsUpgradeResult {
  upgradedIds: string[];
  failedIds: string[];
  requiresManualAction: boolean;
  assistedCommand: string | null;
  message: string;
  rawLogs: string[];
}

/** Resultado final de la Revisión Inteligente en 1 Clic (4 fases). */
export interface OneClickCheckResult {
  level: HealthLevel;
  summary: string;
  completedAt: string;
  metrics: SystemMetrics;
  smartReport: SmartReport;
  cleanupReport: CleanupAnalysisReport;
  hardwareReport: HardwareCheckReport;
  driverSummary: string;
  driverSafeCount: number;
  driverCriticalCount: number;
  networkReport: NetworkDiagReport;
  auditReport: SecurityAuditReport;
  scanSkippedReason: string | null;
  scannedFiles: number;
  threatsFound: number;
}

/** Resultado de exportar el informe técnico `.txt` con diálogo nativo. */
export interface ExportReportResult {
  saved: boolean;
  path: string | null;
}

export type AppUpdateStatus =
  | "up_to_date"
  | "available"
  | "downloading"
  | "ready"
  | "failed";

/** Resultado de consultar y verificar (SHA-256) la última versión pública en GitHub Releases. */
export interface AppReleaseInfo {
  currentVersion: string;
  latestVersion: string;
  updateAvailable: boolean;
  releaseUrl: string;
  releaseName: string | null;
  publishedAt: string | null;
  notesPreview: string | null;
  statusMessage: string;
  installerName?: string | null;
  installerUrl?: string | null;
  checksumsUrl?: string | null;
  installerSizeBytes?: number | null;
  downloadedPath?: string | null;
  verifiedSha256?: string | null;
  updateStatus: AppUpdateStatus;
  pendingInstallOnExit: boolean;
}

/** Archivo aislado en formato propietario .dtvq dentro de la cuarentena. */
export interface QuarantineItem {
  id: string;
  fileName: string;
  quarantineFile: string;
  threatName: string;
  quarantinedAt: string;
  originalPath: string;
  sha256: string;
  sizeKb: number;
}

export type HistoryEntryType =
  | "scan"
  | "cleanup"
  | "update"
  | "eicar"
  | "one-click"
  | "realtime"
  | "account"
  | "maintenance"
  | "hardware"
  | "drivers";

/** Entrada cronológica de eventos realizados desde DTV Care. */
export interface HistoryEntry {
  id: string;
  date: string;
  type: HistoryEntryType;
  title: string;
  summary: string;
  result: HealthLevel;
  durationLabel: string;
}

/** Preferencias persistentes de la aplicación almacenadas en `settings.json`. */
export interface AppSettings {
  theme: ThemeMode;
  autoStartEnabled: boolean;
  startMinimized: boolean;
  usbShield: boolean;
  minimizeToTray: boolean;
  notificationsEnabled: boolean;
  realtimeShieldEnabled: boolean;
  realtimeAction: RealtimeActionMode;
  realtimeWatchedDirs: string[];
  exclusions: string[];
  deviceName: string;
  googleClientIdOverride: string | null;
  totalFreedBytes: number;
  totalCleanupsCount: number;
  eulaAccepted: boolean;
  eulaVersion: string;
  eulaAcceptedAt: string | null;
  autopilotEnabled: boolean;
  autoUpdateApp: boolean;
  autoUpdateSignatures: boolean;
  autoWeeklyMaintenance: boolean;
  lastAutoMaintenanceAt: string | null;
  lastAutoMaintenanceSummary: string | null;
  technicianUnlockCriticalDrivers: boolean;
}
