/**
 * Tipos compartidos de la interfaz de DTV Care, preparados para enlazar
 * con los comandos IPC de Tauri en fases posteriores.
 */

export type NavTab =
  | "inicio"
  | "antivirus"
  | "doctor-pc"
  | "cuarentena"
  | "historial"
  | "ajustes";

export type ThemeMode = "dark" | "light";

/** Semáforo de estado utilizado en seguridad, salud del equipo y discos S.M.A.R.T. */
export type HealthLevel = "emerald" | "amber" | "rose";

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

/** Resumen del estado de protección antivirus mostrado en Inicio y Antivirus. */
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

/** Progreso de la acción principal "Revisión Completa en 1 Clic". */
export interface OneClickCheckState {
  running: boolean;
  progress: number;
  currentStep: string;
  lastCompletedAt: string | null;
  summary: string | null;
}

/** Evento de progreso unificado emitido durante la Revisión Completa en 1 Clic. */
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
  rawLogs: string[];
}

/** Resultado del paso 2 de limpieza segura (ejecución de borrado). */
export interface CleanupExecutionReport {
  freedMb: number;
  freedBytes: number;
  deletedFiles: number;
  skippedFiles: number;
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

/** Resultado final de la Revisión Completa en 1 Clic. */
export interface OneClickCheckResult {
  level: HealthLevel;
  summary: string;
  completedAt: string;
  metrics: SystemMetrics;
  smartReport: SmartReport;
  cleanupReport: CleanupAnalysisReport;
  scanSkippedReason: string | null;
  scannedFiles: number;
  threatsFound: number;
}

/** Resultado de exportar el informe técnico `.txt` con diálogo nativo. */
export interface ExportReportResult {
  saved: boolean;
  path: string | null;
}

/** Resultado de consultar la última versión pública en GitHub Releases. */
export interface AppReleaseInfo {
  currentVersion: string;
  latestVersion: string;
  updateAvailable: boolean;
  releaseUrl: string;
  releaseName: string | null;
  publishedAt: string | null;
  notesPreview: string | null;
  statusMessage: string;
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
  | "one-click";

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

/** Preferencias persistentes de la aplicación. */
export interface AppSettings {
  theme: ThemeMode;
  usbShield: boolean;
  minimizeToTray: boolean;
  eulaAccepted: boolean;
  eulaVersion: string;
  eulaAcceptedAt: string | null;
}
