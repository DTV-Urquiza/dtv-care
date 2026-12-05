import type {
  CleanupCategory,
  DependencyStatus,
  DiskSmartInfo,
  HistoryEntry,
  QuarantineItem,
  SecurityOverview,
  SystemMetrics,
  UpdatableApp,
} from "../types";

export const INITIAL_DEPENDENCIES: DependencyStatus[] = [
  {
    id: "clamscan",
    name: "clamscan",
    role: "Motor de análisis antivirus",
    installed: true,
    version: "1.4.2",
    detail: "Listo para analizar archivos, descargas y memorias USB.",
  },
  {
    id: "freshclam",
    name: "freshclam",
    role: "Actualizador de firmas de virus",
    installed: true,
    version: "1.4.2",
    detail: "Base de amenazas sincronizada y al día.",
  },
  {
    id: "smartctl",
    name: "smartctl",
    role: "Lectura de salud física del disco (S.M.A.R.T.)",
    installed: true,
    version: "7.4",
    detail: "Sensores activos en las 2 unidades conectadas.",
  },
];

export const INITIAL_METRICS: SystemMetrics = {
  cpuPercent: 22,
  ramUsedGb: 7.4,
  ramTotalGb: 16,
  diskUsedGb: 312,
  diskTotalGb: 512,
  smartSummaryLevel: "amber",
  smartSummaryText: "1 disco requiere atención preventiva",
  uptimeLabel: "3 h 42 min",
  osName: "Equipo de escritorio",
};

export const INITIAL_SECURITY: SecurityOverview = {
  level: "emerald",
  headline: "Tu ordenador está protegido",
  description:
    "No hemos detectado virus ni archivos sospechosos activos. La protección preventiva funciona con normalidad.",
  signaturesUpdatedAt: "Hoy, 09:30",
  signaturesVersion: "27482",
  lastScanAt: "Ayer, 19:15",
  threatsBlockedCount: 3,
};

export const INITIAL_DISKS: DiskSmartInfo[] = [
  {
    id: "disk-nvme",
    model: "Samsung SSD 980 PRO 500GB",
    devicePath: "/dev/nvme0n1",
    interfaceType: "NVMe",
    capacityGb: 500,
    healthPercent: 96,
    temperatureC: 37,
    powerOnHours: 1840,
    status: "emerald",
    friendlySummary:
      "Unidad principal en muy buen estado. Temperatura fresca y sin signos de desgaste preocupante.",
    reallocatedSectors: 0,
    wearLevelPercent: 4,
    attributes: [
      { id: "01", name: "Integridad general NVMe", value: "96 %", status: "emerald" },
      { id: "02", name: "Temperatura actual", value: "37 °C", status: "emerald" },
      { id: "05", name: "Sectores defectuosos", value: "0", status: "emerald" },
      { id: "09", name: "Horas de uso", value: "1.840 h", status: "emerald" },
    ],
  },
  {
    id: "disk-hdd",
    model: "WDC WD10EZEX 1TB (Datos)",
    devicePath: "/dev/sda",
    interfaceType: "HDD",
    capacityGb: 1000,
    healthPercent: 62,
    temperatureC: 47,
    powerOnHours: 14620,
    status: "amber",
    friendlySummary:
      "Este disco secundario presenta desgaste mecánico moderado y temperatura algo elevada. Conviene revisar tus copias de seguridad y valorar cambiarlo por un SSD.",
    reallocatedSectors: 18,
    wearLevelPercent: 38,
    attributes: [
      { id: "05", name: "Sectores reasignados", value: "18", status: "amber" },
      { id: "C2", name: "Temperatura actual", value: "47 °C", status: "amber" },
      { id: "C5", name: "Sectores pendientes", value: "2", status: "amber" },
      { id: "09", name: "Horas de uso", value: "14.620 h", status: "emerald" },
    ],
  },
];

export const INITIAL_CLEANUP_CATEGORIES: CleanupCategory[] = [
  {
    id: "app-temp",
    name: "Archivos temporales de aplicaciones",
    description: "Restos de instaladores y ficheros de trabajo ya cerrados.",
    safeNote: "Seguro: no borra documentos ni configuraciones.",
    sizeMb: 640,
    filesCount: 1284,
    selected: true,
  },
  {
    id: "browser-cache",
    name: "Caché de navegadores web",
    description: "Imágenes y scripts temporales guardados al navegar.",
    safeNote: "Seguro: conserva tus contraseñas, historial y marcadores.",
    sizeMb: 920,
    filesCount: 4310,
    selected: true,
  },
  {
    id: "trash-bin",
    name: "Papelera de reciclaje",
    description: "Archivos que ya enviaste a la papelera anteriormente.",
    safeNote: "Revisa si no dejaste nada importante antes de vaciarla.",
    sizeMb: 385,
    filesCount: 47,
    selected: true,
  },
  {
    id: "update-leftovers",
    name: "Restos de actualizaciones antiguas",
    description: "Paquetes descargados de versiones anteriores del sistema.",
    safeNote: "Seguro: libera espacio sin afectar a los programas actuales.",
    sizeMb: 515,
    filesCount: 92,
    selected: true,
  },
];

export const INITIAL_UPDATABLE_APPS: UpdatableApp[] = [
  {
    id: "chrome",
    name: "Google Chrome",
    publisher: "Google LLC",
    currentVersion: "131.0.6778.108",
    latestVersion: "132.0.6834.83",
    source: "flatpak",
    status: "pending",
  },
  {
    id: "firefox",
    name: "Mozilla Firefox",
    publisher: "Mozilla Foundation",
    currentVersion: "133.0.3",
    latestVersion: "134.0.1",
    source: "apt",
    status: "pending",
  },
  {
    id: "vlc",
    name: "VLC Media Player",
    publisher: "VideoLAN",
    currentVersion: "3.0.20",
    latestVersion: "3.0.21",
    source: "flatpak",
    status: "pending",
  },
  {
    id: "libreoffice",
    name: "LibreOffice",
    publisher: "The Document Foundation",
    currentVersion: "24.8.3",
    latestVersion: "24.8.4",
    source: "apt",
    status: "pending",
  },
];

export const INITIAL_QUARANTINE: QuarantineItem[] = [
  {
    id: "q-1",
    fileName: "Factura_Pendiente_PDF.exe",
    quarantineFile: "20261204_184210_Factura_Pendiente_PDF.dtvq",
    threatName: "Win.Trojan.Agent-9841203-0",
    quarantinedAt: "04/12/2026, 18:42",
    originalPath: "/home/usuario/Descargas/Factura_Pendiente_PDF.exe",
    sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    sizeKb: 428,
  },
  {
    id: "q-2",
    fileName: "activador_office_gratis.bat",
    quarantineFile: "20261202_112005_activador_office_gratis.dtvq",
    threatName: "PUA.Script.HackTool-419",
    quarantinedAt: "02/12/2026, 11:20",
    originalPath: "/home/usuario/Descargas/activador_office_gratis.bat",
    sha256: "8f434346648f6b96df89dda901c5176b10a6d83961dd3c1ac88b59b2dc327aa4",
    sizeKb: 34,
  },
  {
    id: "q-3",
    fileName: "comprobante_envio_urgente.js",
    quarantineFile: "20261128_160933_comprobante_envio_urgente.dtvq",
    threatName: "Js.Downloader.Generic-7721",
    quarantinedAt: "28/11/2026, 16:09",
    originalPath: "/home/usuario/Documentos/Adjuntos/comprobante_envio_urgente.js",
    sha256: "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae",
    sizeKb: 19,
  },
];

export const INITIAL_HISTORY: HistoryEntry[] = [
  {
    id: "h-1",
    date: "04/12/2026, 19:15",
    type: "scan",
    title: "Análisis rápido antivirus",
    summary: "14.820 archivos analizados · 1 amenaza aislada en cuarentena (.dtvq)",
    result: "amber",
    durationLabel: "1 min 42 s",
  },
  {
    id: "h-2",
    date: "03/12/2026, 12:10",
    type: "cleanup",
    title: "Limpieza segura del equipo",
    summary: "1.840 MB liberados en caché de navegadores y archivos temporales",
    result: "emerald",
    durationLabel: "18 s",
  },
  {
    id: "h-3",
    date: "01/12/2026, 10:05",
    type: "one-click",
    title: "Revisión Completa en 1 Clic",
    summary: "Protección correcta · Aviso preventivo S.M.A.R.T. en WDC WD10EZEX 1TB",
    result: "amber",
    durationLabel: "2 min 15 s",
  },
  {
    id: "h-4",
    date: "29/11/2026, 17:40",
    type: "update",
    title: "Actualizador de programas",
    summary: "2 programas actualizados correctamente (7-Zip, Thunderbird)",
    result: "emerald",
    durationLabel: "49 s",
  },
  {
    id: "h-5",
    date: "25/11/2026, 09:20",
    type: "scan",
    title: "Análisis completo del sistema",
    summary: "182.410 archivos analizados · Sin amenazas detectadas",
    result: "emerald",
    durationLabel: "11 min 08 s",
  },
  {
    id: "h-6",
    date: "20/11/2026, 18:02",
    type: "eicar",
    title: "Prueba segura de antivirus (EICAR)",
    summary: "Firma de prueba detectada y aislada correctamente",
    result: "emerald",
    durationLabel: "3 s",
  },
];

export const INITIAL_ANTIVIRUS_LOGS: string[] = [
  "[09:30:02] freshclam[1.4.2]: comprobando main.cvd y daily.cvd...",
  "[09:30:03] freshclam: daily.cvd actualizado (versión 27482, firmas: 8.712.409)",
  "[19:15:11] clamscan --recursive --infected /home/usuario/Descargas /tmp",
  "[19:16:53] ----------- SCAN SUMMARY -----------",
  "[19:16:53] Known viruses: 8712409 | Scanned files: 14820 | Infected files: 0",
];

export const INITIAL_UPDATER_LOGS: string[] = [
  "[09:31:05] smartctl -H -A /dev/nvme0n1 -> PASSED (wear 4%, temp 37C)",
  "[09:31:06] smartctl -H -A /dev/sda -> PASSED with warning (Reallocated_Sector_Ct=18, temp=47C)",
  "[09:31:14] updater: 4 paquetes con nueva versión estable disponible.",
];
