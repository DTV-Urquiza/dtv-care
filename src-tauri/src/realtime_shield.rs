//! Protección en Tiempo Real basada en eventos del sistema de archivos (`notify`),
//! debouncing de 1.5 s, cola asíncrona secuencial dedicada y respuesta configurable.
//!
//! Convivencia estricta: opera 100 % en espacio de usuario y nunca modifica
//! Windows Security Center ni desactiva Microsoft Windows Defender.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant as StdInstant, SystemTime};

use notify::event::ModifyKind;
use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use serde::Serialize;
use sysinfo::{DiskRefreshKind, Disks};
use tauri::{AppHandle, Emitter, Manager};
use tauri_plugin_notification::NotificationExt;
use tokio::sync::mpsc;
use tokio::time::Instant as TokioInstant;

use crate::quarantine;
use crate::scanner::{self, ClamLine};
use crate::storage::{self, AppSettings, HistoryEntry, QuarantineItem, RealtimePersistedStats};
use crate::updater;

pub const REALTIME_MAX_FILE_BYTES: u64 = 50 * 1024 * 1024;
const DEBOUNCE_MILLIS: u64 = 1500;
const CLEAN_CACHE_CAPACITY: usize = 512;
const CLEAN_CACHE_TTL_SECS: u64 = 30;
const CLAMD_PROBE_TTL_SECS: u64 = 60;
const MAX_RECENT_EVENTS: usize = 20;

const EVENT_REALTIME_STATUS: &str = "realtime-shield-status";
const EVENT_REALTIME_THREAT: &str = "realtime-threat-detected";

const INCOMPLETE_EXTENSIONS: &[&str] = &[
    "crdownload",
    "part",
    "tmp",
    "download",
    "partial",
    "opdownload",
    "dtvq",
];

/// Evento de amenaza interceptada por el Escudo en Tiempo Real.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RealtimeThreatEvent {
    pub id: String,
    pub detected_at: String,
    pub file_path: String,
    pub file_name: String,
    pub threat_name: String,
    /// `quarantined`, `alert_only` o `quarantine_failed`.
    pub action_taken: String,
    pub quarantine_item: Option<QuarantineItem>,
    pub detail: String,
}

/// Estado en vivo del Escudo en Tiempo Real expuesto a la UI y al informe técnico.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RealtimeShieldStatus {
    pub enabled: bool,
    pub active_watching: bool,
    /// `"clamd"`, `"clamscan"` o `"unavailable"`.
    pub engine: String,
    /// `"quarantine"` o `"alert"`.
    pub action_mode: String,
    pub watched_folders: Vec<String>,
    pub usb_watched_folders: Vec<String>,
    /// Total de carpetas personales, particiones secundarias y USB protegidos automáticamente.
    pub protected_units_count: usize,
    /// Unidades grandes en Linux que degradaron a vigilancia superficial por límite `inotify`.
    pub degraded_folders: Vec<String>,
    pub exclusions_count: usize,
    pub files_protected_today: u64,
    pub threats_blocked_today: u64,
    pub threats_blocked_total: u64,
    pub last_scanned_file: Option<String>,
    pub last_scanned_at: Option<String>,
    pub queue_depth: usize,
    pub recent_events: Vec<RealtimeThreatEvent>,
}

#[derive(Debug, Clone)]
enum ControlMsg {
    Reconfigure(AppSettings),
    UpdateUsbMounts,
}

#[derive(Debug)]
struct SharedInner {
    status: RealtimeShieldStatus,
    settings: AppSettings,
    usb_mounts: Vec<PathBuf>,
}

/// Estado gestionado compartido para controlar y consultar el Escudo en Tiempo Real.
#[derive(Clone)]
pub struct RealtimeShieldState {
    inner: Arc<Mutex<SharedInner>>,
    control_tx: Arc<Mutex<Option<mpsc::UnboundedSender<ControlMsg>>>>,
}

impl Default for RealtimeShieldState {
    fn default() -> Self {
        Self::new(AppSettings::default(), RealtimePersistedStats::default())
    }
}

impl RealtimeShieldState {
    /// Construye el estado inicial con la configuración y estadísticas persistidas.
    pub fn new(settings: AppSettings, mut stats: RealtimePersistedStats) -> Self {
        stats.normalize_for_today();
        let initial_status = RealtimeShieldStatus {
            enabled: settings.realtime_shield_enabled,
            active_watching: false,
            engine: "clamscan".to_string(),
            action_mode: normalize_action_mode(&settings.realtime_action),
            watched_folders: Vec::new(),
            usb_watched_folders: Vec::new(),
            protected_units_count: 0,
            degraded_folders: Vec::new(),
            exclusions_count: settings.exclusions.len(),
            files_protected_today: stats.files_protected_today,
            threats_blocked_today: stats.threats_blocked_today,
            threats_blocked_total: stats.threats_blocked_total,
            last_scanned_file: stats.last_scanned_file,
            last_scanned_at: stats.last_scanned_at,
            queue_depth: 0,
            recent_events: Vec::new(),
        };

        Self {
            inner: Arc::new(Mutex::new(SharedInner {
                status: initial_status,
                settings,
                usb_mounts: Vec::new(),
            })),
            control_tx: Arc::new(Mutex::new(None)),
        }
    }

    /// Devuelve una instantánea segura del estado actual del escudo.
    pub fn status(&self) -> RealtimeShieldStatus {
        self.inner
            .lock()
            .map(|g| g.status.clone())
            .unwrap_or_else(|_| RealtimeShieldStatus {
                enabled: false,
                active_watching: false,
                engine: "unavailable".to_string(),
                action_mode: "quarantine".to_string(),
                watched_folders: Vec::new(),
                usb_watched_folders: Vec::new(),
                protected_units_count: 0,
                degraded_folders: Vec::new(),
                exclusions_count: 0,
                files_protected_today: 0,
                threats_blocked_today: 0,
                threats_blocked_total: 0,
                last_scanned_file: None,
                last_scanned_at: None,
                queue_depth: 0,
                recent_events: Vec::new(),
            })
    }

    /// Hidrata estadísticas diarias persistidas en memoria al arrancar la app.
    pub fn hydrate_stats(&self, mut stats: RealtimePersistedStats) {
        stats.normalize_for_today();
        if let Ok(mut guard) = self.inner.lock() {
            guard.status.files_protected_today = stats.files_protected_today;
            guard.status.threats_blocked_today = stats.threats_blocked_today;
            guard.status.threats_blocked_total = stats.threats_blocked_total;
            guard.status.last_scanned_file = stats.last_scanned_file;
            guard.status.last_scanned_at = stats.last_scanned_at;
        }
    }

    /// Aplica los últimos ajustes y solicita al watcher reconfigurarse sin reiniciar la app.
    pub fn apply_settings(&self, settings: &AppSettings) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.settings = settings.clone();
            guard.status.enabled = settings.realtime_shield_enabled;
            guard.status.action_mode = normalize_action_mode(&settings.realtime_action);
            guard.status.exclusions_count = settings.exclusions.len();
        }
        self.send_control(ControlMsg::Reconfigure(settings.clone()));
    }

    /// Actualiza dinámicamente los puntos de montaje USB conectados que deben vigilarse.
    pub fn update_usb_mounts(&self, mounts: Vec<PathBuf>) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.usb_mounts = mounts.clone();
            guard.status.usb_watched_folders = mounts
                .iter()
                .map(|p| p.to_string_lossy().to_string())
                .collect();
        }
        self.send_control(ControlMsg::UpdateUsbMounts);
    }

    fn set_control_sender(&self, tx: mpsc::UnboundedSender<ControlMsg>) {
        if let Ok(mut guard) = self.control_tx.lock() {
            *guard = Some(tx);
        }
    }

    fn send_control(&self, msg: ControlMsg) {
        if let Ok(guard) = self.control_tx.lock() {
            if let Some(tx) = guard.as_ref() {
                let _ = tx.send(msg);
            }
        }
    }

    fn update_status<F>(&self, app: Option<&AppHandle>, f: F)
    where
        F: FnOnce(&mut RealtimeShieldStatus),
    {
        let snapshot = if let Ok(mut guard) = self.inner.lock() {
            f(&mut guard.status);
            Some(guard.status.clone())
        } else {
            None
        };
        if let (Some(app_handle), Some(status)) = (app, snapshot) {
            let _ = app_handle.emit(EVENT_REALTIME_STATUS, status);
        }
    }

    fn current_settings(&self) -> AppSettings {
        self.inner
            .lock()
            .map(|g| g.settings.clone())
            .unwrap_or_default()
    }
}

fn normalize_action_mode(raw: &str) -> String {
    if raw.eq_ignore_ascii_case("alert") {
        "alert".to_string()
    } else {
        "quarantine".to_string()
    }
}

fn normalize_path_str(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches(['/', '\\']);
    #[cfg(target_os = "windows")]
    {
        trimmed.replace('/', "\\").to_ascii_lowercase()
    }
    #[cfg(not(target_os = "windows"))]
    {
        trimmed.to_string()
    }
}

/// Determina si una ruta coincide con alguna regla en la lista de exclusiones del usuario.
/// Soporta extensiones (`.iso`, `*.log`), nombres de fichero, archivos concretos y carpetas padre.
pub fn matches_exclusion(path: &Path, exclusions: &[String]) -> bool {
    if exclusions.is_empty() {
        return false;
    }

    let path_str = path.to_string_lossy();
    let norm_path = normalize_path_str(&path_str);
    let file_name_lower = path
        .file_name()
        .and_then(|n| n.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    for raw_rule in exclusions {
        let rule = raw_rule.trim();
        if rule.is_empty() {
            continue;
        }

        // Regla por extensión: "*.ext" o ".ext" (sin separadores de ruta)
        if !rule.contains('/') && !rule.contains('\\') {
            if let Some(ext_pattern) = rule.strip_prefix("*.") {
                let suffix = format!(".{}", ext_pattern.trim().to_ascii_lowercase());
                if suffix.len() > 1 && file_name_lower.ends_with(&suffix) {
                    return true;
                }
                continue;
            }
            if rule.starts_with('.') && !rule[1..].contains('.') && !rule.contains('*') {
                let suffix = rule.to_ascii_lowercase();
                if file_name_lower.ends_with(&suffix) {
                    return true;
                }
                continue;
            }
            if file_name_lower == rule.to_ascii_lowercase() {
                return true;
            }
        }

        let norm_rule = normalize_path_str(rule);
        if norm_rule.is_empty() {
            continue;
        }

        if norm_path == norm_rule {
            return true;
        }

        #[cfg(target_os = "windows")]
        let sep = '\\';
        #[cfg(not(target_os = "windows"))]
        let sep = '/';

        if norm_path.starts_with(&format!("{norm_rule}{sep}")) {
            return true;
        }
    }

    false
}

/// Indica si un nombre de archivo corresponde a un fichero temporal o descarga en progreso.
pub fn is_incomplete_or_temp_file_name(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return true;
    };
    let lower = name.to_ascii_lowercase();
    if lower.starts_with("~$")
        || lower.starts_with(".staging_")
        || lower.starts_with(".restore_")
        || lower.contains(".json.tmp.")
        || lower.starts_with(".goutputstream-")
    {
        return true;
    }

    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
        let ext_lower = ext.to_ascii_lowercase();
        if INCOMPLETE_EXTENSIONS.contains(&ext_lower.as_str()) {
            return true;
        }
    }

    false
}

/// Exclusiones inteligentes automáticas del sistema operativo y cachés pesadas (estabilidad + mínimo consumo).
pub fn is_system_or_cache_excluded(path: &Path) -> bool {
    let raw = path.to_string_lossy().replace('\\', "/");
    let lower = raw.to_ascii_lowercase();

    // Nombres de carpeta/archivo excluidos en cualquier sistema (separando por `/` tras normalizar `\`).
    for seg in lower.split('/') {
        if matches!(
            seg,
            ".git"
                | "node_modules"
                | ".cache"
                | "gpucache"
                | "shadercache"
                | "code cache"
                | "cache2"
                | "$recycle.bin"
                | "system volume information"
                | "pagefile.sys"
                | "hiberfil.sys"
                | "swapfile.sys"
        ) {
            return true;
        }
    }

    // Rutas críticas Unix/Linux (preservando /run/media/* para USB en Fedora)
    const LINUX_EXCLUDED: &[&str] = &[
        "/proc", "/sys", "/dev", "/run", "/tmp", "/var", "/snap", "/boot",
    ];
    for prefix in LINUX_EXCLUDED {
        if lower == *prefix || lower.starts_with(&format!("{prefix}/")) {
            if *prefix == "/run" && (lower == "/run/media" || lower.starts_with("/run/media/")) {
                return false;
            }
            return true;
        }
    }

    // Rutas críticas Windows (cualquier letra de unidad)
    let bytes = lower.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let rest = &lower[2..];
        if rest == "/windows"
            || rest.starts_with("/windows/")
            || rest == "/programdata"
            || rest.starts_with("/programdata/")
            || rest.contains("/appdata/local/temp")
            || rest.contains("/appdata/local/google/chrome/user data/default/cache")
            || rest.contains("/appdata/local/microsoft/edge/user data/default/cache")
            || rest.contains("/appdata/local/mozilla/firefox/profiles/")
                && rest.contains("/cache2")
        {
            return true;
        }
    }

    false
}

/// Selecciona automáticamente todas las unidades secundarias/particiones de datos y USB montados.
pub fn select_auto_watched_volumes(
    mounts: &[(PathBuf, String, bool)],
    is_windows: bool,
) -> Vec<PathBuf> {
    let mut selected = Vec::new();
    let mut seen = HashSet::new();

    for (mount, fs_name, is_removable) in mounts {
        if mount.as_os_str().is_empty() {
            continue;
        }
        let fs_lower = fs_name.trim().to_ascii_lowercase();
        if matches!(
            fs_lower.as_str(),
            "tmpfs" | "devtmpfs" | "squashfs" | "overlay" | "proc" | "sysfs" | "cgroup2" | "autofs"
        ) {
            continue;
        }

        let m_str = mount.to_string_lossy().replace('\\', "/");
        let m_lower = m_str.trim_end_matches('/').to_ascii_lowercase();

        let include = if is_windows {
            let sys_drive = std::env::var("SystemDrive")
                .unwrap_or_else(|_| "C:".to_string())
                .to_ascii_lowercase();
            if *is_removable {
                true
            } else {
                // Todas las unidades secundarias distintas de la unidad del sistema (p. ej. D:\, E:\)
                m_lower.len() == 2
                    && m_lower.as_bytes()[1] == b':'
                    && m_lower != sys_drive
            }
        } else {
            if *is_removable {
                m_lower != "/" && !m_lower.starts_with("/boot") && !m_lower.starts_with("/snap")
            } else {
                m_lower.starts_with("/mnt/")
                    || m_lower.starts_with("/media/")
                    || m_lower.starts_with("/run/media/")
                    || m_lower.starts_with("/data")
                    || m_lower.starts_with("/datos")
            }
        };

        if include && !is_system_or_cache_excluded(mount) && seen.insert(mount.clone()) {
            selected.push(mount.clone());
        }
    }

    selected
}

fn discover_secondary_volumes() -> Vec<PathBuf> {
    let Ok(disks) = Disks::new_with_refreshed_list_specifics(DiskRefreshKind::nothing()) else {
        return Vec::new();
    };
    let mounts: Vec<(PathBuf, String, bool)> = disks
        .iter()
        .map(|d| {
            (
                d.mount_point().to_path_buf(),
                d.file_system().to_string_lossy().to_string(),
                d.is_removable(),
            )
        })
        .collect();
    select_auto_watched_volumes(&mounts, cfg!(target_os = "windows"))
}

/// Filtra inteligentemente rutas antes de encolar un análisis en tiempo real:
/// descarta descargas incompletas, rutas del SO/cachés, archivos > 50 MB, carpetas internas, symlinks y exclusiones.
pub fn should_ignore_realtime_path(
    path: &Path,
    exclusions: &[String],
    internal_dirs: &[PathBuf],
    max_size_bytes: u64,
) -> bool {
    if path.as_os_str().is_empty() {
        return true;
    }

    for internal in internal_dirs {
        if !internal.as_os_str().is_empty() && path.starts_with(internal) {
            return true;
        }
    }

    if is_system_or_cache_excluded(path) {
        return true;
    }

    if is_incomplete_or_temp_file_name(path) {
        return true;
    }

    if matches_exclusion(path, exclusions) {
        return true;
    }

    let Ok(meta) = fs::symlink_metadata(path) else {
        return true;
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return true;
    }

    let len = meta.len();
    if len == 0 || len > max_size_bytes {
        return true;
    }

    false
}

/// Calcula automáticamente todas las carpetas personales del usuario + unidades secundarias + personalizadas + USB.
pub fn resolve_watched_directories(
    app: &AppHandle,
    custom_dirs: &[String],
    usb_mounts: &[PathBuf],
) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let mut seen = HashSet::new();

    let mut try_push = |candidate: PathBuf| {
        if is_system_or_cache_excluded(&candidate) {
            return;
        }
        if candidate.is_dir() {
            let key = fs::canonicalize(&candidate).unwrap_or_else(|_| candidate.clone());
            if seen.insert(key) {
                dirs.push(candidate);
            }
        }
    };

    if let Ok(dl) = app.path().download_dir() {
        try_push(dl);
    }
    if let Ok(desk) = app.path().desktop_dir() {
        try_push(desk);
    }
    if let Ok(docs) = app.path().document_dir() {
        try_push(docs);
    }
    if let Ok(pics) = app.path().picture_dir() {
        try_push(pics);
    }
    if let Ok(vids) = app.path().video_dir() {
        try_push(vids);
    }
    for vol in discover_secondary_volumes() {
        try_push(vol);
    }
    for raw in custom_dirs {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            try_push(PathBuf::from(trimmed));
        }
    }
    for usb in usb_mounts {
        try_push(usb.clone());
    }

    dirs
}

fn is_relevant_notify_event(event: &Event) -> bool {
    matches!(
        event.kind,
        EventKind::Create(_)
            | EventKind::Modify(ModifyKind::Data(_) | ModifyKind::Name(_) | ModifyKind::Any)
    )
}

#[derive(Clone, PartialEq, Eq)]
struct FileFingerprint {
    size: u64,
    modified: Option<SystemTime>,
    checked_at: StdInstant,
}

struct CleanFileCache {
    entries: HashMap<PathBuf, FileFingerprint>,
    order: VecDeque<PathBuf>,
}

impl CleanFileCache {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn is_recently_clean(&mut self, path: &Path, size: u64, modified: Option<SystemTime>) -> bool {
        if let Some(entry) = self.entries.get(path) {
            if entry.size == size
                && entry.modified == modified
                && entry.checked_at.elapsed().as_secs() < CLEAN_CACHE_TTL_SECS
            {
                return true;
            }
        }
        false
    }

    fn insert_clean(&mut self, path: PathBuf, size: u64, modified: Option<SystemTime>) {
        if !self.entries.contains_key(&path) && self.entries.len() >= CLEAN_CACHE_CAPACITY {
            if let Some(oldest) = self.order.pop_front() {
                self.entries.remove(&oldest);
            }
        }
        if !self.entries.contains_key(&path) {
            self.order.push_back(path.clone());
        }
        self.entries.insert(
            path,
            FileFingerprint {
                size,
                modified,
                checked_at: StdInstant::now(),
            },
        );
    }
}

struct ClamdProbeCache {
    last_checked: Option<StdInstant>,
    clamdscan_path: Option<PathBuf>,
}

impl ClamdProbeCache {
    fn new() -> Self {
        Self {
            last_checked: None,
            clamdscan_path: None,
        }
    }

    async fn resolve(&mut self, app: &AppHandle) -> Option<PathBuf> {
        if let Some(last) = self.last_checked {
            if last.elapsed().as_secs() < CLAMD_PROBE_TTL_SECS {
                return self.clamdscan_path.clone();
            }
        }

        let probed = probe_clamd_daemon(app).await;
        self.last_checked = Some(StdInstant::now());
        self.clamdscan_path = probed.clone();
        probed
    }
}

async fn probe_clamd_daemon(app: &AppHandle) -> Option<PathBuf> {
    let path = updater::resolve_binary(app, "clamdscan")?;
    let mut ping = updater::new_tokio_command(&path);
    ping.args(["--ping", "1"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    match tokio::time::timeout(Duration::from_secs(3), ping.status()).await {
        Ok(Ok(status)) if status.success() => Some(path),
        _ => None,
    }
}

enum SingleFileScanResult {
    Clean { engine: String },
    Threat { engine: String, threat_name: String },
    Skipped { engine: String },
}

async fn scan_single_file(
    app: &AppHandle,
    file_path: &Path,
    clamd_cache: &mut ClamdProbeCache,
) -> SingleFileScanResult {
    if !file_path.is_file() {
        return SingleFileScanResult::Skipped {
            engine: "clamscan".to_string(),
        };
    }

    if let Some(clamdscan) = clamd_cache.resolve(app).await {
        let mut cmd = updater::new_tokio_command(&clamdscan);
        cmd.args(["--fdpass", "--no-summary", "--"])
            .arg(file_path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        if let Ok(Ok(out)) = tokio::time::timeout(Duration::from_secs(30), cmd.output()).await {
            let stdout = String::from_utf8_lossy(&out.stdout);
            for line in stdout.lines() {
                if let ClamLine::ThreatFound { threat, .. } = scanner::parse_clamscan_line(line) {
                    return SingleFileScanResult::Threat {
                        engine: "clamd".to_string(),
                        threat_name: threat,
                    };
                }
            }
            if matches!(out.status.code(), Some(0)) {
                return SingleFileScanResult::Clean {
                    engine: "clamd".to_string(),
                };
            }
            if matches!(out.status.code(), Some(1)) {
                return SingleFileScanResult::Threat {
                    engine: "clamd".to_string(),
                    threat_name: "Amenaza detectada por clamd".to_string(),
                };
            }
        }
    }

    let Ok((db_dir, _)) = updater::resolve_effective_db_dir(app) else {
        return SingleFileScanResult::Skipped {
            engine: "unavailable".to_string(),
        };
    };
    if !updater::has_clamav_database(&db_dir) {
        return SingleFileScanResult::Skipped {
            engine: "unavailable".to_string(),
        };
    }
    let Some(clamscan_path) = updater::resolve_binary(app, "clamscan") else {
        return SingleFileScanResult::Skipped {
            engine: "unavailable".to_string(),
        };
    };

    let mut cmd;
    #[cfg(not(target_os = "windows"))]
    {
        if let Some(nice_path) = updater::resolve_binary(app, "nice") {
            cmd = updater::new_tokio_command(&nice_path);
            cmd.arg("-n").arg("10").arg(&clamscan_path);
        } else {
            cmd = updater::new_tokio_command(&clamscan_path);
        }
    }
    #[cfg(target_os = "windows")]
    {
        cmd = updater::new_tokio_command(&clamscan_path);
        // CREATE_NO_WINDOW | BELOW_NORMAL_PRIORITY_CLASS
        cmd.creation_flags(0x0800_4000);
        if let Some(parent) = clamscan_path.parent() {
            cmd.current_dir(parent);
            let certs_dir = parent.join("certs");
            if certs_dir.is_dir() {
                cmd.env("CVD_CERTS_DIR", certs_dir);
            }
        }
    }

    cmd.arg(format!("--database={}", db_dir.display()))
        .args([
            "--no-summary",
            "--max-filesize=50M",
            "--max-scansize=100M",
            "--",
        ])
        .arg(file_path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    match tokio::time::timeout(Duration::from_secs(60), cmd.output()).await {
        Ok(Ok(out)) => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            for line in stdout.lines() {
                if let ClamLine::ThreatFound { threat, .. } = scanner::parse_clamscan_line(line) {
                    return SingleFileScanResult::Threat {
                        engine: "clamscan".to_string(),
                        threat_name: threat,
                    };
                }
            }
            if matches!(out.status.code(), Some(1)) {
                SingleFileScanResult::Threat {
                    engine: "clamscan".to_string(),
                    threat_name: "Amenaza detectada por ClamAV".to_string(),
                }
            } else if matches!(out.status.code(), Some(0)) {
                SingleFileScanResult::Clean {
                    engine: "clamscan".to_string(),
                }
            } else {
                SingleFileScanResult::Skipped {
                    engine: "clamscan".to_string(),
                }
            }
        }
        _ => SingleFileScanResult::Skipped {
            engine: "clamscan".to_string(),
        },
    }
}

fn is_inotify_limit_error(err: &notify::Error) -> bool {
    if matches!(err.kind, notify::ErrorKind::MaxFilesWatch) {
        return true;
    }
    if let notify::ErrorKind::Io(io_err) = &err.kind {
        return io_err.raw_os_error() == Some(28);
    }
    false
}

fn sync_watcher_paths(
    watcher: &mut RecommendedWatcher,
    currently_watched: &mut HashSet<PathBuf>,
    desired_dirs: Vec<PathBuf>,
) -> (Vec<String>, Vec<String>) {
    let desired_set: HashSet<PathBuf> = desired_dirs.iter().cloned().collect();

    let to_remove: Vec<PathBuf> = currently_watched
        .iter()
        .filter(|p| !desired_set.contains(*p))
        .cloned()
        .collect();
    for path in to_remove {
        let _ = watcher.unwatch(&path);
        currently_watched.remove(&path);
    }

    let mut active_labels = Vec::new();
    let mut degraded_labels = Vec::new();
    for path in desired_dirs {
        if !currently_watched.contains(&path) {
            match watcher.watch(&path, RecursiveMode::Recursive) {
                Ok(()) => {
                    currently_watched.insert(path.clone());
                    active_labels.push(path.to_string_lossy().to_string());
                }
                Err(err) if is_inotify_limit_error(&err) => {
                    // Protección ante límite inotify (ENOSPC): degrada esa unidad a vigilancia superficial
                    if watcher.watch(&path, RecursiveMode::NonRecursive).is_ok() {
                        currently_watched.insert(path.clone());
                        let label = path.to_string_lossy().to_string();
                        active_labels.push(label.clone());
                        degraded_labels.push(label);
                    }
                }
                Err(_) => {}
            }
        } else {
            active_labels.push(path.to_string_lossy().to_string());
        }
    }

    (active_labels, degraded_labels)
}

fn build_internal_ignored_dirs(app: &AppHandle) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(app_dir) = storage::app_data_dir(app) {
        dirs.push(app_dir);
    }
    if let Ok(q_dir) = quarantine::quarantine_dir(app) {
        dirs.push(q_dir);
    }
    if let Some(eicar_dir) = scanner::eicar_test_file_path().parent() {
        dirs.push(eicar_dir.to_path_buf());
    }
    dirs
}

/// Arranca el monitor `notify` con debounce de 1.5 s y la cola asíncrona dedicada de análisis.
pub fn start_realtime_shield(app: AppHandle, state: RealtimeShieldState) {
    let (ctrl_tx, mut ctrl_rx) = mpsc::unbounded_channel::<ControlMsg>();
    state.set_control_sender(ctrl_tx);

    let (scan_tx, mut scan_rx) = mpsc::unbounded_channel::<PathBuf>();
    let app_worker = app.clone();
    let state_worker = state.clone();

    // Worker secuencial dedicado: jamás ejecuta múltiples `clamscan` a la vez.
    tauri::async_runtime::spawn(async move {
        let mut clean_cache = CleanFileCache::new();
        let mut clamd_cache = ClamdProbeCache::new();
        let mut persisted_stats = storage::load_realtime_stats(&app_worker).unwrap_or_default();
        let internal_dirs = build_internal_ignored_dirs(&app_worker);

        while let Some(file_path) = scan_rx.recv().await {
            let current_settings = state_worker.current_settings();
            if !current_settings.realtime_shield_enabled {
                state_worker.update_status(Some(&app_worker), |s| {
                    s.queue_depth = 0;
                });
                continue;
            }

            if should_ignore_realtime_path(
                &file_path,
                &current_settings.exclusions,
                &internal_dirs,
                REALTIME_MAX_FILE_BYTES,
            ) {
                state_worker.update_status(Some(&app_worker), |s| {
                    s.queue_depth = s.queue_depth.saturating_sub(1);
                });
                continue;
            }

            let Ok(meta) = fs::symlink_metadata(&file_path) else {
                state_worker.update_status(Some(&app_worker), |s| {
                    s.queue_depth = s.queue_depth.saturating_sub(1);
                });
                continue;
            };
            let file_size = meta.len();
            let modified = meta.modified().ok();
            if clean_cache.is_recently_clean(&file_path, file_size, modified) {
                state_worker.update_status(Some(&app_worker), |s| {
                    s.queue_depth = s.queue_depth.saturating_sub(1);
                });
                continue;
            }

            let result = scan_single_file(&app_worker, &file_path, &mut clamd_cache).await;
            persisted_stats.normalize_for_today();

            let file_name = file_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("archivo")
                .to_string();
            let now_label = storage::format_timestamp_es();

            match result {
                SingleFileScanResult::Clean { engine } => {
                    clean_cache.insert_clean(file_path.clone(), file_size, modified);
                    persisted_stats.files_protected_today =
                        persisted_stats.files_protected_today.saturating_add(1);
                    persisted_stats.last_scanned_file = Some(file_name);
                    persisted_stats.last_scanned_at = Some(now_label);
                    let _ = storage::save_realtime_stats(&app_worker, &persisted_stats);

                    let stats_copy = persisted_stats.clone();
                    state_worker.update_status(Some(&app_worker), |s| {
                        s.engine = engine;
                        s.files_protected_today = stats_copy.files_protected_today;
                        s.threats_blocked_today = stats_copy.threats_blocked_today;
                        s.threats_blocked_total = stats_copy.threats_blocked_total;
                        s.last_scanned_file = stats_copy.last_scanned_file;
                        s.last_scanned_at = stats_copy.last_scanned_at;
                        s.queue_depth = s.queue_depth.saturating_sub(1);
                    });
                }
                SingleFileScanResult::Threat {
                    engine,
                    threat_name,
                } => {
                    persisted_stats.files_protected_today =
                        persisted_stats.files_protected_today.saturating_add(1);
                    persisted_stats.threats_blocked_today =
                        persisted_stats.threats_blocked_today.saturating_add(1);
                    persisted_stats.threats_blocked_total =
                        persisted_stats.threats_blocked_total.saturating_add(1);
                    persisted_stats.last_scanned_file = Some(file_name.clone());
                    persisted_stats.last_scanned_at = Some(now_label.clone());
                    let _ = storage::save_realtime_stats(&app_worker, &persisted_stats);

                    let action_mode = normalize_action_mode(&current_settings.realtime_action);
                    let (action_taken, q_item, detail, history_level) = if action_mode == "alert" {
                        (
                            "alert_only".to_string(),
                            None,
                            format!(
                                "Amenaza '{threat_name}' detectada en '{file_name}'. Configurado en modo solo avisar."
                            ),
                            "rose",
                        )
                    } else {
                        let app_q = app_worker.clone();
                        let path_q = file_path.clone();
                        let threat_q = threat_name.clone();
                        match tokio::task::spawn_blocking(move || {
                            quarantine::quarantine_file(&app_q, &path_q, &threat_q)
                        })
                        .await
                        {
                            Ok(Ok(item)) => (
                                "quarantined".to_string(),
                                Some(item.clone()),
                                format!(
                                    "Amenaza '{threat_name}' neutralizada automáticamente en Cuarentena ({}).",
                                    item.quarantine_file
                                ),
                                "amber",
                            ),
                            Ok(Err(err)) => (
                                "quarantine_failed".to_string(),
                                None,
                                format!(
                                    "Amenaza '{threat_name}' detectada, pero no se pudo mover a cuarentena: {err}"
                                ),
                                "rose",
                            ),
                            Err(err) => (
                                "quarantine_failed".to_string(),
                                None,
                                format!("Error interno al aislar '{file_name}': {err}"),
                                "rose",
                            ),
                        }
                    };

                    if current_settings.notifications_enabled {
                        let body = if action_taken == "quarantined" {
                            "DTV Care ha bloqueado y aislado un archivo peligroso automáticamente. Tu equipo sigue protegido."
                                .to_string()
                        } else {
                            format!(
                                "Archivo sospechoso detectado: {file_name} ({threat_name}). Revisa la app."
                            )
                        };
                        let _ = app_worker
                            .notification()
                            .builder()
                            .title("DTV Care — Escudo en Tiempo Real")
                            .body(body)
                            .show();
                    }

                    let _ = storage::append_history(
                        &app_worker,
                        HistoryEntry {
                            id: storage::new_uid("h-rt"),
                            date: now_label.clone(),
                            entry_type: "realtime".to_string(),
                            title: "Escudo en Tiempo Real — Amenaza detectada".to_string(),
                            summary: detail.clone(),
                            result: history_level.to_string(),
                            duration_label: "< 1 s".to_string(),
                        },
                    );

                    let threat_event = RealtimeThreatEvent {
                        id: storage::new_uid("rt"),
                        detected_at: now_label,
                        file_path: file_path.to_string_lossy().to_string(),
                        file_name,
                        threat_name,
                        action_taken,
                        quarantine_item: q_item,
                        detail,
                    };

                    let _ = app_worker.emit(EVENT_REALTIME_THREAT, threat_event.clone());

                    let stats_copy = persisted_stats.clone();
                    state_worker.update_status(Some(&app_worker), |s| {
                        s.engine = engine;
                        s.files_protected_today = stats_copy.files_protected_today;
                        s.threats_blocked_today = stats_copy.threats_blocked_today;
                        s.threats_blocked_total = stats_copy.threats_blocked_total;
                        s.last_scanned_file = stats_copy.last_scanned_file;
                        s.last_scanned_at = stats_copy.last_scanned_at;
                        s.queue_depth = s.queue_depth.saturating_sub(1);
                        s.recent_events.insert(0, threat_event);
                        s.recent_events.truncate(MAX_RECENT_EVENTS);
                    });
                }
                SingleFileScanResult::Skipped { engine } => {
                    state_worker.update_status(Some(&app_worker), |s| {
                        s.engine = engine;
                        s.queue_depth = s.queue_depth.saturating_sub(1);
                    });
                }
            }
        }
    });

    // Bucle principal del watcher OS + debounce de 1.5 s.
    tauri::async_runtime::spawn(async move {
        let (fs_tx, mut fs_rx) = mpsc::unbounded_channel::<notify::Result<Event>>();
        let mut watcher = match notify::recommended_watcher(fs_tx) {
            Ok(w) => w,
            Err(err) => {
                eprintln!("[DTV Care] Aviso: no se pudo iniciar notify watcher: {err}");
                state.update_status(Some(&app), |s| {
                    s.active_watching = false;
                });
                return;
            }
        };

        let mut watched_set: HashSet<PathBuf> = HashSet::new();
        let mut pending_debounce: HashMap<PathBuf, TokioInstant> = HashMap::new();
        let internal_dirs = build_internal_ignored_dirs(&app);

        let initial_settings = state.current_settings();
        let initial_usb = state
            .inner
            .lock()
            .map(|g| g.usb_mounts.clone())
            .unwrap_or_default();

        if initial_settings.eula_accepted && initial_settings.realtime_shield_enabled {
            let targets = resolve_watched_directories(
                &app,
                &initial_settings.realtime_watched_dirs,
                &initial_usb,
            );
            let (active_labels, degraded_labels) =
                sync_watcher_paths(&mut watcher, &mut watched_set, targets);
            let protected_count = active_labels.len();
            let engine_name = if probe_clamd_daemon(&app).await.is_some() {
                "clamd"
            } else if updater::resolve_binary(&app, "clamscan").is_some() {
                "clamscan"
            } else {
                "unavailable"
            };
            state.update_status(Some(&app), |s| {
                s.active_watching = protected_count > 0;
                s.watched_folders = active_labels;
                s.protected_units_count = protected_count;
                s.degraded_folders = degraded_labels;
                s.engine = engine_name.to_string();
            });
        } else {
            state.update_status(Some(&app), |s| {
                s.active_watching = false;
                s.watched_folders = Vec::new();
                s.protected_units_count = 0;
                s.degraded_folders = Vec::new();
            });
        }

        loop {
            let next_deadline = pending_debounce.values().copied().min();

            tokio::select! {
                Some(ctrl) = ctrl_rx.recv() => {
                    let (settings_now, usb_now) = {
                        let guard = state.inner.lock();
                        if let Ok(g) = guard {
                            (g.settings.clone(), g.usb_mounts.clone())
                        } else {
                            (AppSettings::default(), Vec::new())
                        }
                    };
                    let effective_settings = match ctrl {
                        ControlMsg::Reconfigure(s) => s,
                        ControlMsg::UpdateUsbMounts => settings_now,
                    };

                    if effective_settings.eula_accepted && effective_settings.realtime_shield_enabled {
                        let targets = resolve_watched_directories(
                            &app,
                            &effective_settings.realtime_watched_dirs,
                            &usb_now,
                        );
                        let (active_labels, degraded_labels) =
                            sync_watcher_paths(&mut watcher, &mut watched_set, targets);
                        let protected_count = active_labels.len();
                        state.update_status(Some(&app), |s| {
                            s.enabled = true;
                            s.active_watching = protected_count > 0;
                            s.watched_folders = active_labels;
                            s.protected_units_count = protected_count;
                            s.degraded_folders = degraded_labels;
                            s.action_mode = normalize_action_mode(&effective_settings.realtime_action);
                            s.exclusions_count = effective_settings.exclusions.len();
                        });
                    } else {
                        pending_debounce.clear();
                        let _ = sync_watcher_paths(&mut watcher, &mut watched_set, Vec::new());
                        state.update_status(Some(&app), |s| {
                            s.enabled = effective_settings.realtime_shield_enabled;
                            s.active_watching = false;
                            s.watched_folders = Vec::new();
                            s.protected_units_count = 0;
                            s.degraded_folders = Vec::new();
                            s.queue_depth = 0;
                        });
                    }
                }
                maybe_ev = fs_rx.recv() => {
                    let Some(res) = maybe_ev else {
                        break;
                    };
                    if let Ok(event) = res {
                        let current = state.current_settings();
                        if !current.realtime_shield_enabled || !is_relevant_notify_event(&event) {
                            continue;
                        }
                        let deadline = TokioInstant::now() + Duration::from_millis(DEBOUNCE_MILLIS);
                        for path in event.paths {
                            if is_system_or_cache_excluded(&path) {
                                continue;
                            }
                            if is_incomplete_or_temp_file_name(&path) {
                                continue;
                            }
                            if internal_dirs.iter().any(|d| path.starts_with(d)) {
                                continue;
                            }
                            if matches_exclusion(&path, &current.exclusions) {
                                continue;
                            }
                            pending_debounce.insert(path, deadline);
                        }
                    }
                }
                _ = async {
                    if let Some(deadline) = next_deadline {
                        tokio::time::sleep_until(deadline).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    let now = TokioInstant::now();
                    let ready: Vec<PathBuf> = pending_debounce
                        .iter()
                        .filter_map(|(path, deadline)| {
                            if *deadline <= now {
                                Some(path.clone())
                            } else {
                                None
                            }
                        })
                        .collect();

                    let current = state.current_settings();
                    let mut queued_count = 0usize;
                    for path in ready {
                        pending_debounce.remove(&path);
                        if !current.realtime_shield_enabled {
                            continue;
                        }
                        if should_ignore_realtime_path(
                            &path,
                            &current.exclusions,
                            &internal_dirs,
                            REALTIME_MAX_FILE_BYTES,
                        ) {
                            continue;
                        }
                        if scan_tx.send(path).is_ok() {
                            queued_count += 1;
                        }
                    }

                    if queued_count > 0 {
                        state.update_status(Some(&app), |s| {
                            s.queue_depth = s.queue_depth.saturating_add(queued_count);
                        });
                    }
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::UNIX_EPOCH;

    fn make_temp_dir(prefix: &str) -> PathBuf {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join(format!(
                "dtv-care-rt-test-{prefix}-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0)
            ));
        fs::create_dir_all(&dir).expect("crear directorio temporal");
        dir
    }

    #[test]
    fn ignores_incomplete_downloads_and_internal_files() {
        assert!(is_incomplete_or_temp_file_name(Path::new("/tmp/setup.crdownload")));
        assert!(is_incomplete_or_temp_file_name(Path::new("/tmp/archivo.PART")));
        assert!(is_incomplete_or_temp_file_name(Path::new("/tmp/descarga.tmp")));
        assert!(is_incomplete_or_temp_file_name(Path::new("/tmp/installer.download")));
        assert!(is_incomplete_or_temp_file_name(Path::new("/tmp/muestra.dtvq")));
        assert!(is_incomplete_or_temp_file_name(Path::new("/tmp/~$documento.docx")));
        assert!(!is_incomplete_or_temp_file_name(Path::new("/tmp/factura.pdf")));
    }

    #[test]
    fn matches_extension_file_and_directory_exclusions() {
        let exclusions = vec![
            ".iso".to_string(),
            "*.log".to_string(),
            "/home/cliente/Proyectos".to_string(),
            "herramienta.exe".to_string(),
        ];

        assert!(matches_exclusion(
            Path::new("/home/cliente/Descargas/ubuntu.ISO"),
            &exclusions
        ));
        assert!(matches_exclusion(
            Path::new("/var/tmp/app.log"),
            &exclusions
        ));
        assert!(matches_exclusion(
            Path::new("/home/cliente/Proyectos/demo/bin"),
            &exclusions
        ));
        assert!(matches_exclusion(
            Path::new("/tmp/herramienta.exe"),
            &exclusions
        ));
        assert!(!matches_exclusion(
            Path::new("/home/cliente/Descargas/documento.pdf"),
            &exclusions
        ));
    }

    #[test]
    fn ignores_oversized_empty_and_excluded_files() {
        let dir = make_temp_dir("filters");
        let internal = dir.join("interno");
        fs::create_dir_all(&internal).expect("crear internal");

        let normal = dir.join("normal.txt");
        fs::write(&normal, b"hola mundo").expect("escribir normal");

        let empty = dir.join("vacio.txt");
        fs::write(&empty, b"").expect("escribir vacio");

        let big = dir.join("grande.bin");
        fs::write(&big, vec![0u8; 2048]).expect("escribir big");

        let inside_internal = internal.join("db.txt");
        fs::write(&inside_internal, b"datos").expect("escribir internal");

        assert!(!should_ignore_realtime_path(
            &normal,
            &[],
            &[internal.clone()],
            1024
        ));
        assert!(should_ignore_realtime_path(
            &empty,
            &[],
            &[internal.clone()],
            1024
        ));
        assert!(should_ignore_realtime_path(
            &big,
            &[],
            &[internal.clone()],
            1024
        ));
        assert!(should_ignore_realtime_path(
            &inside_internal,
            &[],
            &[internal.clone()],
            1024
        ));
        assert!(should_ignore_realtime_path(
            &normal,
            &[".txt".to_string()],
            &[internal],
            1024
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn clean_file_cache_deduplicates_recent_identical_files() {
        let mut cache = CleanFileCache::new();
        let p = PathBuf::from("/tmp/seguro.pdf");
        let t = SystemTime::now();
        assert!(!cache.is_recently_clean(&p, 512, Some(t)));
        cache.insert_clean(p.clone(), 512, Some(t));
        assert!(cache.is_recently_clean(&p, 512, Some(t)));
        assert!(!cache.is_recently_clean(&p, 1024, Some(t)));
    }

    #[test]
    fn excludes_os_and_caches_while_keeping_run_media_usb() {
        assert!(is_system_or_cache_excluded(Path::new("/proc/self/status")));
        assert!(is_system_or_cache_excluded(Path::new("/sys/class/power_supply")));
        assert!(is_system_or_cache_excluded(Path::new("/var/log/messages")));
        assert!(is_system_or_cache_excluded(Path::new("/home/pepe/.cache/mozilla")));
        assert!(is_system_or_cache_excluded(Path::new("/home/pepe/proyecto/node_modules/pkg")));
        assert!(is_system_or_cache_excluded(Path::new("/home/pepe/proyecto/.git/objects")));
        assert!(is_system_or_cache_excluded(Path::new(r"C:\Windows\System32\kernel32.dll")));
        assert!(is_system_or_cache_excluded(Path::new(r"C:\$Recycle.Bin\file")));

        // /run/media/... en Fedora SÍ debe vigilarse
        assert!(!is_system_or_cache_excluded(Path::new("/run/media/pepe/PENDRIVE")));
        assert!(!is_system_or_cache_excluded(Path::new("/home/pepe/Descargas/factura.pdf")));
    }

    #[test]
    fn selects_secondary_and_removable_volumes_automatically() {
        let linux_mounts = vec![
            (PathBuf::from("/"), "btrfs".to_string(), false),
            (PathBuf::from("/proc"), "proc".to_string(), false),
            (PathBuf::from("/snap/core"), "squashfs".to_string(), false),
            (PathBuf::from("/mnt/datos"), "ext4".to_string(), false),
            (PathBuf::from("/run/media/pepe/USB"), "vfat".to_string(), true),
        ];
        let chosen_linux = select_auto_watched_volumes(&linux_mounts, false);
        assert!(chosen_linux.contains(&PathBuf::from("/mnt/datos")));
        assert!(chosen_linux.contains(&PathBuf::from("/run/media/pepe/USB")));
        assert!(!chosen_linux.contains(&PathBuf::from("/")));
        assert!(!chosen_linux.contains(&PathBuf::from("/proc")));

        let win_mounts = vec![
            (PathBuf::from(r"C:\"), "NTFS".to_string(), false),
            (PathBuf::from(r"D:\"), "NTFS".to_string(), false),
            (PathBuf::from(r"E:\"), "exFAT".to_string(), true),
        ];
        let chosen_win = select_auto_watched_volumes(&win_mounts, true);
        assert!(!chosen_win.contains(&PathBuf::from(r"C:\")));
        assert!(chosen_win.contains(&PathBuf::from(r"D:\")));
        assert!(chosen_win.contains(&PathBuf::from(r"E:\")));
    }
}
