//! Limpieza segura en dos pasos y actualizador nativo de programas (`winget`, `apt`, `dnf`, `flatpak`).

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde::Serialize;
use tauri::{AppHandle, Manager};

use crate::security;
use crate::storage::{self, HistoryEntry};
use crate::updater;

const CMD_TIMEOUT_SECS: u64 = 120;
const LIST_TIMEOUT_SECS: u64 = 30;

static LAST_LINUX_APPS: OnceLock<Mutex<Vec<UpdatableApp>>> = OnceLock::new();

fn cache_linux_apps(apps: &[UpdatableApp]) {
    let lock = LAST_LINUX_APPS.get_or_init(|| Mutex::new(Vec::new()));
    if let Ok(mut guard) = lock.lock() {
        *guard = apps.to_vec();
    }
}

fn get_cached_linux_apps() -> Vec<UpdatableApp> {
    LAST_LINUX_APPS
        .get_or_init(|| Mutex::new(Vec::new()))
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default()
}

/// Categoría de limpieza segura mostrada al usuario tras analizar el sistema.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CleanupCategory {
    /// Identificador estable (`user-temp`, `thumbnails`, `browser-cache`, `trash-bin`).
    pub id: String,
    /// Título legible de la categoría.
    pub name: String,
    /// Explicación breve de qué contiene esta categoría.
    pub description: String,
    /// Garantía de seguridad para el usuario.
    pub safe_note: String,
    /// Tamaño recuperable en megabytes redondeado a 1 decimal.
    pub size_mb: f64,
    /// Tamaño exacto en bytes localizado durante el análisis.
    pub size_bytes: u64,
    /// Número total de archivos candidatos en esta categoría.
    pub files_count: u64,
    /// Indica si la categoría viene marcada por defecto para limpiar.
    pub selected: bool,
}

/// Informe devuelto por el paso 1 de limpieza segura (solo lectura, sin borrar archivos).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CleanupAnalysisReport {
    /// Lista de categorías seguras analizadas.
    pub categories: Vec<CleanupCategory>,
    /// Tamaño total recuperable sumando todas las categorías (MB).
    pub total_size_mb: f64,
    /// Cantidad total de archivos localizados.
    pub total_files: u64,
    /// Espacio acumulado liberado históricamente por DTV Care (MB).
    pub historical_freed_mb: f64,
    /// Espacio acumulado liberado históricamente (bytes).
    pub historical_freed_bytes: u64,
    /// Número total de limpiezas completadas.
    pub total_cleanups_count: u64,
    /// Mensaje claro y amigable para el usuario.
    pub friendly_message: String,
    /// Registros técnicos generados durante el análisis.
    pub raw_logs: Vec<String>,
}

/// Resultado devuelto tras ejecutar el paso 2 de limpieza segura.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CleanupExecutionReport {
    /// Espacio liberado expresado en megabytes.
    pub freed_mb: f64,
    /// Espacio liberado exacto en bytes.
    pub freed_bytes: u64,
    /// Total de archivos eliminados correctamente.
    pub deleted_files: u64,
    /// Archivos omitidos por estar bloqueados en uso o sin permisos.
    pub skipped_files: u64,
    /// Espacio acumulado liberado históricamente por DTV Care (MB).
    pub historical_freed_mb: f64,
    /// Espacio acumulado liberado históricamente (bytes).
    pub historical_freed_bytes: u64,
    /// Número total de limpiezas completadas.
    pub total_cleanups_count: u64,
    /// Mensaje claro y amigable tras finalizar la limpieza.
    pub friendly_message: String,
    /// Estado actualizado de las categorías tras la limpieza.
    pub categories: Vec<CleanupCategory>,
    /// Registros técnicos de la ejecución.
    pub raw_logs: Vec<String>,
}

/// Programa instalado con actualización disponible o recién aplicada.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct UpdatableApp {
    /// Identificador del paquete (`winget` ID, nombre `apt`/`dnf` o ID `flatpak`).
    pub id: String,
    /// Nombre visible de la aplicación.
    pub name: String,
    /// Proveedor o repositorio de origen.
    pub publisher: String,
    /// Versión instalada actualmente (o `"Desconocida"` si winget/gestor no la reporta).
    pub current_version: String,
    /// Última versión disponible.
    pub latest_version: String,
    /// Gestor de origen (`winget`, `apt`, `dnf`, `flatpak`).
    pub source: String,
    /// Estado actual (`pending`, `updating`, `updated`, `error`).
    pub status: String,
    /// Detalle de error si falló una actualización individual.
    pub error_message: Option<String>,
}

/// Resultado de buscar actualizaciones de programas en Windows o Linux.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppsScanReport {
    /// Lista de programas con actualización pendiente.
    pub apps: Vec<UpdatableApp>,
    /// Gestores de paquetes detectados en el sistema.
    pub detected_managers: Vec<String>,
    /// Plataforma detectada (`windows` o `linux`).
    pub platform: String,
    /// Comando sugerido para actualización asistida en terminal (principalmente Linux `apt`/`dnf`).
    pub assisted_command: Option<String>,
    /// Aviso informativo si falta el gestor o requiere terminal asistida.
    pub notice: Option<String>,
    /// Salida técnica resumida del gestor nativo.
    pub raw_logs: Vec<String>,
}

/// Resultado de intentar actualizar uno o varios programas.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppsUpgradeResult {
    /// Identificadores actualizados con éxito.
    pub upgraded_ids: Vec<String>,
    /// Identificadores que fallaron o fueron omitidos.
    pub failed_ids: Vec<String>,
    /// Indica si la operación requiere ejecutar el comando asistido en terminal.
    pub requires_manual_action: bool,
    /// Comando listo para copiar y ejecutar en terminal cuando es asistido.
    pub assisted_command: Option<String>,
    /// Mensaje resumen en español.
    pub message: String,
    /// Salida técnica de la actualización.
    pub raw_logs: Vec<String>,
}

fn bytes_to_mb_rounded(bytes: u64) -> f64 {
    ((bytes as f64 / (1024.0 * 1024.0)) * 10.0).round() / 10.0
}

#[derive(Clone, Copy)]
enum TargetFilter {
    AllContents,
    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    WindowsThumbCacheOnly,
    #[cfg_attr(target_os = "windows", allow(dead_code))]
    UserTempOwnedOnly,
}

struct CleanupTarget {
    path: PathBuf,
    filter: TargetFilter,
}

/// Comprueba si una ruta contiene nombres sensibles que nunca deben tocarse en una limpieza.
pub fn is_forbidden_path(path: &Path) -> bool {
    const FORBIDDEN_EXACT: &[&str] = &[
        "cookies",
        "cookies-journal",
        "login data",
        "login data-journal",
        "login data for account",
        "logins.json",
        "key4.db",
        "key3.db",
        "cert9.db",
        "cert8.db",
        "bookmarks",
        "bookmarks.bak",
        "places.sqlite",
        "history",
        "history-journal",
        "web data",
        "web data-journal",
        "local state",
        "preferences",
        "secure preferences",
        "passwords",
        "signed-in",
        "sessions",
        "session storage",
        "documents",
        "documentos",
        "desktop",
        "escritorio",
    ];

    for comp in path.components() {
        let text = comp.as_os_str().to_string_lossy().to_ascii_lowercase();
        if FORBIDDEN_EXACT.contains(&text.as_str()) {
            return true;
        }
        if text.contains("cookie")
            || text.contains("password")
            || text.contains("passwd")
            || text.contains("login")
            || text.contains("session")
        {
            return true;
        }
    }
    false
}

fn should_skip_temp_entry(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with("dtv-care-")
        || lower.starts_with(".x11-unix")
        || lower.starts_with(".ice-unix")
        || lower.starts_with(".xim-unix")
        || lower.starts_with(".font-unix")
        || lower.starts_with(".test-unix")
        || lower.starts_with("systemd-private-")
        || lower.starts_with("dbus-")
        || lower.starts_with("ssh-")
        || lower.starts_with("pulse-")
        || lower.starts_with("snap-private-tmp")
}

#[cfg(unix)]
fn current_effective_uid() -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    fs::metadata("/proc/self").ok().map(|m| m.uid())
}

fn entry_matches_filter(
    path: &Path,
    meta: &fs::Metadata,
    filter: TargetFilter,
    #[cfg(unix)] current_uid: Option<u32>,
) -> bool {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    match filter {
        TargetFilter::AllContents => true,
        TargetFilter::WindowsThumbCacheOnly => {
            meta.is_file()
                && (name.starts_with("thumbcache_") || name.starts_with("iconcache_"))
                && name.ends_with(".db")
        }
        TargetFilter::UserTempOwnedOnly => {
            if should_skip_temp_entry(&name) {
                return false;
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if let Some(uid) = current_uid {
                    if meta.uid() != uid {
                        return false;
                    }
                }
            }
            true
        }
    }
}

#[cfg(not(target_os = "windows"))]
fn resolve_home_dir(app: &AppHandle) -> Option<PathBuf> {
    app.path()
        .home_dir()
        .ok()
        .or_else(|| std::env::var_os("HOME").map(PathBuf::from))
        .or_else(|| std::env::var_os("USERPROFILE").map(PathBuf::from))
}

fn collect_chromium_cache_targets(profile_root: &Path, out: &mut Vec<CleanupTarget>) {
    if !profile_root.is_dir() {
        return;
    }
    let Ok(meta) = fs::symlink_metadata(profile_root) else {
        return;
    };
    if meta.file_type().is_symlink() {
        return;
    }

    let Ok(entries) = fs::read_dir(profile_root) else {
        return;
    };

    for entry in entries.flatten() {
        let p = entry.path();
        let Ok(em) = fs::symlink_metadata(&p) else {
            continue;
        };
        if em.file_type().is_symlink() || !em.is_dir() {
            continue;
        }
        let dir_name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if dir_name == "Default" || dir_name.starts_with("Profile ") || dir_name == "Guest Profile"
        {
            for sub in [
                "Cache",
                "Code Cache",
                "GPUCache",
                "ShaderCache",
                "DawnCache",
            ] {
                let candidate = p.join(sub);
                if let Ok(cm) = fs::symlink_metadata(&candidate) {
                    if !cm.file_type().is_symlink() && cm.is_dir() {
                        out.push(CleanupTarget {
                            path: candidate,
                            filter: TargetFilter::AllContents,
                        });
                    }
                }
            }
        }
    }
}

fn collect_firefox_cache_targets(profiles_root: &Path, out: &mut Vec<CleanupTarget>) {
    if !profiles_root.is_dir() {
        return;
    }
    let Ok(meta) = fs::symlink_metadata(profiles_root) else {
        return;
    };
    if meta.file_type().is_symlink() {
        return;
    }

    let Ok(entries) = fs::read_dir(profiles_root) else {
        return;
    };
    for entry in entries.flatten() {
        let profile_dir = entry.path();
        let Ok(pm) = fs::symlink_metadata(&profile_dir) else {
            continue;
        };
        if pm.file_type().is_symlink() || !pm.is_dir() {
            continue;
        }
        for sub in ["cache2", "startupCache", "thumbnails"] {
            let candidate = profile_dir.join(sub);
            if let Ok(cm) = fs::symlink_metadata(&candidate) {
                if !cm.file_type().is_symlink() && cm.is_dir() {
                    out.push(CleanupTarget {
                        path: candidate,
                        filter: TargetFilter::AllContents,
                    });
                }
            }
        }
    }
}

fn push_unique_target(
    targets: &mut Vec<CleanupTarget>,
    seen: &mut HashSet<PathBuf>,
    path: PathBuf,
    filter: TargetFilter,
) {
    if !path.is_dir() {
        return;
    }
    let Ok(meta) = fs::symlink_metadata(&path) else {
        return;
    };
    if meta.file_type().is_symlink() {
        return;
    }
    let canonical = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
    if seen.insert(canonical) {
        targets.push(CleanupTarget { path, filter });
    }
}

fn build_cleanup_targets(app: &AppHandle, category_id: &str) -> Vec<CleanupTarget> {
    let mut targets = Vec::new();
    let mut seen = HashSet::new();
    #[cfg(not(target_os = "windows"))]
    let home_dir = resolve_home_dir(app);

    match category_id {
        "user-temp" => {
            #[cfg(target_os = "windows")]
            {
                if let Some(t) = std::env::var_os("TEMP") {
                    push_unique_target(
                        &mut targets,
                        &mut seen,
                        PathBuf::from(t),
                        TargetFilter::UserTempOwnedOnly,
                    );
                }
                if let Some(local) = std::env::var_os("LOCALAPPDATA") {
                    push_unique_target(
                        &mut targets,
                        &mut seen,
                        PathBuf::from(local).join("Temp"),
                        TargetFilter::UserTempOwnedOnly,
                    );
                }
            }
            #[cfg(not(target_os = "windows"))]
            {
                push_unique_target(
                    &mut targets,
                    &mut seen,
                    std::env::temp_dir(),
                    TargetFilter::UserTempOwnedOnly,
                );
                if let Some(home) = &home_dir {
                    push_unique_target(
                        &mut targets,
                        &mut seen,
                        home.join(".cache").join("tmp"),
                        TargetFilter::UserTempOwnedOnly,
                    );
                }
            }
        }
        "thumbnails" => {
            #[cfg(target_os = "windows")]
            {
                if let Some(local) = std::env::var_os("LOCALAPPDATA") {
                    push_unique_target(
                        &mut targets,
                        &mut seen,
                        PathBuf::from(local)
                            .join("Microsoft")
                            .join("Windows")
                            .join("Explorer"),
                        TargetFilter::WindowsThumbCacheOnly,
                    );
                }
            }
            #[cfg(not(target_os = "windows"))]
            {
                if let Some(home) = &home_dir {
                    push_unique_target(
                        &mut targets,
                        &mut seen,
                        home.join(".cache").join("thumbnails"),
                        TargetFilter::AllContents,
                    );
                }
            }
        }
        "browser-cache" => {
            #[cfg(target_os = "windows")]
            {
                if let Some(local) = std::env::var_os("LOCALAPPDATA").map(PathBuf::from) {
                    collect_chromium_cache_targets(
                        &local.join("Google").join("Chrome").join("User Data"),
                        &mut targets,
                    );
                    collect_chromium_cache_targets(
                        &local.join("Microsoft").join("Edge").join("User Data"),
                        &mut targets,
                    );
                    collect_chromium_cache_targets(
                        &local
                            .join("BraveSoftware")
                            .join("Brave-Browser")
                            .join("User Data"),
                        &mut targets,
                    );
                    collect_firefox_cache_targets(
                        &local.join("Mozilla").join("Firefox").join("Profiles"),
                        &mut targets,
                    );
                }
            }
            #[cfg(not(target_os = "windows"))]
            {
                if let Some(home) = &home_dir {
                    let cache_root = home.join(".cache");
                    for browser_root in [
                        cache_root.join("google-chrome"),
                        cache_root.join("chromium"),
                        cache_root.join("microsoft-edge"),
                        cache_root.join("BraveSoftware").join("Brave-Browser"),
                    ] {
                        collect_chromium_cache_targets(&browser_root, &mut targets);
                        for direct_sub in ["Default", "ShaderCache", "GraphiteDawnCache"] {
                            let candidate = browser_root.join(direct_sub);
                            if direct_sub != "Default" && candidate.is_dir() {
                                push_unique_target(
                                    &mut targets,
                                    &mut seen,
                                    candidate,
                                    TargetFilter::AllContents,
                                );
                            }
                        }
                    }
                    collect_firefox_cache_targets(
                        &cache_root.join("mozilla").join("firefox"),
                        &mut targets,
                    );
                }
            }
        }
        "trash-bin" => {
            #[cfg(not(target_os = "windows"))]
            if let Some(home) = &home_dir {
                let trash = home.join(".local").join("share").join("Trash");
                push_unique_target(
                    &mut targets,
                    &mut seen,
                    trash.join("files"),
                    TargetFilter::AllContents,
                );
                push_unique_target(
                    &mut targets,
                    &mut seen,
                    trash.join("info"),
                    TargetFilter::AllContents,
                );
            }
        }
        "installer-cache" => {
            #[cfg(target_os = "windows")]
            {
                if let Some(t) = std::env::var_os("TEMP") {
                    push_unique_target(
                        &mut targets,
                        &mut seen,
                        PathBuf::from(t).join("WinGet"),
                        TargetFilter::AllContents,
                    );
                }
                if let Some(local) = std::env::var_os("LOCALAPPDATA").map(PathBuf::from) {
                    push_unique_target(
                        &mut targets,
                        &mut seen,
                        local.join("Temp").join("WinGet"),
                        TargetFilter::AllContents,
                    );
                    push_unique_target(
                        &mut targets,
                        &mut seen,
                        local.join("SquirrelTemp"),
                        TargetFilter::AllContents,
                    );
                    push_unique_target(
                        &mut targets,
                        &mut seen,
                        local.join("CrashDumps"),
                        TargetFilter::AllContents,
                    );
                }
            }
            #[cfg(not(target_os = "windows"))]
            if let Some(home) = &home_dir {
                let cache_root = home.join(".cache");
                for candidate in [
                    cache_root.join("flatpak").join("system-cache"),
                    cache_root.join("gnome-software"),
                    cache_root.join("Discover"),
                    cache_root.join("pip").join("http-v2"),
                ] {
                    push_unique_target(
                        &mut targets,
                        &mut seen,
                        candidate,
                        TargetFilter::AllContents,
                    );
                }
            }
        }
        _ => {}
    }

    targets
}

#[derive(Default)]
struct ScanStats {
    bytes: u64,
    files: u64,
}

#[derive(Default)]
struct CleanStats {
    freed_bytes: u64,
    deleted_files: u64,
    skipped_files: u64,
}

/// Recorre de forma segura un directorio sin seguir enlaces simbólicos (symlinks).
fn measure_target(target: &CleanupTarget) -> ScanStats {
    let mut stats = ScanStats::default();
    let Ok(root_meta) = fs::symlink_metadata(&target.path) else {
        return stats;
    };
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return stats;
    }

    #[cfg(unix)]
    let uid = current_effective_uid();

    let Ok(top_entries) = fs::read_dir(&target.path) else {
        return stats;
    };

    let mut stack: Vec<PathBuf> = Vec::new();
    for entry in top_entries.flatten() {
        let p = entry.path();
        if is_forbidden_path(&p) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if !entry_matches_filter(
            &p,
            &meta,
            target.filter,
            #[cfg(unix)]
            uid,
        ) {
            continue;
        }
        if meta.is_file() {
            stats.bytes = stats.bytes.saturating_add(meta.len());
            stats.files += 1;
        } else if meta.is_dir() {
            stack.push(p);
        }
    }

    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if is_forbidden_path(&p) {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_file() {
                stats.bytes = stats.bytes.saturating_add(meta.len());
                stats.files += 1;
            } else if meta.is_dir() {
                stack.push(p);
            }
        }
    }

    stats
}

/// Limpia de forma segura el contenido de `target` sin eliminar el directorio raíz ni seguir symlinks.
fn clean_target(target: &CleanupTarget) -> CleanStats {
    let mut stats = CleanStats::default();
    let Ok(root_meta) = fs::symlink_metadata(&target.path) else {
        return stats;
    };
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return stats;
    }

    #[cfg(unix)]
    let uid = current_effective_uid();

    let Ok(top_entries) = fs::read_dir(&target.path) else {
        return stats;
    };

    let mut dirs_to_clean: Vec<PathBuf> = Vec::new();
    for entry in top_entries.flatten() {
        let p = entry.path();
        if is_forbidden_path(&p) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if !entry_matches_filter(
            &p,
            &meta,
            target.filter,
            #[cfg(unix)]
            uid,
        ) {
            continue;
        }
        if meta.is_file() {
            let size = meta.len();
            match fs::remove_file(&p) {
                Ok(()) => {
                    stats.freed_bytes = stats.freed_bytes.saturating_add(size);
                    stats.deleted_files += 1;
                }
                Err(_) => {
                    stats.skipped_files += 1;
                }
            }
        } else if meta.is_dir() {
            dirs_to_clean.push(p);
        }
    }

    let mut postorder_dirs: Vec<PathBuf> = Vec::new();
    let mut stack = dirs_to_clean;

    while let Some(dir) = stack.pop() {
        if security::has_path_traversal(&dir) {
            continue;
        }
        let Ok(dm) = fs::symlink_metadata(&dir) else {
            continue;
        };
        if dm.file_type().is_symlink() || !dm.is_dir() {
            continue;
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            stats.skipped_files += 1;
            continue;
        };
        postorder_dirs.push(dir.clone());

        for entry in entries.flatten() {
            let p = entry.path();
            if is_forbidden_path(&p) {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_file() {
                let size = meta.len();
                match fs::remove_file(&p) {
                    Ok(()) => {
                        stats.freed_bytes = stats.freed_bytes.saturating_add(size);
                        stats.deleted_files += 1;
                    }
                    Err(_) => {
                        stats.skipped_files += 1;
                    }
                }
            } else if meta.is_dir() {
                stack.push(p);
            }
        }
    }

    for dir in postorder_dirs.into_iter().rev() {
        let _ = fs::remove_dir(&dir);
    }

    stats
}

#[cfg(target_os = "windows")]
async fn query_windows_recycle_bin(app: &AppHandle) -> (u64, u64) {
    let ps = updater::resolve_binary(app, "powershell")
        .unwrap_or_else(|| PathBuf::from("powershell.exe"));
    let script = r#"
$shell = New-Object -ComObject Shell.Application
$bin = $shell.NameSpace(0x0a)
$items = $bin.Items()
$count = $items.Count
$size = 0
foreach ($item in $items) { $size += $item.Size }
Write-Output "$count|$size"
"#;
    let mut cmd = updater::new_tokio_command(&ps);
    cmd.args([
        "-NoProfile",
        "-NonInteractive",
        "-WindowStyle",
        "Hidden",
        "-Command",
        script,
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::null());

    if let Ok(Ok(out)) = tokio::time::timeout(Duration::from_secs(8), cmd.output()).await {
        let text = String::from_utf8_lossy(&out.stdout);
        if let Some((c_str, b_str)) = text.trim().split_once('|') {
            let count = c_str.trim().parse::<u64>().unwrap_or(0);
            let bytes = b_str.trim().parse::<u64>().unwrap_or(0);
            return (bytes, count);
        }
    }
    (0, 0)
}

#[cfg(target_os = "windows")]
async fn clear_windows_recycle_bin(app: &AppHandle) -> Result<(), String> {
    let ps = updater::resolve_binary(app, "powershell")
        .unwrap_or_else(|| PathBuf::from("powershell.exe"));
    let mut cmd = updater::new_tokio_command(&ps);
    cmd.args([
        "-NoProfile",
        "-NonInteractive",
        "-WindowStyle",
        "Hidden",
        "-Command",
        "Clear-RecycleBin -Force -ErrorAction SilentlyContinue",
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::piped());

    let out = tokio::time::timeout(Duration::from_secs(15), cmd.output())
        .await
        .map_err(|_| "Tiempo de espera agotado vaciando la Papelera.".to_string())?
        .map_err(|e| format!("No se pudo vaciar la Papelera de reciclaje: {e}"))?;

    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        if !err.is_empty() {
            return Err(err);
        }
    }
    Ok(())
}

fn category_metadata(id: &str) -> (&'static str, &'static str, &'static str, bool) {
    match id {
        "user-temp" => (
            "Temporales de usuario",
            "Ficheros temporales de trabajo y restos de instaladores.",
            "Seguro: no sigue enlaces simbólicos ni toca documentos o sesiones.",
            true,
        ),
        "thumbnails" => (
            "Caché de miniaturas",
            "Miniaturas pregeneradas de carpetas e imágenes del explorador.",
            "Seguro: el sistema las regenera automáticamente cuando las necesita.",
            true,
        ),
        "browser-cache" => (
            "Caché de navegadores (Chrome, Edge, Firefox, Brave)",
            "Solo cachés temporales de navegación y scripts compilados.",
            "Seguro: prohibido tocar contraseñas, cookies, sesiones o historial.",
            true,
        ),
        "installer-cache" => (
            "Cachés de instaladores y paquetes seguros",
            "Restos temporales de instaladores WinGet, Squirrel, volcados y cachés de tiendas de aplicaciones.",
            "Seguro: solo borra archivos de descarga ya instalados; no afecta a tus programas.",
            true,
        ),
        "trash-bin" => (
            "Papelera de reciclaje (opcional)",
            "Elementos eliminados anteriormente que siguen ocupando disco.",
            "Opcional: marca esta casilla solo si ya no necesitas recuperarlos.",
            false,
        ),
        _ => ("Categoría desconocida", "", "", false),
    }
}

/// Analiza sin borrar cuánto espacio seguro se puede recuperar en las categorías permitidas.
pub async fn analyze_cleanup(app: &AppHandle) -> Result<CleanupAnalysisReport, String> {
    let app_clone = app.clone();
    let settings = storage::load_settings(app).unwrap_or_default();

    #[cfg(target_os = "windows")]
    let win_trash_stats = query_windows_recycle_bin(app).await;

    tokio::task::spawn_blocking(move || {
        let ids = [
            "user-temp",
            "thumbnails",
            "browser-cache",
            "installer-cache",
            "trash-bin",
        ];
        let mut categories = Vec::with_capacity(ids.len());
        let mut total_bytes: u64 = 0;
        let mut total_files: u64 = 0;
        let mut logs = Vec::new();

        for id in ids {
            let (name, description, safe_note, default_selected) = category_metadata(id);

            #[cfg(target_os = "windows")]
            let stats = if id == "trash-bin" {
                ScanStats {
                    bytes: win_trash_stats.0,
                    files: win_trash_stats.1,
                }
            } else {
                let targets = build_cleanup_targets(&app_clone, id);
                let mut acc = ScanStats::default();
                for target in &targets {
                    let part = measure_target(target);
                    acc.bytes = acc.bytes.saturating_add(part.bytes);
                    acc.files = acc.files.saturating_add(part.files);
                }
                acc
            };

            #[cfg(not(target_os = "windows"))]
            let stats = {
                let targets = build_cleanup_targets(&app_clone, id);
                let mut acc = ScanStats::default();
                for target in &targets {
                    let part = measure_target(target);
                    acc.bytes = acc.bytes.saturating_add(part.bytes);
                    acc.files = acc.files.saturating_add(part.files);
                }
                acc
            };

            let size_mb = bytes_to_mb_rounded(stats.bytes);
            total_bytes = total_bytes.saturating_add(stats.bytes);
            total_files = total_files.saturating_add(stats.files);

            logs.push(format!(
                "[optimizer] Analizado '{id}': {size_mb:.1} MB en {} archivo(s).",
                stats.files
            ));

            categories.push(CleanupCategory {
                id: id.to_string(),
                name: name.to_string(),
                description: description.to_string(),
                safe_note: safe_note.to_string(),
                size_mb,
                size_bytes: stats.bytes,
                files_count: stats.files,
                selected: default_selected && stats.files > 0,
            });
        }

        let total_size_mb = bytes_to_mb_rounded(total_bytes);
        let friendly_message = if total_files == 0 || total_size_mb <= 0.1 {
            "Tu equipo está muy limpio: apenas hay temporales recuperables en este momento."
                .to_string()
        } else {
            format!(
                "Se han localizado {total_size_mb:.1} MB seguros para liberar en {total_files} archivo(s), sin tocar documentos ni contraseñas."
            )
        };

        Ok(CleanupAnalysisReport {
            categories,
            total_size_mb,
            total_files,
            historical_freed_mb: bytes_to_mb_rounded(settings.total_freed_bytes),
            historical_freed_bytes: settings.total_freed_bytes,
            total_cleanups_count: settings.total_cleanups_count,
            friendly_message,
            raw_logs: logs,
        })
    })
    .await
    .map_err(|e| format!("Error interno al analizar limpieza segura: {e}"))?
}

/// Ejecuta la limpieza segura de las categorías elegidas, omitiendo symlinks y archivos bloqueados.
pub async fn execute_cleanup(
    app: &AppHandle,
    category_ids: Vec<String>,
) -> Result<CleanupExecutionReport, String> {
    let started = Instant::now();
    let selected_set: HashSet<String> = category_ids.into_iter().collect();

    if selected_set.is_empty() {
        return Err("Selecciona al menos una categoría para limpiar.".to_string());
    }

    #[allow(unused_mut)]
    let mut trash_freed: (u64, u64, u64) = (0, 0, 0);
    #[cfg(target_os = "windows")]
    if selected_set.contains("trash-bin") {
        let (before_bytes, before_count) = query_windows_recycle_bin(app).await;
        if let Err(err) = clear_windows_recycle_bin(app).await {
            trash_freed = (0, 0, before_count.max(1));
            let _ = err;
        } else {
            trash_freed = (before_bytes, before_count, 0);
        }
    }

    let app_clone = app.clone();
    let report = tokio::task::spawn_blocking(move || {
        let mut freed_bytes: u64 = 0;
        let mut deleted_files: u64 = 0;
        let mut skipped_files: u64 = 0;
        let mut logs = Vec::new();

        for id in [
            "user-temp",
            "thumbnails",
            "browser-cache",
            "installer-cache",
            "trash-bin",
        ] {
            if !selected_set.contains(id) {
                continue;
            }

            #[cfg(target_os = "windows")]
            if id == "trash-bin" {
                freed_bytes = freed_bytes.saturating_add(trash_freed.0);
                deleted_files = deleted_files.saturating_add(trash_freed.1);
                skipped_files = skipped_files.saturating_add(trash_freed.2);
                logs.push(format!(
                    "[optimizer] Papelera vaciada: {:.1} MB ({} elementos).",
                    bytes_to_mb_rounded(trash_freed.0),
                    trash_freed.1
                ));
                continue;
            }

            let targets = build_cleanup_targets(&app_clone, id);
            let mut cat_freed = 0u64;
            let mut cat_deleted = 0u64;
            let mut cat_skipped = 0u64;

            for target in &targets {
                let res = clean_target(target);
                cat_freed = cat_freed.saturating_add(res.freed_bytes);
                cat_deleted = cat_deleted.saturating_add(res.deleted_files);
                cat_skipped = cat_skipped.saturating_add(res.skipped_files);
            }

            freed_bytes = freed_bytes.saturating_add(cat_freed);
            deleted_files = deleted_files.saturating_add(cat_deleted);
            skipped_files = skipped_files.saturating_add(cat_skipped);
            logs.push(format!(
                "[optimizer] Limpieza '{id}': {:.1} MB liberados, {cat_deleted} borrados, {cat_skipped} bloqueados omitidos.",
                bytes_to_mb_rounded(cat_freed)
            ));
        }

        let _ = trash_freed;

        Ok::<(u64, u64, u64, Vec<String>), String>((
            freed_bytes,
            deleted_files,
            skipped_files,
            logs,
        ))
    })
    .await
    .map_err(|e| format!("Error interno durante la limpieza segura: {e}"))??;

    let (freed_bytes, deleted_files, skipped_files, mut logs) = report;
    let freed_mb = bytes_to_mb_rounded(freed_bytes);
    let updated_settings = storage::record_cleanup_freed_bytes(app, freed_bytes)
        .unwrap_or_else(|_| storage::load_settings(app).unwrap_or_default());

    let reanalyzed = analyze_cleanup(app).await?;
    logs.extend(reanalyzed.raw_logs);

    let elapsed = storage::format_duration_es(started.elapsed().as_secs());
    let friendly_message = if skipped_files > 0 {
        format!(
            "Limpieza completada: {freed_mb:.1} MB liberados ({deleted_files} archivos borrados · {skipped_files} en uso omitidos de forma segura)"
        )
    } else if deleted_files > 0 {
        format!("Limpieza completada: {freed_mb:.1} MB liberados en carpetas seguras ({deleted_files} archivos)")
    } else {
        "No fue necesario borrar archivos adicionales; las rutas seleccionadas ya estaban limpias."
            .to_string()
    };

    let _ = storage::append_history(
        app,
        HistoryEntry {
            id: storage::new_uid("h-clean"),
            date: storage::format_timestamp_es(),
            entry_type: "cleanup".to_string(),
            title: "Limpieza segura del equipo".to_string(),
            summary: friendly_message.clone(),
            result: "emerald".to_string(),
            duration_label: elapsed,
        },
    );

    Ok(CleanupExecutionReport {
        freed_mb,
        freed_bytes,
        deleted_files,
        skipped_files,
        historical_freed_mb: bytes_to_mb_rounded(updated_settings.total_freed_bytes),
        historical_freed_bytes: updated_settings.total_freed_bytes,
        total_cleanups_count: updated_settings.total_cleanups_count,
        friendly_message,
        categories: reanalyzed.categories,
        raw_logs: logs,
    })
}

/// Limpia códigos de escape ANSI (CSI/OSC) y restos de spinners separados por `\r`.
pub fn strip_ansi_codes(raw: &str) -> String {
    let mut lines_out = Vec::new();

    for raw_line in raw.lines() {
        let segment = raw_line
            .rsplit('\r')
            .find(|part| !part.trim().is_empty())
            .unwrap_or("");

        let mut clean = String::with_capacity(segment.len());
        let mut chars = segment.chars().peekable();

        while let Some(ch) = chars.next() {
            if ch == '\x1b' {
                match chars.peek().copied() {
                    Some('[') => {
                        chars.next();
                        while let Some(c) = chars.next() {
                            if ('@'..='~').contains(&c) {
                                break;
                            }
                        }
                    }
                    Some(']') => {
                        chars.next();
                        while let Some(c) = chars.next() {
                            if c == '\x07' {
                                break;
                            }
                            if c == '\x1b' && chars.peek() == Some(&'\\') {
                                chars.next();
                                break;
                            }
                        }
                    }
                    Some(_) => {
                        chars.next();
                    }
                    None => {}
                }
            } else if !ch.is_control() || ch == '\t' {
                clean.push(ch);
            }
        }

        let trimmed_end = clean.trim_end();
        if !trimmed_end.trim().is_empty() {
            lines_out.push(trimmed_end.to_string());
        }
    }

    lines_out.join("\n")
}

fn slice_chars(line_chars: &[char], start: usize, end: Option<usize>) -> String {
    if start >= line_chars.len() {
        return String::new();
    }
    let end_idx = end.unwrap_or(line_chars.len()).min(line_chars.len());
    if start >= end_idx {
        return String::new();
    }
    line_chars[start..end_idx]
        .iter()
        .collect::<String>()
        .trim()
        .to_string()
}

fn find_header_columns(header: &str) -> Option<(usize, usize, usize, Option<usize>)> {
    let lower = header.to_ascii_lowercase();
    let id_byte = lower.find(" id ").map(|p| p + 1)?;
    let ver_byte = lower
        .find("versión")
        .or_else(|| lower.find("version"))
        .or_else(|| lower.find("versi"))?;
    let avail_byte = lower
        .find("disponible")
        .or_else(|| lower.find("available"))?;
    let src_byte = lower.find("origen").or_else(|| lower.find("source"));

    let to_char_idx = |byte_pos: usize| header[..byte_pos].chars().count();

    let id_col = to_char_idx(id_byte);
    let ver_col = to_char_idx(ver_byte);
    let avail_col = to_char_idx(avail_byte);
    let src_col = src_byte.map(to_char_idx);

    if id_col < ver_col && ver_col < avail_col {
        Some((id_col, ver_col, avail_col, src_col))
    } else {
        None
    }
}

fn is_winget_footer_or_note(trimmed: &str) -> bool {
    let lower = trimmed.to_ascii_lowercase();
    lower.contains("upgrades available")
        || lower.contains("actualizaciones disponibles")
        || lower.contains("actualización disponible")
        || lower.contains("upgrade available")
        || lower.contains("explicit targeting")
        || lower.contains("destino explícito")
        || lower.starts_with("the following packages")
        || lower.starts_with("los siguientes paquetes")
        || lower.starts_with("no installed package")
        || lower.starts_with("no se encontró ningún paquete")
}

/// Parsea la salida de `winget upgrade --include-unknown` en español o inglés tras limpiar ANSI.
pub fn parse_winget_upgrade_output(raw: &str) -> Vec<UpdatableApp> {
    let cleaned = strip_ansi_codes(raw);
    let lines: Vec<&str> = cleaned.lines().collect();
    let mut apps = Vec::new();
    let mut seen_ids = HashSet::new();

    let mut i = 0usize;
    while i < lines.len() {
        let line = lines[i].trim();
        let is_separator = line.len() >= 15 && line.chars().all(|c| c == '-');

        if is_separator && i > 0 {
            let header = lines[i - 1];
            if let Some((id_col, ver_col, avail_col, src_col)) = find_header_columns(header) {
                i += 1;
                while i < lines.len() {
                    let row = lines[i];
                    let trimmed = row.trim();
                    if trimmed.is_empty()
                        || is_winget_footer_or_note(trimmed)
                        || (trimmed.len() >= 15 && trimmed.chars().all(|c| c == '-'))
                    {
                        break;
                    }

                    let row_chars: Vec<char> = row.chars().collect();
                    let mut name = slice_chars(&row_chars, 0, Some(id_col));
                    let mut id = slice_chars(&row_chars, id_col, Some(ver_col));
                    let mut current_ver = slice_chars(&row_chars, ver_col, Some(avail_col));
                    let mut latest_ver = slice_chars(&row_chars, avail_col, src_col);

                    // Respaldo si nombres largos o caracteres anchos desplazan columnas
                    if id.is_empty() || current_ver.is_empty() || latest_ver.is_empty() {
                        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
                        if tokens.len() >= 4 {
                            let has_source = src_col.is_some() && tokens.len() >= 5;
                            let offset = if has_source { 1 } else { 0 };
                            let avail_tok = tokens[tokens.len() - 1 - offset];
                            let cur_tok = tokens[tokens.len() - 2 - offset];
                            let id_tok = tokens[tokens.len() - 3 - offset];
                            let name_end = tokens.len() - 3 - offset;
                            name = tokens[..name_end].join(" ");
                            id = id_tok.to_string();
                            current_ver = cur_tok.to_string();
                            latest_ver = avail_tok.to_string();
                        }
                    }

                    let id_clean = id.trim().to_string();
                    let latest_clean = latest_ver.trim().to_string();
                    let current_clean = current_ver.trim().to_string();
                    let is_unknown = |v: &str| {
                        v.is_empty()
                            || v == "<"
                            || v.eq_ignore_ascii_case("unknown")
                            || v.eq_ignore_ascii_case("desconocido")
                            || v.eq_ignore_ascii_case("desconocida")
                    };
                    let has_digit = |v: &str| v.chars().any(|c| c.is_ascii_digit());
                    let valid_id = !id_clean.is_empty()
                        && !id_clean.chars().any(char::is_whitespace)
                        && id_clean.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+' | '~'));
                    let valid_versions = !is_unknown(&current_clean)
                        && !is_unknown(&latest_clean)
                        && has_digit(&current_clean)
                        && has_digit(&latest_clean)
                        && !current_clean.contains(char::is_whitespace)
                        && !latest_clean.contains(char::is_whitespace)
                        && current_clean != latest_clean;

                    if valid_id
                        && valid_versions
                        && seen_ids.insert(id_clean.clone())
                    {
                        apps.push(UpdatableApp {
                            id: id_clean,
                            name: if name.is_empty() {
                                id.clone()
                            } else {
                                name
                            },
                            publisher: "WinGet".to_string(),
                            current_version: current_clean,
                            latest_version: latest_clean,
                            source: "winget".to_string(),
                            status: "pending".to_string(),
                            error_message: None,
                        });
                    }

                    i += 1;
                }
                continue;
            }
        }
        i += 1;
    }

    apps
}

/// Parsea `apt list --upgradable` (LC_ALL=C): solo líneas con `[upgradable from:`.
pub fn parse_apt_upgradable_output(raw: &str) -> Vec<UpdatableApp> {
    let mut apps = Vec::new();
    let mut seen = HashSet::new();

    for line in raw.lines() {
        let trimmed = line.trim();
        let Some(marker) = trimmed.find("[upgradable from:") else {
            continue;
        };
        let head = trimmed[..marker].trim();
        let Some((pkg_name, rest)) = head.split_once('/') else {
            continue;
        };
        let pkg_name = pkg_name.trim();
        let valid_name = !pkg_name.is_empty()
            && pkg_name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '+' | '-' | ':'));
        if !valid_name {
            continue;
        }
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        let Some(latest_version) = tokens.get(1).copied() else {
            continue;
        };
        let current_version = trimmed[marker + "[upgradable from:".len()..]
            .trim()
            .trim_end_matches(']')
            .trim();
        if current_version.is_empty()
            || !latest_version.chars().any(|c| c.is_ascii_digit())
            || !seen.insert(pkg_name.to_string())
        {
            continue;
        }

        apps.push(UpdatableApp {
            id: pkg_name.to_string(),
            name: pkg_name.to_string(),
            publisher: "Repositorio APT".to_string(),
            current_version: current_version.to_string(),
            latest_version: latest_version.to_string(),
            source: "apt".to_string(),
            status: "pending".to_string(),
            error_message: None,
        });
    }

    apps
}

const DNF_ARCHES: [&str; 5] = ["x86_64", "noarch", "i686", "aarch64", "src"];

fn is_dnf_header_word(word: &str) -> bool {
    let lower = word.to_ascii_lowercase();
    [
        "obsoleting",
        "security",
        "updating",
        "last",
        "repositories",
        "repositorios",
        "actualizando",
        "metadata",
        "extra",
        "available",
        "upgrades",
    ]
    .iter()
    .any(|h| lower.starts_with(h))
}

/// Parsea `dnf check-update` / `dnf5 check-update` (LC_ALL=C). Acepta solo
/// líneas de exactamente 3 columnas `<paquete>.<arch> <versión> <repo>`.
pub fn parse_dnf_check_update_output(raw: &str) -> Vec<UpdatableApp> {
    let mut apps = Vec::new();
    let mut seen = HashSet::new();

    for line in strip_ansi_codes(raw).lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with("Obsoleting Packages") {
            break;
        }

        let cols: Vec<&str> = trimmed.split_whitespace().collect();
        if cols.len() != 3 {
            continue;
        }
        let (pkg_full, version, repo) = (cols[0], cols[1], cols[2]);
        if is_dnf_header_word(pkg_full) || is_dnf_header_word(version) {
            continue;
        }
        let Some((pkg_name, arch)) = pkg_full.rsplit_once('.') else {
            continue;
        };
        let valid_name = !pkg_name.is_empty()
            && pkg_name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '+' | '-' | '_'));
        let valid_repo = !repo.is_empty()
            && !repo.ends_with(':')
            && !repo.contains('%')
            && repo
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':' | '@'));
        if !valid_name
            || !DNF_ARCHES.contains(&arch)
            || !version.chars().any(|c| c.is_ascii_digit())
            || !valid_repo
            || !seen.insert(pkg_name.to_string())
        {
            continue;
        }

        apps.push(UpdatableApp {
            id: pkg_name.to_string(),
            name: pkg_name.to_string(),
            publisher: format!("DNF ({repo})"),
            current_version: "Instalada".to_string(),
            latest_version: version.to_string(),
            source: "dnf".to_string(),
            status: "pending".to_string(),
            error_message: None,
        });
    }

    apps
}

/// Parsea `flatpak remote-ls --updates --columns=application,version,name` (tabuladores exactos).
pub fn parse_flatpak_updates_output(
    raw: &str,
    installed_versions: &HashMap<String, String>,
) -> Vec<UpdatableApp> {
    let mut apps = Vec::new();
    let mut seen = HashSet::new();

    for line in raw.lines() {
        let cols: Vec<&str> = line.trim_end_matches(['\r', '\n']).split('\t').collect();
        if cols.len() != 3 {
            continue;
        }
        let app_id = cols[0].trim();
        let latest_version = cols[1].trim();
        let name = cols[2].trim();
        let valid_id = app_id.contains('.')
            && app_id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'));
        if !valid_id || !seen.insert(app_id.to_string()) {
            continue;
        }
        let latest_version = if latest_version.is_empty() {
            "Nueva".to_string()
        } else {
            latest_version.to_string()
        };
        let current_version = installed_versions
            .get(app_id)
            .filter(|v| !v.is_empty())
            .cloned()
            .unwrap_or_else(|| "Instalada".to_string());

        apps.push(UpdatableApp {
            id: app_id.to_string(),
            name: if name.is_empty() { app_id.to_string() } else { name.to_string() },
            publisher: "Flathub / Flatpak".to_string(),
            current_version,
            latest_version,
            source: "flatpak".to_string(),
            status: "pending".to_string(),
            error_message: None,
        });
    }

    apps
}

fn build_linux_assisted_command(apps: &[UpdatableApp], managers: &[String]) -> Option<String> {
    let apt_ids: Vec<&str> = apps
        .iter()
        .filter(|a| a.source == "apt")
        .map(|a| a.id.as_str())
        .collect();
    let dnf_ids: Vec<&str> = apps
        .iter()
        .filter(|a| a.source == "dnf")
        .map(|a| a.id.as_str())
        .collect();
    let flatpak_ids: Vec<&str> = apps
        .iter()
        .filter(|a| a.source == "flatpak")
        .map(|a| a.id.as_str())
        .collect();

    let mut parts = Vec::new();
    if !apt_ids.is_empty() {
        parts.push(format!(
            "sudo apt update && sudo apt install --only-upgrade -y {}",
            apt_ids.join(" ")
        ));
    } else if managers.iter().any(|m| m == "apt") && apps.is_empty() {
        parts.push("sudo apt update && sudo apt upgrade -y".to_string());
    }

    if !dnf_ids.is_empty() {
        parts.push(format!("sudo dnf upgrade -y {}", dnf_ids.join(" ")));
    } else if managers.iter().any(|m| m == "dnf") && apps.is_empty() {
        parts.push("sudo dnf upgrade -y".to_string());
    }

    if !flatpak_ids.is_empty() {
        parts.push(format!("flatpak update -y {}", flatpak_ids.join(" ")));
    }

    if parts.is_empty() {
        None
    } else {
        Some(parts.join(" && "))
    }
}

/// Lista los programas con actualizaciones pendientes usando `winget` en Windows o `apt`/`dnf`/`flatpak` en Linux.
pub async fn list_upgradable_apps(app: &AppHandle) -> Result<AppsScanReport, String> {
    #[cfg(target_os = "windows")]
    {
        let mut logs = Vec::new();
        let Some(winget_path) = updater::resolve_binary(app, "winget") else {
            logs.push("[winget] No se encontró winget.exe en resource_dir/bin/ ni en PATH.".to_string());
            return Ok(AppsScanReport {
                apps: Vec::new(),
                detected_managers: Vec::new(),
                platform: "windows".to_string(),
                assisted_command: None,
                notice: Some(
                    "No se detectó 'winget' en este equipo Windows. Instala App Installer desde Microsoft Store para gestionar actualizaciones."
                        .to_string(),
                ),
                raw_logs: logs,
            });
        };

        logs.push(format!(
            "[winget] {} upgrade",
            winget_path.display()
        ));
        let mut cmd = updater::new_tokio_command(&winget_path);
        cmd.args([
            "upgrade",
            "--accept-source-agreements",
            "--disable-interactivity",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

        let out = tokio::time::timeout(Duration::from_secs(LIST_TIMEOUT_SECS), cmd.output())
            .await
            .map_err(|_| "winget tardó demasiado al comprobar actualizaciones.".to_string())?
            .map_err(|e| format!("Error ejecutando winget: {e}"))?;

        let raw_stdout = String::from_utf8_lossy(&out.stdout).to_string();
        let raw_stderr = String::from_utf8_lossy(&out.stderr).to_string();
        let apps = parse_winget_upgrade_output(&raw_stdout);

        let cleaned_out = strip_ansi_codes(&raw_stdout);
        for line in cleaned_out.lines().take(25) {
            logs.push(format!("[winget] {line}"));
        }
        if !raw_stderr.trim().is_empty() {
            logs.push(format!("[winget] stderr: {}", strip_ansi_codes(&raw_stderr)));
        }

        return Ok(AppsScanReport {
            notice: if apps.is_empty() {
                Some("Todos los programas detectados por winget están al día.".to_string())
            } else {
                None
            },
            apps,
            detected_managers: vec!["winget".to_string()],
            platform: "windows".to_string(),
            assisted_command: None,
            raw_logs: logs,
        });
    }

    #[cfg(not(target_os = "windows"))]
    {
        let mut apps = Vec::new();
        let mut managers = Vec::new();
        let mut logs = Vec::new();

        if let Some(apt_path) = updater::resolve_binary(app, "apt") {
            managers.push("apt".to_string());
            logs.push(format!("[apt] {} list --upgradable", apt_path.display()));
            let mut cmd = updater::new_tokio_command(&apt_path);
            cmd.args(["list", "--upgradable"])
                .env("LC_ALL", "C")
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());

            if let Ok(Ok(out)) =
                tokio::time::timeout(Duration::from_secs(LIST_TIMEOUT_SECS), cmd.output()).await
            {
                let stdout = String::from_utf8_lossy(&out.stdout);
                let parsed = parse_apt_upgradable_output(&stdout);
                logs.push(format!("[apt] {} paquete(s) actualizable(s).", parsed.len()));
                apps.extend(parsed);
            }
        }

        if let Some(dnf_path) = updater::resolve_binary(app, "dnf5").or_else(|| updater::resolve_binary(app, "dnf")) {
            managers.push("dnf".to_string());
            let dnf_is_v5 = dnf_path
                .file_name()
                .map(|n| n.to_string_lossy().contains("dnf5"))
                .unwrap_or(false);
            logs.push(format!("[dnf] {} check-update", dnf_path.display()));
            let mut cmd = updater::new_tokio_command(&dnf_path);
            cmd.args(if dnf_is_v5 { ["check-update", "-q"] } else { ["check-update", "--quiet"] })
                .env("LC_ALL", "C")
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());

            if let Ok(Ok(out)) =
                tokio::time::timeout(Duration::from_secs(LIST_TIMEOUT_SECS), cmd.output()).await
            {
                let code = out.status.code().unwrap_or(-1);
                if code == 0 || code == 100 {
                    let stdout = String::from_utf8_lossy(&out.stdout);
                    let parsed = parse_dnf_check_update_output(&stdout);
                    logs.push(format!(
                        "[dnf] exit={code}, {} paquete(s) actualizable(s).",
                        parsed.len()
                    ));
                    apps.extend(parsed);
                } else {
                    let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                    logs.push(format!("[dnf] exit={code}: {err}"));
                }
            }
        }

        if let Some(flatpak_path) = updater::resolve_binary(app, "flatpak") {
            managers.push("flatpak".to_string());
            let mut installed_map = HashMap::new();
            let mut list_cmd = updater::new_tokio_command(&flatpak_path);
            list_cmd
                .args(["list", "--app", "--columns=application,version"])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null());
            if let Ok(Ok(list_out)) =
                tokio::time::timeout(Duration::from_secs(10), list_cmd.output()).await
            {
                let txt = String::from_utf8_lossy(&list_out.stdout);
                for line in txt.lines() {
                    if let Some((id, ver)) = line.split_once('\t') {
                        installed_map.insert(id.trim().to_string(), ver.trim().to_string());
                    }
                }
            }

            logs.push(format!(
                "[flatpak] {} remote-ls --updates",
                flatpak_path.display()
            ));
            let mut cmd = updater::new_tokio_command(&flatpak_path);
            cmd.args([
                "remote-ls",
                "--updates",
                "--columns=application,version,name",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

            if let Ok(Ok(out)) =
                tokio::time::timeout(Duration::from_secs(LIST_TIMEOUT_SECS), cmd.output()).await
            {
                let stdout = String::from_utf8_lossy(&out.stdout);
                let parsed = parse_flatpak_updates_output(&stdout, &installed_map);
                logs.push(format!(
                    "[flatpak] {} aplicación(es) actualizable(s).",
                    parsed.len()
                ));
                apps.extend(parsed);
            }
        }

        cache_linux_apps(&apps);
        let assisted_command = build_linux_assisted_command(&apps, &managers);

        let notice = if managers.is_empty() {
            Some("No se detectaron gestores apt, dnf ni flatpak en este entorno Linux.".to_string())
        } else if apps.is_empty() {
            Some("No hay actualizaciones pendientes en los gestores detectados.".to_string())
        } else if apps.iter().any(|a| a.source == "apt" || a.source == "dnf") {
            Some(
                "Los paquetes de sistema (apt/dnf) requieren permisos de administrador o actualización asistida en terminal."
                    .to_string(),
            )
        } else {
            None
        };

        Ok(AppsScanReport {
            apps,
            detected_managers: managers,
            platform: "linux".to_string(),
            assisted_command,
            notice,
            raw_logs: logs,
        })
    }
}

/// Actualiza los programas seleccionados o todos, soportando `winget` en Windows y actualización asistida en Linux.
pub async fn upgrade_apps(
    app: &AppHandle,
    app_ids: Vec<String>,
    upgrade_all: bool,
) -> Result<AppsUpgradeResult, String> {
    let started = Instant::now();

    #[cfg(target_os = "windows")]
    {
        let winget_path = updater::resolve_binary(app, "winget").ok_or_else(|| {
            "No se encontró el binario 'winget' en recursos internos ni en PATH.".to_string()
        })?;

        let mut logs = Vec::new();
        let mut upgraded_ids = Vec::new();
        let mut failed_ids = Vec::new();

        if upgrade_all {
            let mut cmd = updater::new_tokio_command(&winget_path);
            cmd.args([
                "upgrade",
                "--all",
                "--accept-source-agreements",
                "--accept-package-agreements",
                "--silent",
                "--disable-interactivity",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

            let out = tokio::time::timeout(Duration::from_secs(CMD_TIMEOUT_SECS * 3), cmd.output())
                .await
                .map_err(|_| "Tiempo de espera agotado ejecutando winget upgrade --all.".to_string())?
                .map_err(|e| format!("Error ejecutando winget: {e}"))?;

            let stdout = strip_ansi_codes(&String::from_utf8_lossy(&out.stdout));
            let stderr = strip_ansi_codes(&String::from_utf8_lossy(&out.stderr));
            logs.extend(stdout.lines().map(|l| format!("[winget] {l}")));
            if !stderr.trim().is_empty() {
                logs.push(format!("[winget] {stderr}"));
            }

            if out.status.success() {
                upgraded_ids = app_ids;
            } else {
                failed_ids = app_ids;
            }
        } else {
            if app_ids.is_empty() {
                return Err("Selecciona al menos una aplicación para actualizar.".to_string());
            }

            for id in &app_ids {
                if !security::is_valid_package_id(id) {
                    logs.push(format!("[winget] ID rechazado por validación de seguridad: {id}"));
                    failed_ids.push(id.clone());
                    continue;
                }
                let mut cmd = updater::new_tokio_command(&winget_path);
                cmd.args([
                    "upgrade",
                    "--id",
                    id,
                    "--exact",
                    "--accept-source-agreements",
                    "--accept-package-agreements",
                    "--silent",
                    "--disable-interactivity",
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());

                match tokio::time::timeout(Duration::from_secs(CMD_TIMEOUT_SECS), cmd.output())
                    .await
                {
                    Ok(Ok(out)) => {
                        let stdout = strip_ansi_codes(&String::from_utf8_lossy(&out.stdout));
                        logs.push(format!("[winget] {id} -> exit={:?}", out.status.code()));
                        if let Some(last) = stdout.lines().last() {
                            logs.push(format!("[winget] {last}"));
                        }
                        if out.status.success() {
                            upgraded_ids.push(id.clone());
                        } else {
                            failed_ids.push(id.clone());
                        }
                    }
                    Ok(Err(err)) => {
                        logs.push(format!("[winget] Error actualizando {id}: {err}"));
                        failed_ids.push(id.clone());
                    }
                    Err(_) => {
                        logs.push(format!("[winget] Tiempo agotado actualizando {id}"));
                        failed_ids.push(id.clone());
                    }
                }
            }
        }

        let elapsed = storage::format_duration_es(started.elapsed().as_secs());
        if !upgraded_ids.is_empty() {
            let _ = storage::append_history(
                app,
                HistoryEntry {
                    id: storage::new_uid("h-upd"),
                    date: storage::format_timestamp_es(),
                    entry_type: "update".to_string(),
                    title: "Actualizador de programas (winget)".to_string(),
                    summary: format!(
                        "{} aplicación(es) actualizada(s), {} con incidencias",
                        upgraded_ids.len(),
                        failed_ids.len()
                    ),
                    result: if failed_ids.is_empty() {
                        "emerald".to_string()
                    } else {
                        "amber".to_string()
                    },
                    duration_label: elapsed,
                },
            );
        }

        let message = if failed_ids.is_empty() {
            "Programas actualizados correctamente con winget.".to_string()
        } else if upgraded_ids.is_empty() {
            "No se pudieron actualizar los programas seleccionados con winget.".to_string()
        } else {
            format!(
                "{} programa(s) actualizado(s) y {} no pudieron completarse.",
                upgraded_ids.len(),
                failed_ids.len()
            )
        };

        return Ok(AppsUpgradeResult {
            upgraded_ids,
            failed_ids,
            requires_manual_action: false,
            assisted_command: None,
            message,
            raw_logs: logs,
        });
    }

    #[cfg(not(target_os = "windows"))]
    {
        let mut known_apps = get_cached_linux_apps();
        if known_apps.is_empty() {
            if let Ok(scan) = list_upgradable_apps(app).await {
                known_apps = scan.apps;
            }
        }

        let target_apps: Vec<UpdatableApp> = if upgrade_all {
            known_apps
        } else {
            let wanted: HashSet<String> = app_ids.iter().cloned().collect();
            known_apps
                .into_iter()
                .filter(|a| wanted.contains(&a.id))
                .collect()
        };

        let mut logs = Vec::new();
        let mut upgraded_ids = Vec::new();
        let mut failed_ids = Vec::new();

        let flatpak_ids: Vec<String> = target_apps
            .iter()
            .filter(|a| a.source == "flatpak" && security::is_valid_package_id(&a.id))
            .map(|a| a.id.clone())
            .collect();
        let apt_ids: Vec<String> = target_apps
            .iter()
            .filter(|a| a.source == "apt" && security::is_valid_package_id(&a.id))
            .map(|a| a.id.clone())
            .collect();
        let dnf_ids: Vec<String> = target_apps
            .iter()
            .filter(|a| a.source == "dnf" && security::is_valid_package_id(&a.id))
            .map(|a| a.id.clone())
            .collect();

        if !flatpak_ids.is_empty() {
            if let Some(flatpak_path) = updater::resolve_binary(app, "flatpak") {
                for fid in &flatpak_ids {
                    let mut cmd = updater::new_tokio_command(&flatpak_path);
                    cmd.args(["update", "-y", "--", fid])
                        .stdin(Stdio::null())
                        .stdout(Stdio::piped())
                        .stderr(Stdio::piped());
                    match tokio::time::timeout(Duration::from_secs(CMD_TIMEOUT_SECS), cmd.output())
                        .await
                    {
                        Ok(Ok(out)) if out.status.success() => {
                            logs.push(format!("[flatpak] {fid} actualizado correctamente."));
                            upgraded_ids.push(fid.clone());
                        }
                        Ok(Ok(out)) => {
                            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                            logs.push(format!("[flatpak] Error en {fid}: {err}"));
                            failed_ids.push(fid.clone());
                        }
                        _ => {
                            logs.push(format!("[flatpak] No se pudo completar {fid}."));
                            failed_ids.push(fid.clone());
                        }
                    }
                }
            }
        }

        let mut assisted_cmds = Vec::new();
        let has_gui_session =
            std::env::var_os("DISPLAY").is_some() || std::env::var_os("WAYLAND_DISPLAY").is_some();
        let pkexec_opt = if has_gui_session {
            updater::resolve_binary(app, "pkexec")
        } else {
            None
        };

        if !apt_ids.is_empty() {
            let manual_cmd = format!(
                "sudo apt update && sudo apt install --only-upgrade -y {}",
                apt_ids.join(" ")
            );
            let mut completed_via_pkexec = false;
            if let Some(pkexec_path) = &pkexec_opt {
                if let Some(apt_get_path) = updater::resolve_binary(app, "apt-get") {
                    let mut cmd = updater::new_tokio_command(pkexec_path);
                    cmd.arg(&apt_get_path)
                        .args(["install", "--only-upgrade", "-y", "--"])
                        .args(&apt_ids)
                        .stdin(Stdio::null())
                        .stdout(Stdio::piped())
                        .stderr(Stdio::piped());
                    if let Ok(Ok(out)) =
                        tokio::time::timeout(Duration::from_secs(CMD_TIMEOUT_SECS), cmd.output())
                            .await
                    {
                        if out.status.success() {
                            logs.push("[apt] Paquetes actualizados con pkexec.".to_string());
                            upgraded_ids.extend(apt_ids.clone());
                            completed_via_pkexec = true;
                        }
                    }
                }
            }
            if !completed_via_pkexec {
                logs.push(format!("[apt] Actualización asistida requerida: {manual_cmd}"));
                assisted_cmds.push(manual_cmd);
                failed_ids.extend(apt_ids);
            }
        }

        if !dnf_ids.is_empty() {
            let manual_cmd = format!("sudo dnf upgrade -y {}", dnf_ids.join(" "));
            let mut completed_via_pkexec = false;
            if let Some(pkexec_path) = &pkexec_opt {
                if let Some(dnf_path) = updater::resolve_binary(app, "dnf") {
                    let mut cmd = updater::new_tokio_command(pkexec_path);
                    cmd.arg(&dnf_path)
                        .args(["upgrade", "-y", "--"])
                        .args(&dnf_ids)
                        .stdin(Stdio::null())
                        .stdout(Stdio::piped())
                        .stderr(Stdio::piped());
                    if let Ok(Ok(out)) =
                        tokio::time::timeout(Duration::from_secs(CMD_TIMEOUT_SECS), cmd.output())
                            .await
                    {
                        if out.status.success() {
                            logs.push("[dnf] Paquetes actualizados con pkexec.".to_string());
                            upgraded_ids.extend(dnf_ids.clone());
                            completed_via_pkexec = true;
                        }
                    }
                }
            }
            if !completed_via_pkexec {
                logs.push(format!("[dnf] Actualización asistida requerida: {manual_cmd}"));
                assisted_cmds.push(manual_cmd);
                failed_ids.extend(dnf_ids);
            }
        }

        let requires_manual_action = !assisted_cmds.is_empty();
        let assisted_command = if assisted_cmds.is_empty() {
            None
        } else {
            Some(assisted_cmds.join(" && "))
        };

        if !upgraded_ids.is_empty() {
            let elapsed = storage::format_duration_es(started.elapsed().as_secs());
            let _ = storage::append_history(
                app,
                HistoryEntry {
                    id: storage::new_uid("h-upd"),
                    date: storage::format_timestamp_es(),
                    entry_type: "update".to_string(),
                    title: "Actualizador de programas".to_string(),
                    summary: format!("{} aplicación(es) actualizada(s)", upgraded_ids.len()),
                    result: "emerald".to_string(),
                    duration_label: elapsed,
                },
            );
        }

        let message = if requires_manual_action && upgraded_ids.is_empty() {
            "Actualización asistida preparada: copia y ejecuta el comando en tu terminal con permisos de administrador."
                .to_string()
        } else if requires_manual_action {
            format!(
                "{} aplicación(es) Flatpak actualizada(s). Para paquetes de sistema usa el comando asistido en terminal.",
                upgraded_ids.len()
            )
        } else if upgraded_ids.is_empty() {
            "No había aplicaciones seleccionadas pendientes de actualizar.".to_string()
        } else {
            format!("{} aplicación(es) actualizada(s) correctamente.", upgraded_ids.len())
        };

        Ok(AppsUpgradeResult {
            upgraded_ids,
            failed_ids,
            requires_manual_action,
            assisted_command,
            message,
            raw_logs: logs,
        })
    }
}

/// Comprueba si han pasado al menos 7 días desde la última marca RFC3339.
pub fn is_weekly_maintenance_due(last_iso: Option<&str>, now: chrono::DateTime<chrono::Utc>) -> bool {
    let Some(raw) = last_iso.map(str::trim).filter(|s| !s.is_empty()) else {
        return true;
    };
    let Ok(parsed) = chrono::DateTime::parse_from_rfc3339(raw) else {
        return true;
    };
    now.signed_duration_since(parsed.with_timezone(&chrono::Utc))
        .num_days()
        >= 7
}

/// Ejecuta el mantenimiento automático semanal (limpieza segura sin Papelera + programas seguros sin root).
pub async fn run_weekly_auto_maintenance(app: &AppHandle, force: bool) -> Result<Option<String>, String> {
    let settings = storage::load_settings(app).unwrap_or_default();
    if !settings.eula_accepted {
        return Ok(None);
    }
    if !force && (!settings.autopilot_enabled || !settings.auto_weekly_maintenance) {
        return Ok(None);
    }
    let now = chrono::Utc::now();
    if !force && !is_weekly_maintenance_due(settings.last_auto_maintenance_at.as_deref(), now) {
        return Ok(None);
    }

    let started = Instant::now();
    let cleanup_res = execute_cleanup(
        app,
        vec![
            "user-temp".to_string(),
            "thumbnails".to_string(),
            "browser-cache".to_string(),
            "installer-cache".to_string(),
        ],
    )
    .await;

    let freed_mb = cleanup_res.as_ref().map(|r| r.freed_mb).unwrap_or(0.0);

    let apps_summary = {
        #[cfg(target_os = "windows")]
        {
            if let Some(winget_path) = updater::resolve_binary(app, "winget") {
                let mut cmd = updater::new_tokio_command(&winget_path);
                cmd.args([
                    "upgrade",
                    "--all",
                    "--silent",
                    "--accept-source-agreements",
                    "--accept-package-agreements",
                    "--disable-interactivity",
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
                match tokio::time::timeout(Duration::from_secs(CMD_TIMEOUT_SECS * 3), cmd.output()).await {
                    Ok(Ok(out)) if out.status.success() => "programas actualizados con winget".to_string(),
                    Ok(Ok(_)) => "winget comprobado (sin cambios o pendiente)".to_string(),
                    _ => "winget no pudo completarse en segundo plano".to_string(),
                }
            } else {
                "winget no disponible".to_string()
            }
        }
        #[cfg(not(target_os = "windows"))]
        {
            if let Some(flatpak_path) = updater::resolve_binary(app, "flatpak") {
                let mut cmd = updater::new_tokio_command(&flatpak_path);
                cmd.args(["update", "-y"])
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped());
                match tokio::time::timeout(Duration::from_secs(CMD_TIMEOUT_SECS * 2), cmd.output()).await {
                    Ok(Ok(out)) if out.status.success() => "aplicaciones Flatpak al día".to_string(),
                    _ => "actualización Flatpak omitida en segundo plano".to_string(),
                }
            } else {
                "sin Flatpak para actualizar sin administrador".to_string()
            }
        }
    };

    let summary = format!(
        "Mantenimiento semanal automático: {freed_mb:.1} MB liberados · {apps_summary}."
    );

    if let Ok(mut latest) = storage::load_settings(app) {
        latest.last_auto_maintenance_at = Some(now.to_rfc3339());
        latest.last_auto_maintenance_summary = Some(summary.clone());
        let _ = storage::save_settings(app, &latest);
    }

    let _ = storage::append_history(
        app,
        HistoryEntry {
            id: storage::new_uid("h-maint"),
            date: storage::format_timestamp_es(),
            entry_type: "maintenance".to_string(),
            title: "Mantenimiento automático semanal".to_string(),
            summary: summary.clone(),
            result: "emerald".to_string(),
            duration_label: storage::format_duration_es(started.elapsed().as_secs()),
        },
    );

    Ok(Some(summary))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn strips_ansi_and_spinner_carriage_returns() {
        let raw = "\x1b[32m   - \r   \\ \r\x1b[0mNombre              Id                 Versión   Disponible Origen\r\n";
        let cleaned = strip_ansi_codes(raw);
        assert_eq!(
            cleaned,
            "Nombre              Id                 Versión   Disponible Origen"
        );
    }

    #[test]
    fn parses_winget_spanish_and_english_outputs() {
        let es_output = "\
   -\r   \\\r   |\r\x1b[1mNombre              Id                     Versión    Disponible Origen\x1b[0m\r
-----------------------------------------------------------------------------\r
7-Zip 24.08         7zip.7zip              24.08      24.09      winget\r
Mozilla Firefox     Mozilla.Firefox        Desconocido 134.0.1   winget\r
Igual               Foo.Same               1.0        1.0        winget\r
2 actualizaciones disponibles.\r
Se requiere destino explícito para actualizar estos paquetes.\r";
        let parsed_es = parse_winget_upgrade_output(es_output);
        assert_eq!(parsed_es.len(), 1);
        assert_eq!(parsed_es[0].id, "7zip.7zip");
        assert_eq!(parsed_es[0].current_version, "24.08");
        assert_eq!(parsed_es[0].latest_version, "24.09");

        let en_output = "\
Name               Id                     Version   Available  Source\n\
---------------------------------------------------------------------\n\
VLC media player   VideoLAN.VLC           3.0.20    3.0.21     winget\n\
Odd Tool           Odd.Tool               Unknown   9.9        winget\n\
1 upgrades available.\n";
        let parsed_en = parse_winget_upgrade_output(en_output);
        assert_eq!(parsed_en.len(), 1);
        assert_eq!(parsed_en[0].id, "VideoLAN.VLC");
        assert_eq!(parsed_en[0].latest_version, "3.0.21");

        assert!(parse_winget_upgrade_output("Cargando orígenes...\n2 actualizaciones disponibles.").is_empty());
    }

    #[test]
    fn apt_only_accepts_upgradable_lines() {
        let raw = "Listing... Done\nWARNING: apt does not have a stable CLI interface.\nfirefox/noble-updates 134.0.1 amd64 [upgradable from: 133.0.3]\nN: There is 1 additional version.\nfoo bar baz/qux\n";
        let apt = parse_apt_upgradable_output(raw);
        assert_eq!(apt.len(), 1);
        assert_eq!(apt[0].id, "firefox");
        assert_eq!(apt[0].current_version, "133.0.3");
        assert_eq!(apt[0].latest_version, "134.0.1");
        assert!(parse_apt_upgradable_output("Listando... Hecho\n").is_empty());
    }

    #[test]
    fn dnf5_spanish_noise_is_never_listed_as_updates() {
        let raw = "\x1b[1mActualizando y cargando repositorios:\x1b[0m\n \
fedora 100% | 34.0 MiB/s | 20.5 MiB | 00m01s\n \
updates 100% | 12.1 MiB/s | 4.2 MiB | 00m00s\n\
Repositorios cargados.\n\
Last metadata expiration check: 0:12:03 ago on Sat 06 Dec 2026.\n\
Se cargaron los metadatos del repositorio updates.fedoraproject.org en 00:00:01.\n\
-----------------------------------\n\
Security: kernel.x86_64 6.1 updates\n\
\n\
mesa-vulkan-drivers.x86_64    25.1.2-1.fc45    updates\n\
glibc.i686    2.41-3.fc45    updates\n\
tzdata.noarch    2026b-1.fc45    updates-testing\n\
Resumen: 3 paquetes\n\
Obsoleting Packages\n\
old-pkg.x86_64 1.0 updates\n";
        let dnf = parse_dnf_check_update_output(raw);
        let ids: Vec<&str> = dnf.iter().map(|a| a.id.as_str()).collect();
        assert_eq!(ids, vec!["mesa-vulkan-drivers", "glibc", "tzdata"]);
        assert_eq!(dnf[0].latest_version, "25.1.2-1.fc45");
        assert_eq!(dnf[0].source, "dnf");
        // Líneas sueltas con 3 columnas pero sin arquitectura o sin dígitos en la versión
        assert!(parse_dnf_check_update_output("Repositories loaded.\nfoo.bar baz qux\nfoo.x86_64 latest repo\n").is_empty());
    }

    #[test]
    fn flatpak_requires_exact_tab_columns() {
        let mut installed = HashMap::new();
        installed.insert("org.videolan.VLC".to_string(), "3.0.20".to_string());
        let raw = "Looking for updates…\norg.videolan.VLC\t3.0.21\tVLC\nnoise line without tabs\nCargando 50%\t\n";
        let flatpak = parse_flatpak_updates_output(raw, &installed);
        assert_eq!(flatpak.len(), 1);
        assert_eq!(flatpak[0].id, "org.videolan.VLC");
        assert_eq!(flatpak[0].name, "VLC");
        assert_eq!(flatpak[0].current_version, "3.0.20");
        assert_eq!(flatpak[0].latest_version, "3.0.21");
    }

    #[test]
    fn cleanup_safety_blocks_sensitive_names_and_symlinks() {
        assert!(is_forbidden_path(Path::new("/tmp/Chrome/Default/Cookies")));
        assert!(is_forbidden_path(Path::new("/tmp/Chrome/Default/Login Data")));
        assert!(is_forbidden_path(Path::new("/tmp/Firefox/logins.json")));
        assert!(!is_forbidden_path(Path::new("/tmp/Chrome/Default/Cache/data_0")));

        let base = std::env::temp_dir().join(format!(
            "dtv-opt-safety-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let clean_root = base.join("cache");
        let outside_secret = base.join("secret_doc.txt");
        fs::create_dir_all(&clean_root).expect("crear root");
        fs::write(&outside_secret, b"no tocar").expect("escribir secreto");
        fs::write(clean_root.join("temp.bin"), b"123456").expect("escribir temp");

        #[cfg(unix)]
        {
            let _ = std::os::unix::fs::symlink(&outside_secret, clean_root.join("link_secret.txt"));
        }

        let target = CleanupTarget {
            path: clean_root.clone(),
            filter: TargetFilter::AllContents,
        };
        let measured = measure_target(&target);
        assert_eq!(measured.files, 1);
        assert_eq!(measured.bytes, 6);

        let cleaned = clean_target(&target);
        assert_eq!(cleaned.deleted_files, 1);
        assert!(clean_root.is_dir(), "no debe borrarse el directorio raíz");
        assert!(outside_secret.is_file(), "no debe seguir ni borrar symlinks");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn installer_cache_category_has_safe_spanish_metadata() {
        let (name, desc, note, default_selected) = category_metadata("installer-cache");
        assert!(name.contains("instaladores"));
        assert!(!desc.is_empty());
        assert!(note.contains("Seguro"));
        assert!(default_selected);
    }
}
