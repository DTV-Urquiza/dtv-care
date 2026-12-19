//! Actualización de firmas ClamAV (`freshclam`), detección de dependencias y utilidades de comandos nativos.

use std::ffi::OsStr;
use std::fmt::Write as _;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::{DateTime, Local};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tauri::{AppHandle, Emitter, Manager};
use tauri_plugin_notification::NotificationExt;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::sync::mpsc;

use crate::branding;
use crate::optimizer;
use crate::security;
use crate::storage::{self, HistoryEntry};

/// Bandera de creación en Windows (`CREATE_NO_WINDOW`) para evitar ventanas de consola emergentes.
#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x08000000;

const CLAMAV_DB_DIR_NAME: &str = "clamav-db";
const FRESHCLAM_CONF_NAME: &str = "freshclam.conf";
#[cfg(target_os = "linux")]
const SYSTEM_CLAMAV_DB_DIR: &str = "/var/lib/clamav";
const EVENT_FRESHCLAM_PROGRESS: &str = "freshclam-progress";
const EVENT_APP_UPDATE_STATUS: &str = "app-update-status";
const EVENT_AUTOPILOT_STATUS: &str = "autopilot-status-changed";
const GITHUB_RELEASES_API_URL: &str =
    "https://api.github.com/repos/DTV-Urquiza/dtv-care/releases/latest";
const ALLOWED_GITHUB_HOSTS: &[&str] = &[
    "api.github.com",
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
];
const UPDATES_DIR_NAME: &str = "updates";
const HASH_IO_BUFFER_SIZE: usize = 64 * 1024;

/// Estado gestionado para evitar actualizaciones simultáneas de `freshclam`.
#[derive(Default)]
pub struct FreshclamState {
    /// Indica si hay una ejecución activa de `freshclam`.
    pub running: Arc<AtomicBool>,
}

/// Estado gestionado para evitar instalaciones simultáneas de dependencias del sistema.
#[derive(Default)]
pub struct DepInstallState {
    /// Indica si hay una instalación de componentes en curso.
    pub running: Arc<AtomicBool>,
}

struct RunningGuard(Arc<AtomicBool>);

impl Drop for RunningGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

/// Estado de disponibilidad de una herramienta externa requerida por DTV Care.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DependencyStatus {
    /// Identificador estable (`clamscan`, `freshclam`, `smartctl`).
    pub id: String,
    /// Nombre visible del binario.
    pub name: String,
    /// Función principal que desempeña en DTV Care.
    pub role: String,
    /// Indica si el binario fue localizado y respondió correctamente.
    pub installed: bool,
    /// Versión detectada o `"No disponible"`.
    pub version: String,
    /// Descripción legible para el usuario.
    pub detail: String,
    /// Ruta resuelta del binario si existe.
    pub binary_path: Option<String>,
}

/// Información de la base de firmas ClamAV almacenada localmente.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SignaturesInfo {
    /// Indica si existe al menos un archivo `.cvd` o `.cld` válido.
    pub available: bool,
    /// Versión numérica de firmas o `"Sin descargar"`.
    pub version: String,
    /// Fecha de última actualización formateada o estado pendiente.
    pub updated_at: String,
}

/// Informe completo de dependencias del sistema y estado actual de las firmas antivirus.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DependenciesReport {
    /// Lista de herramientas comprobadas (`clamscan`, `freshclam`, `smartctl`).
    pub dependencies: Vec<DependencyStatus>,
    /// Indica si existen firmas de virus listas para analizar (locales o respaldo del sistema).
    pub signatures_available: bool,
    /// Indica si la carpeta local `app_data_dir/clamav-db` contiene firmas propias.
    pub local_signatures_available: bool,
    /// Indica si en Linux se están usando las firmas de `/var/lib/clamav` como respaldo de solo lectura.
    pub using_system_fallback: bool,
    /// Versión actual de la base de firmas.
    pub signatures_version: String,
    /// Fecha formateada de la última actualización de firmas.
    pub signatures_updated_at: String,
    /// Ruta al directorio efectivo de firmas usado para escanear.
    pub database_dir: String,
    /// Ruta al archivo de configuración `app_data_dir/freshclam.conf`.
    pub freshclam_conf_path: String,
    /// Plataforma detectada (`linux`, `windows`, `macos`).
    pub platform: String,
}

/// Resultado de la instalación automática de componentes faltantes en Linux.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InstallDependenciesResult {
    /// Indica si todas las dependencias requeridas quedaron operativas tras la instalación.
    pub success: bool,
    /// Gestor de paquetes empleado (`apt-get`, `dnf`, `pacman`) si se ejecutó instalación.
    pub package_manager: Option<String>,
    /// Mensaje legible en español para mostrar al usuario.
    pub message: String,
    /// Estado actualizado de todas las dependencias tras volver a comprobarlas.
    pub report: DependenciesReport,
}

/// Evento emitido al frontend durante la ejecución de `freshclam`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FreshclamProgressEvent {
    /// Fase actual (`starting`, `downloading`, `completed`, `error`).
    pub stage: String,
    /// Porcentaje estimado de progreso (0-100).
    pub progress: u8,
    /// Mensaje descriptivo de la operación actual.
    pub message: String,
    /// Línea técnica reciente emitida por `freshclam`.
    pub log_line: Option<String>,
    /// Versión de firmas resultante al completar.
    pub signatures_version: Option<String>,
    /// Fecha de firmas resultante al completar.
    pub signatures_updated_at: Option<String>,
}

/// Crea un `std::process::Command` ocultando la ventana de consola en Windows.
pub fn new_std_command(program: &Path) -> std::process::Command {
    #[allow(unused_mut)]
    let mut cmd = std::process::Command::new(program);
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}

/// Crea un `tokio::process::Command` ocultando la ventana de consola en Windows.
pub fn new_tokio_command(program: &Path) -> tokio::process::Command {
    #[allow(unused_mut)]
    let mut cmd = tokio::process::Command::new(program);
    #[cfg(target_os = "windows")]
    {
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}

fn candidate_binary_names(name: &str) -> Vec<String> {
    #[cfg(target_os = "windows")]
    {
        if name.to_ascii_lowercase().ends_with(".exe") {
            vec![name.to_string()]
        } else {
            vec![format!("{name}.exe"), name.to_string()]
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        vec![name.to_string()]
    }
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn find_in_dir(dir: &Path, candidates: &[String]) -> Option<PathBuf> {
    for candidate in candidates {
        let full = dir.join(candidate);
        if is_executable_file(&full) {
            return Some(full);
        }
    }
    None
}

/// Resuelve un binario externo buscando primero en `resource_dir/bin/` y después en `PATH`.
pub fn resolve_binary(app: &AppHandle, name: &str) -> Option<PathBuf> {
    let candidates = candidate_binary_names(name);

    if let Ok(resource_dir) = app.path().resource_dir() {
        let bundled_bin_dir = resource_dir.join("bin");
        if let Some(found) = find_in_dir(&bundled_bin_dir, &candidates) {
            return Some(found);
        }
        // Respaldo por si Tauri empaqueta recursos en subcarpetas relativas
        if let Some(found) = find_in_dir(&resource_dir, &candidates) {
            return Some(found);
        }
    }

    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            if let Some(found) = find_in_dir(&dir, &candidates) {
                return Some(found);
            }
        }
    }

    #[cfg(unix)]
    {
        for fallback_dir in ["/usr/bin", "/usr/sbin", "/usr/local/bin"] {
            if let Some(found) = find_in_dir(Path::new(fallback_dir), &candidates) {
                return Some(found);
            }
        }
    }

    None
}

/// Devuelve el directorio local de firmas ClamAV (`app_data_dir/clamav-db`).
pub fn clamav_db_dir(app: &AppHandle) -> Result<PathBuf, String> {
    Ok(storage::app_data_dir(app)?.join(CLAMAV_DB_DIR_NAME))
}

/// Devuelve la ruta del archivo `freshclam.conf` dentro de `app_data_dir`.
pub fn freshclam_conf_path(app: &AppHandle) -> Result<PathBuf, String> {
    Ok(storage::app_data_dir(app)?.join(FRESHCLAM_CONF_NAME))
}

/// Genera una configuración mínima de `freshclam.conf` válida para usuarios sin privilegios.
pub fn build_freshclam_conf(db_dir: &Path) -> String {
    let db_str = db_dir.to_string_lossy();
    let db_line = if db_str.contains(' ') {
        format!("DatabaseDirectory \"{db_str}\"")
    } else {
        format!("DatabaseDirectory {db_str}")
    };
    format!(
        "# Configuración autogenerada por DTV Care\n\
         DatabaseMirror database.clamav.net\n\
         {db_line}\n\
         DNSDatabaseInfo current.cvd.clamav.net\n\
         ConnectTimeout 30\n\
         ReceiveTimeout 60\n\
         Checks 12\n"
    )
}

/// Garantiza que `app_data_dir/clamav-db` y `app_data_dir/freshclam.conf` existan y estén actualizados.
pub fn ensure_clamav_env(app: &AppHandle) -> Result<(PathBuf, PathBuf), String> {
    let db_dir = clamav_db_dir(app)?;
    fs::create_dir_all(&db_dir).map_err(|e| {
        format!(
            "No se pudo crear la carpeta de firmas ClamAV ({}): {e}",
            db_dir.display()
        )
    })?;

    let conf_path = freshclam_conf_path(app)?;
    let expected_content = build_freshclam_conf(&db_dir);
    let needs_write = match fs::read_to_string(&conf_path) {
        Ok(existing) => existing != expected_content,
        Err(_) => true,
    };

    if needs_write {
        fs::write(&conf_path, expected_content).map_err(|e| {
            format!(
                "No se pudo generar freshclam.conf en '{}': {e}",
                conf_path.display()
            )
        })?;
    }

    Ok((db_dir, conf_path))
}

fn is_non_empty_cvd_or_cld(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() || meta.len() == 0 {
        return false;
    }
    matches!(
        path.extension()
            .and_then(OsStr::to_str)
            .map(|s| s.to_ascii_lowercase())
            .as_deref(),
        Some("cvd") | Some("cld")
    )
}

/// Indica si el directorio de firmas contiene al menos una base `.cvd` o `.cld` no vacía.
pub fn has_clamav_database(db_dir: &Path) -> bool {
    let priority_files = [
        "main.cvd",
        "main.cld",
        "daily.cvd",
        "daily.cld",
        "bytecode.cvd",
        "bytecode.cld",
    ];
    if priority_files
        .iter()
        .any(|name| is_non_empty_cvd_or_cld(&db_dir.join(name)))
    {
        return true;
    }

    let Ok(entries) = fs::read_dir(db_dir) else {
        return false;
    };
    entries
        .flatten()
        .any(|entry| is_non_empty_cvd_or_cld(&entry.path()))
}

/// Resuelve la carpeta efectiva de firmas: prioriza `app_data_dir/clamav-db` y en Linux
/// usa `/var/lib/clamav` como respaldo de solo lectura si la local aún está vacía.
pub fn resolve_effective_db_dir(app: &AppHandle) -> Result<(PathBuf, bool), String> {
    let local_db = clamav_db_dir(app)?;
    if has_clamav_database(&local_db) {
        return Ok((local_db, false));
    }

    #[cfg(target_os = "linux")]
    {
        let system_db = Path::new(SYSTEM_CLAMAV_DB_DIR);
        if has_clamav_database(system_db) {
            return Ok((system_db.to_path_buf(), true));
        }
    }

    Ok((local_db, false))
}

fn parse_cvd_header_version(path: &Path) -> Option<(String, Option<String>)> {
    let mut file = fs::File::open(path).ok()?;
    let mut buf = [0u8; 512];
    let n = file.read(&mut buf).ok()?;
    let header = String::from_utf8_lossy(&buf[..n]);
    let line = header.lines().next()?;
    let parts: Vec<&str> = line.split(':').collect();
    if parts.len() >= 3 && parts[0].starts_with("ClamAV-VDB") {
        let version = parts[2].trim();
        let build_time = parts.get(1).map(|s| s.trim().to_string());
        if !version.is_empty() {
            return Some((version.to_string(), build_time));
        }
    }
    None
}

/// Lee la versión y fecha de las firmas locales en `app_data_dir/clamav-db`.
pub fn read_signatures_info(db_dir: &Path) -> SignaturesInfo {
    let priority_files = [
        "daily.cld",
        "daily.cvd",
        "main.cld",
        "main.cvd",
        "bytecode.cld",
        "bytecode.cvd",
    ];

    let mut chosen_path: Option<PathBuf> = None;
    for name in priority_files {
        let candidate = db_dir.join(name);
        if candidate.is_file() {
            chosen_path = Some(candidate);
            break;
        }
    }

    if chosen_path.is_none() {
        if let Ok(entries) = fs::read_dir(db_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_file()
                    && matches!(
                        p.extension().and_then(OsStr::to_str),
                        Some("cvd") | Some("cld")
                    )
                {
                    chosen_path = Some(p);
                    break;
                }
            }
        }
    }

    let Some(db_file) = chosen_path else {
        return SignaturesInfo {
            available: false,
            version: "Sin descargar".to_string(),
            updated_at: "Pendiente de descarga".to_string(),
        };
    };

    let (version, header_time) = parse_cvd_header_version(&db_file)
        .unwrap_or_else(|| ("Local".to_string(), None));

    let updated_at = fs::metadata(&db_file)
        .and_then(|m| m.modified())
        .ok()
        .map(|sys_time| {
            let dt: DateTime<Local> = sys_time.into();
            dt.format("%d/%m/%Y, %H:%M").to_string()
        })
        .or(header_time)
        .unwrap_or_else(|| "Disponible localmente".to_string());

    SignaturesInfo {
        available: true,
        version,
        updated_at,
    }
}

fn parse_version_token(raw: &str) -> String {
    let first_line = raw.lines().next().unwrap_or("").trim();
    for token in first_line.split_whitespace() {
        let cleaned = token.split('/').next().unwrap_or(token);
        let candidate = cleaned.trim_start_matches('v');
        if candidate.chars().next().is_some_and(|c| c.is_ascii_digit()) && candidate.contains('.') {
            return candidate.to_string();
        }
    }
    if first_line.is_empty() {
        "Detectado".to_string()
    } else {
        first_line.chars().take(24).collect()
    }
}

async fn probe_binary_version(
    app: &AppHandle,
    name: &str,
    freshclam_conf: Option<&Path>,
) -> (bool, String, Option<String>) {
    let Some(bin_path) = resolve_binary(app, name) else {
        return (false, "No disponible".to_string(), None);
    };

    let path_str = bin_path.to_string_lossy().to_string();
    let mut cmd = new_tokio_command(&bin_path);
    #[cfg(target_os = "windows")]
    if let Some(parent) = bin_path.parent() {
        cmd.current_dir(parent);
        let certs_dir = parent.join("certs");
        if certs_dir.is_dir() {
            cmd.env("CVD_CERTS_DIR", certs_dir);
        }
    }
    if let Some(conf) = freshclam_conf {
        cmd.arg(format!("--config-file={}", conf.display()));
    }
    cmd.arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let probe = tokio::time::timeout(Duration::from_secs(5), cmd.output()).await;
    match probe {
        Ok(Ok(output)) => {
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            let combined = if stdout.trim().is_empty() {
                stderr.as_ref()
            } else {
                stdout.as_ref()
            };
            let version = parse_version_token(combined);
            (true, version, Some(path_str))
        }
        Ok(Err(_)) | Err(_) => (true, "Detectado".to_string(), Some(path_str)),
    }
}

/// Comprueba las dependencias nativas (`clamscan`, `freshclam`, `smartctl`) y la fecha de firmas.
pub async fn check_dependencies(app: &AppHandle) -> Result<DependenciesReport, String> {
    let (local_db_dir, conf_path) = ensure_clamav_env(app)?;
    let (effective_db_dir, using_system_fallback) = resolve_effective_db_dir(app)?;
    let local_signatures_available = has_clamav_database(&local_db_dir);
    let sigs = read_signatures_info(&effective_db_dir);

    let (clam_ok, clam_ver, clam_path) = probe_binary_version(app, "clamscan", None).await;
    let (fresh_ok, fresh_ver, fresh_path) =
        probe_binary_version(app, "freshclam", Some(&conf_path)).await;
    let (smart_ok, smart_ver, smart_path) = probe_binary_version(app, "smartctl", None).await;

    let dependencies = vec![
        DependencyStatus {
            id: "clamscan".to_string(),
            name: "clamscan".to_string(),
            role: "Motor de análisis antivirus".to_string(),
            installed: clam_ok,
            version: clam_ver,
            detail: if !clam_ok {
                "No encontrado en recursos internos ni en el PATH del sistema.".to_string()
            } else if using_system_fallback {
                "Usando firmas del sistema (/var/lib/clamav) como respaldo de solo lectura mientras se sincroniza tu base local.".to_string()
            } else if sigs.available {
                "Listo para analizar archivos, descargas y memorias USB.".to_string()
            } else {
                "Motor detectado. Pulsa «Actualizar firmas» para descargar la base de virus."
                    .to_string()
            },
            binary_path: clam_path,
        },
        DependencyStatus {
            id: "freshclam".to_string(),
            name: "freshclam".to_string(),
            role: "Actualizador de firmas de virus".to_string(),
            installed: fresh_ok,
            version: fresh_ver,
            detail: if !fresh_ok {
                "No encontrado en recursos internos ni en el PATH del sistema.".to_string()
            } else if using_system_fallback {
                format!(
                    "Respaldo /var/lib/clamav v{} ({}). Sincronizando copia local en segundo plano.",
                    sigs.version, sigs.updated_at
                )
            } else if sigs.available {
                format!("Base de firmas v{} ({}).", sigs.version, sigs.updated_at)
            } else {
                "Configuración lista. Pendiente de primera descarga de firmas.".to_string()
            },
            binary_path: fresh_path,
        },
        DependencyStatus {
            id: "smartctl".to_string(),
            name: "smartctl".to_string(),
            role: "Lectura de salud física del disco (S.M.A.R.T.)".to_string(),
            installed: smart_ok,
            version: smart_ver,
            detail: if smart_ok {
                "Disponible para leer sensores físicos S.M.A.R.T. de discos.".to_string()
            } else {
                "No encontrado en recursos internos ni en el PATH del sistema.".to_string()
            },
            binary_path: smart_path,
        },
    ];

    Ok(DependenciesReport {
        dependencies,
        signatures_available: sigs.available,
        local_signatures_available,
        using_system_fallback,
        signatures_version: sigs.version,
        signatures_updated_at: sigs.updated_at,
        database_dir: effective_db_dir.to_string_lossy().to_string(),
        freshclam_conf_path: conf_path.to_string_lossy().to_string(),
        platform: std::env::consts::OS.to_string(),
    })
}

async fn pump_stream<R: AsyncRead + Unpin>(mut reader: R, tx: mpsc::Sender<String>) {
    let mut buf = [0u8; 2048];
    let mut pending: Vec<u8> = Vec::new();
    loop {
        match reader.read(&mut buf).await {
            Ok(0) => {
                if !pending.is_empty() {
                    let line = String::from_utf8_lossy(&pending).trim().to_string();
                    if !line.is_empty() {
                        let _ = tx.send(line).await;
                    }
                }
                break;
            }
            Ok(n) => {
                for &byte in &buf[..n] {
                    if byte == b'\n' || byte == b'\r' {
                        if !pending.is_empty() {
                            let line = String::from_utf8_lossy(&pending).trim().to_string();
                            pending.clear();
                            if !line.is_empty() && tx.send(line).await.is_err() {
                                return;
                            }
                        }
                    } else {
                        pending.push(byte);
                    }
                }
            }
            Err(_) => break,
        }
    }
}

fn parse_size_to_bytes(token: &str) -> Option<f64> {
    let trimmed = token.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    let (num_part, multiplier) = if let Some(n) = lower.strip_suffix("gib") {
        (n, 1024.0 * 1024.0 * 1024.0)
    } else if let Some(n) = lower.strip_suffix("mib") {
        (n, 1024.0 * 1024.0)
    } else if let Some(n) = lower.strip_suffix("kib") {
        (n, 1024.0)
    } else if let Some(n) = lower.strip_suffix("gb") {
        (n, 1000.0 * 1000.0 * 1000.0)
    } else if let Some(n) = lower.strip_suffix("mb") {
        (n, 1000.0 * 1000.0)
    } else if let Some(n) = lower.strip_suffix("kb") {
        (n, 1000.0)
    } else if let Some(n) = lower.strip_suffix('b') {
        (n, 1.0)
    } else {
        return None;
    };
    let val = num_part.trim().parse::<f64>().ok()?;
    if val >= 0.0 {
        Some(val * multiplier)
    } else {
        None
    }
}

fn extract_percent(line: &str) -> Option<u8> {
    if let Some(idx) = line.find('%') {
        let prefix = &line[..idx];
        let num_str: String = prefix
            .chars()
            .rev()
            .take_while(|c| c.is_ascii_digit() || *c == '.')
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        if let Ok(val) = num_str.parse::<f32>() {
            return Some(val.round().clamp(0.0, 100.0) as u8);
        }
    }

    // Formato ClamAV 1.4+: `Time: 1.4s, ETA: 25.5s [=> ] 1.20MiB/22.36MiB`
    for token in line.split_whitespace() {
        if let Some((done_str, total_str)) = token.split_once('/') {
            if let (Some(done), Some(total)) = (
                parse_size_to_bytes(done_str),
                parse_size_to_bytes(total_str),
            ) {
                if total > 0.0 {
                    let pct = ((done / total) * 100.0).round().clamp(0.0, 100.0) as u8;
                    return Some(pct);
                }
            }
        }
    }

    None
}

fn is_progress_bar_line(line: &str) -> bool {
    let trimmed = line.trim();
    trimmed.starts_with("Time:") && trimmed.contains("ETA:") && trimmed.contains('[')
}

fn emit_freshclam(app: &AppHandle, event: FreshclamProgressEvent) {
    let _ = app.emit(EVENT_FRESHCLAM_PROGRESS, event);
}

/// Ejecuta `freshclam` usando `app_data_dir/freshclam.conf` y emite progreso por eventos Tauri v2.
pub async fn run_freshclam_update(
    app: &AppHandle,
    state: &FreshclamState,
) -> Result<DependenciesReport, String> {
    if state
        .running
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Err("Ya hay una actualización de firmas en curso.".to_string());
    }
    let _guard = RunningGuard(Arc::clone(&state.running));

    let started = Instant::now();
    let (db_dir, conf_path) = ensure_clamav_env(app)?;

    let Some(freshclam_path) = resolve_binary(app, "freshclam") else {
        let msg = "No se encontró el binario 'freshclam' en recursos internos ni en PATH.";
        emit_freshclam(
            app,
            FreshclamProgressEvent {
                stage: "error".to_string(),
                progress: 0,
                message: msg.to_string(),
                log_line: Some(format!("[freshclam] ERROR: {msg}")),
                signatures_version: None,
                signatures_updated_at: None,
            },
        );
        return Err(msg.to_string());
    };

    emit_freshclam(
        app,
        FreshclamProgressEvent {
            stage: "starting".to_string(),
            progress: 5,
            message: "Conectando con los servidores oficiales de ClamAV...".to_string(),
            log_line: Some(format!(
                "[{}] freshclam --config-file=\"{}\" --datadir=\"{}\" --stdout",
                Local::now().format("%H:%M:%S"),
                conf_path.display(),
                db_dir.display()
            )),
            signatures_version: None,
            signatures_updated_at: None,
        },
    );

    let mut cmd = new_tokio_command(&freshclam_path);
    #[cfg(target_os = "windows")]
    if let Some(parent) = freshclam_path.parent() {
        cmd.current_dir(parent);
        let certs_dir = parent.join("certs");
        if certs_dir.is_dir() {
            cmd.env("CVD_CERTS_DIR", certs_dir);
        }
    }
    cmd.arg(format!("--config-file={}", conf_path.display()))
        .arg(format!("--datadir={}", db_dir.display()))
        .arg("--stdout")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn().map_err(|e| {
        let msg = format!("No se pudo iniciar freshclam: {e}");
        emit_freshclam(
            app,
            FreshclamProgressEvent {
                stage: "error".to_string(),
                progress: 0,
                message: msg.clone(),
                log_line: Some(format!("[freshclam] ERROR: {msg}")),
                signatures_version: None,
                signatures_updated_at: None,
            },
        );
        msg
    })?;

    let stdout = child.stdout.take();
    let stderr = child.stderr.take();

    let (tx, mut rx) = mpsc::channel::<String>(256);
    if let Some(out) = stdout {
        let tx_out = tx.clone();
        tauri::async_runtime::spawn(async move {
            pump_stream(out, tx_out).await;
        });
    }
    if let Some(err) = stderr {
        let tx_err = tx.clone();
        tauri::async_runtime::spawn(async move {
            pump_stream(err, tx_err).await;
        });
    }
    drop(tx);

    let mut progress: u8 = 10;
    let mut error_lines: Vec<String> = Vec::new();
    let mut last_progress_emit = Instant::now() - Duration::from_secs(1);

    while let Some(line) = rx.recv().await {
        let lower = line.to_ascii_lowercase();
        let is_bar = is_progress_bar_line(&line);

        if !is_bar
            && (lower.contains("error:")
                || lower.contains("can't ")
                || lower.contains("failed")
                || lower.contains("unable to"))
        {
            if error_lines.len() < 8 {
                error_lines.push(line.clone());
            }
        }

        if let Some(pct) = extract_percent(&line) {
            progress = progress.max(12 + ((pct as u16 * 82) / 100) as u8).min(95);
        } else if lower.contains("daily") {
            progress = progress.max(35);
        } else if lower.contains("main") {
            progress = progress.max(65);
        } else if lower.contains("bytecode") {
            progress = progress.max(85);
        } else if lower.contains("up-to-date") || lower.contains("updated") {
            progress = progress.max(92);
        }

        if is_bar && last_progress_emit.elapsed() < Duration::from_millis(150) {
            continue;
        }
        last_progress_emit = Instant::now();

        let friendly = if is_bar || lower.contains("downloading") || lower.contains("trying to retrieve") {
            "Descargando base de firmas antivirus..."
        } else if lower.contains("testing database") {
            "Verificando integridad de las firmas..."
        } else if lower.contains("up-to-date") {
            "Comprobando estado de firmas..."
        } else {
            "Sincronizando base de amenazas ClamAV..."
        };

        let log_line = if is_bar {
            None
        } else {
            Some(format!("[{}] {line}", Local::now().format("%H:%M:%S")))
        };

        emit_freshclam(
            app,
            FreshclamProgressEvent {
                stage: "downloading".to_string(),
                progress,
                message: friendly.to_string(),
                log_line,
                signatures_version: None,
                signatures_updated_at: None,
            },
        );
    }

    let status = child
        .wait()
        .await
        .map_err(|e| format!("Error esperando la finalización de freshclam: {e}"))?;

    if !status.success() {
        let detail = if error_lines.is_empty() {
            format!("freshclam finalizó con código {:?}", status.code())
        } else {
            error_lines.join(" | ")
        };
        emit_freshclam(
            app,
            FreshclamProgressEvent {
                stage: "error".to_string(),
                progress,
                message: format!("No se pudieron actualizar las firmas: {detail}"),
                log_line: Some(format!(
                    "[{}] freshclam error (código {:?}): {detail}",
                    Local::now().format("%H:%M:%S"),
                    status.code()
                )),
                signatures_version: None,
                signatures_updated_at: None,
            },
        );
        return Err(detail);
    }

    if !has_clamav_database(&db_dir) {
        let detail = format!(
            "freshclam finalizó sin errores, pero no se encontraron archivos .cvd/.cld válidos en '{}'.",
            db_dir.display()
        );
        emit_freshclam(
            app,
            FreshclamProgressEvent {
                stage: "error".to_string(),
                progress,
                message: detail.clone(),
                log_line: Some(format!("[{}] ERROR: {detail}", Local::now().format("%H:%M:%S"))),
                signatures_version: None,
                signatures_updated_at: None,
            },
        );
        return Err(detail);
    }

    let sigs = read_signatures_info(&db_dir);
    let elapsed_secs = started.elapsed().as_secs();
    let _ = storage::append_history(
        app,
        HistoryEntry {
            id: storage::new_uid("h-sigs"),
            date: storage::format_timestamp_es(),
            entry_type: "update".to_string(),
            title: "Actualización de firmas antivirus (freshclam)".to_string(),
            summary: format!(
                "Base ClamAV sincronizada (versión {} · {})",
                sigs.version, sigs.updated_at
            ),
            result: "emerald".to_string(),
            duration_label: storage::format_duration_es(elapsed_secs),
        },
    );

    emit_freshclam(
        app,
        FreshclamProgressEvent {
            stage: "completed".to_string(),
            progress: 100,
            message: format!("Firmas actualizadas (v{}).", sigs.version),
            log_line: Some(format!(
                "[{}] freshclam completado: firmas v{} ({})",
                Local::now().format("%H:%M:%S"),
                sigs.version,
                sigs.updated_at
            )),
            signatures_version: Some(sigs.version),
            signatures_updated_at: Some(sigs.updated_at),
        },
    );

    check_dependencies(app).await
}

/// Instala automáticamente `clamav` y `smartmontools` en Linux usando `pkexec` sin abrir terminal.
#[cfg(target_os = "linux")]
pub async fn install_missing_dependencies(
    app: &AppHandle,
    state: &DepInstallState,
) -> Result<InstallDependenciesResult, String> {
    if state
        .running
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Err("Ya hay una instalación de componentes en curso.".to_string());
    }
    let _guard = RunningGuard(Arc::clone(&state.running));

    let started = Instant::now();
    let initial_report = check_dependencies(app).await?;

    let has_clamscan = initial_report
        .dependencies
        .iter()
        .any(|d| d.id == "clamscan" && d.installed);
    let has_freshclam = initial_report
        .dependencies
        .iter()
        .any(|d| d.id == "freshclam" && d.installed);
    let has_smartctl = initial_report
        .dependencies
        .iter()
        .any(|d| d.id == "smartctl" && d.installed);

    let missing_clamav = !has_clamscan || !has_freshclam;
    let missing_smartctl = !has_smartctl;

    if !missing_clamav && !missing_smartctl {
        return Ok(InstallDependenciesResult {
            success: true,
            package_manager: None,
            message: "Todos los componentes (ClamAV y smartmontools) ya están instalados y operativos."
                .to_string(),
            report: initial_report,
        });
    }

    let pkexec_path = resolve_binary(app, "pkexec").ok_or_else(|| {
        "No se encontró 'pkexec' para solicitar permisos gráficos. Instala 'clamav' y 'smartmontools' desde el gestor de paquetes de tu distribución."
            .to_string()
    })?;

    let mut cmd = new_tokio_command(&pkexec_path);
    let pm_name: &'static str;

    if resolve_binary(app, "apt-get").is_some() {
        pm_name = "apt-get";
        let mut pkgs: Vec<&str> = Vec::new();
        if missing_clamav {
            pkgs.push("clamav");
            pkgs.push("clamav-freshclam");
        }
        if missing_smartctl {
            pkgs.push("smartmontools");
        }
        const ALLOWED_DEPS: &[&str] = &["clamav", "clamav-freshclam", "smartmontools"];
        if pkgs.iter().any(|p| !ALLOWED_DEPS.contains(p)) {
            return Err("Lista de paquetes de sistema no autorizada.".to_string());
        }
        // Script constante con argumentos posicionales separados: cero interpolación.
        cmd.arg("/bin/sh")
            .arg("-c")
            .arg("apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y -- \"$@\"")
            .arg("sh")
            .args(&pkgs);
    } else if resolve_binary(app, "dnf").is_some() {
        pm_name = "dnf";
        cmd.arg("dnf").arg("install").arg("-y").arg("--");
        if missing_clamav {
            cmd.arg("clamav").arg("clamav-freshclam");
        }
        if missing_smartctl {
            cmd.arg("smartmontools");
        }
    } else if resolve_binary(app, "pacman").is_some() {
        pm_name = "pacman";
        cmd.arg("pacman").arg("-Sy").arg("--noconfirm").arg("--needed").arg("--");
        if missing_clamav {
            cmd.arg("clamav");
        }
        if missing_smartctl {
            cmd.arg("smartmontools");
        }
    } else {
        return Err(
            "No se detectó un gestor de paquetes compatible (apt-get, dnf o pacman). Instala manualmente clamav y smartmontools."
                .to_string(),
        );
    }

    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let output = tokio::time::timeout(Duration::from_secs(600), cmd.output())
        .await
        .map_err(|_| {
            "Tiempo de espera agotado al instalar los componentes del sistema.".to_string()
        })?
        .map_err(|e| format!("No se pudo lanzar la instalación con pkexec: {e}"))?;

    if output.status.code() == Some(126) {
        return Err("Instalación cancelada: no se concedieron permisos de administrador.".to_string());
    }

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let detail = stderr
            .lines()
            .chain(stdout.lines())
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .last()
            .map(str::to_string)
            .unwrap_or_else(|| format!("código de salida {:?}", output.status.code()));
        return Err(format!(
            "No se pudieron instalar los componentes con {pm_name}: {detail}"
        ));
    }

    let updated_report = check_dependencies(app).await?;
    let all_installed = updated_report.dependencies.iter().all(|d| d.installed);
    let message = if all_installed {
        format!(
            "Componentes instalados correctamente con {pm_name}. DTV Care está listo."
        )
    } else {
        let missing_names: Vec<&str> = updated_report
            .dependencies
            .iter()
            .filter(|d| !d.installed)
            .map(|d| d.name.as_str())
            .collect();
        format!(
            "Instalación ejecutada con {pm_name}, pero siguen faltando: {}.",
            missing_names.join(", ")
        )
    };

    let _ = storage::append_history(
        app,
        HistoryEntry {
            id: storage::new_uid("h-deps"),
            date: storage::format_timestamp_es(),
            entry_type: "update".to_string(),
            title: "Instalación automática de componentes".to_string(),
            summary: message.clone(),
            result: if all_installed { "emerald" } else { "amber" }.to_string(),
            duration_label: storage::format_duration_es(started.elapsed().as_secs()),
        },
    );

    Ok(InstallDependenciesResult {
        success: all_installed,
        package_manager: Some(pm_name.to_string()),
        message,
        report: updated_report,
    })
}

/// Instala automáticamente `clamav` y `smartmontools` en Linux usando `pkexec` sin abrir terminal.
#[cfg(not(target_os = "linux"))]
pub async fn install_missing_dependencies(
    _app: &AppHandle,
    _state: &DepInstallState,
) -> Result<InstallDependenciesResult, String> {
    Err(
        "La instalación automática de paquetes del sistema solo aplica en Linux. En Windows los componentes vienen incluidos con el instalador oficial de DTV Care."
            .to_string(),
    )
}

/// Estado gestionado del autoactualizador seguro verificado por SHA-256.
#[derive(Default)]
pub struct AppUpdateState {
    pub downloading: Arc<AtomicBool>,
    pub latest_info: Arc<Mutex<Option<AppReleaseInfo>>>,
    pub verified_installer_path: Arc<Mutex<Option<PathBuf>>>,
    pub verified_sha256: Arc<Mutex<Option<String>>>,
    pub pending_install_on_exit: Arc<AtomicBool>,
}

impl AppUpdateState {
    /// Devuelve una instantánea del último estado conocido de actualización.
    pub fn snapshot(&self) -> Option<AppReleaseInfo> {
        self.latest_info.lock().ok().and_then(|g| g.clone())
    }

    fn store(&self, info: &AppReleaseInfo) {
        if let Ok(mut g) = self.latest_info.lock() {
            *g = Some(info.clone());
        }
    }
}

/// Asset publicado en una Release de GitHub.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct GithubAsset {
    pub name: String,
    pub browser_download_url: String,
    #[serde(default)]
    pub size: u64,
}

/// Resultado de consultar la última versión publicada en GitHub Releases y estado de verificación SHA-256.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppReleaseInfo {
    /// Versión actualmente instalada en DTV Care.
    pub current_version: String,
    /// Última versión detectada en GitHub Releases (sin prefijo `v`).
    pub latest_version: String,
    /// Indica si existe una versión más nueva disponible.
    pub update_available: bool,
    /// Enlace directo a la página de releases en GitHub.
    pub release_url: String,
    /// Título o nombre descriptivo de la publicación, si existe.
    pub release_name: Option<String>,
    /// Fecha de publicación devuelta por GitHub.
    pub published_at: Option<String>,
    /// Extracto corto de las notas de lanzamiento.
    pub notes_preview: Option<String>,
    /// Mensaje legible en español para mostrar al usuario.
    pub status_message: String,
    /// Nombre del instalador seleccionado para esta plataforma.
    pub installer_name: Option<String>,
    /// URL HTTPS del instalador oficial en GitHub Releases.
    pub installer_url: Option<String>,
    /// URL HTTPS de `SHA256SUMS.txt` de la misma Release.
    pub checksums_url: Option<String>,
    /// Tamaño esperado en bytes del instalador.
    pub installer_size_bytes: Option<u64>,
    /// Ruta local del instalador ya descargado y verificado por SHA-256.
    pub downloaded_path: Option<String>,
    /// Hash SHA-256 verificado byte a byte.
    pub verified_sha256: Option<String>,
    /// Estado actual: `"up_to_date"`, `"available"`, `"downloading"`, `"ready"`, `"failed"`, `"installed"`.
    pub update_status: String,
    /// Indica si se aplicará silenciosamente al cerrar la aplicación (Windows NSIS).
    pub pending_install_on_exit: bool,
}

#[derive(Debug, Deserialize)]
struct GithubLatestRelease {
    tag_name: String,
    html_url: Option<String>,
    name: Option<String>,
    body: Option<String>,
    published_at: Option<String>,
    #[serde(default)]
    assets: Vec<GithubAsset>,
}

fn normalize_semver(raw: &str) -> String {
    raw.trim()
        .trim_start_matches('v')
        .trim_start_matches('V')
        .to_string()
}

fn parse_semver_tuple(ver: &str) -> (u64, u64, u64) {
    let core = ver
        .trim()
        .trim_start_matches('v')
        .trim_start_matches('V')
        .split(['-', '+'])
        .next()
        .unwrap_or("");
    let mut parts = core.split('.');
    let major = parts.next().and_then(|p| p.parse::<u64>().ok()).unwrap_or(0);
    let minor = parts.next().and_then(|p| p.parse::<u64>().ok()).unwrap_or(0);
    let patch = parts.next().and_then(|p| p.parse::<u64>().ok()).unwrap_or(0);
    (major, minor, patch)
}

/// Compara dos versiones semánticas y devuelve `true` si `latest` es mayor que `current`.
pub fn is_newer_semver(current: &str, latest: &str) -> bool {
    parse_semver_tuple(latest) > parse_semver_tuple(current)
}

/// Selecciona el instalador exacto de la plataforma actual entre los assets de GitHub Releases.
pub fn select_platform_asset<'a>(
    assets: &'a [GithubAsset],
    os: &str,
    linux_kind: &str,
) -> Option<&'a GithubAsset> {
    match os {
        "windows" => assets
            .iter()
            .find(|a| {
                let n = a.name.to_ascii_lowercase();
                n.ends_with(".exe") && n.contains("setup")
            })
            .or_else(|| assets.iter().find(|a| a.name.to_ascii_lowercase().ends_with(".exe")))
            .or_else(|| assets.iter().find(|a| a.name.to_ascii_lowercase().ends_with(".msi"))),
        "linux" => match linux_kind {
            "appimage" => assets
                .iter()
                .find(|a| a.name.to_ascii_lowercase().ends_with(".appimage")),
            "rpm" => assets
                .iter()
                .find(|a| a.name.to_ascii_lowercase().ends_with(".rpm"))
                .or_else(|| assets.iter().find(|a| a.name.to_ascii_lowercase().ends_with(".appimage"))),
            _ => assets
                .iter()
                .find(|a| a.name.to_ascii_lowercase().ends_with(".deb"))
                .or_else(|| assets.iter().find(|a| a.name.to_ascii_lowercase().ends_with(".appimage"))),
        },
        _ => None,
    }
}

fn detect_linux_install_kind() -> &'static str {
    if std::env::var_os("APPIMAGE").is_some() {
        return "appimage";
    }
    if Path::new("/etc/fedora-release").exists() || Path::new("/usr/bin/dnf").exists() {
        return "rpm";
    }
    if Path::new("/usr/bin/apt-get").exists() {
        return "deb";
    }
    "appimage"
}

fn find_checksums_asset(assets: &[GithubAsset]) -> Option<&GithubAsset> {
    assets
        .iter()
        .find(|a| a.name.eq_ignore_ascii_case("SHA256SUMS.txt"))
}

/// Extrae el hash SHA-256 hexadecimal (64 chars) correspondiente a `filename` en `SHA256SUMS.txt`.
pub fn parse_sha256sums(content: &str, filename: &str) -> Option<String> {
    let target = filename.trim();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(hash) = parts.next() else {
            continue;
        };
        let Some(raw_name) = parts.next() else {
            continue;
        };
        let cleaned_name = raw_name.trim_start_matches('*').trim_start_matches("./");
        let base_name = Path::new(cleaned_name)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(cleaned_name);
        if hash.len() == 64
            && hash.bytes().all(|b| b.is_ascii_hexdigit())
            && (cleaned_name == target || base_name == target)
        {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Calcula y verifica byte a byte el SHA-256 de un archivo descargado.
/// Si no coincide o está corrupto, **borra el archivo inmediatamente** y devuelve un error de seguridad.
pub fn verify_file_sha256(path: &Path, expected_hex: &str) -> Result<String, String> {
    let expected = expected_hex.trim().to_ascii_lowercase();
    if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
        let _ = fs::remove_file(path);
        return Err("El hash SHA-256 de referencia en SHA256SUMS.txt es inválido. Descarga eliminada por seguridad.".to_string());
    }

    let computed = (|| -> Result<String, String> {
        let _meta = security::assert_regular_non_symlink(path)?;
        let mut file = fs::File::open(path).map_err(|e| {
            format!(
                "No se pudo abrir el instalador '{}' para verificar integridad: {e}",
                path.display()
            )
        })?;
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; HASH_IO_BUFFER_SIZE];
        loop {
            let n = file
                .read(&mut buf)
                .map_err(|e| format!("Error leyendo instalador durante verificación SHA-256: {e}"))?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        Ok(bytes_to_hex(&hasher.finalize()))
    })();

    let actual = match computed {
        Ok(hash) => hash,
        Err(err) => {
            let _ = fs::remove_file(path);
            return Err(err);
        }
    };

    if !security::constant_time_eq(actual.as_bytes(), expected.as_bytes()) {
        let _ = fs::remove_file(path);
        return Err(
            "ALERTA DE SEGURIDAD: La verificación SHA-256 del instalador descargado NO coincide con SHA256SUMS.txt. El archivo ha sido eliminado automáticamente y la actualización fue cancelada."
                .to_string(),
        );
    }

    Ok(actual)
}

/// Parsea el JSON de la API de GitHub Releases y construye `AppReleaseInfo`.
pub fn parse_github_release_json(body: &str, current_version: &str) -> Result<AppReleaseInfo, String> {
    let rel: GithubLatestRelease = serde_json::from_str(body)
        .map_err(|e| format!("Respuesta JSON inválida desde GitHub Releases: {e}"))?;

    let latest_version = normalize_semver(&rel.tag_name);
    let current_norm = normalize_semver(current_version);
    let update_available = is_newer_semver(&current_norm, &latest_version);

    let release_url = rel
        .html_url
        .filter(|u| security::validate_https_url(u, &["github.com"]).is_ok())
        .unwrap_or_else(|| format!("{}/releases", branding::REPOSITORY_URL));

    let notes_preview = rel.body.and_then(|text| {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            None
        } else {
            let preview: String = trimmed.chars().take(240).collect();
            Some(if trimmed.chars().count() > 240 {
                format!("{preview}…")
            } else {
                preview
            })
        }
    });

    let os = std::env::consts::OS;
    let linux_kind = if os == "linux" {
        detect_linux_install_kind()
    } else {
        ""
    };
    let chosen_asset = select_platform_asset(&rel.assets, os, linux_kind);
    let checksums_asset = find_checksums_asset(&rel.assets);

    let status_message = if update_available {
        format!(
            "Hay una nueva versión disponible: {} v{latest_version} (instalada: v{current_norm}).",
            branding::APP_NAME
        )
    } else {
        format!(
            "Tienes instalada la última versión estable ({} v{current_norm}).",
            branding::APP_NAME
        )
    };

    Ok(AppReleaseInfo {
        current_version: current_norm,
        latest_version,
        update_available,
        release_url,
        release_name: rel.name.filter(|n| !n.trim().is_empty()),
        published_at: rel.published_at,
        notes_preview,
        status_message,
        installer_name: chosen_asset.map(|a| a.name.clone()),
        installer_url: chosen_asset
            .filter(|a| security::validate_https_url(&a.browser_download_url, ALLOWED_GITHUB_HOSTS).is_ok())
            .map(|a| a.browser_download_url.clone()),
        checksums_url: checksums_asset
            .filter(|a| security::validate_https_url(&a.browser_download_url, ALLOWED_GITHUB_HOSTS).is_ok())
            .map(|a| a.browser_download_url.clone()),
        installer_size_bytes: chosen_asset.map(|a| a.size),
        downloaded_path: None,
        verified_sha256: None,
        update_status: if update_available {
            "available".to_string()
        } else {
            "up_to_date".to_string()
        },
        pending_install_on_exit: false,
    })
}

fn build_github_http_client(timeout_secs: u64) -> Result<reqwest::Client, String> {
    let policy = reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= 5 {
            return attempt.error("Demasiadas redirecciones descargando actualización.");
        }
        let target = attempt.url().as_str();
        if security::validate_https_url(target, ALLOWED_GITHUB_HOSTS).is_ok() {
            attempt.follow()
        } else {
            attempt.error("Redirección bloqueada: dominio fuera de la lista blanca oficial de GitHub.")
        }
    });

    reqwest::Client::builder()
        .timeout(Duration::from_secs(timeout_secs))
        .redirect(policy)
        .user_agent(format!("DTV-Care/{}", branding::APP_VERSION))
        .build()
        .map_err(|e| format!("No se pudo inicializar cliente HTTPS seguro: {e}"))
}

/// Devuelve `app_data_dir/updates` con permisos privados `0o700` en Linux.
pub fn updates_dir(app: &AppHandle) -> Result<PathBuf, String> {
    let dir = storage::app_data_dir(app)?.join(UPDATES_DIR_NAME);
    security::enforce_private_dir(&dir)?;
    Ok(dir)
}

fn emit_app_update(app: &AppHandle, info: &AppReleaseInfo) {
    let _ = app.emit(EVENT_APP_UPDATE_STATUS, info.clone());
}

/// Consulta la API HTTPS oficial de GitHub Releases de `DTV-Urquiza/dtv-care`.
pub async fn check_app_release(app: &AppHandle) -> Result<AppReleaseInfo, String> {
    security::validate_https_url(GITHUB_RELEASES_API_URL, ALLOWED_GITHUB_HOSTS)?;
    let client = build_github_http_client(15)?;
    let resp = client
        .get(GITHUB_RELEASES_API_URL)
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
        .map_err(|e| format!("No se pudo conectar con GitHub Releases: {e}"))?;

    let status_code = resp.status().as_u16();
    let parsed = match status_code {
        200 => {
            let body = resp
                .text()
                .await
                .map_err(|e| format!("Error leyendo respuesta de GitHub Releases: {e}"))?;
            parse_github_release_json(&body, branding::APP_VERSION)?
        }
        404 => AppReleaseInfo {
            current_version: normalize_semver(branding::APP_VERSION),
            latest_version: normalize_semver(branding::APP_VERSION),
            update_available: false,
            release_url: format!("{}/releases", branding::REPOSITORY_URL),
            release_name: None,
            published_at: None,
            notes_preview: None,
            status_message: format!(
                "No hay publicaciones más recientes en GitHub Releases (instalada: {} v{}).",
                branding::APP_NAME,
                branding::APP_VERSION
            ),
            installer_name: None,
            installer_url: None,
            checksums_url: None,
            installer_size_bytes: None,
            downloaded_path: None,
            verified_sha256: None,
            update_status: "up_to_date".to_string(),
            pending_install_on_exit: false,
        },
        403 | 429 => {
            return Err(
                "GitHub alcanzó temporalmente el límite de consultas públicas. Inténtalo de nuevo más tarde."
                    .to_string(),
            );
        }
        other => {
            return Err(format!("GitHub Releases respondió con código HTTP {other}."));
        }
    };

    if let Some(state) = app.try_state::<AppUpdateState>() {
        let mut merged = parsed.clone();
        if let Some(prev) = state.snapshot() {
            if prev.latest_version == merged.latest_version && prev.update_status == "ready" {
                merged.downloaded_path = prev.downloaded_path;
                merged.verified_sha256 = prev.verified_sha256;
                merged.update_status = prev.update_status;
                merged.pending_install_on_exit = prev.pending_install_on_exit;
                merged.status_message = prev.status_message;
            }
        }
        state.store(&merged);
        emit_app_update(app, &merged);
        return Ok(merged);
    }

    Ok(parsed)
}

async fn download_https_file_to(
    client: &reqwest::Client,
    url: &str,
    dest: &Path,
    max_bytes: u64,
) -> Result<(), String> {
    security::validate_https_url(url, ALLOWED_GITHUB_HOSTS)?;
    if security::has_path_traversal(dest) {
        return Err("Ruta de descarga inválida.".to_string());
    }
    if let Ok(meta) = fs::symlink_metadata(dest) {
        if meta.file_type().is_symlink() {
            return Err("Destino de descarga bloqueado por ser un enlace simbólico.".to_string());
        }
        let _ = fs::remove_file(dest);
    }

    let mut resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| format!("Error descargando desde GitHub: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!(
            "Descarga rechazada por GitHub (HTTP {}).",
            resp.status().as_u16()
        ));
    }

    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(dest)
        .map_err(|e| format!("No se pudo crear archivo de actualización '{}': {e}", dest.display()))?;

    let mut total: u64 = 0;
    let dl_res = async {
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| format!("Error recibiendo datos de actualización: {e}"))?
        {
            total = total.saturating_add(chunk.len() as u64);
            if total > max_bytes {
                return Err("El archivo descargado supera el tamaño máximo permitido (300 MB).".to_string());
            }
            file.write_all(&chunk)
                .map_err(|e| format!("Error guardando instalador descargado: {e}"))?;
        }
        file.sync_all()
            .map_err(|e| format!("Error sincronizando instalador en disco: {e}"))?;
        Ok::<(), String>(())
    }
    .await;

    if let Err(err) = dl_res {
        let _ = fs::remove_file(dest);
        return Err(err);
    }
    let _ = security::enforce_private_file(dest);
    Ok(())
}

/// Descarga el instalador correspondiente junto a `SHA256SUMS.txt` y verifica el hash SHA-256 byte a byte.
pub async fn download_and_verify_app_update(
    app: &AppHandle,
    state: &AppUpdateState,
) -> Result<AppReleaseInfo, String> {
    if state
        .downloading
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Err("Ya hay una descarga de actualización en curso.".to_string());
    }
    let _guard = RunningGuard(Arc::clone(&state.downloading));

    let mut info = match state.snapshot() {
        Some(existing) if existing.update_available => existing,
        _ => check_app_release(app).await?,
    };

    if !info.update_available {
        return Ok(info);
    }

    let installer_name = info.installer_name.clone().ok_or_else(|| {
        "Esta release no incluye un instalador automático compatible con tu sistema operativo."
            .to_string()
    })?;
    if !security::is_valid_safe_filename(&installer_name) {
        return Err("Nombre de instalador remoto inválido o inseguro.".to_string());
    }
    let installer_url = info
        .installer_url
        .clone()
        .ok_or_else(|| "La URL del instalador no pasó la validación HTTPS de GitHub.".to_string())?;
    let checksums_url = info.checksums_url.clone().ok_or_else(|| {
        "La release no incluye SHA256SUMS.txt. Por seguridad se requiere verificación SHA-256 antes de instalar."
            .to_string()
    })?;

    info.update_status = "downloading".to_string();
    info.status_message = format!(
        "Descargando {installer_name} y verificando integridad SHA-256..."
    );
    state.store(&info);
    emit_app_update(app, &info);

    let dir = updates_dir(app)?;
    let sums_path = dir.join("SHA256SUMS.txt");
    let installer_path = dir.join(&installer_name);
    let client = build_github_http_client(180)?;

    if let Err(err) = download_https_file_to(&client, &checksums_url, &sums_path, 1024 * 1024).await {
        info.update_status = "failed".to_string();
        info.status_message = err.clone();
        state.store(&info);
        emit_app_update(app, &info);
        return Err(err);
    }

    let sums_content = fs::read_to_string(&sums_path)
        .map_err(|e| format!("No se pudo leer SHA256SUMS.txt: {e}"))?;
    let Some(expected_hash) = parse_sha256sums(&sums_content, &installer_name) else {
        let _ = fs::remove_file(&sums_path);
        let msg = format!(
            "SHA256SUMS.txt no contiene el hash de '{installer_name}'. Actualización abortada por seguridad."
        );
        info.update_status = "failed".to_string();
        info.status_message = msg.clone();
        state.store(&info);
        emit_app_update(app, &info);
        return Err(msg);
    };

    if let Err(err) =
        download_https_file_to(&client, &installer_url, &installer_path, 300 * 1024 * 1024).await
    {
        info.update_status = "failed".to_string();
        info.status_message = err.clone();
        state.store(&info);
        emit_app_update(app, &info);
        return Err(err);
    }

    let verified_hex = match verify_file_sha256(&installer_path, &expected_hash) {
        Ok(hex) => hex,
        Err(sec_err) => {
            let _ = storage::append_history(
                app,
                HistoryEntry {
                    id: storage::new_uid("h-upd-sec"),
                    date: storage::format_timestamp_es(),
                    entry_type: "update".to_string(),
                    title: "Actualización bloqueada por seguridad (SHA-256)".to_string(),
                    summary: sec_err.clone(),
                    result: "rose".to_string(),
                    duration_label: "< 1 s".to_string(),
                },
            );
            info.update_status = "failed".to_string();
            info.status_message = sec_err.clone();
            state.store(&info);
            emit_app_update(app, &info);
            return Err(sec_err);
        }
    };

    if let Ok(mut p) = state.verified_installer_path.lock() {
        *p = Some(installer_path.clone());
    }
    if let Ok(mut h) = state.verified_sha256.lock() {
        *h = Some(verified_hex.clone());
    }

    #[cfg(target_os = "windows")]
    let auto_exit_install = {
        let s = storage::load_settings(app).unwrap_or_default();
        let enabled = (s.autopilot_enabled || s.auto_update_app)
            && installer_name.to_ascii_lowercase().ends_with(".exe");
        state.pending_install_on_exit.store(enabled, Ordering::SeqCst);
        enabled
    };
    #[cfg(not(target_os = "windows"))]
    let auto_exit_install = false;

    info.downloaded_path = Some(installer_path.to_string_lossy().to_string());
    info.verified_sha256 = Some(verified_hex);
    info.update_status = "ready".to_string();
    info.pending_install_on_exit = auto_exit_install;
    info.status_message = if auto_exit_install {
        format!(
            "DTV Care v{} descargada y verificada por SHA-256. Se instalará al cerrar o al pulsar «Actualizar ahora».",
            info.latest_version
        )
    } else {
        format!(
            "DTV Care v{} descargada y verificada por SHA-256. Lista para instalar en 1 clic.",
            info.latest_version
        )
    };

    state.store(&info);
    emit_app_update(app, &info);
    Ok(info)
}

/// Aplica una actualización previamente descargada y **re-verificada** por SHA-256 antes de ejecutar.
pub async fn apply_verified_update(
    app: &AppHandle,
    state: &AppUpdateState,
    relaunch: bool,
) -> Result<String, String> {
    let path = state
        .verified_installer_path
        .lock()
        .ok()
        .and_then(|g| g.clone())
        .ok_or_else(|| "Primero descarga y verifica la actualización.".to_string())?;
    let expected_hash = state
        .verified_sha256
        .lock()
        .ok()
        .and_then(|g| g.clone())
        .ok_or_else(|| "Falta el hash SHA-256 verificado del instalador.".to_string())?;

    // Re-verificación estricta justo antes de ejecutar (mitiga TOCTOU).
    verify_file_sha256(&path, &expected_hash)?;

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    #[cfg(target_os = "windows")]
    {
        if file_name.ends_with(".exe") {
            state.pending_install_on_exit.store(false, Ordering::SeqCst);
            let current_exe = std::env::current_exe().ok();
            if relaunch {
                let mut cmd = new_std_command(Path::new("powershell.exe"));
                cmd.env("DTV_UPDATER_EXE", &path);
                if let Some(cur) = current_exe {
                    cmd.env("DTV_APP_EXE", cur);
                }
                cmd.args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-WindowStyle",
                    "Hidden",
                    "-Command",
                    "Start-Sleep -Seconds 1; $p = Start-Process -FilePath $env:DTV_UPDATER_EXE -ArgumentList '/S' -Wait -PassThru; if ($p.ExitCode -eq 0 -and $env:DTV_APP_EXE -and (Test-Path $env:DTV_APP_EXE)) { Start-Process -FilePath $env:DTV_APP_EXE }",
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
                cmd.spawn()
                    .map_err(|e| format!("No se pudo lanzar el instalador NSIS: {e}"))?;
                app.exit(0);
                return Ok("Instalando actualización verificada y relanzando DTV Care...".to_string());
            } else {
                let mut cmd = new_std_command(&path);
                cmd.arg("/S")
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null());
                cmd.spawn()
                    .map_err(|e| format!("No se pudo lanzar el instalador NSIS: {e}"))?;
                return Ok("Instalación silenciosa iniciada.".to_string());
            }
        } else if file_name.ends_with(".msi") {
            let mut cmd = new_std_command(Path::new("msiexec.exe"));
            cmd.args(["/i"])
                .arg(&path)
                .args(["/qn", "/norestart"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            cmd.spawn()
                .map_err(|e| format!("No se pudo lanzar msiexec: {e}"))?;
            if relaunch {
                app.exit(0);
            }
            return Ok("Instalación silenciosa MSI iniciada.".to_string());
        }
        return Err("Formato de instalador no compatible en Windows.".to_string());
    }

    #[cfg(not(target_os = "windows"))]
    {
        let _ = relaunch;
        if file_name.ends_with(".appimage") {
            let target_str = std::env::var("APPIMAGE").map_err(|_| {
                "No se detectó la ruta de ejecución del AppImage actual.".to_string()
            })?;
            let target_path = PathBuf::from(&target_str);
            if security::has_path_traversal(&target_path) {
                return Err("Ruta de AppImage actual inválida.".to_string());
            }
            let backup_path = target_path.with_extension("AppImage.bak");
            let staged_path = target_path.with_extension("AppImage.new");
            fs::copy(&target_path, &backup_path)
                .map_err(|e| format!("No se pudo crear copia de respaldo del AppImage: {e}"))?;
            fs::copy(&path, &staged_path)
                .map_err(|e| format!("No se pudo preparar la nueva versión AppImage: {e}"))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&staged_path, fs::Permissions::from_mode(0o755));
            }
            if let Err(err) = fs::rename(&staged_path, &target_path) {
                let _ = fs::remove_file(&staged_path);
                let _ = fs::rename(&backup_path, &target_path);
                return Err(format!("No se pudo reemplazar el AppImage de forma atómica: {err}"));
            }
            let _ = storage::append_history(
                app,
                HistoryEntry {
                    id: storage::new_uid("h-upd-app"),
                    date: storage::format_timestamp_es(),
                    entry_type: "update".to_string(),
                    title: "Actualización de DTV Care aplicada (AppImage)".to_string(),
                    summary: "Instalador verificado por SHA-256 aplicado con copia de respaldo.".to_string(),
                    result: "emerald".to_string(),
                    duration_label: "< 1 s".to_string(),
                },
            );
            return Ok(
                "Actualización verificada aplicada con copia de respaldo (.bak). Reinicia DTV Care para usar la nueva versión."
                    .to_string(),
            );
        }

        let pkexec = resolve_binary(app, "pkexec").ok_or_else(|| {
            "No se encontró 'pkexec' para instalar el paquete de forma gráfica.".to_string()
        })?;
        let mut cmd = new_tokio_command(&pkexec);
        if file_name.ends_with(".rpm") {
            let dnf = resolve_binary(app, "dnf")
                .or_else(|| resolve_binary(app, "dnf5"))
                .ok_or_else(|| "No se encontró 'dnf' para instalar el paquete .rpm.".to_string())?;
            cmd.arg(dnf).args(["install", "-y", "--"]).arg(&path);
        } else if file_name.ends_with(".deb") {
            let apt = resolve_binary(app, "apt-get")
                .ok_or_else(|| "No se encontró 'apt-get' para instalar el paquete .deb.".to_string())?;
            cmd.arg(apt).args(["install", "-y", "--"]).arg(&path);
        } else {
            return Err("Formato de paquete Linux no compatible para instalación en 1 clic.".to_string());
        }

        let out = tokio::time::timeout(Duration::from_secs(300), cmd.output())
            .await
            .map_err(|_| "Tiempo agotado instalando la actualización.".to_string())?
            .map_err(|e| format!("No se pudo ejecutar pkexec: {e}"))?;
        if out.status.code() == Some(126) {
            return Err("Actualización cancelada por el usuario.".to_string());
        }
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(format!("No se pudo instalar la actualización: {err}"));
        }
        Ok("Actualización verificada e instalada correctamente. Reinicia DTV Care para aplicar los cambios.".to_string())
    }
}

/// Si en Windows hay una actualización verificada por SHA-256 pendiente, lanza su instalación silenciosa al salir.
pub fn trigger_pending_update_on_exit(app: &AppHandle) {
    #[cfg(target_os = "windows")]
    {
        let settings = storage::load_settings(app).unwrap_or_default();
        if !(settings.autopilot_enabled || settings.auto_update_app) {
            return;
        }
        let Some(state) = app.try_state::<AppUpdateState>() else {
            return;
        };
        if !state.pending_install_on_exit.swap(false, Ordering::SeqCst) {
            return;
        }
        let path_opt = state.verified_installer_path.lock().ok().and_then(|g| g.clone());
        let hash_opt = state.verified_sha256.lock().ok().and_then(|g| g.clone());
        if let (Some(path), Some(hash)) = (path_opt, hash_opt) {
            if verify_file_sha256(&path, &hash).is_ok()
                && path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.to_ascii_lowercase().ends_with(".exe"))
            {
                let mut cmd = new_std_command(&path);
                cmd.arg("/S")
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null());
                let _ = cmd.spawn();
            }
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = app;
    }
}

/// Inicia los planificadores en segundo plano del Piloto Automático:
/// - Firmas ClamAV: espera 30 s tras arrancar y repite cada 6 horas.
/// - Actualizaciones de DTV Care (SHA-256): espera 45 s tras arrancar y repite cada 12 horas.
/// - Mantenimiento semanal seguro: comprueba tras 90 s y cada 6 horas si han pasado >= 7 días.
pub fn start_autopilot_schedulers(app: AppHandle) {
    // 1. Actualización silenciosa de firmas ClamAV (30 s + cada 6 h)
    let app_sigs = app.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(Duration::from_secs(30)).await;
        loop {
            let settings = storage::load_settings(&app_sigs).unwrap_or_default();
            if settings.eula_accepted && (settings.autopilot_enabled || settings.auto_update_signatures) {
                if let Some(fc_state) = app_sigs.try_state::<FreshclamState>() {
                    if !fc_state.running.load(Ordering::SeqCst) {
                        let _ = run_freshclam_update(&app_sigs, &fc_state).await;
                    }
                }
            }
            tokio::time::sleep(Duration::from_secs(6 * 3600)).await;
        }
    });

    // 2. Comprobación y descarga verificada SHA-256 de DTV Care (45 s + cada 12 h)
    let app_rel = app.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(Duration::from_secs(45)).await;
        loop {
            let settings = storage::load_settings(&app_rel).unwrap_or_default();
            if settings.eula_accepted && (settings.autopilot_enabled || settings.auto_update_app) {
                if let Ok(info) = check_app_release(&app_rel).await {
                    if info.update_available
                        && info.checksums_url.is_some()
                        && info.installer_url.is_some()
                    {
                        if let Some(upd_state) = app_rel.try_state::<AppUpdateState>() {
                            match download_and_verify_app_update(&app_rel, &upd_state).await {
                                Ok(ready) if settings.notifications_enabled => {
                                    let _ = app_rel
                                        .notification()
                                        .builder()
                                        .title("DTV Care — Actualización segura lista")
                                        .body(format!(
                                            "Nueva versión v{} descargada y verificada por SHA-256.",
                                            ready.latest_version
                                        ))
                                        .show();
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
            tokio::time::sleep(Duration::from_secs(12 * 3600)).await;
        }
    });

    // 3. Mantenimiento semanal automático (90 s + revisión cada 6 h)
    let app_maint = app;
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(Duration::from_secs(90)).await;
        loop {
            if let Ok(Some(summary)) = optimizer::run_weekly_auto_maintenance(&app_maint, false).await {
                let _ = app_maint.emit(EVENT_AUTOPILOT_STATUS, summary);
            }
            tokio::time::sleep(Duration::from_secs(6 * 3600)).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_semver_versions_properly() {
        assert!(is_newer_semver("1.0.0", "1.0.1"));
        assert!(is_newer_semver("1.0.0", "v1.1.0"));
        assert!(is_newer_semver("1.9.9", "v2.0.0-beta"));
        assert!(!is_newer_semver("1.2.0", "1.2.0"));
        assert!(!is_newer_semver("1.2.1", "1.2.0"));
    }

    #[test]
    fn parses_github_latest_release_payload_and_selects_assets() {
        let payload = r#"{
            "tag_name": "v2.1.0",
            "html_url": "https://github.com/DTV-Urquiza/dtv-care/releases/tag/v2.1.0",
            "name": "DTV Care v2.1.0",
            "published_at": "2026-12-19T12:00:00Z",
            "body": "Autoactualización SHA-256.",
            "assets": [
                { "name": "DTV.Care_2.1.0_x64-setup.exe", "browser_download_url": "https://github.com/DTV-Urquiza/dtv-care/releases/download/v2.1.0/DTV.Care_2.1.0_x64-setup.exe", "size": 20000000 },
                { "name": "DTV.Care_2.1.0_x64_en-US.msi", "browser_download_url": "https://github.com/DTV-Urquiza/dtv-care/releases/download/v2.1.0/DTV.Care_2.1.0_x64_en-US.msi", "size": 30000000 },
                { "name": "DTV.Care_2.1.0_amd64.deb", "browser_download_url": "https://github.com/DTV-Urquiza/dtv-care/releases/download/v2.1.0/DTV.Care_2.1.0_amd64.deb", "size": 8000000 },
                { "name": "DTV.Care_2.1.0_amd64.AppImage", "browser_download_url": "https://github.com/DTV-Urquiza/dtv-care/releases/download/v2.1.0/DTV.Care_2.1.0_amd64.AppImage", "size": 85000000 },
                { "name": "SHA256SUMS.txt", "browser_download_url": "https://github.com/DTV-Urquiza/dtv-care/releases/download/v2.1.0/SHA256SUMS.txt", "size": 512 }
            ]
        }"#;

        let info = parse_github_release_json(payload, "2.0.0").expect("parse release");
        assert!(info.update_available);
        assert_eq!(info.current_version, "2.0.0");
        assert_eq!(info.latest_version, "2.1.0");
        assert!(info.checksums_url.is_some());
        assert_eq!(info.update_status, "available");

        let rel: GithubLatestRelease = serde_json::from_str(payload).expect("deserialize assets");
        assert_eq!(
            select_platform_asset(&rel.assets, "windows", "").map(|a| a.name.as_str()),
            Some("DTV.Care_2.1.0_x64-setup.exe")
        );
        assert_eq!(
            select_platform_asset(&rel.assets, "linux", "deb").map(|a| a.name.as_str()),
            Some("DTV.Care_2.1.0_amd64.deb")
        );
        assert_eq!(
            select_platform_asset(&rel.assets, "linux", "appimage").map(|a| a.name.as_str()),
            Some("DTV.Care_2.1.0_amd64.AppImage")
        );

        let up_to_date = parse_github_release_json(payload, "2.1.0").expect("parse release");
        assert!(!up_to_date.update_available);
        assert_eq!(up_to_date.update_status, "up_to_date");
    }

    #[test]
    fn parses_sha256sums_and_rejects_tampered_file_by_deleting_it() {
        let dir = std::env::temp_dir().join(format!("dtv-care-sha-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("crear dir");
        let file = dir.join("DTV.Care_2.1.0_amd64.deb");
        let content = b"instalador-oficial-dtv-care";
        fs::write(&file, content).expect("escribir archivo");

        let real_hash = bytes_to_hex(&Sha256::digest(content));
        let sums = format!(
            "{real_hash}  DTV.Care_2.1.0_amd64.deb\n\
             aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa *otro.exe\n"
        );
        assert_eq!(
            parse_sha256sums(&sums, "DTV.Care_2.1.0_amd64.deb").as_deref(),
            Some(real_hash.as_str())
        );
        assert!(parse_sha256sums(&sums, "inexistente.deb").is_none());

        assert!(verify_file_sha256(&file, &real_hash).is_ok());
        assert!(file.exists());

        let bad_hash = "0".repeat(64);
        assert!(verify_file_sha256(&file, &bad_hash).is_err());
        assert!(!file.exists(), "un instalador con SHA-256 alterado debe borrarse al instante");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn builds_valid_freshclam_conf_without_privileged_directives() {
        let conf = build_freshclam_conf(Path::new("/home/pepe/.local/share/dtv care/clamav-db"));
        assert!(conf.contains("DatabaseMirror database.clamav.net"));
        assert!(conf.contains("DatabaseDirectory \"/home/pepe/.local/share/dtv care/clamav-db\""));
        assert!(conf.contains("DNSDatabaseInfo current.cvd.clamav.net"));
        assert!(conf.contains("ConnectTimeout 30"));
        assert!(conf.contains("ReceiveTimeout 60"));
        assert!(conf.contains("Checks 12"));
        assert!(!conf.contains("Example"));
        assert!(!conf.contains("DatabaseOwner"));
        assert!(!conf.contains("/var/log"));
    }

    #[test]
    fn extracts_percent_from_legacy_and_clamav14_progress() {
        assert_eq!(extract_percent("Downloading daily.cvd [ 42%]"), Some(42));
        assert_eq!(
            extract_percent("Time:    1.4s, ETA:   25.5s [=>                       ]    1.20MiB/22.36MiB"),
            Some(5)
        );
        assert_eq!(
            extract_percent("Time:    0.8s, ETA:    0.0s [=======================> ]  262.19KiB/275.10KiB"),
            Some(95)
        );
        assert_eq!(
            extract_percent("Time:    0.5s, ETA:    0.0s [========================>]       512B/512B"),
            Some(100)
        );
    }

    #[test]
    fn validates_non_empty_clamav_database_files() {
        let dir = std::env::temp_dir().join(format!(
            "dtv-care-db-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("crear dir temporal");

        assert!(!has_clamav_database(&dir));

        let empty_cvd = dir.join("daily.cvd");
        fs::write(&empty_cvd, b"").expect("escribir cvd vacío");
        assert!(!has_clamav_database(&dir));

        fs::write(&empty_cvd, b"ClamAV-VDB:test:28203:1").expect("escribir cvd válido");
        assert!(has_clamav_database(&dir));

        let _ = fs::remove_dir_all(&dir);
    }
}
