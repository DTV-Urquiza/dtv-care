//! Actualización de firmas ClamAV (`freshclam`), detección de dependencias y utilidades de comandos nativos.

use std::ffi::OsStr;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::{DateTime, Local};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::sync::mpsc;

use crate::branding;
use crate::storage::{self, HistoryEntry};

/// Bandera de creación en Windows (`CREATE_NO_WINDOW`) para evitar ventanas de consola emergentes.
#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x08000000;

const CLAMAV_DB_DIR_NAME: &str = "clamav-db";
const FRESHCLAM_CONF_NAME: &str = "freshclam.conf";
const EVENT_FRESHCLAM_PROGRESS: &str = "freshclam-progress";
const GITHUB_RELEASES_API_URL: &str =
    "https://api.github.com/repos/DTV-Urquiza/dtv-care/releases/latest";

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
    /// Indica si existen firmas de virus listas para analizar.
    pub signatures_available: bool,
    /// Versión actual de la base de firmas.
    pub signatures_version: String,
    /// Fecha formateada de la última actualización de firmas.
    pub signatures_updated_at: String,
    /// Ruta al directorio de firmas `app_data_dir/clamav-db`.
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

/// Garantiza que `app_data_dir/clamav-db` y `app_data_dir/freshclam.conf` existan y sean válidos.
pub fn ensure_clamav_env(app: &AppHandle) -> Result<(PathBuf, PathBuf), String> {
    let db_dir = clamav_db_dir(app)?;
    fs::create_dir_all(&db_dir).map_err(|e| {
        format!(
            "No se pudo crear la carpeta de firmas ClamAV ({}): {e}",
            db_dir.display()
        )
    })?;

    let conf_path = freshclam_conf_path(app)?;
    if !conf_path.exists() {
        let db_str = db_dir.to_string_lossy();
        let db_line = if db_str.contains(' ') {
            format!("DatabaseDirectory \"{db_str}\"")
        } else {
            format!("DatabaseDirectory {db_str}")
        };
        let conf_content = format!(
            "# Configuración autogenerada por DTV Care\n\
             {db_line}\n\
             DatabaseMirror database.clamav.net\n\
             Checks 12\n\
             ConnectTimeout 30\n\
             ReceiveTimeout 60\n\
             ScriptedUpdates yes\n\
             CompressLocalDatabase no\n"
        );
        fs::write(&conf_path, conf_content).map_err(|e| {
            format!(
                "No se pudo generar freshclam.conf en '{}': {e}",
                conf_path.display()
            )
        })?;
    }

    Ok((db_dir, conf_path))
}

/// Indica si el directorio de firmas contiene al menos una base `.cvd` o `.cld`.
pub fn has_clamav_database(db_dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(db_dir) else {
        return false;
    };
    entries.flatten().any(|entry| {
        let path = entry.path();
        if !path.is_file() {
            return false;
        }
        matches!(
            path.extension().and_then(OsStr::to_str).map(|s| s.to_ascii_lowercase()).as_deref(),
            Some("cvd") | Some("cld")
        )
    })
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

async fn probe_binary_version(app: &AppHandle, name: &str) -> (bool, String, Option<String>) {
    let Some(bin_path) = resolve_binary(app, name) else {
        return (false, "No disponible".to_string(), None);
    };

    let path_str = bin_path.to_string_lossy().to_string();
    let mut cmd = new_tokio_command(&bin_path);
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
    let (db_dir, conf_path) = ensure_clamav_env(app)?;
    let sigs = read_signatures_info(&db_dir);

    let (clam_ok, clam_ver, clam_path) = probe_binary_version(app, "clamscan").await;
    let (fresh_ok, fresh_ver, fresh_path) = probe_binary_version(app, "freshclam").await;
    let (smart_ok, smart_ver, smart_path) = probe_binary_version(app, "smartctl").await;

    let dependencies = vec![
        DependencyStatus {
            id: "clamscan".to_string(),
            name: "clamscan".to_string(),
            role: "Motor de análisis antivirus".to_string(),
            installed: clam_ok,
            version: clam_ver,
            detail: if !clam_ok {
                "No encontrado en recursos internos ni en el PATH del sistema.".to_string()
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
        signatures_version: sigs.version,
        signatures_updated_at: sigs.updated_at,
        database_dir: db_dir.to_string_lossy().to_string(),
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

fn extract_percent(line: &str) -> Option<u8> {
    let idx = line.find('%')?;
    let prefix = &line[..idx];
    let num_str: String = prefix
        .chars()
        .rev()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    let val = num_str.parse::<f32>().ok()?;
    Some(val.round().clamp(0.0, 100.0) as u8)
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
                "[{}] freshclam --config-file=\"{}\" --datadir=\"{}\"",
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
    cmd.arg("--config-file")
        .arg(&conf_path)
        .arg("--datadir")
        .arg(&db_dir)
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

    let (tx, mut rx) = mpsc::channel::<String>(128);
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
    let mut last_error_line: Option<String> = None;

    while let Some(line) = rx.recv().await {
        let lower = line.to_ascii_lowercase();
        if lower.contains("error:") || lower.contains("can't ") || lower.contains("failed") {
            last_error_line = Some(line.clone());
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

        let friendly = if lower.contains("downloading") {
            "Descargando base de firmas antivirus..."
        } else if lower.contains("testing database") {
            "Verificando integridad de las firmas..."
        } else if lower.contains("up-to-date") {
            "Comprobando estado de firmas..."
        } else {
            "Sincronizando base de amenazas ClamAV..."
        };

        emit_freshclam(
            app,
            FreshclamProgressEvent {
                stage: "downloading".to_string(),
                progress,
                message: friendly.to_string(),
                log_line: Some(format!("[{}] {line}", Local::now().format("%H:%M:%S"))),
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
        let detail = last_error_line
            .unwrap_or_else(|| format!("freshclam finalizó con código {:?}", status.code()));
        emit_freshclam(
            app,
            FreshclamProgressEvent {
                stage: "error".to_string(),
                progress,
                message: format!("No se pudieron actualizar las firmas: {detail}"),
                log_line: Some(format!("[{}] freshclam error: {detail}", Local::now().format("%H:%M:%S"))),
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
        let mut pkgs = Vec::new();
        if missing_clamav {
            pkgs.push("clamav");
            pkgs.push("clamav-freshclam");
        }
        if missing_smartctl {
            pkgs.push("smartmontools");
        }
        let shell_cmd = format!(
            "apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y {}",
            pkgs.join(" ")
        );
        cmd.arg("sh").arg("-c").arg(shell_cmd);
    } else if resolve_binary(app, "dnf").is_some() {
        pm_name = "dnf";
        cmd.arg("dnf").arg("install").arg("-y");
        if missing_clamav {
            cmd.arg("clamav").arg("clamav-update");
        }
        if missing_smartctl {
            cmd.arg("smartmontools");
        }
    } else if resolve_binary(app, "pacman").is_some() {
        pm_name = "pacman";
        cmd.arg("pacman").arg("-Sy").arg("--noconfirm").arg("--needed");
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

/// Resultado de consultar la última versión publicada en GitHub Releases.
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
    /// Mensaje legible en español para mostrar en Ajustes.
    pub status_message: String,
}

#[derive(Debug, Deserialize)]
struct GithubLatestRelease {
    tag_name: String,
    html_url: Option<String>,
    name: Option<String>,
    body: Option<String>,
    published_at: Option<String>,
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

/// Parsea el JSON de la API de GitHub Releases y construye `AppReleaseInfo`.
pub fn parse_github_release_json(body: &str, current_version: &str) -> Result<AppReleaseInfo, String> {
    let rel: GithubLatestRelease = serde_json::from_str(body)
        .map_err(|e| format!("Respuesta JSON inválida desde GitHub Releases: {e}"))?;

    let latest_version = normalize_semver(&rel.tag_name);
    let current_norm = normalize_semver(current_version);
    let update_available = is_newer_semver(&current_norm, &latest_version);

    let release_url = rel
        .html_url
        .filter(|u| !u.trim().is_empty())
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
    })
}

async fn fetch_release_via_curl(curl_path: &Path) -> Result<(u16, String), String> {
    let mut cmd = new_tokio_command(curl_path);
    cmd.args([
        "-sS",
        "-L",
        "--max-time",
        "10",
        "-H",
        "Accept: application/vnd.github+json",
        "-H",
        &format!("User-Agent: DTV-Care/{}", branding::APP_VERSION),
        "-w",
        "\n%{http_code}",
        GITHUB_RELEASES_API_URL,
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());

    let output = tokio::time::timeout(Duration::from_secs(12), cmd.output())
        .await
        .map_err(|_| "Tiempo de espera agotado al consultar GitHub Releases.".to_string())?
        .map_err(|e| format!("No se pudo ejecutar curl para buscar actualizaciones: {e}"))?;

    if !output.status.success() {
        let err_msg = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(if err_msg.is_empty() {
            "No se pudo conectar con GitHub para comprobar versiones.".to_string()
        } else {
            format!("Error de conexión con GitHub: {err_msg}")
        });
    }

    let raw = String::from_utf8_lossy(&output.stdout).to_string();
    let (body, code_str) = raw.rsplit_once('\n').ok_or_else(|| {
        "Respuesta inesperada al consultar GitHub Releases.".to_string()
    })?;
    let status_code = code_str.trim().parse::<u16>().unwrap_or(0);
    Ok((status_code, body.to_string()))
}

#[cfg(target_os = "windows")]
async fn fetch_release_via_powershell(app: &AppHandle) -> Result<(u16, String), String> {
    let ps_path = resolve_binary(app, "powershell")
        .unwrap_or_else(|| PathBuf::from("powershell.exe"));
    let script = format!(
        "$ProgressPreference='SilentlyContinue'; \
         try {{ \
           $r = Invoke-WebRequest -Uri '{}' -Headers @{{'Accept'='application/vnd.github+json'; 'User-Agent'='DTV-Care/{}'}} -TimeoutSec 10 -UseBasicParsing; \
           Write-Output $r.Content; \
           Write-Output ('__STATUS__:' + [int]$r.StatusCode) \
         }} catch {{ \
           $code = 0; \
           if ($_.Exception.Response) {{ $code = [int]$_.Exception.Response.StatusCode }}; \
           Write-Output ('__STATUS__:' + $code) \
         }}",
        GITHUB_RELEASES_API_URL,
        branding::APP_VERSION
    );

    let mut cmd = new_tokio_command(&ps_path);
    cmd.args([
        "-NoProfile",
        "-NonInteractive",
        "-WindowStyle",
        "Hidden",
        "-Command",
        &script,
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());

    let output = tokio::time::timeout(Duration::from_secs(14), cmd.output())
        .await
        .map_err(|_| "Tiempo de espera agotado al consultar GitHub Releases.".to_string())?
        .map_err(|e| format!("Error ejecutando consulta PowerShell a GitHub: {e}"))?;

    let raw = String::from_utf8_lossy(&output.stdout).to_string();
    let (body, status_line) = raw
        .rsplit_once("__STATUS__:")
        .ok_or_else(|| "No se pudo conectar con GitHub Releases.".to_string())?;
    let code = status_line.trim().parse::<u16>().unwrap_or(0);
    if code == 0 {
        return Err("Sin conexión con GitHub Releases en este momento.".to_string());
    }
    Ok((code, body.trim().to_string()))
}

/// Consulta la API de GitHub Releases de `DTV-Urquiza/dtv-care` para avisar si existe una versión nueva.
pub async fn check_app_release(app: &AppHandle) -> Result<AppReleaseInfo, String> {
    let (status_code, body) = if let Some(curl_path) = resolve_binary(app, "curl") {
        fetch_release_via_curl(&curl_path).await?
    } else {
        #[cfg(target_os = "windows")]
        {
            fetch_release_via_powershell(app).await?
        }
        #[cfg(not(target_os = "windows"))]
        {
            return Err("No se encontró 'curl' para comprobar nuevas versiones en GitHub.".to_string());
        }
    };

    match status_code {
        200 => parse_github_release_json(&body, branding::APP_VERSION),
        404 => Ok(AppReleaseInfo {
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
        }),
        403 | 429 => Err(
            "GitHub alcanzó temporalmente el límite de consultas públicas. Inténtalo de nuevo más tarde."
                .to_string(),
        ),
        other => Err(format!(
            "GitHub Releases respondió con código HTTP {other}."
        )),
    }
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
    fn parses_github_latest_release_payload() {
        let payload = r#"{
            "tag_name": "v1.2.0",
            "html_url": "https://github.com/DTV-Urquiza/dtv-care/releases/tag/v1.2.0",
            "name": "DTV Care v1.2.0",
            "published_at": "2026-12-05T12:00:00Z",
            "body": "Mejoras en Doctor PC y System Tray."
        }"#;

        let info = parse_github_release_json(payload, "1.0.0").expect("parse release");
        assert!(info.update_available);
        assert_eq!(info.current_version, "1.0.0");
        assert_eq!(info.latest_version, "1.2.0");
        assert_eq!(
            info.release_url,
            "https://github.com/DTV-Urquiza/dtv-care/releases/tag/v1.2.0"
        );
        assert_eq!(info.release_name.as_deref(), Some("DTV Care v1.2.0"));

        let up_to_date = parse_github_release_json(payload, "1.2.0").expect("parse release");
        assert!(!up_to_date.update_available);
    }
}
