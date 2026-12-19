//! Motor de análisis antivirus basado en ClamAV (`clamscan`), streaming en tiempo real y prueba EICAR.

use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Local;
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Child;
use tokio::sync::{mpsc, oneshot, Mutex};

use crate::quarantine;
use crate::realtime_shield;
use crate::storage::{self, HistoryEntry, QuarantineItem};
use crate::updater;

const EVENT_SCAN_PROGRESS: &str = "scan-progress";
const MAX_EVENT_LOG_LINES: usize = 30;
const EMIT_INTERVAL_MS: u64 = 200;
const MSG_LOADING_DB: &str = "Cargando base de firmas en memoria (puede tardar unos segundos)...";
const MSG_SCANNING: &str = "Analizando archivos...";
const ESTIMATE_MAX_FILES: u64 = 50_000;
const ESTIMATE_TIMEOUT_MS: u64 = 700;

/// Modalidad de análisis antivirus disponible en DTV Care.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ScanMode {
    /// Escaneo rápido en Descargas, Escritorio, Documentos y temporales.
    Quick,
    /// Escaneo completo de la unidad principal del sistema.
    Full,
    /// Escaneo personalizado de archivos, carpetas o unidades seleccionadas.
    Custom,
}

impl ScanMode {
    fn title_es(self) -> &'static str {
        match self {
            Self::Quick => "Análisis rápido antivirus",
            Self::Full => "Análisis completo antivirus",
            Self::Custom => "Análisis personalizado antivirus",
        }
    }
}

/// Estado gestionado del motor de escaneo para permitir cancelación real del proceso hijo.
#[derive(Default)]
pub struct ScannerState {
    /// Proceso `clamscan` actualmente en ejecución, si existe.
    pub active_child: Arc<Mutex<Option<Child>>>,
    /// Bandera activada cuando el usuario solicita cancelar manualmente el análisis.
    pub cancelled: Arc<AtomicBool>,
    /// Bandera que impide lanzar múltiples análisis simultáneos.
    pub running: Arc<AtomicBool>,
}

struct ScanRunningGuard(Arc<AtomicBool>);

impl Drop for ScanRunningGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

/// Evento emitido al frontend con el progreso en vivo de `clamscan`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanProgressEvent {
    /// Estado actual (`running`, `completed`, `cancelled`, `error`).
    pub status: String,
    /// Modalidad del análisis en curso.
    pub mode: ScanMode,
    /// Porcentaje estimado (0-100).
    pub progress: u8,
    /// Número acumulado de archivos analizados.
    pub scanned_files: u64,
    /// Total estimado de archivos (`0` si es indeterminado).
    pub total_estimated_files: u64,
    /// Ruta del último archivo inspeccionado o estado actual.
    pub current_file: String,
    /// Contador de amenazas detectadas durante el análisis.
    pub threats_found: u32,
    /// Nuevas líneas técnicas emitidas para el acordeón de registro.
    pub log_lines: Vec<String>,
    /// Nuevos elementos movidos a cuarentena en este lote.
    pub quarantined_items: Vec<QuarantineItem>,
    /// Resumen final cuando el análisis concluye o falla.
    pub summary: Option<String>,
    /// Duración legible del análisis al terminar.
    pub duration_label: Option<String>,
}

/// Resultado resumido de un análisis `clamscan` al finalizar para orquestadores internos.
#[derive(Debug, Clone)]
pub struct ScanOutcome {
    /// Total de archivos inspeccionados.
    pub scanned_files: u64,
    /// Número de amenazas detectadas.
    pub threats_found: u32,
    /// Indica si el análisis fue cancelado manualmente.
    pub cancelled: bool,
    /// Mensaje de error fatal si el análisis no pudo completarse.
    pub error: Option<String>,
    /// Resumen legible en español del resultado.
    pub summary: String,
}

/// Resultado de ejecutar la verificación segura estándar EICAR con ClamAV.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EicarTestResult {
    /// Indica si `clamscan` detectó correctamente la firma EICAR.
    pub detected: bool,
    /// Nombre de la firma detectada por ClamAV.
    pub threat_name: Option<String>,
    /// Elemento creado en cuarentena `.dtvq` si fue aislado.
    pub quarantine_item: Option<QuarantineItem>,
    /// Ruta temporal donde se generó el archivo de prueba EICAR.
    pub test_file_path: String,
    /// Mensaje resumen en español para mostrar al usuario.
    pub message: String,
    /// Salida técnica cruda de `clamscan` durante la verificación.
    pub raw_logs: Vec<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ClamLine {
    ThreatFound { path: String, threat: String },
    ScannedFile { path: String },
    SummaryScanned(u64),
    SummaryInfected(u32),
    SummaryHeaderOrMetric(String),
    Diagnostic(String),
    Ignored,
}

pub(crate) fn parse_clamscan_line(raw: &str) -> ClamLine {
    let line = raw.trim();
    if line.is_empty() {
        return ClamLine::Ignored;
    }

    if let Some(rest) = line.strip_suffix(" FOUND") {
        if let Some((path, threat)) = rest.rsplit_once(": ") {
            let clean_path = path.trim();
            let clean_threat = threat.trim();
            if !clean_path.is_empty() && !clean_threat.is_empty() {
                return ClamLine::ThreatFound {
                    path: clean_path.to_string(),
                    threat: clean_threat.to_string(),
                };
            }
        }
    }

    for suffix in [": OK", ": Empty file", ": Symbolic link"] {
        if let Some(path) = line.strip_suffix(suffix) {
            let clean_path = path.trim();
            if !clean_path.is_empty() {
                return ClamLine::ScannedFile {
                    path: clean_path.to_string(),
                };
            }
        }
    }

    if let Some(val) = line.strip_prefix("Scanned files:") {
        if let Ok(n) = val.trim().parse::<u64>() {
            return ClamLine::SummaryScanned(n);
        }
    }

    if let Some(val) = line.strip_prefix("Infected files:") {
        if let Ok(n) = val.trim().parse::<u32>() {
            return ClamLine::SummaryInfected(n);
        }
    }

    if line.contains("SCAN SUMMARY")
        || line.starts_with("Known viruses:")
        || line.starts_with("Engine version:")
        || line.starts_with("Scanned directories:")
        || line.starts_with("Data scanned:")
        || line.starts_with("Time:")
    {
        return ClamLine::SummaryHeaderOrMetric(line.to_string());
    }

    let lower = line.to_ascii_lowercase();
    if lower.contains("error") || lower.contains("warning") || lower.contains("can't ") {
        return ClamLine::Diagnostic(line.to_string());
    }

    ClamLine::Ignored
}

fn escape_posix_regex(input: &str) -> String {
    let mut out = String::with_capacity(input.len() * 2);
    for ch in input.chars() {
        match ch {
            '\\' | '.' | '+' | '*' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '^' | '$' | '|' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out
}

fn push_unique_existing(paths: &mut Vec<PathBuf>, seen: &mut HashSet<PathBuf>, candidate: PathBuf) {
    if candidate.exists() && seen.insert(candidate.clone()) {
        paths.push(candidate);
    }
}

fn resolve_scan_targets(
    app: &AppHandle,
    mode: ScanMode,
    custom_paths: Vec<String>,
) -> Result<Vec<PathBuf>, String> {
    let mut targets = Vec::new();
    let mut seen = HashSet::new();

    match mode {
        ScanMode::Quick => {
            if let Ok(p) = app.path().download_dir() {
                push_unique_existing(&mut targets, &mut seen, p);
            }
            if let Ok(p) = app.path().desktop_dir() {
                push_unique_existing(&mut targets, &mut seen, p);
            }
            if let Ok(p) = app.path().document_dir() {
                push_unique_existing(&mut targets, &mut seen, p);
            }
            push_unique_existing(&mut targets, &mut seen, std::env::temp_dir());
            #[cfg(unix)]
            push_unique_existing(&mut targets, &mut seen, PathBuf::from("/tmp"));

            if targets.is_empty() {
                return Err("No se encontraron carpetas válidas para el análisis rápido.".to_string());
            }
        }
        ScanMode::Full => {
            #[cfg(target_os = "windows")]
            {
                let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string());
                let root = if drive.ends_with('\\') {
                    PathBuf::from(drive)
                } else {
                    PathBuf::from(format!("{drive}\\"))
                };
                targets.push(root);
            }
            #[cfg(not(target_os = "windows"))]
            {
                targets.push(PathBuf::from("/"));
            }
        }
        ScanMode::Custom => {
            for raw in custom_paths {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let p = PathBuf::from(trimmed);
                push_unique_existing(&mut targets, &mut seen, p);
            }
            if targets.is_empty() {
                return Err(
                    "Selecciona al menos un archivo o carpeta existente para el análisis personalizado."
                        .to_string(),
                );
            }
        }
    }

    Ok(targets)
}

fn estimate_files_bounded(targets: &[PathBuf]) -> u64 {
    let deadline = Instant::now() + Duration::from_millis(ESTIMATE_TIMEOUT_MS);
    let mut count: u64 = 0;
    let mut stack: Vec<PathBuf> = targets.to_vec();

    while let Some(path) = stack.pop() {
        if Instant::now() >= deadline || count >= ESTIMATE_MAX_FILES {
            break;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_file() {
            count += 1;
            continue;
        }
        if meta.is_dir() {
            let Ok(entries) = fs::read_dir(&path) else {
                continue;
            };
            for entry in entries.flatten() {
                if Instant::now() >= deadline || count >= ESTIMATE_MAX_FILES {
                    break;
                }
                stack.push(entry.path());
            }
        }
    }

    count
}

/// Detecta `clamdscan` y un demonio `clamd` activo (`clamdscan --ping 1`). Solo Linux.
async fn detect_clamd_engine(app: &AppHandle) -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        let _ = app;
        None
    }
    #[cfg(not(target_os = "windows"))]
    {
        let path = updater::resolve_binary(app, "clamdscan")?;
        let mut ping = updater::new_tokio_command(&path);
        ping.args(["--ping", "1"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        match tokio::time::timeout(Duration::from_secs(4), ping.status()).await {
            Ok(Ok(status)) if status.success() => Some(path),
            _ => None,
        }
    }
}

fn is_inside_dir(path: &str, dir: &std::path::Path) -> bool {
    std::path::Path::new(path).starts_with(dir)
}

fn emit_scan_event(app: &AppHandle, event: &ScanProgressEvent) {
    let _ = app.emit(EVENT_SCAN_PROGRESS, event);
}

enum StreamItem {
    Stdout(String),
    Stderr(String),
}

async fn pump_lines<R: tokio::io::AsyncRead + Unpin>(
    reader: R,
    is_stderr: bool,
    tx: mpsc::Sender<StreamItem>,
) {
    let mut lines = BufReader::new(reader).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        let item = if is_stderr {
            StreamItem::Stderr(line)
        } else {
            StreamItem::Stdout(line)
        };
        if tx.send(item).await.is_err() {
            break;
        }
    }
}

/// Inicia un análisis antivirus real con `clamscan` y emite el progreso en vivo por eventos Tauri v2.
pub async fn start_scan(
    app: &AppHandle,
    state: &ScannerState,
    mode: ScanMode,
    custom_paths: Vec<String>,
) -> Result<(), String> {
    start_scan_with_hooks(app, state, mode, custom_paths, true, None, None).await
}

/// Inicia un análisis antivirus con canales opcionales para seguimiento interno (como Revisión en 1 Clic).
pub async fn start_scan_with_hooks(
    app: &AppHandle,
    state: &ScannerState,
    mode: ScanMode,
    custom_paths: Vec<String>,
    record_history: bool,
    progress_tx: Option<mpsc::Sender<u8>>,
    done_tx: Option<oneshot::Sender<ScanOutcome>>,
) -> Result<(), String> {
    if state
        .running
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Err("Ya hay un análisis antivirus en curso.".to_string());
    }

    let prep_result = (|| -> Result<(PathBuf, PathBuf, PathBuf, Vec<PathBuf>, Vec<String>), String> {
        updater::ensure_clamav_env(app)?;
        let (db_dir, _using_fallback) = updater::resolve_effective_db_dir(app)?;
        if !updater::has_clamav_database(&db_dir) {
            return Err(
                "No hay firmas antivirus descargadas en clamav-db. Pulsa «Actualizar firmas» primero."
                    .to_string(),
            );
        }
        let clamscan_path = updater::resolve_binary(app, "clamscan").ok_or_else(|| {
            "No se encontró el binario 'clamscan' en recursos internos ni en PATH.".to_string()
        })?;
        let q_dir = quarantine::quarantine_dir(app)?;
        let targets = resolve_scan_targets(app, mode, custom_paths)?;
        let settings = storage::load_settings(app).unwrap_or_default();
        Ok((clamscan_path, db_dir, q_dir, targets, settings.exclusions))
    })();

    let (clamscan_path, db_dir, q_dir, targets, user_exclusions) = match prep_result {
        Ok(val) => val,
        Err(err) => {
            state.running.store(false, Ordering::SeqCst);
            return Err(err);
        }
    };

    state.cancelled.store(false, Ordering::SeqCst);

    // Motor ultrarrápido opcional (Linux): clamdscan + demonio clamd activo.
    let clamd_path = detect_clamd_engine(app).await;
    let use_clamd = clamd_path.is_some();
    let engine_label = if use_clamd { "clamdscan" } else { "clamscan" };

    let mut cmd;
    if let Some(clamdscan) = clamd_path {
        cmd = updater::new_tokio_command(&clamdscan);
        cmd.arg("--multiscan").arg("--fdpass");
    } else {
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

        let db_arg = format!("--database={}", db_dir.display());
        cmd.arg(&db_arg).arg("--recursive");

        // Excluimos siempre el directorio de cuarentena .dtvq para no re-escanear archivos aislados.
        let q_regex = format!("^{}(/|$)", escape_posix_regex(&q_dir.to_string_lossy()));
        cmd.arg(format!("--exclude-dir={q_regex}"));

        // Aplicamos exclusiones personalizadas del usuario.
        for raw_excl in &user_exclusions {
            let rule = raw_excl.trim();
            if rule.is_empty()
                || rule.len() > 512
                || rule.chars().any(|c| c == '\0' || c == '\n' || c == '\r')
            {
                continue;
            }
            if !rule.contains('/') && !rule.contains('\\') {
                if let Some(ext) = rule.strip_prefix("*.") {
                    cmd.arg(format!("--exclude=\\.{}$", escape_posix_regex(ext.trim())));
                } else if rule.starts_with('.') && !rule[1..].contains('.') && !rule.contains('*') {
                    cmd.arg(format!("--exclude={}$", escape_posix_regex(rule)));
                } else {
                    cmd.arg(format!("--exclude=(^|[\\\\/]){}$", escape_posix_regex(rule)));
                }
            } else {
                let p = std::path::Path::new(rule);
                let escaped = escape_posix_regex(rule);
                if p.is_dir() {
                    cmd.arg(format!("--exclude-dir=^{}([\\\\/]|$)", escaped));
                } else {
                    cmd.arg(format!("--exclude=^{}$", escaped));
                }
            }
        }

        match mode {
            ScanMode::Quick => {
                cmd.args([
                    "--max-filesize=50M",
                    "--max-scansize=150M",
                    "--max-recursion=12",
                    "--max-files=5000",
                ]);
            }
            ScanMode::Full => {
                cmd.args(["--max-filesize=100M", "--max-scansize=300M", "--max-recursion=16"]);
            }
            ScanMode::Custom => {
                cmd.args(["--max-filesize=100M", "--max-scansize=300M", "--max-recursion=16"]);
            }
        }

        #[cfg(not(target_os = "windows"))]
        {
            cmd.arg("--cross-fs=no");
            if mode == ScanMode::Full {
                for excluded in [
                    "^/proc(/|$)",
                    "^/sys(/|$)",
                    "^/dev(/|$)",
                    "^/run(/|$)",
                    "^/snap(/|$)",
                ] {
                    cmd.arg(format!("--exclude-dir={excluded}"));
                }
            }
        }
        #[cfg(target_os = "windows")]
        if mode == ScanMode::Full {
            for name in ["pagefile.sys", "hiberfil.sys", "swapfile.sys"] {
                cmd.arg(format!("--exclude=(^|[\\\\/]){}$", name.replace('.', "\\.")));
            }
        }
    }

    cmd.arg("--");
    for target in &targets {
        cmd.arg(target);
    }

    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            state.running.store(false, Ordering::SeqCst);
            return Err(format!("No se pudo ejecutar clamscan: {e}"));
        }
    };

    let stdout = child.stdout.take();
    let stderr = child.stderr.take();

    {
        let mut guard = state.active_child.lock().await;
        *guard = Some(child);
    }

    let app_handle = app.clone();
    let active_child = Arc::clone(&state.active_child);
    let cancelled_flag = Arc::clone(&state.cancelled);
    let running_flag = Arc::clone(&state.running);
    let q_dir_scan = q_dir.clone();
    let exclusions_for_task = user_exclusions;

    let targets_desc = targets
        .iter()
        .map(|p| p.to_string_lossy().to_string())
        .collect::<Vec<_>>()
        .join(", ");

    tauri::async_runtime::spawn(async move {
        let _guard = ScanRunningGuard(running_flag);
        let started_at = Instant::now();
        let start_time_str = Local::now().format("%H:%M:%S").to_string();

        let (est_tx, mut est_rx) = oneshot::channel::<u64>();
        if mode != ScanMode::Full {
            let est_targets = targets.clone();
            tauri::async_runtime::spawn_blocking(move || {
                let total = estimate_files_bounded(&est_targets);
                let _ = est_tx.send(total);
            });
        } else {
            let _ = est_tx.send(0);
        }

        emit_scan_event(
            &app_handle,
            &ScanProgressEvent {
                status: "running".to_string(),
                mode,
                progress: 3,
                scanned_files: 0,
                total_estimated_files: 0,
                current_file: if use_clamd { MSG_SCANNING.to_string() } else { MSG_LOADING_DB.to_string() },
                threats_found: 0,
                log_lines: vec![format!(
                    "[{start_time_str}] {engine_label} (db: {}) {targets_desc}",
                    db_dir.display()
                )],
                quarantined_items: Vec::new(),
                summary: None,
                duration_label: None,
            },
        );

        let (tx, mut rx) = mpsc::channel::<StreamItem>(256);
        if let Some(out) = stdout {
            let tx_out = tx.clone();
            tauri::async_runtime::spawn(async move {
                pump_lines(out, false, tx_out).await;
            });
        }
        if let Some(err) = stderr {
            let tx_err = tx.clone();
            tauri::async_runtime::spawn(async move {
                pump_lines(err, true, tx_err).await;
            });
        }
        drop(tx);

        let mut total_estimated: u64 = 0;
        let mut scanned_files: u64 = 0;
        let mut summary_scanned: Option<u64> = None;
        let mut summary_infected: Option<u32> = None;
        let mut threats_found: u32 = 0;
        let mut current_file = if use_clamd { MSG_SCANNING.to_string() } else { MSG_LOADING_DB.to_string() };
        let mut first_file_seen = false;
        let mut pending_logs: Vec<String> = Vec::new();
        let mut pending_quarantine: Vec<QuarantineItem> = Vec::new();
        let mut stderr_lines: Vec<String> = Vec::new();
        let mut last_error_msg: Option<String> = None;
        let mut last_emit = Instant::now();

        while let Some(item) = rx.recv().await {
            if let Ok(est) = est_rx.try_recv() {
                total_estimated = est;
            }

            let mut force_emit = false;

            match item {
                StreamItem::Stderr(line) => {
                    let trimmed = line.trim();
                    if !trimmed.is_empty() {
                        let is_progress = trimmed.starts_with("Loading:")
                            || trimmed.starts_with("Compiling:");
                        if !is_progress {
                            if stderr_lines.len() < 20 {
                                stderr_lines.push(trimmed.to_string());
                            }
                            last_error_msg = Some(trimmed.to_string());
                            pending_logs.push(format!(
                                "[{}] [stderr] {trimmed}",
                                Local::now().format("%H:%M:%S")
                            ));
                            force_emit = true;
                        }
                    }
                }
                StreamItem::Stdout(line) => match parse_clamscan_line(&line) {
                    ClamLine::ThreatFound { path, .. }
                        if is_inside_dir(&path, &q_dir_scan)
                            || realtime_shield::matches_exclusion(
                                std::path::Path::new(&path),
                                &exclusions_for_task,
                            ) =>
                    {
                        scanned_files += 1;
                    }
                    ClamLine::ThreatFound { path, threat } => {
                        first_file_seen = true;
                        scanned_files += 1;
                        threats_found += 1;
                        current_file = path.clone();

                        if pending_logs.len() < MAX_EVENT_LOG_LINES {
                            pending_logs.push(format!(
                                "[{}] AMENAZA: {path} -> {threat}",
                                Local::now().format("%H:%M:%S")
                            ));
                        }

                        let app_q = app_handle.clone();
                        let path_q = PathBuf::from(&path);
                        let threat_q = threat.clone();
                        let q_res = tokio::task::spawn_blocking(move || {
                            quarantine::quarantine_file(&app_q, &path_q, &threat_q)
                        })
                        .await;

                        match q_res {
                            Ok(Ok(q_item)) => {
                                if pending_logs.len() < MAX_EVENT_LOG_LINES {
                                    pending_logs.push(format!(
                                        "[{}] Aislado en cuarentena: {}",
                                        Local::now().format("%H:%M:%S"),
                                        q_item.quarantine_file
                                    ));
                                }
                                pending_quarantine.push(q_item);
                            }
                            Ok(Err(err)) => {
                                if pending_logs.len() < MAX_EVENT_LOG_LINES {
                                    pending_logs.push(format!(
                                        "[{}] Error al aislar '{path}': {err}",
                                        Local::now().format("%H:%M:%S")
                                    ));
                                }
                            }
                            Err(join_err) => {
                                if pending_logs.len() < MAX_EVENT_LOG_LINES {
                                    pending_logs.push(format!(
                                        "[{}] Error interno de tarea al aislar: {join_err}",
                                        Local::now().format("%H:%M:%S")
                                    ));
                                }
                            }
                        }

                        force_emit = true;
                    }
                    ClamLine::ScannedFile { path } => {
                        scanned_files += 1;
                        current_file = path;
                        if !first_file_seen {
                            first_file_seen = true;
                            force_emit = true;
                        }
                    }
                    ClamLine::SummaryScanned(n) => {
                        summary_scanned = Some(n);
                        scanned_files = scanned_files.max(n);
                    }
                    ClamLine::SummaryInfected(n) => {
                        summary_infected = Some(n);
                    }
                    ClamLine::SummaryHeaderOrMetric(msg) => {
                        if pending_logs.len() < MAX_EVENT_LOG_LINES {
                            pending_logs.push(format!(
                                "[{}] {msg}",
                                Local::now().format("%H:%M:%S")
                            ));
                        }
                    }
                    ClamLine::Diagnostic(msg) => {
                        last_error_msg = Some(msg.clone());
                        if pending_logs.len() < MAX_EVENT_LOG_LINES {
                            pending_logs.push(format!(
                                "[{}] {msg}",
                                Local::now().format("%H:%M:%S")
                            ));
                        }
                    }
                    ClamLine::Ignored => {}
                },
            }

            if force_emit || last_emit.elapsed() >= Duration::from_millis(EMIT_INTERVAL_MS) {
                let progress = compute_progress(scanned_files, total_estimated);
                if let Some(ptx) = &progress_tx {
                    let _ = ptx.try_send(progress);
                }
                let logs = std::mem::take(&mut pending_logs);
                let q_batch = std::mem::take(&mut pending_quarantine);

                emit_scan_event(
                    &app_handle,
                    &ScanProgressEvent {
                        status: "running".to_string(),
                        mode,
                        progress,
                        scanned_files,
                        total_estimated_files: total_estimated,
                        current_file: current_file.clone(),
                        threats_found,
                        log_lines: logs,
                        quarantined_items: q_batch,
                        summary: None,
                        duration_label: None,
                    },
                );
                last_emit = Instant::now();
            }
        }

        let child_opt = {
            let mut guard = active_child.lock().await;
            guard.take()
        };
        let exit_status = if let Some(mut child) = child_opt {
            child.wait().await.ok()
        } else {
            None
        };

        let final_scanned = summary_scanned.unwrap_or(scanned_files);
        let final_threats = summary_infected.map_or(threats_found, |n| threats_found.max(n));
        let duration_label = storage::format_duration_es(started_at.elapsed().as_secs());
        let final_total = if total_estimated > 0 {
            total_estimated.max(final_scanned)
        } else {
            final_scanned
        };

        if cancelled_flag.load(Ordering::SeqCst) {
            let summary = format!(
                "Análisis cancelado manualmente ({final_scanned} archivos revisados)."
            );
            pending_logs.push(format!(
                "[{}] Proceso clamscan detenido por el usuario.",
                Local::now().format("%H:%M:%S")
            ));
            if record_history {
                let _ = storage::append_history(
                    &app_handle,
                    HistoryEntry {
                        id: storage::new_uid("h-scan"),
                        date: storage::format_timestamp_es(),
                        entry_type: "scan".to_string(),
                        title: mode.title_es().to_string(),
                        summary: summary.clone(),
                        result: "amber".to_string(),
                        duration_label: duration_label.clone(),
                    },
                );
            }

            emit_scan_event(
                &app_handle,
                &ScanProgressEvent {
                    status: "cancelled".to_string(),
                    mode,
                    progress: compute_progress(final_scanned, final_total),
                    scanned_files: final_scanned,
                    total_estimated_files: final_total,
                    current_file,
                    threats_found: final_threats,
                    log_lines: pending_logs,
                    quarantined_items: pending_quarantine,
                    summary: Some(summary.clone()),
                    duration_label: Some(duration_label),
                },
            );
            if let Some(dtx) = done_tx {
                let _ = dtx.send(ScanOutcome {
                    scanned_files: final_scanned,
                    threats_found: final_threats,
                    cancelled: true,
                    error: None,
                    summary,
                });
            }
            return;
        }

        let exit_code = exit_status.and_then(|s| s.code());
        let fatal_error = classify_clamscan_exit(exit_code, final_scanned, final_threats);

        if fatal_error {
            let reason = format_clamscan_error_reason(exit_code, &stderr_lines, last_error_msg);
            let summary = format!("Error en el análisis antivirus: {reason}");
            pending_logs.push(format!(
                "[{}] ERROR (código {exit_code:?}): {reason}",
                Local::now().format("%H:%M:%S")
            ));

            if record_history {
                let _ = storage::append_history(
                    &app_handle,
                    HistoryEntry {
                        id: storage::new_uid("h-scan"),
                        date: storage::format_timestamp_es(),
                        entry_type: "scan".to_string(),
                        title: mode.title_es().to_string(),
                        summary: summary.clone(),
                        result: "rose".to_string(),
                        duration_label: duration_label.clone(),
                    },
                );
            }

            emit_scan_event(
                &app_handle,
                &ScanProgressEvent {
                    status: "error".to_string(),
                    mode,
                    progress: compute_progress(final_scanned, final_total),
                    scanned_files: final_scanned,
                    total_estimated_files: final_total,
                    current_file,
                    threats_found: final_threats,
                    log_lines: pending_logs,
                    quarantined_items: pending_quarantine,
                    summary: Some(summary.clone()),
                    duration_label: Some(duration_label),
                },
            );
            if let Some(dtx) = done_tx {
                let _ = dtx.send(ScanOutcome {
                    scanned_files: final_scanned,
                    threats_found: final_threats,
                    cancelled: false,
                    error: Some(reason),
                    summary,
                });
            }
            return;
        }

        let summary = if final_threats > 0 {
            format!(
                "{final_scanned} archivos analizados · {final_threats} amenaza(s) aislada(s) en cuarentena (.dtvq)"
            )
        } else {
            format!("{final_scanned} archivos analizados · Sin amenazas")
        };

        let result_level = if final_threats > 0 {
            "amber".to_string()
        } else {
            "emerald".to_string()
        };

        if record_history {
            let _ = storage::append_history(
                &app_handle,
                HistoryEntry {
                    id: storage::new_uid("h-scan"),
                    date: storage::format_timestamp_es(),
                    entry_type: "scan".to_string(),
                    title: mode.title_es().to_string(),
                    summary: summary.clone(),
                    result: result_level,
                    duration_label: duration_label.clone(),
                },
            );
        }

        pending_logs.push(format!(
            "[{}] Análisis finalizado ({duration_label}): {summary}",
            Local::now().format("%H:%M:%S")
        ));

        emit_scan_event(
            &app_handle,
            &ScanProgressEvent {
                status: "completed".to_string(),
                mode,
                progress: 100,
                scanned_files: final_scanned,
                total_estimated_files: final_total,
                current_file,
                threats_found: final_threats,
                log_lines: pending_logs,
                quarantined_items: pending_quarantine,
                summary: Some(summary.clone()),
                duration_label: Some(duration_label),
            },
        );
        if let Some(dtx) = done_tx {
            let _ = dtx.send(ScanOutcome {
                scanned_files: final_scanned,
                threats_found: final_threats,
                cancelled: false,
                error: None,
                summary,
            });
        }
    });

    Ok(())
}

fn classify_clamscan_exit(exit_code: Option<i32>, scanned_files: u64, threats_found: u32) -> bool {
    match exit_code {
        Some(0) | Some(1) => false,
        Some(2) | None => scanned_files == 0 && threats_found == 0,
        Some(_) => true,
    }
}

fn format_clamscan_error_reason(
    exit_code: Option<i32>,
    stderr_lines: &[String],
    last_error_msg: Option<String>,
) -> String {
    let prioritized: Vec<&str> = stderr_lines
        .iter()
        .filter(|line| {
            let l = line.to_ascii_lowercase();
            l.contains("libclamav error")
                || l.contains("error:")
                || l.contains("can't ")
                || l.contains("no supported database")
        })
        .map(String::as_str)
        .collect();

    if !prioritized.is_empty() {
        return prioritized.join(" | ");
    }
    if !stderr_lines.is_empty() {
        return stderr_lines
            .iter()
            .take(3)
            .cloned()
            .collect::<Vec<_>>()
            .join(" | ");
    }
    last_error_msg.unwrap_or_else(|| format!("clamscan finalizó con código {exit_code:?}."))
}

fn compute_progress(scanned_files: u64, total_estimated: u64) -> u8 {
    if total_estimated > 0 {
        let pct = (scanned_files.saturating_mul(95)) / total_estimated;
        pct.clamp(4, 96) as u8
    } else if scanned_files == 0 {
        4
    } else {
        let soft = 6 + ((scanned_files as f64).log10() * 18.0) as u64;
        soft.clamp(6, 92) as u8
    }
}

/// Cancela en tiempo real el proceso `clamscan` en ejecución llamando a `child.kill()`.
pub async fn cancel_scan(state: &ScannerState) -> Result<bool, String> {
    state.cancelled.store(true, Ordering::SeqCst);
    let child_opt = {
        let mut guard = state.active_child.lock().await;
        guard.take()
    };

    if let Some(mut child) = child_opt {
        child
            .kill()
            .await
            .map_err(|e| format!("No se pudo detener el proceso clamscan: {e}"))?;
        let _ = child.wait().await;
        return Ok(true);
    }

    Ok(false)
}

fn build_eicar_string() -> String {
    // Fragmentos invertidos para evitar falsos positivos sobre el binario compilado de DTV Care.
    let part_a: String = "$}7)CC7)^P(45XZP\\4[PA@%P!O5X".chars().rev().collect();
    let part_b: String = "*H+H$!ELIF-TSET-SURIVITNA-DRADNATS-RACIE"
        .chars()
        .rev()
        .collect();
    format!("{part_a}{part_b}")
}

/// Devuelve la ruta del archivo temporal de prueba EICAR.
pub fn eicar_test_file_path() -> PathBuf {
    std::env::temp_dir()
        .join("dtv-care-eicar")
        .join("eicar_com_test.txt")
}

/// Crea el archivo de prueba inofensivo estándar EICAR en la carpeta temporal del sistema.
pub fn create_eicar_test_file() -> Result<String, String> {
    let path = eicar_test_file_path();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| {
            format!(
                "No se pudo crear la carpeta temporal para EICAR ({}): {e}",
                parent.display()
            )
        })?;
    }
    let content = build_eicar_string();
    fs::write(&path, content.as_bytes()).map_err(|e| {
        format!(
            "No se pudo escribir el archivo de prueba EICAR '{}': {e}",
            path.display()
        )
    })?;
    Ok(path.to_string_lossy().to_string())
}

/// Elimina el archivo temporal de prueba EICAR si existe.
pub fn delete_eicar_test_file() -> Result<bool, String> {
    let path = eicar_test_file_path();
    let removed = if path.exists() {
        fs::remove_file(&path).map_err(|e| {
            format!(
                "No se pudo eliminar el archivo de prueba EICAR '{}': {e}",
                path.display()
            )
        })?;
        true
    } else {
        false
    };
    if let Some(parent) = path.parent() {
        let _ = fs::remove_dir(parent);
    }
    Ok(removed)
}

/// Ejecuta la prueba completa EICAR: crea el archivo temporal, lo analiza con `clamscan` y lo aísla en `.dtvq`.
pub async fn run_eicar_verification(
    app: &AppHandle,
    state: &ScannerState,
) -> Result<EicarTestResult, String> {
    if state.running.load(Ordering::SeqCst) {
        return Err(
            "Espera a que termine el análisis antivirus actual antes de ejecutar la prueba EICAR."
                .to_string(),
        );
    }

    let started = Instant::now();
    updater::ensure_clamav_env(app)?;
    let (db_dir, _) = updater::resolve_effective_db_dir(app)?;
    if !updater::has_clamav_database(&db_dir) {
        return Err(
            "No hay firmas ClamAV descargadas en clamav-db. Pulsa «Actualizar firmas» en Antivirus primero."
                .to_string(),
        );
    }

    let clamscan_path = updater::resolve_binary(app, "clamscan").ok_or_else(|| {
        "No se encontró el binario 'clamscan' en recursos internos ni en PATH.".to_string()
    })?;

    let test_file_str = create_eicar_test_file()?;
    let test_file_path = PathBuf::from(&test_file_str);

    let mut cmd = updater::new_tokio_command(&clamscan_path);
    #[cfg(target_os = "windows")]
    if let Some(parent) = clamscan_path.parent() {
        cmd.current_dir(parent);
        let certs_dir = parent.join("certs");
        if certs_dir.is_dir() {
            cmd.env("CVD_CERTS_DIR", certs_dir);
        }
    }
    cmd.arg(format!("--database={}", db_dir.display()))
        .arg("--")
        .arg(&test_file_path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let output = match cmd.output().await {
        Ok(out) => out,
        Err(err) => {
            let _ = delete_eicar_test_file();
            return Err(format!("Error ejecutando clamscan para prueba EICAR: {err}"));
        }
    };

    let stdout_str = String::from_utf8_lossy(&output.stdout);
    let stderr_str = String::from_utf8_lossy(&output.stderr);

    let mut raw_logs = Vec::new();
    let mut stderr_lines = Vec::new();
    let mut detected_threat: Option<String> = None;

    for line in stdout_str.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        raw_logs.push(trimmed.to_string());
        if let ClamLine::ThreatFound { threat, .. } = parse_clamscan_line(trimmed) {
            detected_threat = Some(threat);
        }
    }

    for line in stderr_str.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("Loading:")
            || trimmed.starts_with("Compiling:")
        {
            continue;
        }
        stderr_lines.push(trimmed.to_string());
        raw_logs.push(format!("[stderr] {trimmed}"));
        if detected_threat.is_none() {
            if let ClamLine::ThreatFound { threat, .. } = parse_clamscan_line(trimmed) {
                detected_threat = Some(threat);
            }
        }
    }

    let exit_code = output.status.code();
    let elapsed = storage::format_duration_es(started.elapsed().as_secs());

    if let Some(threat_name) = detected_threat {
        let app_q = app.clone();
        let path_q = test_file_path.clone();
        let threat_q = threat_name.clone();
        let q_res = tokio::task::spawn_blocking(move || {
            quarantine::quarantine_file(&app_q, &path_q, &threat_q)
        })
        .await
        .map_err(|e| format!("Error interno al aislar muestra EICAR: {e}"))?;

        let _ = delete_eicar_test_file();
        let q_item = q_res?;

        let _ = storage::append_history(
            app,
            HistoryEntry {
                id: storage::new_uid("h-eicar"),
                date: storage::format_timestamp_es(),
                entry_type: "eicar".to_string(),
                title: "Prueba segura de antivirus (EICAR)".to_string(),
                summary: format!(
                    "Firma '{threat_name}' detectada por ClamAV y aislada en Cuarentena ({})",
                    q_item.quarantine_file
                ),
                result: "emerald".to_string(),
                duration_label: elapsed,
            },
        );

        return Ok(EicarTestResult {
            detected: true,
            threat_name: Some(threat_name),
            quarantine_item: Some(q_item),
            test_file_path: test_file_str,
            message: "Prueba EICAR superada: firma detectada y enviada a Cuarentena (.dtvq)."
                .to_string(),
            raw_logs,
        });
    }

    let _ = delete_eicar_test_file();

    if !matches!(exit_code, Some(0) | Some(1)) {
        let detail = format_clamscan_error_reason(exit_code, &stderr_lines, None);
        return Err(format!(
            "Error ejecutando clamscan en prueba EICAR (código {exit_code:?}): {detail}"
        ));
    }

    let _ = storage::append_history(
        app,
        HistoryEntry {
            id: storage::new_uid("h-eicar"),
            date: storage::format_timestamp_es(),
            entry_type: "eicar".to_string(),
            title: "Prueba segura de antivirus (EICAR)".to_string(),
            summary: "ClamAV no reportó detección para el archivo de prueba EICAR.".to_string(),
            result: "amber".to_string(),
            duration_label: elapsed,
        },
    );

    Ok(EicarTestResult {
        detected: false,
        threat_name: None,
        quarantine_item: None,
        test_file_path: test_file_str,
        message: "clamscan no detectó la firma EICAR. Comprueba que las firmas estén actualizadas."
            .to_string(),
        raw_logs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    #[test]
    fn parse_clamscan_lines_cross_platform() {
        assert_eq!(
            parse_clamscan_line(
                r"C:\Users\Cliente\Downloads\eicar.txt: Win.Test.EICAR_HDB-1 FOUND"
            ),
            ClamLine::ThreatFound {
                path: r"C:\Users\Cliente\Downloads\eicar.txt".to_string(),
                threat: "Win.Test.EICAR_HDB-1".to_string(),
            }
        );

        assert_eq!(
            parse_clamscan_line("/home/pepe/Mi Carpeta: 2026/doc.pdf: OK"),
            ClamLine::ScannedFile {
                path: "/home/pepe/Mi Carpeta: 2026/doc.pdf".to_string(),
            }
        );

        assert_eq!(
            parse_clamscan_line("Scanned files: 14820"),
            ClamLine::SummaryScanned(14820)
        );
        assert_eq!(
            parse_clamscan_line("Infected files: 2"),
            ClamLine::SummaryInfected(2)
        );
    }

    #[test]
    fn runtime_eicar_string_matches_official_vector() {
        let eicar = build_eicar_string();
        assert_eq!(eicar.len(), 68);
        let digest = Sha256::digest(eicar.as_bytes());
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
        );
    }

    #[test]
    fn classifies_clamscan_exit_codes_without_false_errors() {
        assert!(!classify_clamscan_exit(Some(0), 10, 0));
        assert!(!classify_clamscan_exit(Some(0), 0, 0));
        assert!(!classify_clamscan_exit(Some(1), 0, 1));
        assert!(!classify_clamscan_exit(Some(1), 5, 1));
        assert!(!classify_clamscan_exit(Some(1), 0, 0));
        assert!(!classify_clamscan_exit(Some(2), 4, 0));
        assert!(classify_clamscan_exit(Some(2), 0, 0));
        assert!(classify_clamscan_exit(None, 0, 0));
    }
}
