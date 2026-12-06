//! Comandos IPC de Tauri v2 expuestos al frontend React de DTV Care.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;

use chrono::Local;
use serde::Serialize;
use tauri::{AppHandle, Emitter, State};
use tauri_plugin_dialog::DialogExt;
use tokio::sync::{mpsc, oneshot};

use crate::branding::{self, BrandingInfo};
use crate::health::{self, HealthState, SmartHealthStatus, SmartReport, SystemMetrics};
use crate::optimizer::{
    self, AppsScanReport, AppsUpgradeResult, CleanupAnalysisReport, CleanupExecutionReport,
};
use crate::quarantine;
use crate::scanner::{self, EicarTestResult, ScanMode, ScanOutcome, ScannerState};
use crate::storage::{self, AppSettings, HistoryEntry, QuarantineItem};
use crate::updater::{
    self, AppReleaseInfo, DepInstallState, DependenciesReport, FreshclamState,
    InstallDependenciesResult,
};
use crate::usb_monitor::UsbMonitorState;

const EVENT_ONE_CLICK_PROGRESS: &str = "one-click-progress";
const SMART_CACHE_TTL_SECS: u64 = 600;

/// Estado sincronizado con `settings.minimizeToTray` para el evento de cierre de ventana.
pub struct TraySettingsState {
    /// Indica si cerrar la ventana principal debe ocultarla en la bandeja del sistema.
    pub minimize_to_tray: Arc<AtomicBool>,
    /// Indica si el icono en bandeja se inicializó correctamente en este entorno.
    pub tray_available: Arc<AtomicBool>,
}

impl TraySettingsState {
    /// Crea el estado inicial de minimización a bandeja.
    pub fn new(enabled: bool) -> Self {
        Self {
            minimize_to_tray: Arc::new(AtomicBool::new(enabled)),
            tray_available: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Actualiza en tiempo real si la ventana se minimiza a la bandeja al cerrarse.
    pub fn set_minimize_to_tray(&self, enabled: bool) {
        self.minimize_to_tray.store(enabled, Ordering::SeqCst);
    }

    /// Registra si el icono de bandeja del sistema está disponible.
    pub fn set_tray_available(&self, available: bool) {
        self.tray_available.store(available, Ordering::SeqCst);
    }

    /// Devuelve `true` si debe ocultarse la ventana en bandeja al cerrar.
    pub fn should_minimize_on_close(&self) -> bool {
        self.minimize_to_tray.load(Ordering::SeqCst)
            && self.tray_available.load(Ordering::SeqCst)
    }
}

/// Estado gestionado para evitar ejecuciones simultáneas de la Revisión Completa en 1 Clic.
#[derive(Default)]
pub struct OneClickState {
    /// Indica si hay una Revisión Completa en curso.
    pub running: Arc<AtomicBool>,
}

struct OneClickGuard(Arc<AtomicBool>);

impl Drop for OneClickGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

/// Evento de progreso unificado emitido durante la Revisión Completa en 1 Clic.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OneClickProgressEvent {
    /// Indica si la revisión sigue ejecutándose.
    pub running: bool,
    /// Porcentaje global acumulado (0-100).
    pub progress: u8,
    /// Descripción legible del paso actual.
    pub current_step: String,
    /// Índice del paso actual (1 a 3).
    pub step_index: u8,
    /// Número total de pasos encadenados.
    pub total_steps: u8,
}

/// Resultado unificado al finalizar la Revisión Completa en 1 Clic.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OneClickCheckResult {
    /// Semáforo resultante (`emerald`, `amber` o `rose`).
    pub level: String,
    /// Resumen global legible para mostrar en Inicio.
    pub summary: String,
    /// Fecha y hora formateada de finalización.
    pub completed_at: String,
    /// Métricas del sistema actualizadas.
    pub metrics: SystemMetrics,
    /// Diagnóstico S.M.A.R.T. actualizado.
    pub smart_report: SmartReport,
    /// Análisis de espacio recuperable actualizado.
    pub cleanup_report: CleanupAnalysisReport,
    /// Indica si el análisis antivirus rápido fue omitido por falta de binario/firmas.
    pub scan_skipped_reason: Option<String>,
    /// Número de archivos inspeccionados en el análisis rápido.
    pub scanned_files: u64,
    /// Amenazas aisladas durante la revisión.
    pub threats_found: u32,
}

/// Resultado devuelto al exportar el informe técnico `.txt` con diálogo nativo.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportReportResult {
    /// Indica si el usuario guardó el informe (`false` si canceló el diálogo).
    pub saved: bool,
    /// Ruta absoluta del archivo `.txt` generado.
    pub path: Option<String>,
}

/// Devuelve los metadatos corporativos y de marca de DTV Care.
#[tauri::command]
pub fn get_branding() -> BrandingInfo {
    branding::get_branding()
}

/// Cierra la aplicación limpiamente (usado por el botón «Salir» del acuerdo de licencia).
#[tauri::command]
pub fn exit_app(app: AppHandle) {
    app.exit(0);
}

/// Carga las preferencias persistentes desde `settings.json`.
#[tauri::command]
pub fn get_settings(app: AppHandle) -> Result<AppSettings, String> {
    storage::load_settings(&app)
}

/// Guarda las preferencias en `settings.json` y sincroniza el Escudo USB y la bandeja del sistema.
#[tauri::command]
pub fn save_settings(
    app: AppHandle,
    usb_monitor: State<'_, UsbMonitorState>,
    tray_settings: State<'_, TraySettingsState>,
    settings: AppSettings,
) -> Result<AppSettings, String> {
    storage::save_settings(&app, &settings)?;
    usb_monitor.set_enabled(settings.usb_shield);
    tray_settings.set_minimize_to_tray(settings.minimize_to_tray);
    Ok(settings)
}

/// Activa o desactiva el Escudo USB en segundo plano y persiste el cambio.
#[tauri::command]
pub fn set_usb_shield(
    app: AppHandle,
    usb_monitor: State<'_, UsbMonitorState>,
    enabled: bool,
) -> Result<AppSettings, String> {
    let mut settings = storage::load_settings(&app)?;
    settings.usb_shield = enabled;
    storage::save_settings(&app, &settings)?;
    usb_monitor.set_enabled(enabled);
    Ok(settings)
}

/// Devuelve el historial cronológico almacenado en `history.json`.
#[tauri::command]
pub fn get_history(app: AppHandle) -> Result<Vec<HistoryEntry>, String> {
    storage::load_history(&app)
}

/// Añade una entrada nueva al historial local y devuelve el historial actualizado.
#[tauri::command]
pub fn add_history_entry(
    app: AppHandle,
    entry_type: String,
    title: String,
    summary: String,
    result: String,
    duration_label: String,
) -> Result<Vec<HistoryEntry>, String> {
    let entry = HistoryEntry {
        id: storage::new_uid("h"),
        date: storage::format_timestamp_es(),
        entry_type,
        title,
        summary,
        result,
        duration_label,
    };
    storage::append_history(&app, entry)
}

/// Detecta `clamscan`, `freshclam`, `smartctl` y la versión/fecha de las firmas ClamAV locales.
#[tauri::command]
pub async fn check_dependencies(app: AppHandle) -> Result<DependenciesReport, String> {
    updater::check_dependencies(&app).await
}

/// Instala automáticamente `clamav` y `smartmontools` en Linux usando `pkexec` y vuelve a comprobar dependencias.
#[tauri::command]
pub async fn install_missing_dependencies(
    app: AppHandle,
    dep_install_state: State<'_, DepInstallState>,
) -> Result<InstallDependenciesResult, String> {
    updater::install_missing_dependencies(&app, &dep_install_state).await
}

/// Ejecuta `freshclam` emitiendo eventos de progreso y actualiza el estado de dependencias.
#[tauri::command]
pub async fn update_clamav_signatures(
    app: AppHandle,
    freshclam_state: State<'_, FreshclamState>,
) -> Result<DependenciesReport, String> {
    updater::run_freshclam_update(&app, &freshclam_state).await
}

/// Consulta GitHub Releases (`DTV-Urquiza/dtv-care`) para comprobar si hay una versión nueva.
#[tauri::command]
pub async fn check_app_release(app: AppHandle) -> Result<AppReleaseInfo, String> {
    updater::check_app_release(&app).await
}

/// Inicia un análisis antivirus (`quick`, `full` o `custom`) con streaming por eventos Tauri v2.
#[tauri::command]
pub async fn start_scan(
    app: AppHandle,
    scanner_state: State<'_, ScannerState>,
    mode: ScanMode,
    custom_paths: Vec<String>,
) -> Result<(), String> {
    scanner::start_scan(&app, &scanner_state, mode, custom_paths).await
}

/// Detiene el proceso `clamscan` activo en tiempo real mediante `child.kill()`.
#[tauri::command]
pub async fn cancel_scan(scanner_state: State<'_, ScannerState>) -> Result<bool, String> {
    scanner::cancel_scan(&scanner_state).await
}

/// Crea el archivo estándar inofensivo EICAR en la carpeta temporal del sistema.
#[tauri::command]
pub fn create_eicar_test_file() -> Result<String, String> {
    scanner::create_eicar_test_file()
}

/// Elimina el archivo temporal de prueba EICAR si existe.
#[tauri::command]
pub fn delete_eicar_test_file() -> Result<bool, String> {
    scanner::delete_eicar_test_file()
}

/// Crea el archivo temporal EICAR, lo analiza con `clamscan` y lo envía a Cuarentena si es detectado.
#[tauri::command]
pub async fn run_eicar_verification(
    app: AppHandle,
    scanner_state: State<'_, ScannerState>,
) -> Result<EicarTestResult, String> {
    scanner::run_eicar_verification(&app, &scanner_state).await
}

/// Lista los elementos actualmente aislados en cuarentena desde `quarantine.json`.
#[tauri::command]
pub fn list_quarantine(app: AppHandle) -> Result<Vec<QuarantineItem>, String> {
    quarantine::list_quarantine_items(&app)
}

/// Aísla manualmente un archivo sospechoso en formato `.dtvq` dentro de cuarentena.
#[tauri::command]
pub async fn quarantine_file(
    app: AppHandle,
    source_path: String,
    threat_name: String,
) -> Result<QuarantineItem, String> {
    tokio::task::spawn_blocking(move || {
        quarantine::quarantine_file(&app, &PathBuf::from(source_path), &threat_name)
    })
    .await
    .map_err(|e| format!("Error interno al mover archivo a cuarentena: {e}"))?
}

/// Restaura un archivo desde cuarentena `.dtvq` a su ubicación original verificando su SHA-256.
#[tauri::command]
pub async fn restore_quarantine_item(
    app: AppHandle,
    id: String,
) -> Result<QuarantineItem, String> {
    tokio::task::spawn_blocking(move || quarantine::restore_quarantine_item(&app, &id))
        .await
        .map_err(|e| format!("Error interno al restaurar desde cuarentena: {e}"))?
}

/// Elimina definitivamente un archivo `.dtvq` de cuarentena y su registro asociado.
#[tauri::command]
pub async fn delete_quarantine_item(
    app: AppHandle,
    id: String,
) -> Result<QuarantineItem, String> {
    tokio::task::spawn_blocking(move || quarantine::delete_quarantine_item(&app, &id))
        .await
        .map_err(|e| format!("Error interno al eliminar de cuarentena: {e}"))?
}

/// Devuelve métricas en vivo de CPU, RAM y espacio por unidad obtenidas con `sysinfo`.
#[tauri::command]
pub async fn get_system_metrics(
    health_state: State<'_, HealthState>,
) -> Result<SystemMetrics, String> {
    health::collect_system_metrics(&health_state).await
}

/// Devuelve la última lectura S.M.A.R.T. guardada en memoria (sin ejecutar nada ni pedir permisos).
#[tauri::command]
pub fn get_cached_smart_report(health_state: State<'_, HealthState>) -> Option<SmartReport> {
    health_state.cached_smart_report()
}

/// Lee S.M.A.R.T. bajo demanda (clic del usuario). Si `refresh` es `false` y hay caché de sesión, la devuelve
/// sin volver a pedir contraseña; si no, lee con `smartctl` y eleva solo ese comando si es imprescindible.
#[tauri::command]
pub async fn get_smart_health(
    app: AppHandle,
    health_state: State<'_, HealthState>,
    refresh: bool,
) -> Result<SmartReport, String> {
    if !refresh {
        if let Some(cached) = health_state.cached_smart_report() {
            return Ok(cached);
        }
    }
    health::collect_smart_report(&app, &health_state, true).await
}

/// Analiza sin borrar cuánto espacio seguro puede recuperarse en el equipo (paso 1).
#[tauri::command]
pub async fn analyze_cleanup(app: AppHandle) -> Result<CleanupAnalysisReport, String> {
    optimizer::analyze_cleanup(&app).await
}

/// Limpia de forma segura las categorías seleccionadas omitiendo symlinks y archivos bloqueados (paso 2).
#[tauri::command]
pub async fn execute_cleanup(
    app: AppHandle,
    category_ids: Vec<String>,
) -> Result<CleanupExecutionReport, String> {
    optimizer::execute_cleanup(&app, category_ids).await
}

/// Lista los programas con actualizaciones pendientes (`winget` en Windows o `apt`/`dnf`/`flatpak` en Linux).
#[tauri::command]
pub async fn list_upgradable_apps(app: AppHandle) -> Result<AppsScanReport, String> {
    optimizer::list_upgradable_apps(&app).await
}

/// Actualiza los programas seleccionados o todos, con respaldo de actualización asistida en Linux.
#[tauri::command]
pub async fn upgrade_apps(
    app: AppHandle,
    app_ids: Vec<String>,
    upgrade_all: bool,
) -> Result<AppsUpgradeResult, String> {
    optimizer::upgrade_apps(&app, app_ids, upgrade_all).await
}

fn emit_one_click(app: &AppHandle, event: OneClickProgressEvent) {
    let _ = app.emit(EVENT_ONE_CLICK_PROGRESS, event);
}

/// Encadena análisis rápido + chequeo S.M.A.R.T. + cálculo de temporales limpiables en un clic.
#[tauri::command]
pub async fn run_one_click_check(
    app: AppHandle,
    scanner_state: State<'_, ScannerState>,
    health_state: State<'_, HealthState>,
    one_click_state: State<'_, OneClickState>,
) -> Result<OneClickCheckResult, String> {
    if one_click_state
        .running
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Err("Ya hay una Revisión Completa en curso.".to_string());
    }
    let _guard = OneClickGuard(Arc::clone(&one_click_state.running));
    let started = Instant::now();

    emit_one_click(
        &app,
        OneClickProgressEvent {
            running: true,
            progress: 5,
            current_step: "Paso 1/3 · Iniciando análisis rápido de amenazas (clamscan)..."
                .to_string(),
            step_index: 1,
            total_steps: 3,
        },
    );

    let (prog_tx, mut prog_rx) = mpsc::channel::<u8>(64);
    let (done_tx, mut done_rx) = oneshot::channel::<ScanOutcome>();

    let scan_fut = async {
        let mut scanned_files = 0u64;
        let mut threats_found = 0u32;
        let mut scan_skipped_reason: Option<String> = None;

        match scanner::start_scan_with_hooks(
            &app,
            &scanner_state,
            ScanMode::Quick,
            Vec::new(),
            false,
            Some(prog_tx),
            Some(done_tx),
        )
        .await
        {
            Ok(()) => {
                let mut prog_open = true;
                let outcome = loop {
                    tokio::select! {
                        biased;
                        res = &mut done_rx => {
                            break res.ok();
                        }
                        maybe_pct = prog_rx.recv(), if prog_open => {
                            if let Some(pct) = maybe_pct {
                                let mapped = 6 + ((pct as u16 * 52) / 100) as u8;
                                emit_one_click(
                                    &app,
                                    OneClickProgressEvent {
                                        running: true,
                                        progress: mapped.min(58),
                                        current_step: format!("Paso 1/3 · Analizando archivos clave ({pct} %)..."),
                                        step_index: 1,
                                        total_steps: 3,
                                    },
                                );
                            } else {
                                prog_open = false;
                            }
                        }
                    }
                };

                if let Some(out) = outcome {
                    scanned_files = out.scanned_files;
                    threats_found = out.threats_found;
                    if out.cancelled {
                        emit_one_click(
                            &app,
                            OneClickProgressEvent {
                                running: false,
                                progress: 0,
                                current_step: "Revisión cancelada manualmente.".to_string(),
                                step_index: 1,
                                total_steps: 3,
                            },
                        );
                        return Err("La Revisión Completa fue cancelada por el usuario.".to_string());
                    }
                    if let Some(err) = out.error {
                        scan_skipped_reason = Some(err);
                    }
                }
            }
            Err(reason) => {
                scan_skipped_reason = Some(reason);
            }
        }
        Ok::<(u64, u32, Option<String>), String>((scanned_files, threats_found, scan_skipped_reason))

    };

    emit_one_click(
        &app,
        OneClickProgressEvent {
            running: true,
            progress: 30,
            current_step: "Analizando amenazas · calculando temporales y salud de discos en paralelo..."
                .to_string(),
            step_index: 2,
            total_steps: 3,
        },
    );

    let side_fut = async {
        let smart_fut = async {
            match health_state.cached_smart_report_fresh(SMART_CACHE_TTL_SECS) {
                Some(cached) => Ok(cached),
                None => health::collect_smart_report(&app, &health_state, true).await,
            }
        };
        tokio::join!(
            smart_fut,
            health::collect_system_metrics(&health_state),
            optimizer::analyze_cleanup(&app)
        )
    };

    let (scan_res, (smart_res, metrics_res, cleanup_res)) = tokio::join!(scan_fut, side_fut);
    let (scanned_files, threats_found, scan_skipped_reason) = scan_res?;
    let smart_report = smart_res?;
    let metrics = metrics_res?;
    let cleanup_report = cleanup_res?;

    let completed_at = storage::format_timestamp_es();
    let duration_label = storage::format_duration_es(started.elapsed().as_secs());

    let mut level = if threats_found > 0
        || smart_report.overall_health == SmartHealthStatus::Critical
    {
        "rose"
    } else if smart_report.overall_health == SmartHealthStatus::Warning
        || scan_skipped_reason.is_some()
    {
        "amber"
    } else {
        "emerald"
    };

    if threats_found > 0 && smart_report.overall_health != SmartHealthStatus::Critical {
        // Amenazas aisladas en cuarentena requieren atención/verificación en Historial y Cuarentena
        level = "amber";
    }

    let scan_part = if let Some(skip) = &scan_skipped_reason {
        format!("Antivirus omitido ({skip})")
    } else if threats_found > 0 {
        format!("{scanned_files} archivos revisados, {threats_found} amenaza(s) aislada(s)")
    } else {
        format!("{scanned_files} archivos limpios")
    };

    let summary = format!(
        "{scan_part} · Discos: {} · Recuperable: {:.1} MB",
        smart_report.summary_text, cleanup_report.total_size_mb
    );

    let _ = storage::append_history(
        &app,
        HistoryEntry {
            id: storage::new_uid("h-1click"),
            date: completed_at.clone(),
            entry_type: "one-click".to_string(),
            title: "Revisión Completa en 1 Clic".to_string(),
            summary: summary.clone(),
            result: level.to_string(),
            duration_label,
        },
    );

    emit_one_click(
        &app,
        OneClickProgressEvent {
            running: false,
            progress: 100,
            current_step: "Revisión completada".to_string(),
            step_index: 3,
            total_steps: 3,
        },
    );

    Ok(OneClickCheckResult {
        level: level.to_string(),
        summary,
        completed_at,
        metrics,
        smart_report,
        cleanup_report,
        scan_skipped_reason,
        scanned_files,
        threats_found,
    })
}

/// Genera y guarda mediante `tauri-plugin-dialog` el informe `.txt` para el técnico SAT de DTV Urquiza.
#[tauri::command]
pub async fn export_technician_report(
    app: AppHandle,
    health_state: State<'_, HealthState>,
) -> Result<ExportReportResult, String> {
    let smart = match health_state.cached_smart_report() {
        Some(cached) => cached,
        None => health::collect_smart_report(&app, &health_state, false).await?,
    };
    let metrics = health::collect_system_metrics(&health_state).await?;
    let deps = updater::check_dependencies(&app).await?;
    let settings = storage::load_settings(&app)?;
    let quarantine_items = quarantine::list_quarantine_items(&app)?;
    let history_items = storage::load_history(&app)?;

    let report_content = health::build_technician_report_text(
        &metrics,
        &smart,
        &deps,
        &settings,
        &quarantine_items,
        &history_items,
    );

    let default_name = format!(
        "dtv-care-informe-tecnico-{}.txt",
        Local::now().format("%Y%m%d-%H%M")
    );

    let (tx, rx) = oneshot::channel();
    app.dialog()
        .file()
        .set_title("Exportar Informe para el Técnico — DTV Care")
        .set_file_name(&default_name)
        .add_filter("Informe de texto (.txt)", &["txt"])
        .save_file(move |picked| {
            let _ = tx.send(picked);
        });

    let picked = rx
        .await
        .map_err(|_| "No se recibió respuesta del diálogo de guardado.".to_string())?;

    let Some(file_path) = picked else {
        return Ok(ExportReportResult {
            saved: false,
            path: None,
        });
    };

    let dest_path = file_path
        .into_path()
        .map_err(|e| format!("Ruta de destino inválida al exportar informe: {e}"))?;

    fs::write(&dest_path, report_content.as_bytes()).map_err(|e| {
        format!(
            "No se pudo guardar el informe técnico en '{}': {e}",
            dest_path.display()
        )
    })?;

    Ok(ExportReportResult {
        saved: true,
        path: Some(dest_path.to_string_lossy().to_string()),
    })
}
