//! Comandos IPC de Tauri v2 expuestos al frontend React de DTV Care v2.1.0.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;

use chrono::Local;
use serde::Serialize;
use tauri::{AppHandle, Emitter, State};
use tauri_plugin_autostart::ManagerExt;
use tauri_plugin_dialog::DialogExt;
use tokio::sync::{mpsc, oneshot};

use crate::auth::{self, AccountStatus, AuthFlowState, SendReportResult};
use crate::branding::{self, BrandingInfo};
use crate::driver_updater::{
    self, DriverInstallResult, DriverUpdaterState, DriverUpdatesReport,
};
use crate::hardware_check::{self, HardwareCheckReport, HardwareCheckState};
use crate::health::{
    self, HealthState, SecurityAuditReport, SmartHealthStatus, SmartReport, SystemMetrics,
};
use crate::network_diag::{self, NetworkDiagReport};
use crate::optimizer::{
    self, AppsScanReport, AppsUpgradeResult, CleanupAnalysisReport, CleanupExecutionReport,
};
use crate::quarantine;
use crate::realtime_shield::{RealtimeShieldState, RealtimeShieldStatus};
use crate::scanner::{self, EicarTestResult, ScanMode, ScanOutcome, ScannerState};
use crate::startup_manager::{self, StartupListReport};
use crate::storage::{self, AppSettings, HistoryEntry, QuarantineItem};
use crate::updater::{
    self, AppReleaseInfo, AppUpdateState, DepInstallState, DependenciesReport, FreshclamState,
    InstallDependenciesResult,
};
use crate::usb_monitor::UsbMonitorState;
use crate::TrayMenuHandles;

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
    pub running: bool,
    pub progress: u8,
    pub current_step: String,
    pub step_index: u8,
    pub total_steps: u8,
}

/// Resultado unificado al finalizar la Revisión Inteligente en 1 Clic (4 fases).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OneClickCheckResult {
    pub level: String,
    pub summary: String,
    pub completed_at: String,
    pub metrics: SystemMetrics,
    pub smart_report: SmartReport,
    pub cleanup_report: CleanupAnalysisReport,
    pub hardware_report: HardwareCheckReport,
    pub driver_summary: String,
    pub driver_safe_count: usize,
    pub driver_critical_count: usize,
    pub network_report: NetworkDiagReport,
    pub audit_report: SecurityAuditReport,
    pub scan_skipped_reason: Option<String>,
    pub scanned_files: u64,
    pub threats_found: u32,
}

/// Resultado devuelto al exportar el informe técnico `.txt` con diálogo nativo.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportReportResult {
    pub saved: bool,
    pub path: Option<String>,
}

fn sync_runtime_with_settings(
    app: &AppHandle,
    settings: &AppSettings,
    usb_monitor: &UsbMonitorState,
    tray_settings: &TraySettingsState,
    realtime_shield: &RealtimeShieldState,
    tray_menu: &TrayMenuHandles,
) {
    usb_monitor.set_enabled(settings.usb_shield);
    usb_monitor.set_notifications_enabled(settings.notifications_enabled);
    tray_settings.set_minimize_to_tray(settings.minimize_to_tray);
    realtime_shield.apply_settings(settings);
    tray_menu.update_shield_labels(settings.realtime_shield_enabled);

    if settings.eula_accepted {
        let autostart = app.autolaunch();
        if settings.auto_start_enabled {
            let _ = autostart.enable();
        } else {
            let _ = autostart.disable();
        }
    }
}

/// Devuelve los metadatos corporativos y de marca de DTV Care.
#[tauri::command]
pub fn get_branding() -> BrandingInfo {
    branding::get_branding()
}

/// Cierra la aplicación limpiamente (aplicando antes actualización verificada pendiente en Windows).
#[tauri::command]
pub fn exit_app(app: AppHandle) {
    updater::trigger_pending_update_on_exit(&app);
    app.exit(0);
}

/// Carga las preferencias persistentes desde `settings.json`.
#[tauri::command]
pub fn get_settings(app: AppHandle) -> Result<AppSettings, String> {
    storage::load_settings(&app)
}

/// Guarda las preferencias en `settings.json` y sincroniza todos los servicios en segundo plano.
#[tauri::command]
pub fn save_settings(
    app: AppHandle,
    usb_monitor: State<'_, UsbMonitorState>,
    tray_settings: State<'_, TraySettingsState>,
    realtime_shield: State<'_, RealtimeShieldState>,
    tray_menu: State<'_, TrayMenuHandles>,
    settings: AppSettings,
) -> Result<AppSettings, String> {
    storage::save_settings(&app, &settings)?;
    sync_runtime_with_settings(
        &app,
        &settings,
        &usb_monitor,
        &tray_settings,
        &realtime_shield,
        &tray_menu,
    );
    Ok(settings)
}

/// Restablece las preferencias a los valores de fábrica conservando la aceptación del EULA vigente.
#[tauri::command]
pub fn reset_default_settings(
    app: AppHandle,
    usb_monitor: State<'_, UsbMonitorState>,
    tray_settings: State<'_, TraySettingsState>,
    realtime_shield: State<'_, RealtimeShieldState>,
    tray_menu: State<'_, TrayMenuHandles>,
) -> Result<AppSettings, String> {
    let current = storage::load_settings(&app).unwrap_or_default();
    let mut defaults = AppSettings::default();
    defaults.eula_accepted = current.eula_accepted;
    defaults.eula_version = current.eula_version;
    defaults.eula_accepted_at = current.eula_accepted_at;
    defaults.total_freed_bytes = current.total_freed_bytes;
    defaults.total_cleanups_count = current.total_cleanups_count;

    storage::save_settings(&app, &defaults)?;
    sync_runtime_with_settings(
        &app,
        &defaults,
        &usb_monitor,
        &tray_settings,
        &realtime_shield,
        &tray_menu,
    );
    Ok(defaults)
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

/// Consulta el estado real registrado en el sistema operativo de `tauri-plugin-autostart`.
#[tauri::command]
pub fn get_autostart_status(app: AppHandle) -> Result<bool, String> {
    app.autolaunch()
        .is_enabled()
        .map_err(|e| format!("No se pudo consultar el inicio automático del sistema: {e}"))
}

/// Activa o desactiva el inicio automático del sistema (`--minimized`) y lo guarda en `settings.json`.
#[tauri::command]
pub fn set_autostart_enabled(app: AppHandle, enabled: bool) -> Result<AppSettings, String> {
    let autostart = app.autolaunch();
    if enabled {
        autostart
            .enable()
            .map_err(|e| format!("No se pudo activar el inicio automático: {e}"))?;
    } else {
        autostart
            .disable()
            .map_err(|e| format!("No se pudo desactivar el inicio automático: {e}"))?;
    }
    let mut settings = storage::load_settings(&app)?;
    settings.auto_start_enabled = enabled;
    storage::save_settings(&app, &settings)?;
    Ok(settings)
}

/// Devuelve el estado y estadísticas en vivo del Escudo en Tiempo Real.
#[tauri::command]
pub fn get_realtime_shield_status(
    realtime_shield: State<'_, RealtimeShieldState>,
) -> RealtimeShieldStatus {
    realtime_shield.status()
}

/// Activa o pausa en caliente el Escudo en Tiempo Real y actualiza bandeja y ajustes.
#[tauri::command]
pub fn set_realtime_shield_enabled(
    app: AppHandle,
    realtime_shield: State<'_, RealtimeShieldState>,
    tray_menu: State<'_, TrayMenuHandles>,
    enabled: bool,
) -> Result<RealtimeShieldStatus, String> {
    let mut settings = storage::load_settings(&app)?;
    settings.realtime_shield_enabled = enabled;
    storage::save_settings(&app, &settings)?;
    realtime_shield.apply_settings(&settings);
    tray_menu.update_shield_labels(enabled);
    Ok(realtime_shield.status())
}

/// Añade una carpeta adicional a la vigilancia del Escudo en Tiempo Real.
#[tauri::command]
pub fn add_realtime_watched_dir(
    app: AppHandle,
    realtime_shield: State<'_, RealtimeShieldState>,
    path: String,
) -> Result<AppSettings, String> {
    let trimmed = path.trim().to_string();
    if trimmed.is_empty() || !PathBuf::from(&trimmed).is_dir() {
        return Err("Selecciona una carpeta existente para vigilar en tiempo real.".to_string());
    }
    let mut settings = storage::load_settings(&app)?;
    if !settings
        .realtime_watched_dirs
        .iter()
        .any(|p| p.eq_ignore_ascii_case(&trimmed))
    {
        settings.realtime_watched_dirs.push(trimmed);
        storage::save_settings(&app, &settings)?;
        realtime_shield.apply_settings(&settings);
    }
    Ok(settings)
}

/// Quita una carpeta adicional vigilada del Escudo en Tiempo Real.
#[tauri::command]
pub fn remove_realtime_watched_dir(
    app: AppHandle,
    realtime_shield: State<'_, RealtimeShieldState>,
    path: String,
) -> Result<AppSettings, String> {
    let mut settings = storage::load_settings(&app)?;
    settings.realtime_watched_dirs.retain(|p| p != &path);
    storage::save_settings(&app, &settings)?;
    realtime_shield.apply_settings(&settings);
    Ok(settings)
}

/// Añade una ruta o extensión a la lista de Exclusiones (Escudo en Tiempo Real y escáner).
#[tauri::command]
pub fn add_exclusion(
    app: AppHandle,
    realtime_shield: State<'_, RealtimeShieldState>,
    pattern: String,
) -> Result<AppSettings, String> {
    let trimmed = pattern.trim().to_string();
    if trimmed.is_empty() {
        return Err("Escribe una ruta, carpeta o extensión válida (ej. .iso o *.log).".to_string());
    }
    let mut settings = storage::load_settings(&app)?;
    if !settings
        .exclusions
        .iter()
        .any(|e| e.eq_ignore_ascii_case(&trimmed))
    {
        settings.exclusions.push(trimmed);
        storage::save_settings(&app, &settings)?;
        realtime_shield.apply_settings(&settings);
    }
    Ok(settings)
}

/// Elimina una regla de la lista de Exclusiones.
#[tauri::command]
pub fn remove_exclusion(
    app: AppHandle,
    realtime_shield: State<'_, RealtimeShieldState>,
    pattern: String,
) -> Result<AppSettings, String> {
    let mut settings = storage::load_settings(&app)?;
    settings.exclusions.retain(|e| e != &pattern);
    storage::save_settings(&app, &settings)?;
    realtime_shield.apply_settings(&settings);
    Ok(settings)
}

/// Lista programas configurados en el arranque del usuario (HKCU/Startup en Windows; ~/.config/autostart en Linux).
#[tauri::command]
pub async fn list_startup_items() -> Result<StartupListReport, String> {
    tokio::task::spawn_blocking(startup_manager::list_startup_items)
        .await
        .map_err(|e| format!("Error interno leyendo programas al inicio: {e}"))?
}

/// Habilita o deshabilita una entrada de inicio del usuario de forma segura.
#[tauri::command]
pub async fn set_startup_item_enabled(
    app: AppHandle,
    id: String,
    enabled: bool,
) -> Result<StartupListReport, String> {
    tokio::task::spawn_blocking(move || startup_manager::set_startup_item_enabled(&app, &id, enabled))
        .await
        .map_err(|e| format!("Error interno actualizando programa al inicio: {e}"))?
}

/// Ejecuta el diagnóstico completo de red (DNS, latencias, IP local, puerta de enlace y consejos).
#[tauri::command]
pub async fn run_network_diagnostics() -> NetworkDiagReport {
    network_diag::run_network_diagnostics().await
}

/// Ejecuta la auditoría de seguridad en solo lectura del equipo y devuelve Puntuación 0–100.
#[tauri::command]
pub async fn get_security_audit(
    app: AppHandle,
    realtime_shield: State<'_, RealtimeShieldState>,
) -> Result<SecurityAuditReport, String> {
    let rt_enabled = realtime_shield.status().enabled;
    health::collect_security_audit(&app, rt_enabled, None, None, None).await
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

/// Devuelve el estado en caché de la última comprobación/descarga SHA-256 de actualización.
#[tauri::command]
pub fn get_app_update_status(app_update_state: State<'_, AppUpdateState>) -> Option<AppReleaseInfo> {
    app_update_state.snapshot()
}

/// Descarga el instalador oficial y verifica su SHA-256 byte a byte antes de habilitar la instalación.
#[tauri::command]
pub async fn download_and_verify_app_update(
    app: AppHandle,
    app_update_state: State<'_, AppUpdateState>,
) -> Result<AppReleaseInfo, String> {
    updater::download_and_verify_app_update(&app, &app_update_state).await
}

/// Aplica una actualización ya verificada por SHA-256 (re-verificando antes de ejecutar).
#[tauri::command]
pub async fn apply_verified_update(
    app: AppHandle,
    app_update_state: State<'_, AppUpdateState>,
    relaunch: bool,
) -> Result<String, String> {
    updater::apply_verified_update(&app, &app_update_state, relaunch).await
}

/// Consulta controladores oficiales (Windows Update WHQL / Linux LVFS + repos) sin elevación.
#[tauri::command]
pub async fn check_driver_updates(
    app: AppHandle,
    driver_state: State<'_, DriverUpdaterState>,
) -> Result<DriverUpdatesReport, String> {
    driver_updater::check_driver_updates(&app, &driver_state).await
}

/// Instala controladores seguros con doble barrera anti-BSOD y Punto de Restauración obligatorio en Windows.
#[tauri::command]
pub async fn install_safe_drivers(
    app: AppHandle,
    driver_state: State<'_, DriverUpdaterState>,
    driver_ids: Vec<String>,
    include_critical_tech_mode: bool,
) -> Result<DriverInstallResult, String> {
    driver_updater::install_safe_drivers(&app, &driver_state, driver_ids, include_critical_tech_mode)
        .await
}

/// Abre Restaurar Sistema de Windows (`rstrui.exe`) para deshacer cambios de drivers.
#[tauri::command]
pub fn open_system_restore() -> Result<String, String> {
    driver_updater::open_system_restore()
}

/// Ejecuta el chequeo completo de los 7 bloques de hardware y almacena el resultado.
#[tauri::command]
pub async fn run_hardware_check(
    app: AppHandle,
    health_state: State<'_, HealthState>,
    hardware_state: State<'_, HardwareCheckState>,
    allow_smart_elevation: bool,
) -> Result<HardwareCheckReport, String> {
    hardware_check::run_hardware_check(&app, &health_state, &hardware_state, allow_smart_elevation)
        .await
}

/// Devuelve el último informe de hardware en caché sin re-ejecutar sondas.
#[tauri::command]
pub fn get_cached_hardware_report(
    hardware_state: State<'_, HardwareCheckState>,
) -> Option<HardwareCheckReport> {
    hardware_state.cached()
}

/// Ejecuta el mantenimiento automático semanal ahora mismo (actualización segura + limpieza temporal).
#[tauri::command]
pub async fn run_weekly_maintenance_now(app: AppHandle) -> Result<Option<String>, String> {
    optimizer::run_weekly_auto_maintenance(&app, true).await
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

/// Lee S.M.A.R.T. bajo demanda (clic del usuario).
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

/// Encadena las 4 fases de la Revisión Inteligente en 1 Clic:
/// 1. Virus y amenazas -> 2. Basura y velocidad -> 3. Hardware y drivers -> 4. Red y seguridad.
#[tauri::command]
pub async fn run_one_click_check(
    app: AppHandle,
    scanner_state: State<'_, ScannerState>,
    health_state: State<'_, HealthState>,
    hardware_state: State<'_, HardwareCheckState>,
    driver_state: State<'_, DriverUpdaterState>,
    realtime_shield: State<'_, RealtimeShieldState>,
    one_click_state: State<'_, OneClickState>,
) -> Result<OneClickCheckResult, String> {
    if one_click_state
        .running
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Err("Ya hay una Revisión Inteligente en curso.".to_string());
    }
    let _guard = OneClickGuard(Arc::clone(&one_click_state.running));
    let started = Instant::now();

    emit_one_click(
        &app,
        OneClickProgressEvent {
            running: true,
            progress: 5,
            current_step: "Fase 1/4 · Virus y amenazas (análisis rápido antivirus)..."
                .to_string(),
            step_index: 1,
            total_steps: 4,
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
                                let mapped = 6 + ((pct as u16 * 32) / 100) as u8;
                                emit_one_click(
                                    &app,
                                    OneClickProgressEvent {
                                        running: true,
                                        progress: mapped.min(38),
                                        current_step: format!("Fase 1/4 · Virus y amenazas ({pct} %)..."),
                                        step_index: 1,
                                        total_steps: 4,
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
                                total_steps: 4,
                            },
                        );
                        return Err("La Revisión Inteligente fue cancelada por el usuario.".to_string());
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

    emit_one_click(
        &app,
        OneClickProgressEvent {
            running: true,
            progress: 55,
            current_step: format!(
                "Fase 2/4 · Basura y velocidad ({:.1} MB recuperables detectados)...",
                cleanup_report.total_size_mb
            ),
            step_index: 2,
            total_steps: 4,
        },
    );

    emit_one_click(
        &app,
        OneClickProgressEvent {
            running: true,
            progress: 72,
            current_step: "Fase 3/4 · Comprobando hardware (7 bloques) y drivers oficiales..."
                .to_string(),
            step_index: 3,
            total_steps: 4,
        },
    );

    let (hw_res, drv_res) = tokio::join!(
        hardware_check::run_hardware_check(&app, &health_state, &hardware_state, false),
        driver_updater::check_driver_updates(&app, &driver_state)
    );
    let hardware_report = hw_res?;
    let (driver_summary, driver_safe_count, driver_critical_count) = match drv_res {
        Ok(d) => (d.summary, d.safe_drivers.len(), d.critical_drivers.len()),
        Err(err) => (
            format!("Drivers no consultados ({err})"),
            0,
            0,
        ),
    };

    emit_one_click(
        &app,
        OneClickProgressEvent {
            running: true,
            progress: 88,
            current_step: "Fase 4/4 · Verificando red, cortafuegos y puntuación de seguridad..."
                .to_string(),
            step_index: 4,
            total_steps: 4,
        },
    );

    let rt_enabled = realtime_shield.status().enabled;
    let (network_report, audit_res) = tokio::join!(
        network_diag::run_network_diagnostics(),
        health::collect_security_audit(&app, rt_enabled, None, None, None)
    );
    let audit_report = audit_res?;

    let completed_at = storage::format_timestamp_es();
    let duration_label = storage::format_duration_es(started.elapsed().as_secs());

    let level = if threats_found > 0
        || smart_report.overall_health == SmartHealthStatus::Critical
        || hardware_report.overall_level == "rose"
    {
        "rose"
    } else if smart_report.overall_health == SmartHealthStatus::Warning
        || hardware_report.overall_level == "amber"
        || scan_skipped_reason.is_some()
        || audit_report.level != "emerald"
        || network_report.level != "emerald"
    {
        "amber"
    } else {
        "emerald"
    };

    let scan_part = if let Some(skip) = &scan_skipped_reason {
        format!("Antivirus omitido ({skip})")
    } else if threats_found > 0 {
        format!("{scanned_files} archivos revisados, {threats_found} amenaza(s) aislada(s)")
    } else {
        format!("{scanned_files} archivos limpios")
    };

    let hw_part = if hardware_report.has_issues {
        format!("Hardware con avisos ({})", hardware_report.issues_list.join(", "))
    } else {
        "Hardware correcto".to_string()
    };

    let summary = format!(
        "{scan_part} · {hw_part} · Recuperable: {:.1} MB · Seguridad: {}/100",
        cleanup_report.total_size_mb, audit_report.score
    );

    let _ = storage::append_history(
        &app,
        HistoryEntry {
            id: storage::new_uid("h-1click"),
            date: completed_at.clone(),
            entry_type: "one-click".to_string(),
            title: "Revisión Inteligente en 1 Clic".to_string(),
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
            step_index: 4,
            total_steps: 4,
        },
    );

    Ok(OneClickCheckResult {
        level: level.to_string(),
        summary,
        completed_at,
        metrics,
        smart_report,
        cleanup_report,
        hardware_report,
        driver_summary,
        driver_safe_count,
        driver_critical_count,
        network_report,
        audit_report,
        scan_skipped_reason,
        scanned_files,
        threats_found,
    })
}

async fn compose_full_technician_report(
    app: &AppHandle,
    health_state: &HealthState,
    realtime_shield: &RealtimeShieldState,
    hardware_state: &HardwareCheckState,
    driver_state: &DriverUpdaterState,
) -> Result<(String, SecurityAuditReport, SmartReport, NetworkDiagReport, usize), String> {
    let smart = match health_state.cached_smart_report() {
        Some(cached) => cached,
        None => health::collect_smart_report(app, health_state, false).await?,
    };
    let settings = storage::load_settings(app)?;
    let quarantine_items = quarantine::list_quarantine_items(app)?;
    let history_items = storage::load_history(app)?;
    let rt_status = realtime_shield.status();
    let account = auth::get_account_status(app).ok();
    let cached_hw = hardware_state.cached();
    let cached_drv = driver_state.cached();

    let (metrics_res, deps_res, network, startup_res) = tokio::join!(
        health::collect_system_metrics(health_state),
        updater::check_dependencies(app),
        network_diag::run_network_diagnostics(),
        tokio::task::spawn_blocking(startup_manager::list_startup_items)
    );
    let metrics = metrics_res?;
    let deps = deps_res?;
    let startup = startup_res.ok().and_then(Result::ok);

    let audit = health::collect_security_audit(
        app,
        rt_status.enabled,
        Some(&deps),
        Some(&settings),
        Some(&history_items),
    )
    .await?;

    let report_content = health::build_technician_report_text(
        &metrics,
        &smart,
        &deps,
        &settings,
        &quarantine_items,
        &history_items,
        Some(&audit),
        Some(&rt_status),
        Some(&network),
        startup.as_ref(),
        account.as_ref(),
        cached_hw.as_ref(),
        cached_drv.as_ref(),
    );

    Ok((
        report_content,
        audit,
        smart,
        network,
        quarantine_items.len(),
    ))
}

/// Genera y guarda mediante `tauri-plugin-dialog` el informe `.txt` enriquecido para el técnico SAT.
#[tauri::command]
pub async fn export_technician_report(
    app: AppHandle,
    health_state: State<'_, HealthState>,
    realtime_shield: State<'_, RealtimeShieldState>,
    hardware_state: State<'_, HardwareCheckState>,
    driver_state: State<'_, DriverUpdaterState>,
) -> Result<ExportReportResult, String> {
    let (report_content, _, _, _, _) = compose_full_technician_report(
        &app,
        &health_state,
        &realtime_shield,
        &hardware_state,
        &driver_state,
    )
    .await?;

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

/// Devuelve el estado de la cuenta vinculada Google / `dtvurquiza.com`.
#[tauri::command]
pub fn get_account_status(app: AppHandle) -> Result<AccountStatus, String> {
    auth::get_account_status(&app)
}

/// Inicia sesión con Google OAuth 2.0 + PKCE en navegador externo y vincula con `dtvurquiza.com`.
#[tauri::command]
pub async fn start_google_login(
    app: AppHandle,
    auth_flow: State<'_, AuthFlowState>,
) -> Result<AccountStatus, String> {
    auth::start_google_oauth_login(&app, &auth_flow).await
}

/// Cancela un flujo de inicio de sesión con Google en curso.
#[tauri::command]
pub async fn cancel_google_login(auth_flow: State<'_, AuthFlowState>) -> Result<bool, String> {
    Ok(auth::cancel_google_oauth_login(&auth_flow).await)
}

/// Vincula este equipo mediante código de 6 dígitos generado en `dtvurquiza.com`.
#[tauri::command]
pub async fn link_account_with_code(
    app: AppHandle,
    code: String,
) -> Result<AccountStatus, String> {
    auth::link_with_dtv_code(&app, &code).await
}

/// Sincroniza el nombre del equipo y preferencias seleccionadas con `dtvurquiza.com`.
#[tauri::command]
pub async fn sync_account_preferences(app: AppHandle) -> Result<AccountStatus, String> {
    auth::sync_account_preferences(&app).await
}

/// Envía el informe técnico enriquecido `.txt` a la cuenta del cliente en `dtvurquiza.com`.
#[tauri::command]
pub async fn send_report_to_dtv_account(
    app: AppHandle,
    health_state: State<'_, HealthState>,
    realtime_shield: State<'_, RealtimeShieldState>,
    hardware_state: State<'_, HardwareCheckState>,
    driver_state: State<'_, DriverUpdaterState>,
) -> Result<SendReportResult, String> {
    let (report_text, audit, smart, network, quarantine_count) = compose_full_technician_report(
        &app,
        &health_state,
        &realtime_shield,
        &hardware_state,
        &driver_state,
    )
    .await?;
    auth::send_technical_report(
        &app,
        &report_text,
        audit.score,
        &smart.overall_level,
        &network.status_label,
        realtime_shield.status().enabled,
        quarantine_count,
    )
    .await
}

/// Cierra la sesión localmente borrando tokens almacenados en keyring / bóveda cifrada.
#[tauri::command]
pub fn logout_account(app: AppHandle) -> Result<AccountStatus, String> {
    auth::logout_account(&app)
}

/// Desvincula el equipo tanto en `dtvurquiza.com` como en el almacén local.
#[tauri::command]
pub async fn unlink_device(app: AppHandle) -> Result<AccountStatus, String> {
    auth::unlink_device(&app).await
}
