//! Persistencia local en JSON con escritura atómica en el directorio de datos de DTV Care.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use chrono::Local;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Manager};

use crate::security;

const SETTINGS_FILE: &str = "settings.json";
const HISTORY_FILE: &str = "history.json";
const QUARANTINE_FILE: &str = "quarantine.json";
const REALTIME_STATS_FILE: &str = "realtime_stats.json";
const MAX_HISTORY_ENTRIES: usize = 200;
/// Versión vigente del Acuerdo de Licencia (GNU GPLv3) y Privacidad local.
pub const CURRENT_EULA_VERSION: &str = "2.1.0";

static STORAGE_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
static UID_COUNTER: AtomicU64 = AtomicU64::new(1);

fn lock_storage() -> Result<MutexGuard<'static, ()>, String> {
    STORAGE_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .map_err(|_| "Error al adquirir el bloqueo de almacenamiento local".to_string())
}

fn default_theme() -> String {
    "light".to_string()
}

fn default_true() -> bool {
    true
}

fn default_realtime_action() -> String {
    "quarantine".to_string()
}

fn default_eula_version() -> String {
    CURRENT_EULA_VERSION.to_string()
}

/// Preferencias persistentes de la aplicación almacenadas en `settings.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AppSettings {
    /// Tema visual seleccionado (`light`, `dark` o `system`).
    #[serde(default = "default_theme")]
    pub theme: String,
    /// Activa el arranque automático al iniciar sesión en Windows o Linux.
    #[serde(default = "default_true", alias = "auto_start_enabled")]
    pub auto_start_enabled: bool,
    /// Cuando inicia desde el arranque del sistema (`--minimized`), arranca oculto en la bandeja.
    #[serde(default = "default_true", alias = "start_minimized")]
    pub start_minimized: bool,
    /// Activa o desactiva el escudo automático para unidades USB.
    #[serde(default = "default_true", alias = "usb_shield")]
    pub usb_shield: bool,
    /// Indica si la aplicación debe permanecer minimizada en la bandeja del sistema al cerrar.
    #[serde(default = "default_true", alias = "minimize_to_tray")]
    pub minimize_to_tray: bool,
    /// Habilita las notificaciones nativas del sistema operativo.
    #[serde(default = "default_true", alias = "notifications_enabled")]
    pub notifications_enabled: bool,
    /// Activa o pausa el Escudo en Tiempo Real basado en eventos del sistema de archivos.
    #[serde(default = "default_true", alias = "realtime_shield_enabled")]
    pub realtime_shield_enabled: bool,
    /// Respuesta ante amenaza detectada en tiempo real: `quarantine` (por defecto) o `alert`.
    #[serde(default = "default_realtime_action", alias = "realtime_action")]
    pub realtime_action: String,
    /// Carpetas adicionales vigiladas en tiempo real configuradas por el usuario.
    #[serde(default, alias = "realtime_watched_dirs")]
    pub realtime_watched_dirs: Vec<String>,
    /// Lista de exclusiones (rutas, carpetas o extensiones como `.iso` / `*.log`).
    #[serde(default)]
    pub exclusions: Vec<String>,
    /// Nombre legible del equipo mostrado en la cuenta vinculada DTV Urquiza.
    #[serde(default, alias = "device_name")]
    pub device_name: String,
    /// Client ID de Google OAuth 2.0 opcional configurado manualmente desde Ajustes.
    #[serde(default, alias = "google_client_id_override")]
    pub google_client_id_override: Option<String>,
    /// Bytes acumulados liberados históricamente mediante Limpieza Segura.
    #[serde(default, alias = "total_freed_bytes")]
    pub total_freed_bytes: u64,
    /// Número total de limpiezas seguras completadas.
    #[serde(default, alias = "total_cleanups_count")]
    pub total_cleanups_count: u64,
    /// Modo Piloto Automático (actualizaciones de app, firmas y mantenimiento semanal).
    #[serde(default = "default_true", alias = "autopilot_enabled")]
    pub autopilot_enabled: bool,
    /// Actualización automática verificada por SHA-256 de DTV Care.
    #[serde(default = "default_true", alias = "auto_update_app")]
    pub auto_update_app: bool,
    /// Actualización automática de firmas ClamAV cada 6 horas.
    #[serde(default = "default_true", alias = "auto_update_signatures")]
    pub auto_update_signatures: bool,
    /// Mantenimiento automático semanal (limpieza segura y programas sin root).
    #[serde(default = "default_true", alias = "auto_weekly_maintenance")]
    pub auto_weekly_maintenance: bool,
    /// Marca ISO RFC3339 del último mantenimiento automático semanal.
    #[serde(default, alias = "last_auto_maintenance_at")]
    pub last_auto_maintenance_at: Option<String>,
    /// Resumen legible del último mantenimiento automático semanal.
    #[serde(default, alias = "last_auto_maintenance_summary")]
    pub last_auto_maintenance_summary: Option<String>,
    /// Desbloqueo avanzado (solo técnicos) para drivers críticos en Opciones Avanzadas.
    #[serde(default, alias = "technician_unlock_critical_drivers")]
    pub technician_unlock_critical_drivers: bool,
    /// Indica si el usuario aceptó el acuerdo de licencia GPLv3 y la política de privacidad local.
    #[serde(default, alias = "eula_accepted")]
    pub eula_accepted: bool,
    /// Versión del acuerdo EULA aceptado o vigente.
    #[serde(default = "default_eula_version", alias = "eula_version")]
    pub eula_version: String,
    /// Fecha/hora legible en la que se aceptó el acuerdo de licencia.
    #[serde(default, alias = "eula_accepted_at")]
    pub eula_accepted_at: Option<String>,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            theme: default_theme(),
            auto_start_enabled: true,
            start_minimized: true,
            usb_shield: true,
            minimize_to_tray: true,
            notifications_enabled: true,
            realtime_shield_enabled: true,
            realtime_action: default_realtime_action(),
            realtime_watched_dirs: Vec::new(),
            exclusions: Vec::new(),
            device_name: String::new(),
            google_client_id_override: None,
            total_freed_bytes: 0,
            total_cleanups_count: 0,
            autopilot_enabled: true,
            auto_update_app: true,
            auto_update_signatures: true,
            auto_weekly_maintenance: true,
            last_auto_maintenance_at: None,
            last_auto_maintenance_summary: None,
            technician_unlock_critical_drivers: false,
            eula_accepted: false,
            eula_version: default_eula_version(),
            eula_accepted_at: None,
        }
    }
}

/// Estadísticas diarias y acumuladas del Escudo en Tiempo Real persistidas en `realtime_stats.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RealtimePersistedStats {
    /// Clave del día local (`YYYY-MM-DD`) para reiniciar automáticamente contadores diarios.
    pub day_key: String,
    /// Archivos analizados correctamente hoy por el Escudo en Tiempo Real.
    pub files_protected_today: u64,
    /// Amenazas interceptadas hoy por el Escudo en Tiempo Real.
    pub threats_blocked_today: u64,
    /// Total histórico de amenazas interceptadas por el Escudo en Tiempo Real.
    pub threats_blocked_total: u64,
    /// Nombre o ruta corta del último archivo analizado.
    pub last_scanned_file: Option<String>,
    /// Fecha/hora legible del último archivo analizado.
    pub last_scanned_at: Option<String>,
}

impl Default for RealtimePersistedStats {
    fn default() -> Self {
        Self {
            day_key: current_day_key(),
            files_protected_today: 0,
            threats_blocked_today: 0,
            threats_blocked_total: 0,
            last_scanned_file: None,
            last_scanned_at: None,
        }
    }
}

impl RealtimePersistedStats {
    /// Reinicia contadores diarios si cambió la fecha local respecto a `day_key`.
    pub fn normalize_for_today(&mut self) {
        let today = current_day_key();
        if self.day_key != today {
            self.day_key = today;
            self.files_protected_today = 0;
            self.threats_blocked_today = 0;
        }
    }
}

/// Registro cronológico de una acción de seguridad o mantenimiento en `history.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct HistoryEntry {
    /// Identificador único del evento.
    pub id: String,
    /// Fecha y hora formateada en español (`dd/mm/aaaa, HH:mm`).
    pub date: String,
    /// Categoría del evento (`scan`, `cleanup`, `update`, `eicar`, `one-click`, `realtime`, `account`).
    #[serde(rename = "type")]
    pub entry_type: String,
    /// Título descriptivo mostrado al usuario.
    pub title: String,
    /// Resumen del resultado obtenido.
    pub summary: String,
    /// Nivel semafórico del resultado (`emerald`, `amber` o `rose`).
    pub result: String,
    /// Duración legible del proceso.
    pub duration_label: String,
}

/// Metadatos de un archivo aislado en formato propietario `.dtvq` dentro de `quarantine.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct QuarantineItem {
    /// Identificador único del elemento en cuarentena.
    pub id: String,
    /// Nombre original del archivo sospechoso.
    pub file_name: String,
    /// Nombre del archivo ofuscado `.dtvq` dentro del almacén de cuarentena.
    pub quarantine_file: String,
    /// Firma o nombre de amenaza detectada por ClamAV.
    pub threat_name: String,
    /// Fecha y hora de aislamiento.
    pub quarantined_at: String,
    /// Ruta completa original desde donde fue aislado el archivo.
    pub original_path: String,
    /// Resumen criptográfico SHA-256 en hexadecimal del archivo original.
    pub sha256: String,
    /// Tamaño aproximado en kilobytes del archivo original.
    pub size_kb: u64,
}

/// Devuelve el directorio `app_data_dir` de la aplicación y lo crea con permisos privados (`0o700` en Unix).
pub fn app_data_dir(app: &AppHandle) -> Result<PathBuf, String> {
    let dir = app
        .path()
        .app_data_dir()
        .map_err(|e| format!("No se pudo resolver app_data_dir: {e}"))?;
    security::enforce_private_dir(&dir)?;
    Ok(dir)
}

/// Escribe un valor serializable en formato JSON de manera atómica mediante archivo temporal y renombre.
pub fn write_json_atomic<T: Serialize>(path: &Path, data: &T) -> Result<(), String> {
    let _guard = lock_storage()?;
    write_json_atomic_unlocked(path, data)
}

/// Versión interna sin bloqueo para operaciones compuestas de lectura-modificación-escritura.
pub(crate) fn write_json_atomic_unlocked<T: Serialize>(path: &Path, data: &T) -> Result<(), String> {
    if security::has_path_traversal(path) {
        return Err("Ruta JSON rechazada por seguridad.".to_string());
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "Rechazado por seguridad: '{}' es un enlace simbólico.",
                path.display()
            ));
        }
    }
    let parent = path
        .parent()
        .ok_or_else(|| format!("La ruta destino '{}' carece de directorio padre", path.display()))?;
    security::enforce_private_dir(parent)?;

    let payload = serde_json::to_vec_pretty(data)
        .map_err(|e| format!("Error al serializar JSON para '{}': {e}", path.display()))?;

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("data.json");
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_path = parent.join(format!("{file_name}.tmp.{}.{nanos}", std::process::id()));

    let write_res = (|| -> Result<(), String> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut tmp_file: File = opts
            .open(&tmp_path)
            .map_err(|e| format!("No se pudo crear archivo temporal '{}': {e}", tmp_path.display()))?;
        tmp_file
            .write_all(&payload)
            .map_err(|e| format!("Error escribiendo archivo temporal '{}': {e}", tmp_path.display()))?;
        tmp_file
            .sync_all()
            .map_err(|e| format!("Error sincronizando archivo temporal '{}': {e}", tmp_path.display()))?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    #[cfg(target_os = "windows")]
    if path.exists() {
        let _ = fs::remove_file(path);
    }

    if let Err(rename_err) = fs::rename(&tmp_path, path) {
        #[cfg(target_os = "windows")]
        {
            if path.exists() {
                let _ = fs::remove_file(path);
            }
            if fs::rename(&tmp_path, path).is_ok() {
                let _ = security::enforce_private_file(path);
                return Ok(());
            }
        }
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "No se pudo reemplazar atómicamente '{}': {rename_err}",
            path.display()
        ));
    }

    let _ = security::enforce_private_file(path);
    Ok(())
}

/// Lee y deserializa un archivo JSON, devolviendo `T::default()` si el archivo aún no existe.
pub fn read_json_or_default<T: DeserializeOwned + Default>(path: &Path) -> Result<T, String> {
    let _guard = lock_storage()?;
    read_json_or_default_unlocked(path)
}

/// Versión interna sin bloqueo para operaciones compuestas.
pub(crate) fn read_json_or_default_unlocked<T: DeserializeOwned + Default>(
    path: &Path,
) -> Result<T, String> {
    if security::has_path_traversal(path) {
        return Err("Ruta JSON rechazada por seguridad.".to_string());
    }
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(T::default()),
        Err(err) => return Err(format!("No se pudo inspeccionar '{}': {err}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "Rechazado por seguridad: '{}' no es un archivo regular.",
            path.display()
        ));
    }
    let content = fs::read(path)
        .map_err(|e| format!("No se pudo leer '{}': {e}", path.display()))?;
    if content.iter().all(|b| b.is_ascii_whitespace()) {
        return Ok(T::default());
    }
    serde_json::from_slice::<T>(&content)
        .map_err(|e| format!("El archivo JSON '{}' está corrupto o es inválido: {e}", path.display()))
}

/// Carga los ajustes desde `app_data_dir/settings.json` o devuelve valores predeterminados.
pub fn load_settings(app: &AppHandle) -> Result<AppSettings, String> {
    let path = app_data_dir(app)?.join(SETTINGS_FILE);
    read_json_or_default(&path)
}

/// Guarda los ajustes de forma atómica en `app_data_dir/settings.json`.
pub fn save_settings(app: &AppHandle, settings: &AppSettings) -> Result<(), String> {
    let path = app_data_dir(app)?.join(SETTINGS_FILE);
    write_json_atomic(&path, settings)
}

/// Suma atómicamente los bytes liberados en una limpieza segura e incrementa el contador histórico.
pub fn record_cleanup_freed_bytes(
    app: &AppHandle,
    freed_bytes: u64,
) -> Result<AppSettings, String> {
    let path = app_data_dir(app)?.join(SETTINGS_FILE);
    let _guard = lock_storage()?;
    let mut settings: AppSettings = read_json_or_default_unlocked(&path)?;
    if freed_bytes > 0 {
        settings.total_freed_bytes = settings.total_freed_bytes.saturating_add(freed_bytes);
        settings.total_cleanups_count = settings.total_cleanups_count.saturating_add(1);
        write_json_atomic_unlocked(&path, &settings)?;
    }
    Ok(settings)
}

/// Carga las estadísticas del Escudo en Tiempo Real desde `app_data_dir/realtime_stats.json`.
pub fn load_realtime_stats(app: &AppHandle) -> Result<RealtimePersistedStats, String> {
    let path = app_data_dir(app)?.join(REALTIME_STATS_FILE);
    let mut stats: RealtimePersistedStats = read_json_or_default(&path)?;
    stats.normalize_for_today();
    Ok(stats)
}

/// Guarda de forma atómica las estadísticas del Escudo en Tiempo Real en `app_data_dir/realtime_stats.json`.
pub fn save_realtime_stats(
    app: &AppHandle,
    stats: &RealtimePersistedStats,
) -> Result<(), String> {
    let path = app_data_dir(app)?.join(REALTIME_STATS_FILE);
    write_json_atomic(&path, stats)
}

/// Carga el historial de actividad desde `app_data_dir/history.json`.
pub fn load_history(app: &AppHandle) -> Result<Vec<HistoryEntry>, String> {
    let path = app_data_dir(app)?.join(HISTORY_FILE);
    read_json_or_default(&path)
}

/// Guarda la lista completa de historial en `app_data_dir/history.json`.
pub fn save_history(app: &AppHandle, entries: &[HistoryEntry]) -> Result<(), String> {
    let path = app_data_dir(app)?.join(HISTORY_FILE);
    let trimmed = if entries.len() > MAX_HISTORY_ENTRIES {
        &entries[..MAX_HISTORY_ENTRIES]
    } else {
        entries
    };
    write_json_atomic(&path, &trimmed)
}

/// Inserta una nueva entrada al principio del historial y limita el máximo de registros guardados.
pub fn append_history(app: &AppHandle, entry: HistoryEntry) -> Result<Vec<HistoryEntry>, String> {
    let path = app_data_dir(app)?.join(HISTORY_FILE);
    let _guard = lock_storage()?;
    let mut entries: Vec<HistoryEntry> = read_json_or_default_unlocked(&path)?;
    entries.insert(0, entry);
    entries.truncate(MAX_HISTORY_ENTRIES);
    write_json_atomic_unlocked(&path, &entries)?;
    Ok(entries)
}

/// Carga la lista de elementos en cuarentena desde `app_data_dir/quarantine.json`.
pub fn load_quarantine(app: &AppHandle) -> Result<Vec<QuarantineItem>, String> {
    let path = app_data_dir(app)?.join(QUARANTINE_FILE);
    read_json_or_default(&path)
}

/// Guarda de forma atómica el inventario de cuarentena en `app_data_dir/quarantine.json`.
pub fn save_quarantine(app: &AppHandle, items: &[QuarantineItem]) -> Result<(), String> {
    let path = app_data_dir(app)?.join(QUARANTINE_FILE);
    write_json_atomic(&path, &items)
}

/// Inserta un elemento al principio del inventario de cuarentena de manera segura bajo bloqueo.
pub fn prepend_quarantine_item(app: &AppHandle, item: QuarantineItem) -> Result<Vec<QuarantineItem>, String> {
    let path = app_data_dir(app)?.join(QUARANTINE_FILE);
    let _guard = lock_storage()?;
    let mut items: Vec<QuarantineItem> = read_json_or_default_unlocked(&path)?;
    items.insert(0, item);
    write_json_atomic_unlocked(&path, &items)?;
    Ok(items)
}

/// Elimina un elemento de `quarantine.json` por su identificador bajo bloqueo y lo devuelve si existía.
pub fn remove_quarantine_item_by_id(
    app: &AppHandle,
    id: &str,
) -> Result<Option<QuarantineItem>, String> {
    let path = app_data_dir(app)?.join(QUARANTINE_FILE);
    let _guard = lock_storage()?;
    let mut items: Vec<QuarantineItem> = read_json_or_default_unlocked(&path)?;
    let Some(pos) = items.iter().position(|item| item.id == id) else {
        return Ok(None);
    };
    let removed = items.remove(pos);
    write_json_atomic_unlocked(&path, &items)?;
    Ok(Some(removed))
}

/// Devuelve la fecha local en formato ISO `YYYY-MM-DD`.
pub fn current_day_key() -> String {
    Local::now().format("%Y-%m-%d").to_string()
}

/// Devuelve la fecha y hora local formateada al estilo español (`dd/mm/aaaa, HH:mm`).
pub fn format_timestamp_es() -> String {
    Local::now().format("%d/%m/%Y, %H:%M").to_string()
}

/// Genera un identificador único con prefijo usando marca temporal y contador monotónico.
pub fn new_uid(prefix: &str) -> String {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let seq = UID_COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("{prefix}-{millis}-{seq}")
}

/// Formatea una duración en segundos a texto legible en español.
pub fn format_duration_es(secs: u64) -> String {
    if secs == 0 {
        "< 1 s".to_string()
    } else if secs < 60 {
        format!("{secs} s")
    } else {
        let mins = secs / 60;
        let rem = secs % 60;
        if rem == 0 {
            format!("{mins} min")
        } else {
            format!("{mins} min {rem} s")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_json_roundtrip_and_default_v2() {
        let temp_dir = std::env::temp_dir().join(format!(
            "dtv-care-storage-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&temp_dir).expect("crear temp_dir");
        let file_path = temp_dir.join("settings.json");

        let initial: AppSettings = read_json_or_default(&file_path).expect("leer default");
        assert_eq!(initial, AppSettings::default());
        assert_eq!(initial.theme, "light");
        assert!(initial.auto_start_enabled);
        assert!(initial.start_minimized);
        assert!(initial.realtime_shield_enabled);
        assert_eq!(initial.realtime_action, "quarantine");
        assert_eq!(initial.eula_version, "2.1.0");
        assert!(initial.autopilot_enabled);
        assert!(initial.auto_update_app);
        assert!(initial.auto_update_signatures);
        assert!(initial.auto_weekly_maintenance);
        assert!(!initial.technician_unlock_critical_drivers);

        let updated = AppSettings {
            theme: "dark".to_string(),
            auto_start_enabled: false,
            start_minimized: false,
            usb_shield: false,
            minimize_to_tray: true,
            notifications_enabled: true,
            realtime_shield_enabled: true,
            realtime_action: "alert".to_string(),
            realtime_watched_dirs: vec!["/tmp/test".to_string()],
            exclusions: vec![".iso".to_string()],
            device_name: "PC Taller".to_string(),
            google_client_id_override: None,
            total_freed_bytes: 10_485_760,
            total_cleanups_count: 2,
            autopilot_enabled: true,
            auto_update_app: true,
            auto_update_signatures: true,
            auto_weekly_maintenance: true,
            last_auto_maintenance_at: None,
            last_auto_maintenance_summary: None,
            technician_unlock_critical_drivers: false,
            eula_accepted: true,
            eula_version: CURRENT_EULA_VERSION.to_string(),
            eula_accepted_at: Some("12/12/2026, 21:30".to_string()),
        };
        write_json_atomic(&file_path, &updated).expect("escribir atómico");
        let loaded: AppSettings = read_json_or_default(&file_path).expect("reemplazo atómico");
        assert_eq!(loaded, updated);

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn settings_deserialize_v10_payload_with_v2_defaults() {
        let legacy_json = r#"{
            "theme": "dark",
            "usbShield": false,
            "minimizeToTray": true
        }"#;
        let parsed: AppSettings =
            serde_json::from_str(legacy_json).expect("deserializar settings legacy");
        assert_eq!(parsed.theme, "dark");
        assert!(!parsed.usb_shield);
        assert!(parsed.minimize_to_tray);
        assert!(parsed.auto_start_enabled);
        assert!(parsed.start_minimized);
        assert!(parsed.realtime_shield_enabled);
        assert_eq!(parsed.realtime_action, "quarantine");
        assert!(!parsed.eula_accepted);
        assert_eq!(parsed.eula_version, CURRENT_EULA_VERSION);
        assert_eq!(parsed.eula_accepted_at, None);
    }

    #[test]
    fn duration_formatting_matches_spanish_style() {
        assert_eq!(format_duration_es(0), "< 1 s");
        assert_eq!(format_duration_es(14), "14 s");
        assert_eq!(format_duration_es(120), "2 min");
        assert_eq!(format_duration_es(102), "1 min 42 s");
    }

    #[test]
    fn realtime_stats_resets_when_day_changes() {
        let mut stats = RealtimePersistedStats {
            day_key: "2020-01-01".to_string(),
            files_protected_today: 42,
            threats_blocked_today: 3,
            threats_blocked_total: 10,
            last_scanned_file: Some("archivo.pdf".to_string()),
            last_scanned_at: Some("01/01/2020, 10:00".to_string()),
        };
        stats.normalize_for_today();
        assert_eq!(stats.day_key, current_day_key());
        assert_eq!(stats.files_protected_today, 0);
        assert_eq!(stats.threats_blocked_today, 0);
        assert_eq!(stats.threats_blocked_total, 10);
    }
}
