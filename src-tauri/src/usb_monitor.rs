//! Supervisión en segundo plano de unidades USB extraíbles con alertas nativas,
//! sincronización con el Escudo en Tiempo Real y eventos Tauri v2.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Notify;

use serde::Serialize;
use sysinfo::{DiskRefreshKind, Disks};
use tauri::{AppHandle, Emitter, Manager};
use tauri_plugin_notification::NotificationExt;

use crate::realtime_shield::RealtimeShieldState;
use crate::scanner::{self, ScanMode, ScannerState};
use crate::storage;

const EVENT_USB_DETECTED: &str = "usb-detected";
const POLL_INTERVAL_SECS: u64 = 5;

/// Estado compartido para activar o pausar el Escudo USB desde Ajustes.
pub struct UsbMonitorState {
    /// Bandera atómica que controla si se notifican nuevas unidades extraíbles.
    pub enabled: Arc<AtomicBool>,
    /// Bandera atómica que controla si se muestran notificaciones nativas del sistema.
    pub notifications_enabled: Arc<AtomicBool>,
    /// Despierta la tarea en segundo plano cuando el escudo vuelve a activarse.
    pub notify: Arc<Notify>,
}

impl UsbMonitorState {
    /// Crea un nuevo estado del monitor USB con la preferencia inicial indicada.
    pub fn new(enabled: bool) -> Self {
        Self {
            enabled: Arc::new(AtomicBool::new(enabled)),
            notifications_enabled: Arc::new(AtomicBool::new(true)),
            notify: Arc::new(Notify::new()),
        }
    }

    /// Actualiza en tiempo real si el Escudo USB está activo.
    pub fn set_enabled(&self, enabled: bool) {
        self.enabled.store(enabled, Ordering::SeqCst);
        self.notify.notify_one();
    }

    /// Actualiza si las notificaciones nativas están permitidas.
    pub fn set_notifications_enabled(&self, enabled: bool) {
        self.notifications_enabled.store(enabled, Ordering::SeqCst);
    }
}

/// Evento enviado al frontend cuando se conecta una nueva unidad extraíble.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UsbDetectedEvent {
    /// Etiqueta o nombre del volumen detectado.
    pub name: String,
    /// Punto de montaje o letra de unidad (ej. `/media/usb` o `E:\`).
    pub mount_point: String,
    /// Sistema de archivos del volumen (`vfat`, `ntfs`, `exfat`, etc.).
    pub file_system: String,
    /// Capacidad total aproximada en gigabytes.
    pub total_gb: f64,
    /// Marca temporal formateada en español.
    pub detected_at: String,
}

fn is_valid_removable_mount(mount_point: &Path, removable: bool) -> bool {
    if !removable || mount_point.as_os_str().is_empty() {
        return false;
    }
    #[cfg(not(target_os = "windows"))]
    {
        let s = mount_point.to_string_lossy();
        if s == "/" || s.starts_with("/boot") || s.starts_with("/snap") {
            return false;
        }
    }
    true
}

fn collect_removable_mounts(disks: &Disks) -> HashSet<PathBuf> {
    disks
        .iter()
        .filter(|d| is_valid_removable_mount(d.mount_point(), d.is_removable()))
        .map(|d| d.mount_point().to_path_buf())
        .collect()
}

/// Inicia la tarea Tokio en segundo plano que vigila `sysinfo::Disks` cada 5 segundos,
/// durmiendo por completo si el Escudo USB está desactivado y alimentando al Escudo en Tiempo Real.
pub fn start_usb_monitor(
    app: AppHandle,
    enabled: Arc<AtomicBool>,
    notifications_enabled: Arc<AtomicBool>,
    notify: Arc<Notify>,
    realtime_state: RealtimeShieldState,
) {
    tauri::async_runtime::spawn(async move {
        loop {
            // Escudo desactivado: retirar montajes USB del watcher y dormir sin polling.
            if !enabled.load(Ordering::SeqCst) {
                realtime_state.update_usb_mounts(Vec::new());
                notify.notified().await;
                continue;
            }

            // Línea base fresca al (re)activar: las unidades ya conectadas se añaden al Escudo
            // en Tiempo Real, pero no disparan falsas alertas de "recién conectada".
            let Ok(mut disks) = Disks::new_with_refreshed_list_specifics(DiskRefreshKind::nothing())
            else {
                tokio::time::sleep(Duration::from_secs(POLL_INTERVAL_SECS)).await;
                continue;
            };
            let mut known_mounts = collect_removable_mounts(&disks);
            realtime_state.update_usb_mounts(known_mounts.iter().cloned().collect());

            while enabled.load(Ordering::SeqCst) {
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(POLL_INTERVAL_SECS)) => {}
                    _ = notify.notified() => {}
                }
                if !enabled.load(Ordering::SeqCst) {
                    realtime_state.update_usb_mounts(Vec::new());
                    break;
                }

                // Solo la lista de discos, sin lecturas pesadas de uso/IO.
                disks.refresh_specifics(true, DiskRefreshKind::nothing());
                let current_mounts = collect_removable_mounts(&disks);

                if current_mounts != known_mounts {
                    realtime_state.update_usb_mounts(current_mounts.iter().cloned().collect());
                }

                for disk in disks.iter() {
                    let mount = disk.mount_point();
                    if !is_valid_removable_mount(mount, disk.is_removable())
                        || known_mounts.contains(mount)
                    {
                        continue;
                    }
                    let mount_str = mount.to_string_lossy().to_string();
                    let raw_name = disk.name().to_string_lossy().trim().to_string();
                    let label = if raw_name.is_empty() {
                        mount_str.clone()
                    } else {
                        raw_name
                    };
                    let fs_name = disk.file_system().to_string_lossy().trim().to_string();
                    let total_gb =
                        ((disk.total_space() as f64 / (1024.0 * 1024.0 * 1024.0)) * 10.0).round()
                            / 10.0;
                    let payload = UsbDetectedEvent {
                        name: label.clone(),
                        mount_point: mount_str.clone(),
                        file_system: if fs_name.is_empty() {
                            "Desconocido".to_string()
                        } else {
                            fs_name
                        },
                        total_gb,
                        detected_at: storage::format_timestamp_es(),
                    };
                    if notifications_enabled.load(Ordering::SeqCst) {
                        let _ = app
                            .notification()
                            .builder()
                            .title("DTV Care — Unidad USB detectada")
                            .body(format!(
                                "Se ha conectado '{label}' ({mount_str}). El Escudo en Tiempo Real la protege y lanza un escaneo rápido automático."
                            ))
                            .show();
                    }
                    let _ = app.emit(EVENT_USB_DETECTED, payload);

                    // Auto-escaneo rápido silencioso de la unidad USB recién conectada
                    let settings = storage::load_settings(&app).unwrap_or_default();
                    if settings.eula_accepted && enabled.load(Ordering::SeqCst) {
                        let app_scan = app.clone();
                        let mount_for_scan = mount_str.clone();
                        tauri::async_runtime::spawn(async move {
                            if let Some(scan_state) = app_scan.try_state::<ScannerState>() {
                                if !scan_state.running.load(Ordering::SeqCst) {
                                    let _ = scanner::start_scan_with_hooks(
                                        &app_scan,
                                        &scan_state,
                                        ScanMode::Custom,
                                        vec![mount_for_scan],
                                        true,
                                        None,
                                        None,
                                    )
                                    .await;
                                }
                            }
                        });
                    }
                }
                known_mounts = current_mounts;
            }
        }
    });
}
