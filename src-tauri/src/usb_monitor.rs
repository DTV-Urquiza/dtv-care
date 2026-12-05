//! Supervisión en segundo plano de unidades USB extraíbles con alertas nativas y eventos Tauri v2.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde::Serialize;
use sysinfo::Disks;
use tauri::{AppHandle, Emitter};
use tauri_plugin_notification::NotificationExt;

use crate::storage;

const EVENT_USB_DETECTED: &str = "usb-detected";
const POLL_INTERVAL_SECS: u64 = 3;

/// Estado compartido para activar o pausar el Escudo USB desde Ajustes.
pub struct UsbMonitorState {
    /// Bandera atómica que controla si se notifican nuevas unidades extraíbles.
    pub enabled: Arc<AtomicBool>,
}

impl UsbMonitorState {
    /// Crea un nuevo estado del monitor USB con la preferencia inicial indicada.
    pub fn new(enabled: bool) -> Self {
        Self {
            enabled: Arc::new(AtomicBool::new(enabled)),
        }
    }

    /// Actualiza en tiempo real si el Escudo USB está activo.
    pub fn set_enabled(&self, enabled: bool) {
        self.enabled.store(enabled, Ordering::SeqCst);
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

/// Inicia la tarea Tokio en segundo plano que vigila `sysinfo::Disks` cada 3 segundos.
pub fn start_usb_monitor(app: AppHandle, enabled: Arc<AtomicBool>) {
    tauri::async_runtime::spawn(async move {
        let mut disks_opt = Disks::new_with_refreshed_list().ok();
        let mut known_mounts: HashSet<PathBuf> = disks_opt
            .as_ref()
            .map(collect_removable_mounts)
            .unwrap_or_default();

        loop {
            tokio::time::sleep(Duration::from_secs(POLL_INTERVAL_SECS)).await;

            match disks_opt.as_mut() {
                Some(disks) => disks.refresh(true),
                None => {
                    disks_opt = Disks::new_with_refreshed_list().ok();
                }
            }

            let Some(disks) = disks_opt.as_ref() else {
                continue;
            };

            let current_mounts = collect_removable_mounts(disks);

            if enabled.load(Ordering::Relaxed) {
                for disk in disks.iter() {
                    let mount = disk.mount_point();
                    if !is_valid_removable_mount(mount, disk.is_removable()) {
                        continue;
                    }
                    if known_mounts.contains(mount) {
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

                    let _ = app
                        .notification()
                        .builder()
                        .title("DTV Care — Unidad USB detectada")
                        .body(format!(
                            "Se ha conectado '{label}' ({mount_str}). Pulsa en la app para ejecutar un análisis rápido."
                        ))
                        .show();

                    let _ = app.emit(EVENT_USB_DETECTED, payload);
                }
            }

            known_mounts = current_mounts;
        }
    });
}
