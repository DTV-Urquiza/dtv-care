//! Diagnóstico de salud del equipo (Doctor PC): métricas con `sysinfo`, S.M.A.R.T. con `smartctl` e informe técnico.

use std::collections::HashSet;
use std::path::Path;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sysinfo::{DiskKind, Disks, System};
use tauri::AppHandle;

use crate::branding;
use crate::storage::{self, AppSettings, HistoryEntry, QuarantineItem};
use crate::updater::{self, DependenciesReport};


const SMARTCTL_TIMEOUT_SECS: u64 = 10;

/// Estado compartido para reutilizar muestras de CPU y el último informe S.M.A.R.T.
#[derive(Default)]
pub struct HealthState {
    sys: Arc<Mutex<Option<System>>>,
    last_smart_report: Arc<Mutex<Option<SmartReport>>>,
    last_smart_at: Arc<Mutex<Option<std::time::Instant>>>,
}

impl HealthState {
    /// Devuelve una copia en caché del último informe S.M.A.R.T., si existe.
    pub fn cached_smart_report(&self) -> Option<SmartReport> {
        self.last_smart_report
            .lock()
            .ok()
            .and_then(|guard| guard.clone())
    }

    /// Devuelve la caché solo si se leyó hace menos de `ttl_secs` segundos.
    pub fn cached_smart_report_fresh(&self, ttl_secs: u64) -> Option<SmartReport> {
        let fresh = self
            .last_smart_at
            .lock()
            .ok()
            .and_then(|g| *g)
            .is_some_and(|t| t.elapsed().as_secs() < ttl_secs);
        if fresh {
            self.cached_smart_report()
        } else {
            None
        }
    }

    fn store_smart_report(&self, report: &SmartReport) {
        if let Ok(mut guard) = self.last_smart_report.lock() {
            *guard = Some(report.clone());
        }
        if let Ok(mut t) = self.last_smart_at.lock() {
            *t = Some(std::time::Instant::now());
        }
    }
}

/// Clasificación semafórica del estado de salud física de una unidad de almacenamiento.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum SmartHealthStatus {
    /// Disco en estado óptimo (Verde).
    Optimal,
    /// Disco con aviso preventivo o desgaste moderado (Ámbar).
    Warning,
    /// Disco en estado crítico o con fallo inminente (Rojo).
    Critical,
}

impl SmartHealthStatus {
    /// Convierte el estado S.M.A.R.T. al nivel semafórico usado por la interfaz (`emerald`, `amber`, `rose`).
    pub fn to_traffic_level(self) -> &'static str {
        match self {
            Self::Optimal => "emerald",
            Self::Warning => "amber",
            Self::Critical => "rose",
        }
    }

    fn severity_rank(self) -> u8 {
        match self {
            Self::Optimal => 0,
            Self::Warning => 1,
            Self::Critical => 2,
        }
    }

    fn max(self, other: Self) -> Self {
        if other.severity_rank() > self.severity_rank() {
            other
        } else {
            self
        }
    }
}

/// Información de espacio libre y uso de un volumen montado en el sistema.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VolumeMetric {
    /// Nombre o etiqueta del volumen.
    pub name: String,
    /// Punto de montaje o letra de unidad (`C:\`, `/`, etc.).
    pub mount_point: String,
    /// Sistema de archivos (`NTFS`, `ext4`, `btrfs`, etc.).
    pub file_system: String,
    /// Espacio utilizado en gigabytes.
    pub used_gb: f64,
    /// Espacio libre disponible en gigabytes.
    pub free_gb: f64,
    /// Capacidad total en gigabytes.
    pub total_gb: f64,
    /// Porcentaje de ocupación (0-100).
    pub usage_percent: u8,
    /// Indica si es una unidad extraíble.
    pub is_removable: bool,
}

/// Métricas en vivo del sistema obtenidas mediante `sysinfo`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemMetrics {
    /// Uso global estimado de CPU en porcentaje (0-100).
    pub cpu_percent: u8,
    /// Memoria RAM utilizada en gigabytes.
    pub ram_used_gb: f64,
    /// Memoria RAM total instalada en gigabytes.
    pub ram_total_gb: f64,
    /// Espacio total usado agregado en discos fijos (GB).
    pub disk_used_gb: f64,
    /// Capacidad total agregada en discos fijos (GB).
    pub disk_total_gb: f64,
    /// Espacio libre agregado en discos fijos (GB).
    pub disk_free_gb: f64,
    /// Desglose de espacio por volumen o unidad montada.
    pub volumes: Vec<VolumeMetric>,
    /// Nivel semafórico resumido S.M.A.R.T. (`emerald`, `amber`, `rose`).
    pub smart_summary_level: String,
    /// Resumen legible del último estado S.M.A.R.T. conocido.
    pub smart_summary_text: String,
    /// Tiempo de actividad del equipo formateado en español.
    pub uptime_label: String,
    /// Nombre y versión del sistema operativo.
    pub os_name: String,
    /// Nombre de red del equipo.
    pub hostname: String,
    /// Modelo del procesador principal.
    pub cpu_model: String,
}

/// Atributo S.M.A.R.T. individual mostrado en la ficha de cada disco.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SmartAttribute {
    /// Identificador del atributo (hexadecimal o clave NVMe).
    pub id: String,
    /// Nombre descriptivo en español.
    pub name: String,
    /// Valor legible formateado.
    pub value: String,
    /// Nivel semafórico del atributo (`emerald`, `amber`, `rose`).
    pub status: String,
}

/// Diagnóstico S.M.A.R.T. o respaldo básico de una unidad de almacenamiento.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DiskSmartInfo {
    /// Identificador estable del disco para la interfaz.
    pub id: String,
    /// Modelo del fabricante o nombre del volumen.
    pub model: String,
    /// Ruta del dispositivo (`/dev/nvme0`, `\\.\PhysicalDrive0`, etc.) o montaje.
    pub device_path: String,
    /// Interfaz detectada (`NVMe`, `SATA SSD`, `HDD`).
    pub interface_type: String,
    /// Capacidad nominal en gigabytes.
    pub capacity_gb: u64,
    /// Vida útil o salud estimada en porcentaje (0-100).
    pub health_percent: u8,
    /// Temperatura actual en grados Celsius (`0` si no disponible).
    pub temperature_c: i32,
    /// Horas acumuladas de encendido.
    pub power_on_hours: u64,
    /// Clasificación semántica (`optimal`, `warning`, `critical`).
    pub health_status: SmartHealthStatus,
    /// Nivel semafórico para la interfaz (`emerald`, `amber`, `rose`).
    pub status: String,
    /// Explicación clara en español para el usuario final.
    pub friendly_summary: String,
    /// Sectores reasignados (ATA ID 5) o contador equivalente.
    pub reallocated_sectors: u64,
    /// Porcentaje de desgaste estimado (0-100).
    pub wear_level_percent: u8,
    /// Errores de medio / integridad (NVMe `media_errors`).
    pub media_errors: u64,
    /// Sectores pendientes de reasignación (ATA ID 197).
    pub pending_sectors: u64,
    /// Sectores incorregibles (ATA ID 187 / 198).
    pub uncorrectable_errors: u64,
    /// Indica si la ficha proviene del respaldo básico `sysinfo` sin sensores S.M.A.R.T.
    pub is_basic_fallback: bool,
    /// Lista de atributos destacados para mostrar en Doctor PC.
    pub attributes: Vec<SmartAttribute>,
}

/// Resultado completo de la inspección S.M.A.R.T. de las unidades del equipo.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SmartReport {
    /// Lista de discos analizados o unidades básicas de respaldo.
    pub disks: Vec<DiskSmartInfo>,
    /// Peor estado detectado entre todos los discos (`optimal`, `warning`, `critical`).
    pub overall_health: SmartHealthStatus,
    /// Nivel semafórico global (`emerald`, `amber`, `rose`).
    pub overall_level: String,
    /// Resumen global para tarjetas de Inicio y Doctor PC.
    pub summary_text: String,
    /// Indica si `smartctl` falló por falta de privilegios de administrador/root.
    pub requires_elevation: bool,
    /// Indica si el binario `smartctl` está disponible en el equipo.
    pub smartctl_available: bool,
    /// Indica si se usaron datos básicos de `sysinfo` ante falta de sensores S.M.A.R.T.
    pub fallback_used: bool,
    /// Aviso claro para el usuario cuando falta `smartctl` o permisos elevados.
    pub notice: Option<String>,
    /// Líneas técnicas de diagnóstico para el acordeón de Doctor PC.
    pub raw_logs: Vec<String>,
    /// Fecha y hora (local) de la lectura S.M.A.R.T.
    pub read_at: String,
    /// Indica si la lectura necesitó una elevación puntual (solo `smartctl`).
    pub elevated_read: bool,
}

fn bytes_to_gb_rounded(bytes: u64) -> f64 {
    ((bytes as f64 / (1024.0 * 1024.0 * 1024.0)) * 10.0).round() / 10.0
}

fn format_uptime_es(secs: u64) -> String {
    let days = secs / 86_400;
    let hours = (secs % 86_400) / 3_600;
    let mins = (secs % 3_600) / 60;
    if days > 0 {
        format!("{days} d {hours} h {mins} min")
    } else if hours > 0 {
        format!("{hours} h {mins} min")
    } else {
        format!("{mins} min")
    }
}

fn format_thousands_es(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (idx, ch) in s.chars().rev().enumerate() {
        if idx > 0 && idx % 3 == 0 {
            out.push('.');
        }
        out.push(ch);
    }
    out.chars().rev().collect()
}

fn should_skip_volume(mount_point: &Path, fs_name: &str, total_bytes: u64) -> bool {
    if total_bytes == 0 || mount_point.as_os_str().is_empty() {
        return true;
    }
    let fs_lower = fs_name.trim().to_ascii_lowercase();
    if matches!(
        fs_lower.as_str(),
        "tmpfs" | "devtmpfs" | "squashfs" | "overlay" | "proc" | "sysfs" | "cgroup2" | "autofs"
    ) {
        return true;
    }
    #[cfg(not(target_os = "windows"))]
    {
        let m = mount_point.to_string_lossy();
        if m.starts_with("/snap")
            || m.starts_with("/sys")
            || m.starts_with("/proc")
            || m.starts_with("/dev")
            || m.starts_with("/run")
            || m == "/boot/efi"
        {
            return true;
        }
    }
    false
}

fn collect_volumes_from_sysinfo() -> Vec<VolumeMetric> {
    let Ok(disks) = Disks::new_with_refreshed_list() else {
        return Vec::new();
    };

    let mut volumes = Vec::new();
    let mut seen_mounts = HashSet::new();

    for disk in disks.iter() {
        let mount_path = disk.mount_point();
        let mount_str = mount_path.to_string_lossy().to_string();
        let fs_name = disk.file_system().to_string_lossy().trim().to_string();
        let total = disk.total_space();

        if should_skip_volume(mount_path, &fs_name, total) {
            continue;
        }
        if !seen_mounts.insert(mount_str.clone()) {
            continue;
        }

        let avail = disk.available_space().min(total);
        let used = total.saturating_sub(avail);
        let usage_percent = if total > 0 {
            ((used as f64 / total as f64) * 100.0).round().clamp(0.0, 100.0) as u8
        } else {
            0
        };

        let raw_name = disk.name().to_string_lossy().trim().to_string();
        let label = if raw_name.is_empty() {
            mount_str.clone()
        } else {
            raw_name
        };

        volumes.push(VolumeMetric {
            name: label,
            mount_point: mount_str,
            file_system: if fs_name.is_empty() {
                "Desconocido".to_string()
            } else {
                fs_name
            },
            used_gb: bytes_to_gb_rounded(used),
            free_gb: bytes_to_gb_rounded(avail),
            total_gb: bytes_to_gb_rounded(total),
            usage_percent,
            is_removable: disk.is_removable(),
        });
    }

    volumes
}

/// Recopila métricas en vivo de CPU, RAM, volúmenes y tiempo de actividad con `sysinfo`.
pub async fn collect_system_metrics(state: &HealthState) -> Result<SystemMetrics, String> {
    let sys_arc = Arc::clone(&state.sys);
    let smart_cached = state.cached_smart_report();

    tokio::task::spawn_blocking(move || {
        let (cpu_percent, ram_used_gb, ram_total_gb, cpu_model) = {
            let mut guard = sys_arc
                .lock()
                .map_err(|_| "Error interno accediendo al monitor de sistema.".to_string())?;

            if guard.is_none() {
                // Instancia vacía y compartida: nunca `new_all()` ni lista de procesos.
                let mut sys =
                    System::new().map_err(|e| format!("No se pudo inicializar sysinfo: {e}"))?;
                std::thread::sleep(sysinfo::MINIMUM_CPU_UPDATE_INTERVAL);
                sys.refresh_cpu_usage();
                sys.refresh_memory();
                *guard = Some(sys);
            } else if let Some(sys) = guard.as_mut() {
                sys.refresh_cpu_usage();
                sys.refresh_memory();
            }

            let sys = guard
                .as_ref()
                .ok_or_else(|| "Estado de sysinfo no inicializado.".to_string())?;

            let cpu_pct = sys.global_cpu_usage().round().clamp(0.0, 100.0) as u8;
            let ram_total = bytes_to_gb_rounded(sys.total_memory());
            let ram_used = bytes_to_gb_rounded(sys.used_memory());
            let brand = sys
                .cpus()
                .first()
                .map(|c| c.brand().trim().to_string())
                .filter(|b| !b.is_empty())
                .unwrap_or_else(|| format!("Arquitectura {}", System::cpu_arch()));

            (cpu_pct, ram_used, ram_total, brand)
        };

        let volumes = collect_volumes_from_sysinfo();
        let fixed_volumes: Vec<&VolumeMetric> =
            volumes.iter().filter(|v| !v.is_removable).collect();
        let agg_source: Vec<&VolumeMetric> = if fixed_volumes.is_empty() {
            volumes.iter().collect()
        } else {
            fixed_volumes
        };

        // En Linux con Btrfs varios subvolúmenes comparten el mismo dispositivo y tamaño;
        // deduplicamos por (name, total_gb) para no sumar el mismo disco físico varias veces.
        let mut seen_backing = HashSet::new();
        let mut total_gb = 0.0_f64;
        let mut used_gb = 0.0_f64;
        let mut free_gb = 0.0_f64;
        for vol in agg_source {
            let key = format!("{}|{:.1}", vol.name, vol.total_gb);
            if seen_backing.insert(key) {
                total_gb += vol.total_gb;
                used_gb += vol.used_gb;
                free_gb += vol.free_gb;
            }
        }

        let uptime_secs = System::uptime().unwrap_or(0);
        let os_name = System::long_os_version()
            .or_else(|_| System::name())
            .unwrap_or_else(|_| std::env::consts::OS.to_string());
        let hostname = System::host_name().unwrap_or_else(|_| "Equipo local".to_string());

        let (smart_summary_level, smart_summary_text) = match smart_cached {
            Some(rep) => (rep.overall_level, rep.summary_text),
            None => (
                "emerald".to_string(),
                "Pendiente de lectura S.M.A.R.T.".to_string(),
            ),
        };

        Ok(SystemMetrics {
            cpu_percent,
            ram_used_gb,
            ram_total_gb,
            disk_used_gb: (used_gb * 10.0).round() / 10.0,
            disk_total_gb: (total_gb * 10.0).round() / 10.0,
            disk_free_gb: (free_gb * 10.0).round() / 10.0,
            volumes,
            smart_summary_level,
            smart_summary_text,
            uptime_label: format_uptime_es(uptime_secs),
            os_name,
            hostname,
            cpu_model,
        })
    })
    .await
    .map_err(|e| format!("Error interno al recopilar métricas del sistema: {e}"))?
}

fn build_sysinfo_fallback_disks() -> Vec<DiskSmartInfo> {
    let Ok(disks) = Disks::new_with_refreshed_list() else {
        return Vec::new();
    };

    let mut result = Vec::new();
    let mut seen_devices = HashSet::new();

    for (idx, disk) in disks.iter().enumerate() {
        let mount_path = disk.mount_point();
        let fs_name = disk.file_system().to_string_lossy().trim().to_string();
        let total = disk.total_space();
        if should_skip_volume(mount_path, &fs_name, total) {
            continue;
        }

        let dev_name = disk.name().to_string_lossy().trim().to_string();
        let mount_str = mount_path.to_string_lossy().to_string();
        let dedup_key = if dev_name.is_empty() {
            mount_str.clone()
        } else {
            dev_name.clone()
        };
        if !seen_devices.insert(dedup_key) {
            continue;
        }

        let avail = disk.available_space().min(total);
        let used = total.saturating_sub(avail);
        let used_pct = if total > 0 {
            ((used as f64 / total as f64) * 100.0).round().clamp(0.0, 100.0) as u8
        } else {
            0
        };

        let interface_type = match disk.kind() {
            DiskKind::HDD => "HDD",
            DiskKind::SSD => "SATA SSD",
            _ => "SATA SSD",
        }
        .to_string();

        let (health_status, friendly_summary) = if used_pct >= 95 {
            (
                SmartHealthStatus::Warning,
                format!(
                    "Lectura básica del sistema ({mount_str}): espacio casi lleno ({used_pct}% ocupado). Para sensores físicos S.M.A.R.T. se requieren permisos de administrador."
                ),
            )
        } else {
            (
                SmartHealthStatus::Optimal,
                format!(
                    "Lectura básica del sistema ({mount_str} · {fs_name}): {:.1} GB libres de {:.1} GB. Los sensores S.M.A.R.T. físicos requieren privilegios elevados.",
                    bytes_to_gb_rounded(avail),
                    bytes_to_gb_rounded(total)
                ),
            )
        };

        let model_label = if dev_name.is_empty() {
            format!("Unidad {mount_str}")
        } else {
            format!("Unidad {dev_name} ({mount_str})")
        };

        result.push(DiskSmartInfo {
            id: format!("sysinfo-disk-{idx}"),
            model: model_label,
            device_path: mount_str.clone(),
            interface_type,
            capacity_gb: (total / (1024 * 1024 * 1024)).max(1),
            health_percent: 100,
            temperature_c: 0,
            power_on_hours: 0,
            health_status,
            status: health_status.to_traffic_level().to_string(),
            friendly_summary,
            reallocated_sectors: 0,
            wear_level_percent: 0,
            media_errors: 0,
            pending_sectors: 0,
            uncorrectable_errors: 0,
            is_basic_fallback: true,
            attributes: vec![
                SmartAttribute {
                    id: "CAP".to_string(),
                    name: "Espacio libre".to_string(),
                    value: format!(
                        "{:.1} / {:.1} GB",
                        bytes_to_gb_rounded(avail),
                        bytes_to_gb_rounded(total)
                    ),
                    status: if used_pct >= 92 {
                        "amber".to_string()
                    } else {
                        "emerald".to_string()
                    },
                },
                SmartAttribute {
                    id: "FS".to_string(),
                    name: "Sistema de archivos".to_string(),
                    value: if fs_name.is_empty() {
                        "Estándar".to_string()
                    } else {
                        fs_name
                    },
                    status: "emerald".to_string(),
                },
                SmartAttribute {
                    id: "SMART".to_string(),
                    name: "Sensores S.M.A.R.T.".to_string(),
                    value: "Requiere administrador".to_string(),
                    status: "amber".to_string(),
                },
            ],
        });
    }

    result
}

fn json_u64(val: Option<&Value>) -> Option<u64> {
    val.and_then(|v| {
        v.as_u64()
            .or_else(|| v.as_i64().filter(|n| *n >= 0).map(|n| n as u64))
    })
}

fn json_i64(val: Option<&Value>) -> Option<i64> {
    val.and_then(|v| {
        v.as_i64()
            .or_else(|| v.as_u64().and_then(|n| i64::try_from(n).ok()))
    })
}

fn extract_leading_int(raw: &str) -> Option<i64> {
    let trimmed = raw.trim();
    let digits: String = trimmed
        .chars()
        .skip_while(|c| !c.is_ascii_digit() && *c != '-')
        .take_while(|c| c.is_ascii_digit() || *c == '-')
        .collect();
    digits.parse::<i64>().ok()
}

fn smartctl_has_permission_error(json: Option<&Value>, stderr: &str) -> bool {
    let mut texts = vec![stderr.to_ascii_lowercase()];
    if let Some(root) = json {
        if let Some(messages) = root
            .get("smartctl")
            .and_then(|s| s.get("messages"))
            .and_then(|m| m.as_array())
        {
            for msg in messages {
                if let Some(s) = msg.get("string").and_then(|v| v.as_str()) {
                    texts.push(s.to_ascii_lowercase());
                }
            }
        }
    }

    texts.iter().any(|t| {
        t.contains("permission denied")
            || t.contains("access is denied")
            || t.contains("acceso denegado")
            || t.contains("operation not permitted")
            || t.contains("administrator")
            || t.contains("run as root")
            || t.contains("privileg")
    })
}

fn normalize_temp_c(raw_temp: i64) -> i32 {
    if (200..=450).contains(&raw_temp) {
        (raw_temp - 273) as i32
    } else {
        raw_temp.clamp(-40, 150) as i32
    }
}

/// Parsea el JSON de `smartctl -a -j` para una unidad NVMe y lo clasifica en Optimal/Warning/Critical.
pub fn parse_nvme_smart_json(root: &Value, dev_path: &str, idx: usize) -> Option<DiskSmartInfo> {
    let log = root.get("nvme_smart_health_information_log")?;

    let model = root
        .get("model_name")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Unidad NVMe")
        .to_string();

    let capacity_bytes = json_u64(root.pointer("/user_capacity/bytes")).unwrap_or(0);
    let capacity_gb = (capacity_bytes / (1024 * 1024 * 1024)).max(1);

    let wear_raw = json_u64(log.get("percentage_used")).unwrap_or(0);
    let wear_level_percent = wear_raw.min(100) as u8;
    let health_percent = 100u8.saturating_sub(wear_level_percent);

    let temp_raw = json_i64(log.get("temperature"))
        .or_else(|| json_i64(root.pointer("/temperature/current")))
        .unwrap_or(0);
    let temperature_c = if temp_raw > 0 {
        normalize_temp_c(temp_raw)
    } else {
        0
    };

    let power_on_hours = json_u64(log.get("power_on_hours"))
        .or_else(|| json_u64(root.pointer("/power_on_time/hours")))
        .unwrap_or(0);
    let media_errors = json_u64(log.get("media_errors")).unwrap_or(0);
    let err_log_entries = json_u64(log.get("num_err_log_entries")).unwrap_or(0);
    let critical_warning = json_u64(log.get("critical_warning")).unwrap_or(0);
    let available_spare = json_u64(log.get("available_spare")).unwrap_or(100);
    let spare_threshold = json_u64(log.get("available_spare_threshold")).unwrap_or(0);
    let smart_passed = root.pointer("/smart_status/passed").and_then(|v| v.as_bool());

    let health_status = if smart_passed == Some(false)
        || critical_warning > 0
        || media_errors > 0
        || wear_raw >= 90
        || temperature_c >= 75
        || (spare_threshold > 0 && available_spare <= spare_threshold)
    {
        SmartHealthStatus::Critical
    } else if wear_raw >= 70 || temperature_c >= 60 || err_log_entries > 50 {
        SmartHealthStatus::Warning
    } else {
        SmartHealthStatus::Optimal
    };

    let friendly_summary = match health_status {
        SmartHealthStatus::Optimal => format!(
            "Unidad NVMe en buen estado ({health_percent}% de vida útil estimada, {temperature_c} °C y sin errores de integridad)."
        ),
        SmartHealthStatus::Warning => format!(
            "Desgaste o temperatura elevada detectados en este SSD NVMe (desgaste {wear_level_percent}%, {temperature_c} °C). Conviene mantener copia de seguridad al día."
        ),
        SmartHealthStatus::Critical => format!(
            "Alerta crítica en unidad NVMe (errores de medio: {media_errors}, advertencia: {critical_warning}, desgaste: {wear_level_percent}%). Haz copia de seguridad urgente."
        ),
    };

    let temp_status = if temperature_c >= 75 {
        "rose"
    } else if temperature_c >= 60 {
        "amber"
    } else {
        "emerald"
    };
    let wear_status = if wear_raw >= 90 {
        "rose"
    } else if wear_raw >= 70 {
        "amber"
    } else {
        "emerald"
    };
    let errors_status = if media_errors > 0 || critical_warning > 0 {
        "rose"
    } else if err_log_entries > 50 {
        "amber"
    } else {
        "emerald"
    };

    let attributes = vec![
        SmartAttribute {
            id: "NVME-WEAR".to_string(),
            name: "Desgaste NVMe".to_string(),
            value: format!("{wear_level_percent} %"),
            status: wear_status.to_string(),
        },
        SmartAttribute {
            id: "NVME-TEMP".to_string(),
            name: "Temperatura actual".to_string(),
            value: if temperature_c > 0 {
                format!("{temperature_c} °C")
            } else {
                "N/D".to_string()
            },
            status: temp_status.to_string(),
        },
        SmartAttribute {
            id: "NVME-ERR".to_string(),
            name: "Errores de medio".to_string(),
            value: media_errors.to_string(),
            status: errors_status.to_string(),
        },
        SmartAttribute {
            id: "NVME-HRS".to_string(),
            name: "Horas de uso".to_string(),
            value: format!("{} h", format_thousands_es(power_on_hours)),
            status: "emerald".to_string(),
        },
    ];

    Some(DiskSmartInfo {
        id: format!("nvme-{idx}"),
        model,
        device_path: dev_path.to_string(),
        interface_type: "NVMe".to_string(),
        capacity_gb,
        health_percent,
        temperature_c,
        power_on_hours,
        health_status,
        status: health_status.to_traffic_level().to_string(),
        friendly_summary,
        reallocated_sectors: 0,
        wear_level_percent,
        media_errors,
        pending_sectors: 0,
        uncorrectable_errors: media_errors,
        is_basic_fallback: false,
        attributes,
    })
}

fn find_ata_attr<'a>(table: &'a [Value], id: u64) -> Option<&'a Value> {
    table
        .iter()
        .find(|entry| json_u64(entry.get("id")) == Some(id))
}

fn ata_raw_count(attr: &Value) -> u64 {
    if let Some(raw_str) = attr.pointer("/raw/string").and_then(|v| v.as_str()) {
        if let Some(first) = extract_leading_int(raw_str) {
            if first >= 0 {
                return first as u64;
            }
        }
    }
    json_u64(attr.pointer("/raw/value")).unwrap_or(0)
}

/// Parsea el JSON de `smartctl -a -j` para unidades SATA/ATA (IDs 5, 187, 194, 197, 198 y desgaste SSD).
pub fn parse_ata_smart_json(root: &Value, dev_path: &str, idx: usize) -> Option<DiskSmartInfo> {
    let table = root
        .pointer("/ata_smart_attributes/table")
        .and_then(|v| v.as_array())?;

    let model = root
        .get("model_name")
        .or_else(|| root.get("model_family"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Disco SATA/ATA")
        .to_string();

    let capacity_bytes = json_u64(root.pointer("/user_capacity/bytes")).unwrap_or(0);
    let capacity_gb = (capacity_bytes / (1024 * 1024 * 1024)).max(1);

    let id5_reallocated = find_ata_attr(table, 5).map(ata_raw_count).unwrap_or(0);
    let id187_reported_uncorrect = find_ata_attr(table, 187).map(ata_raw_count).unwrap_or(0);
    let id197_pending = find_ata_attr(table, 197).map(ata_raw_count).unwrap_or(0);
    let id198_offline_uncorrect = find_ata_attr(table, 198).map(ata_raw_count).unwrap_or(0);

    let temp_from_id194 = find_ata_attr(table, 194)
        .or_else(|| find_ata_attr(table, 190))
        .and_then(|attr| {
            attr.pointer("/raw/string")
                .and_then(|v| v.as_str())
                .and_then(extract_leading_int)
                .or_else(|| {
                    json_u64(attr.pointer("/raw/value")).map(|v| (v & 0xFF) as i64)
                })
        });
    let temp_raw = json_i64(root.pointer("/temperature/current"))
        .or(temp_from_id194)
        .unwrap_or(0);
    let temperature_c = if temp_raw > 0 {
        normalize_temp_c(temp_raw)
    } else {
        0
    };

    let power_on_hours = json_u64(root.pointer("/power_on_time/hours"))
        .or_else(|| {
            find_ata_attr(table, 9).map(|attr| {
                attr.pointer("/raw/string")
                    .and_then(|v| v.as_str())
                    .and_then(extract_leading_int)
                    .filter(|&n| n >= 0)
                    .map(|n| n as u64)
                    .unwrap_or_else(|| {
                        json_u64(attr.pointer("/raw/value")).unwrap_or(0) & 0xFFFF_FFFF
                    })
            })
        })
        .unwrap_or(0);

    // Detección de desgaste SSD en atributos estándar de fabricantes (231, 233, 177, 202, 245)
    let wear_attr = [231u64, 233, 177, 202, 245]
        .iter()
        .find_map(|id| find_ata_attr(table, *id));

    let rotation_rate = json_u64(root.get("rotation_rate"));
    let is_ssd = rotation_rate == Some(0)
        || wear_attr.is_some()
        || model.to_ascii_uppercase().contains("SSD");
    let interface_type = if is_ssd { "SATA SSD" } else { "HDD" }.to_string();

    let wear_level_percent: u8 = if let Some(attr) = wear_attr {
        let attr_name = attr
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if attr_name.contains("used") {
            let used = json_u64(attr.pointer("/raw/value"))
                .or_else(|| json_u64(attr.get("value")))
                .unwrap_or(0);
            used.min(100) as u8
        } else {
            let remaining = json_u64(attr.get("value")).unwrap_or(100).min(100) as u8;
            100u8.saturating_sub(remaining)
        }
    } else {
        let penalty = (id5_reallocated.min(50) / 2)
            + (id197_pending.min(20) * 3)
            + (id198_offline_uncorrect.min(10) * 5)
            + (id187_reported_uncorrect.min(10) * 4);
        penalty.min(95) as u8
    };

    let uncorrectable_errors = id187_reported_uncorrect.saturating_add(id198_offline_uncorrect);
    let smart_passed = root.pointer("/smart_status/passed").and_then(|v| v.as_bool());

    let critical_temp = if is_ssd { 70 } else { 60 };
    let warning_temp = if is_ssd { 60 } else { 50 };

    let health_status = if smart_passed == Some(false)
        || id5_reallocated >= 50
        || id187_reported_uncorrect >= 5
        || id197_pending >= 10
        || id198_offline_uncorrect >= 5
        || wear_level_percent >= 90
        || temperature_c >= critical_temp
    {
        SmartHealthStatus::Critical
    } else if id5_reallocated > 0
        || id187_reported_uncorrect > 0
        || id197_pending > 0
        || id198_offline_uncorrect > 0
        || wear_level_percent >= 70
        || temperature_c >= warning_temp
    {
        SmartHealthStatus::Warning
    } else {
        SmartHealthStatus::Optimal
    };

    let mut health_percent = 100u8.saturating_sub(wear_level_percent);
    if health_status == SmartHealthStatus::Critical && health_percent > 35 {
        health_percent = 30;
    } else if health_status == SmartHealthStatus::Warning && health_percent > 78 {
        health_percent = 72;
    }

    let friendly_summary = match health_status {
        SmartHealthStatus::Optimal => format!(
            "Unidad {interface_type} saludable ({health_percent}% de vida estimada, {temperature_c} °C y 0 sectores defectuosos)."
        ),
        SmartHealthStatus::Warning => format!(
            "Se detectan signos preventivos en este {interface_type} (reasignados: {id5_reallocated}, pendientes: {id197_pending}, incorregibles: {uncorrectable_errors}, desgaste: {wear_level_percent}%). Revisa tus copias de seguridad."
        ),
        SmartHealthStatus::Critical => format!(
            "Riesgo alto de fallo en {interface_type} (sectores reasignados: {id5_reallocated}, incorregibles: {uncorrectable_errors}, desgaste: {wear_level_percent}%). Realiza copia de seguridad de inmediato."
        ),
    };

    let s5 = if id5_reallocated >= 50 {
        "rose"
    } else if id5_reallocated > 0 {
        "amber"
    } else {
        "emerald"
    };
    let s_pend = if id197_pending >= 10 || uncorrectable_errors >= 5 {
        "rose"
    } else if id197_pending > 0 || uncorrectable_errors > 0 {
        "amber"
    } else {
        "emerald"
    };
    let s_temp = if temperature_c >= critical_temp {
        "rose"
    } else if temperature_c >= warning_temp {
        "amber"
    } else {
        "emerald"
    };

    let mut attributes = vec![
        SmartAttribute {
            id: "05".to_string(),
            name: "Sectores reasignados (ID 5)".to_string(),
            value: id5_reallocated.to_string(),
            status: s5.to_string(),
        },
        SmartAttribute {
            id: "C5".to_string(),
            name: "Pendientes / Incorreg. (197/198/187)".to_string(),
            value: format!("{id197_pending} / {id198_offline_uncorrect} / {id187_reported_uncorrect}"),
            status: s_pend.to_string(),
        },
        SmartAttribute {
            id: "C2".to_string(),
            name: "Temperatura (ID 194)".to_string(),
            value: if temperature_c > 0 {
                format!("{temperature_c} °C")
            } else {
                "N/D".to_string()
            },
            status: s_temp.to_string(),
        },
        SmartAttribute {
            id: "09".to_string(),
            name: "Horas de uso".to_string(),
            value: format!("{} h", format_thousands_es(power_on_hours)),
            status: "emerald".to_string(),
        },
    ];

    if is_ssd && wear_attr.is_some() {
        attributes.push(SmartAttribute {
            id: "WEAR".to_string(),
            name: "Desgaste SSD".to_string(),
            value: format!("{wear_level_percent} %"),
            status: if wear_level_percent >= 90 {
                "rose"
            } else if wear_level_percent >= 70 {
                "amber"
            } else {
                "emerald"
            }
            .to_string(),
        });
    }

    Some(DiskSmartInfo {
        id: format!("ata-{idx}"),
        model,
        device_path: dev_path.to_string(),
        interface_type,
        capacity_gb,
        health_percent,
        temperature_c,
        power_on_hours,
        health_status,
        status: health_status.to_traffic_level().to_string(),
        friendly_summary,
        reallocated_sectors: id5_reallocated,
        wear_level_percent,
        media_errors: id187_reported_uncorrect,
        pending_sectors: id197_pending,
        uncorrectable_errors,
        is_basic_fallback: false,
        attributes,
    })
}

async fn run_smartctl_json(
    smartctl_path: &Path,
    args: &[&str],
) -> Result<(Option<Value>, String, Option<i32>), String> {
    let mut cmd = updater::new_tokio_command(smartctl_path);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let output = tokio::time::timeout(Duration::from_secs(SMARTCTL_TIMEOUT_SECS), cmd.output())
        .await
        .map_err(|_| format!("smartctl agotó el tiempo de espera ({SMARTCTL_TIMEOUT_SECS} s)."))?
        .map_err(|e| format!("Error ejecutando smartctl: {e}"))?;

    let stdout_str = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr_str = String::from_utf8_lossy(&output.stderr).to_string();
    let parsed = serde_json::from_str::<Value>(&stdout_str).ok();
    Ok((parsed, stderr_str, output.status.code()))
}

fn summarize_smart_report(disks: &[DiskSmartInfo], fallback_used: bool) -> (SmartHealthStatus, String) {
    let mut overall = SmartHealthStatus::Optimal;
    let mut warning_count = 0usize;
    let mut critical_count = 0usize;

    for disk in disks {
        overall = overall.max(disk.health_status);
        match disk.health_status {
            SmartHealthStatus::Warning => warning_count += 1,
            SmartHealthStatus::Critical => critical_count += 1,
            SmartHealthStatus::Optimal => {}
        }
    }

    let summary = if disks.is_empty() {
        "No se detectaron unidades de almacenamiento.".to_string()
    } else if fallback_used {
        format!(
            "{} unidad(es) en modo básico (S.M.A.R.T. requiere permisos elevados)",
            disks.len()
        )
    } else if critical_count > 0 {
        format!("{critical_count} disco(s) en estado crítico S.M.A.R.T.")
    } else if warning_count > 0 {
        format!("{warning_count} disco(s) requieren atención preventiva")
    } else {
        format!("{} disco(s) saludables", disks.len())
    };

    (overall, summary)
}

/// Ejecuta `smartctl --scan -j` y `smartctl -a -j <dev>`, con respaldo seguro si faltan permisos o `smartctl`.
pub async fn collect_smart_report(
    app: &AppHandle,
    state: &HealthState,
    allow_elevation: bool,
) -> Result<SmartReport, String> {
    let mut logs = Vec::new();

    let Some(smartctl_path) = updater::resolve_binary(app, "smartctl") else {
        logs.push("[smartctl] Binario no localizado en resource_dir/bin/ ni en PATH.".to_string());
        let fallback_disks = build_sysinfo_fallback_disks();
        let (overall, summary) = summarize_smart_report(&fallback_disks, true);
        let report = SmartReport {
            disks: fallback_disks,
            overall_health: overall,
            overall_level: overall.to_traffic_level().to_string(),
            summary_text: summary,
            requires_elevation: false,
            smartctl_available: false,
            fallback_used: true,
            notice: Some(
                "No se detectó 'smartctl' en el equipo. Se muestran datos básicos de capacidad de sysinfo."
                    .to_string(),
            ),
            raw_logs: logs,
            read_at: storage::format_timestamp_es(),
            elevated_read: false,
        };
        state.store_smart_report(&report);
        return Ok(report);
    };

    let (mut raws, mut permission_denied) = gather_unprivileged(&smartctl_path, &mut logs).await?;
    let mut used_elevation = false;
    let mut elevation_note: Option<String> = None;

    if permission_denied && allow_elevation {
        logs.push("[smartctl] Sin permisos: solicitando elevación puntual (solo smartctl, una única petición).".to_string());
        match gather_elevated(app, &smartctl_path, &mut logs).await {
            Ok(elevated) if !elevated.is_empty() => {
                permission_denied = elevated
                    .iter()
                    .any(|d| smartctl_has_permission_error(d.json.as_ref(), &d.stderr));
                raws = elevated;
                used_elevation = true;
            }
            Ok(_) => {
                elevation_note = Some("La lectura elevada no devolvió unidades.".to_string());
            }
            Err(e) => {
                logs.push(format!("[smartctl] Elevación no completada: {e}"));
                elevation_note = Some(e);
            }
        }
    }

    let mut parsed_disks = Vec::new();
    let mut idx_counter = 0usize;
    for dev in &raws {
        let dev_name = dev.name.as_str();
        if smartctl_has_permission_error(dev.json.as_ref(), &dev.stderr) {
            logs.push(format!("[smartctl] Permisos insuficientes leyendo {dev_name}."));
            continue;
        }
        if let Some(root) = dev.json.as_ref() {
            if let Some(nvme_disk) = parse_nvme_smart_json(root, dev_name, idx_counter) {
                logs.push(format!(
                    "[smartctl] {dev_name} (NVMe): {} -> {:?} ({} °C, desgaste {}%)",
                    nvme_disk.model, nvme_disk.health_status, nvme_disk.temperature_c, nvme_disk.wear_level_percent
                ));
                parsed_disks.push(nvme_disk);
                idx_counter += 1;
            } else if let Some(ata_disk) = parse_ata_smart_json(root, dev_name, idx_counter) {
                logs.push(format!(
                    "[smartctl] {dev_name} ({}): {} -> {:?} ({} °C, ID5={})",
                    ata_disk.interface_type, ata_disk.model, ata_disk.health_status, ata_disk.temperature_c, ata_disk.reallocated_sectors
                ));
                parsed_disks.push(ata_disk);
                idx_counter += 1;
            } else {
                logs.push(format!("[smartctl] {dev_name}: respuesta JSON sin tabla NVMe ni ATA S.M.A.R.T."));
            }
        }
    }

    let (disks, fallback_used, notice) = if parsed_disks.is_empty() {
        let fallback = build_sysinfo_fallback_disks();
        let notice = if permission_denied {
            Some(format!(
                "No se pudieron leer los sensores físicos S.M.A.R.T. (faltan permisos de administrador{}). Se muestran datos básicos de capacidad; pulsa «Volver a comprobar discos» para reintentar.",
                elevation_note.as_deref().map(|n| format!(": {n}")).unwrap_or_default()
            ))
        } else {
            Some(
                "No se obtuvieron atributos S.M.A.R.T. de las unidades detectadas. Se muestran datos básicos de sysinfo."
                    .to_string(),
            )
        };
        (fallback, true, notice)
    } else if permission_denied {
        (
            parsed_disks,
            false,
            Some(
                "Algunas unidades requieren permisos de administrador para mostrar su diagnóstico S.M.A.R.T. completo."
                    .to_string(),
            ),
        )
    } else {
        (parsed_disks, false, None)
    };

    let (overall, summary) = summarize_smart_report(&disks, fallback_used);

    let report = SmartReport {
        disks,
        overall_health: overall,
        overall_level: overall.to_traffic_level().to_string(),
        summary_text: summary,
        requires_elevation: permission_denied,
        smartctl_available: true,
        fallback_used,
        notice,
        raw_logs: logs,
        read_at: storage::format_timestamp_es(),
        elevated_read: used_elevation,
    };
    state.store_smart_report(&report);
    Ok(report)
}

#[allow(dead_code)]
struct RawSmartDev {
    name: String,
    dev_type: String,
    json: Option<Value>,
    stderr: String,
    code: Option<i32>,
}

/// Lectura sin privilegios: `--scan -j` y `-a -j` por disco.
async fn gather_unprivileged(
    smartctl_path: &Path,
    logs: &mut Vec<String>,
) -> Result<(Vec<RawSmartDev>, bool), String> {
    logs.push(format!("[smartctl] {} --scan -j", smartctl_path.display()));
    let (scan_json, scan_stderr, scan_code) =
        run_smartctl_json(smartctl_path, &["--scan", "-j"]).await?;
    let mut permission_denied = smartctl_has_permission_error(scan_json.as_ref(), &scan_stderr);
    let devices = devices_from_scan(scan_json.as_ref());
    if devices.is_empty() {
        logs.push(format!("[smartctl] --scan -j no devolvió dispositivos (exit={scan_code:?})."));
    }

    let mut raws = Vec::new();
    for (dev_name, dev_type) in devices {
        let (mut json, mut stderr, mut code) =
            run_smartctl_json(smartctl_path, &["-a", "-j", &dev_name]).await?;
        logs.push(format!("[smartctl] -a -j {dev_name} -> exit={code:?}"));

        let open_failed = code.is_some_and(|c| (c & 2) != 0)
            && json
                .as_ref()
                .and_then(|j| j.get("nvme_smart_health_information_log").or_else(|| j.get("ata_smart_attributes")))
                .is_none();
        if open_failed
            && !dev_type.is_empty()
            && dev_type != "auto"
            && !smartctl_has_permission_error(json.as_ref(), &stderr)
        {
            if let Ok((rj, rs, rc)) =
                run_smartctl_json(smartctl_path, &["-a", "-j", "-d", &dev_type, &dev_name]).await
            {
                json = rj;
                stderr = rs;
                code = rc;
                logs.push(format!("[smartctl] -a -j -d {dev_type} {dev_name} -> exit={code:?}"));
            }
        }
        if smartctl_has_permission_error(json.as_ref(), &stderr) {
            permission_denied = true;
        }
        raws.push(RawSmartDev { name: dev_name, dev_type, json, stderr, code });
    }
    Ok((raws, permission_denied))
}

fn devices_from_scan(scan_json: Option<&Value>) -> Vec<(String, String)> {
    scan_json
        .and_then(|v| v.get("devices"))
        .and_then(|d| d.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|item| {
                    let name = item.get("name").and_then(|v| v.as_str())?;
                    let ty = item.get("type").and_then(|v| v.as_str()).unwrap_or("");
                    Some((name.to_string(), ty.to_string()))
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Interpreta el volcado `@@SCAN` / `@@DEV <dev>` / `@@END <code>` generado por el script elevado.
fn parse_elevated_dump(text: &str) -> Vec<RawSmartDev> {
    let mut scan_buf = String::new();
    let mut blocks: Vec<(String, String, Option<i32>)> = Vec::new();
    let mut mode_scan = false;
    for line in text.lines() {
        let line_trim = line.trim_start_matches('\u{feff}');
        if line_trim.trim() == "@@SCAN" {
            mode_scan = true;
        } else if let Some(dev) = line_trim.strip_prefix("@@DEV ") {
            mode_scan = false;
            blocks.push((dev.trim().to_string(), String::new(), None));
        } else if let Some(code) = line_trim.strip_prefix("@@END ") {
            if let Some(last) = blocks.last_mut() {
                last.2 = code.trim().parse().ok();
            }
        } else if mode_scan {
            scan_buf.push_str(line);
            scan_buf.push('\n');
        } else if let Some(last) = blocks.last_mut() {
            last.1.push_str(line);
            last.1.push('\n');
        }
    }
    let types: std::collections::HashMap<String, String> =
        devices_from_scan(serde_json::from_str::<Value>(&scan_buf).ok().as_ref())
            .into_iter()
            .collect();
    blocks
        .into_iter()
        .map(|(name, body, code)| RawSmartDev {
            dev_type: types.get(&name).cloned().unwrap_or_default(),
            json: serde_json::from_str::<Value>(&body).ok(),
            stderr: String::new(),
            code,
            name,
        })
        .collect()
}

/// Lectura elevada puntual: SOLO `smartctl`, en una única petición de contraseña (Linux, `pkexec`).
#[cfg(not(target_os = "windows"))]
async fn gather_elevated(
    app: &AppHandle,
    smartctl_path: &Path,
    logs: &mut Vec<String>,
) -> Result<Vec<RawSmartDev>, String> {
    let pkexec = updater::resolve_binary(app, "pkexec")
        .ok_or_else(|| "No se encontró 'pkexec' en el sistema.".to_string())?;
    const SCRIPT: &str = r#"SM="$1"
echo "@@SCAN"
"$SM" --scan -j </dev/null
"$SM" --scan </dev/null | while read -r dev opt typ rest; do
  [ -n "$dev" ] || continue
  echo "@@DEV $dev"
  if [ "$opt" = "-d" ] && [ -n "$typ" ]; then "$SM" -a -j -d "$typ" "$dev" </dev/null; else "$SM" -a -j "$dev" </dev/null; fi
  echo "@@END $?"
done"#;
    logs.push("[pkexec] sh -c <script smartctl --scan/-a -j> (una sola autenticación)".to_string());
    let mut cmd = updater::new_tokio_command(&pkexec);
    cmd.arg("/bin/sh")
        .arg("-c")
        .arg(SCRIPT)
        .arg("sh")
        .arg(smartctl_path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let out = tokio::time::timeout(Duration::from_secs(180), cmd.output())
        .await
        .map_err(|_| "Tiempo agotado esperando la autorización.".to_string())?
        .map_err(|e| format!("No se pudo ejecutar pkexec: {e}"))?;
    match out.status.code() {
        Some(126) => return Err("Autorización cancelada o denegada.".to_string()),
        Some(127) => return Err("pkexec no pudo autenticar la petición.".to_string()),
        _ => {}
    }
    Ok(parse_elevated_dump(&String::from_utf8_lossy(&out.stdout)))
}

/// Lectura elevada puntual en Windows: `smartctl` oculto y elevado (UAC), salida a un archivo temporal privado.
#[cfg(target_os = "windows")]
async fn gather_elevated(
    app: &AppHandle,
    smartctl_path: &Path,
    logs: &mut Vec<String>,
) -> Result<Vec<RawSmartDev>, String> {
    let dir = storage::app_data_dir(app)?;
    let stamp = std::process::id();
    let out_file = dir.join(format!("smart-{stamp}.tmp"));
    let ps_file = dir.join(format!("smart-{stamp}.ps1"));
    let q = |p: &Path| p.to_string_lossy().replace('\'', "''");
    let script = format!(
        "$sm='{sm}'; $o='{out}'\r\n\
         $enc = New-Object System.Text.UTF8Encoding($false)\r\n\
         $sb = New-Object System.Text.StringBuilder\r\n\
         [void]$sb.AppendLine('@@SCAN')\r\n\
         [void]$sb.AppendLine((& $sm --scan -j | Out-String))\r\n\
         foreach ($line in (& $sm --scan)) {{\r\n\
           $dev = ($line -split '\\s+')[0]; if (-not $dev) {{ continue }}\r\n\
           [void]$sb.AppendLine('@@DEV ' + $dev)\r\n\
           [void]$sb.AppendLine((& $sm -a -j $dev | Out-String))\r\n\
           [void]$sb.AppendLine('@@END ' + $LASTEXITCODE)\r\n\
         }}\r\n\
         [System.IO.File]::WriteAllText($o, $sb.ToString(), $enc)\r\n",
        sm = q(smartctl_path),
        out = q(&out_file)
    );
    std::fs::write(&ps_file, script).map_err(|e| format!("No se pudo preparar la lectura elevada: {e}"))?;
    let launcher = format!(
        "Start-Process -FilePath powershell.exe -Verb RunAs -WindowStyle Hidden -Wait -ArgumentList '-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File','\"{}\"'",
        ps_file.to_string_lossy().replace('\'', "''")
    );
    logs.push("[UAC] powershell elevado oculto ejecutando solo smartctl.".to_string());
    let mut cmd = updater::new_tokio_command(Path::new("powershell.exe"));
    cmd.args(["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", &launcher])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let res = tokio::time::timeout(Duration::from_secs(180), cmd.output()).await;
    let _ = std::fs::remove_file(&ps_file);
    let result = match res {
        Err(_) => Err("Tiempo agotado esperando la autorización UAC.".to_string()),
        Ok(Err(e)) => Err(format!("No se pudo solicitar UAC: {e}")),
        Ok(Ok(out)) if !out.status.success() => Err("Autorización UAC cancelada o denegada.".to_string()),
        Ok(Ok(_)) => std::fs::read_to_string(&out_file)
            .map(|t| parse_elevated_dump(&t))
            .map_err(|e| format!("No se pudo leer el resultado elevado: {e}")),
    };
    let _ = std::fs::remove_file(&out_file);
    result
}

/// Construye el informe técnico en texto plano con cabecera oficial de DTV Urquiza S.L.
pub fn build_technician_report_text(
    metrics: &SystemMetrics,
    smart: &SmartReport,
    deps: &DependenciesReport,
    settings: &AppSettings,
    quarantine: &[QuarantineItem],
    history: &[HistoryEntry],
) -> String {
    let brand = branding::get_branding();
    let now = storage::format_timestamp_es();
    let sep = "=".repeat(68);
    let sub = "-".repeat(68);

    let last_scan_text = history
        .iter()
        .find(|h| {
            h.entry_type == "scan" || h.entry_type == "eicar" || h.entry_type == "one-click"
        })
        .map(|h| format!("{} — {} ({})", h.date, h.title, h.summary))
        .unwrap_or_else(|| "Sin análisis registrado todavía".to_string());

    let mut lines = vec![
        sep.clone(),
        format!(
            "INFORME TÉCNICO PARA SOPORTE — {} v{}",
            brand.app_name.to_uppercase(),
            brand.version
        ),
        sep.clone(),
        format!("Empresa SAT    : {}", brand.company),
        format!("Especialidad   : {}", brand.specialty),
        format!("Dirección      : {}", brand.address),
        format!("Web / WhatsApp : {} | {}", brand.website, brand.whatsapp),
        format!("Fecha informe  : {now}"),
        String::new(),
        "1. EQUIPO, SISTEMA OPERATIVO Y RECURSOS".to_string(),
        sub.clone(),
        format!("  Equipo / Host  : {}", metrics.hostname),
        format!("  Sistema (SO)   : {}", metrics.os_name),
        format!("  Procesador     : {} ({} % en uso)", metrics.cpu_model, metrics.cpu_percent),
        format!(
            "  Memoria RAM    : {:.1} / {:.1} GB",
            metrics.ram_used_gb, metrics.ram_total_gb
        ),
        format!(
            "  Almacenamiento : {:.1} GB libres de {:.1} GB ({:.1} GB usados)",
            metrics.disk_free_gb, metrics.disk_total_gb, metrics.disk_used_gb
        ),
        format!("  Tiempo activo  : {}", metrics.uptime_label),
        String::new(),
        "2. ESPACIO LIBRE POR UNIDAD".to_string(),
        sub.clone(),
    ];

    if metrics.volumes.is_empty() {
        lines.push("  (No se detectaron volúmenes montados)".to_string());
    } else {
        for v in &metrics.volumes {
            lines.push(format!(
                "  - {} [{} · {}]: {:.1} GB libres / {:.1} GB totales ({} % ocupado)",
                v.mount_point, v.name, v.file_system, v.free_gb, v.total_gb, v.usage_percent
            ));
        }
    }

    lines.extend([
        String::new(),
        "3. ESTADO FÍSICO DE DISCOS (S.M.A.R.T.)".to_string(),
        sub.clone(),
        format!("  Resumen general: {}", smart.summary_text),
    ]);
    if let Some(notice) = &smart.notice {
        lines.push(format!("  Aviso técnico  : {notice}"));
    }
    if smart.disks.is_empty() {
        lines.push("  (Sin discos reportados)".to_string());
    } else {
        for d in &smart.disks {
            let status_es = match d.health_status {
                SmartHealthStatus::Optimal => "OPTIMAL (Verde)",
                SmartHealthStatus::Warning => "WARNING (Ámbar)",
                SmartHealthStatus::Critical => "CRITICAL (Rojo)",
            };
            lines.push(format!(
                "  - {} [{} · {} · {} GB]",
                d.model, d.interface_type, d.device_path, d.capacity_gb
            ));
            lines.push(format!(
                "    Estado: {status_es} | Salud: {} % | Temp: {} °C | Horas: {} h | Desgaste: {} %",
                d.health_percent, d.temperature_c, d.power_on_hours, d.wear_level_percent
            ));
            lines.push(format!(
                "    Sectores reasignados: {} | Pendientes: {} | Incorregibles: {} | Errores medio: {}",
                d.reallocated_sectors, d.pending_sectors, d.uncorrectable_errors, d.media_errors
            ));
            lines.push(format!("    Detalle: {}", d.friendly_summary));
        }
    }

    lines.extend([
        String::new(),
        "4. SEGURIDAD ANTIVIRUS Y DEPENDENCIAS".to_string(),
        sub.clone(),
        format!("  Último escaneo : {last_scan_text}"),
        format!(
            "  Firmas ClamAV  : {} ({})",
            deps.signatures_version, deps.signatures_updated_at
        ),
        format!(
            "  Escudo USB     : {}",
            if settings.usb_shield {
                "Activado"
            } else {
                "Desactivado"
            }
        ),
    ]);
    for dep in &deps.dependencies {
        lines.push(format!(
            "  - {} ({}): {} | {}",
            dep.name,
            dep.version,
            if dep.installed {
                "INSTALADO"
            } else {
                "NO DETECTADO"
            },
            dep.detail
        ));
    }

    lines.extend([
        String::new(),
        format!("5. CUARENTENA (.dtvq) — {} elemento(s)", quarantine.len()),
        sub.clone(),
    ]);
    if quarantine.is_empty() {
        lines.push("  (Sin archivos aislados en cuarentena)".to_string());
    } else {
        for q in quarantine {
            lines.push(format!(
                "  - {} -> {} | Amenaza: {} | Fecha: {}",
                q.file_name, q.quarantine_file, q.threat_name, q.quarantined_at
            ));
        }
    }

    lines.extend([
        String::new(),
        "6. ÚLTIMOS EVENTOS REGISTRADOS".to_string(),
        sub,
    ]);
    if history.is_empty() {
        lines.push("  (Sin eventos previos en el historial)".to_string());
    } else {
        for h in history.iter().take(10) {
            lines.push(format!(
                "  - [{}] {}: {} ({})",
                h.date, h.title, h.summary, h.duration_label
            ));
        }
    }

    lines.extend([
        String::new(),
        sep.clone(),
        format!(
            "Generado por {} ({}) — {}",
            brand.app_name, brand.identifier, brand.company
        ),
        sep,
    ]);

    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_nvme_smart_levels_correctly() {
        let optimal_json = json!({
            "model_name": "Samsung SSD 980 PRO 1TB",
            "user_capacity": { "bytes": 1_000_204_886_016u64 },
            "smart_status": { "passed": true },
            "nvme_smart_health_information_log": {
                "critical_warning": 0,
                "temperature": 38,
                "available_spare": 100,
                "available_spare_threshold": 10,
                "percentage_used": 4,
                "power_on_hours": 1420,
                "media_errors": 0,
                "num_err_log_entries": 0
            }
        });
        let d_opt = parse_nvme_smart_json(&optimal_json, "/dev/nvme0", 0).expect("nvme optimal");
        assert_eq!(d_opt.health_status, SmartHealthStatus::Optimal);
        assert_eq!(d_opt.status, "emerald");
        assert_eq!(d_opt.wear_level_percent, 4);
        assert_eq!(d_opt.health_percent, 96);
        assert_eq!(d_opt.temperature_c, 38);
        assert_eq!(d_opt.power_on_hours, 1420);

        let warning_json = json!({
            "model_name": "WD Black SN770",
            "user_capacity": { "bytes": 500_000_000_000u64 },
            "smart_status": { "passed": true },
            "nvme_smart_health_information_log": {
                "critical_warning": 0,
                "temperature": 62,
                "available_spare": 80,
                "available_spare_threshold": 10,
                "percentage_used": 74,
                "power_on_hours": 8500,
                "media_errors": 0,
                "num_err_log_entries": 2
            }
        });
        let d_warn = parse_nvme_smart_json(&warning_json, "/dev/nvme1", 1).expect("nvme warning");
        assert_eq!(d_warn.health_status, SmartHealthStatus::Warning);
        assert_eq!(d_warn.status, "amber");

        let critical_json = json!({
            "model_name": "NVMe Crítico",
            "user_capacity": { "bytes": 256_000_000_000u64 },
            "smart_status": { "passed": false },
            "nvme_smart_health_information_log": {
                "critical_warning": 1,
                "temperature": 49,
                "available_spare": 5,
                "available_spare_threshold": 10,
                "percentage_used": 95,
                "power_on_hours": 12000,
                "media_errors": 3,
                "num_err_log_entries": 15
            }
        });
        let d_crit = parse_nvme_smart_json(&critical_json, "/dev/nvme2", 2).expect("nvme critical");
        assert_eq!(d_crit.health_status, SmartHealthStatus::Critical);
        assert_eq!(d_crit.status, "rose");
        assert_eq!(d_crit.media_errors, 3);
    }

    #[test]
    fn parses_ata_smart_ids_and_ssd_wear() {
        let ssd_warning = json!({
            "model_name": "Kingston A400 480GB",
            "rotation_rate": 0,
            "user_capacity": { "bytes": 480_103_981_056u64 },
            "smart_status": { "passed": true },
            "ata_smart_attributes": {
                "table": [
                    { "id": 5, "name": "Reallocated_Sector_Ct", "value": 100, "raw": { "value": 4, "string": "4" } },
                    { "id": 9, "name": "Power_On_Hours", "value": 98, "raw": { "value": 3120, "string": "3120" } },
                    { "id": 187, "name": "Reported_Uncorrect", "value": 100, "raw": { "value": 0, "string": "0" } },
                    { "id": 194, "name": "Temperature_Celsius", "value": 64, "raw": { "value": 36, "string": "36 (Min/Max 21/48)" } },
                    { "id": 197, "name": "Current_Pending_Sector", "value": 100, "raw": { "value": 0, "string": "0" } },
                    { "id": 198, "name": "Offline_Uncorrectable", "value": 100, "raw": { "value": 0, "string": "0" } },
                    { "id": 231, "name": "SSD_Life_Left", "value": 24, "raw": { "value": 24, "string": "24" } }
                ]
            }
        });
        let parsed = parse_ata_smart_json(&ssd_warning, "/dev/sda", 0).expect("ata ssd");
        assert_eq!(parsed.interface_type, "SATA SSD");
        assert_eq!(parsed.health_status, SmartHealthStatus::Warning);
        assert_eq!(parsed.reallocated_sectors, 4);
        assert_eq!(parsed.temperature_c, 36);
        assert_eq!(parsed.wear_level_percent, 76);

        let hdd_critical = json!({
            "model_name": "WDC WD10EZEX",
            "rotation_rate": 7200,
            "user_capacity": { "bytes": 1_000_204_886_016u64 },
            "smart_status": { "passed": true },
            "ata_smart_attributes": {
                "table": [
                    { "id": 5, "name": "Reallocated_Sector_Ct", "value": 90, "raw": { "value": 64, "string": "64" } },
                    { "id": 187, "name": "Reported_Uncorrect", "value": 95, "raw": { "value": 7, "string": "7" } },
                    { "id": 194, "name": "Temperature_Celsius", "value": 52, "raw": { "value": 52, "string": "52" } },
                    { "id": 197, "name": "Current_Pending_Sector", "value": 98, "raw": { "value": 12, "string": "12" } },
                    { "id": 198, "name": "Offline_Uncorrectable", "value": 99, "raw": { "value": 6, "string": "6" } }
                ]
            }
        });
        let parsed_hdd = parse_ata_smart_json(&hdd_critical, "/dev/sdb", 1).expect("ata hdd");
        assert_eq!(parsed_hdd.interface_type, "HDD");
        assert_eq!(parsed_hdd.health_status, SmartHealthStatus::Critical);
        assert_eq!(parsed_hdd.pending_sectors, 12);
        assert_eq!(parsed_hdd.uncorrectable_errors, 13);
    }

    #[test]
    fn detects_permission_denied_in_smartctl_json() {
        let denied = json!({
            "smartctl": {
                "exit_status": 2,
                "messages": [
                    {
                        "string": "Smartctl open device: /dev/nvme0 failed: Permission denied",
                        "severity": "error"
                    }
                ]
            }
        });
        assert!(smartctl_has_permission_error(Some(&denied), ""));
        assert!(!smartctl_has_permission_error(None, "Unknown USB bridge"));
    }
}
