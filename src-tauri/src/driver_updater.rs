//! Actualizador ultra-seguro de drivers — **Cero Pantallazos Azules (anti-BSOD)**.
//!
//! Reglas estrictas:
//! - Prohibido descargar controladores de terceros: solo fuentes oficiales del SO
//!   (Windows Update WHQL en Windows; LVFS `fwupdmgr` y repos oficiales en Linux).
//! - Doble barrera anti-BSOD:
//!   1. Drivers Seguros (Verde): audio, impresoras, Bluetooth, Wi-Fi, lectores, cámara, HID, sensores.
//!   2. Drivers Críticos (Ámbar, **bloqueados**): GPU/Display, almacenamiento (NVMe/SATA/RAID) y BIOS/UEFI/Firmware.
//! - En Windows, antes de instalar cualquier driver seguro, crea obligatoriamente un Punto de
//!   Restauración (`Checkpoint-Computer`). Si falla, **aborta inmediatamente la instalación**.

use std::collections::HashSet;
#[cfg(target_os = "windows")]
use std::path::Path;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tauri::AppHandle;

use crate::security;
use crate::storage::{self, HistoryEntry};
use crate::updater;

const DRIVER_QUERY_TIMEOUT_SECS: u64 = 45;
const DRIVER_INSTALL_TIMEOUT_SECS: u64 = 300;
pub const CRITICAL_DRIVER_LABEL: &str =
    "Actualización delicada — Recomendamos revisarlo con DTV Urquiza";

/// Estado en memoria con el último escaneo de drivers para validación estricta en backend.
#[derive(Default)]
pub struct DriverUpdaterState {
    last_report: Arc<Mutex<Option<DriverUpdatesReport>>>,
}

impl DriverUpdaterState {
    pub fn cached(&self) -> Option<DriverUpdatesReport> {
        self.last_report.lock().ok().and_then(|g| g.clone())
    }

    fn store(&self, report: &DriverUpdatesReport) {
        if let Ok(mut g) = self.last_report.lock() {
            *g = Some(report.clone());
        }
    }
}

/// Clasificación de riesgo anti-BSOD de un controlador o actualización de firmware.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum DriverRisk {
    Safe,
    Critical,
}

/// Entrada individual de driver o firmware oficial detectado.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DriverUpdateItem {
    /// Identificador único (`UpdateID` GUID en Windows; nombre de paquete o deviceId en Linux).
    pub id: String,
    pub name: String,
    /// Categoría legible (`Audio`, `Wi-Fi / Red`, `Gráfica (GPU)`, `BIOS / Firmware`, etc.).
    pub category: String,
    pub current_version: Option<String>,
    pub latest_version: Option<String>,
    /// `"windows_update"`, `"fwupd"`, `"dnf"`, `"apt"`, `"ubuntu-drivers"`.
    pub source: String,
    pub risk: DriverRisk,
    /// Bloqueado para instalación directa por el cliente (regla anti-BSOD).
    pub blocked_by_anti_bsod: bool,
    /// Etiqueta de aviso mostrada en la interfaz para drivers críticos.
    pub warning_label: Option<String>,
    pub reason: String,
    pub selected: bool,
}

/// Dispositivo hardware con estado anómalo (solo informativo).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DeviceIssueItem {
    pub name: String,
    pub class_name: String,
    pub status: String,
    pub detail: String,
}

/// Informe completo de controladores seguros y críticos detectados en el sistema.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DriverUpdatesReport {
    pub platform: String,
    pub safe_drivers: Vec<DriverUpdateItem>,
    pub critical_drivers: Vec<DriverUpdateItem>,
    pub device_issues: Vec<DeviceIssueItem>,
    /// En portátiles Linux indica si el cargador está conectado (requisito para firmware/BIOS).
    pub ac_connected: Option<bool>,
    pub restore_supported: bool,
    pub official_source_label: String,
    pub summary: String,
    pub checked_at: String,
    pub raw_logs: Vec<String>,
}

/// Resultado devuelto al instalar drivers seguros (o técnicos autorizados).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DriverInstallResult {
    pub success: bool,
    pub restore_point_created: bool,
    pub installed_ids: Vec<String>,
    pub blocked_ids: Vec<String>,
    pub message: String,
    pub raw_logs: Vec<String>,
}

/// Clasificador estricto anti-BSOD: cualquier coincidencia con GPU, almacenamiento o BIOS/UEFI se bloquea.
pub fn classify_driver_risk(title: &str, category_hint: &str, pkg_id: &str) -> (DriverRisk, String, String) {
    let combined = format!("{title} {category_hint} {pkg_id}").to_ascii_lowercase();

    // 1. Críticos (BLOQUEADOS por defecto para evitar pantallazos azules o fallos de arranque)
    const CRITICAL_BIOS: &[&str] = &[
        "bios",
        "uefi",
        "system firmware",
        "ec firmware",
        "management engine",
        "thunderbolt",
        "chipset",
        "microcode",
        "trusted platform",
        "tpm",
        "fwupd-efi",
        "system-bios",
        "capsule",
    ];
    if CRITICAL_BIOS.iter().any(|k| combined.contains(k)) {
        return (
            DriverRisk::Critical,
            "BIOS / Firmware".to_string(),
            "Actualización de firmware/BIOS crítica: requiere cargador conectado y revisión técnica para evitar fallos de arranque."
                .to_string(),
        );
    }

    const CRITICAL_STORAGE: &[&str] = &[
        "nvme",
        "sata",
        "ahci",
        "raid",
        "storage controller",
        "mass storage",
        "scsi",
        "intel rst",
        "rapid storage",
        "disk drive",
        "solid state",
        "ssd firmware",
    ];
    if CRITICAL_STORAGE.iter().any(|k| combined.contains(k)) {
        return (
            DriverRisk::Critical,
            "Almacenamiento (NVMe/SATA)".to_string(),
            "Controlador o firmware de disco delicado: un fallo podría impedir el arranque del sistema."
                .to_string(),
        );
    }

    const CRITICAL_GPU: &[&str] = &[
        "display",
        "video",
        "graphics",
        "geforce",
        "nvidia",
        "radeon",
        "amdgpu",
        "intel uhd",
        "intel iris",
        "intel arc",
        "gpu",
        "akmod-nvidia",
        "xorg-x11-drv-nvidia",
    ];
    if CRITICAL_GPU.iter().any(|k| combined.contains(k)) {
        return (
            DriverRisk::Critical,
            "Tarjeta Gráfica (GPU)".to_string(),
            "Controlador de vídeo crítico: se bloquea su instalación automática para evitar pantallas negras o pantallazos azules."
                .to_string(),
        );
    }

    // 2. Seguros (Verde — periféricos y conectividad estándar)
    let category = if combined.contains("audio")
        || combined.contains("sound")
        || combined.contains("realtek audio")
        || combined.contains("alsa")
        || combined.contains("pipewire")
        || combined.contains("sonido")
    {
        "Audio"
    } else if combined.contains("bluetooth") || combined.contains("bluez") {
        "Bluetooth"
    } else if combined.contains("wi-fi")
        || combined.contains("wifi")
        || combined.contains("wireless")
        || combined.contains("wlan")
        || combined.contains("iwlwifi")
        || combined.contains("ethernet")
        || combined.contains("network")
        || combined.contains("lan")
        || combined.contains("net")
    {
        "Red / Wi-Fi"
    } else if combined.contains("print") || combined.contains("cups") || combined.contains("scanner") || combined.contains("impresora") {
        "Impresoras y escáner"
    } else if combined.contains("camera") || combined.contains("webcam") || combined.contains("imaging") {
        "Cámara"
    } else if combined.contains("keyboard")
        || combined.contains("mouse")
        || combined.contains("touchpad")
        || combined.contains("hid")
        || combined.contains("input")
    {
        "Teclado y ratón"
    } else if combined.contains("sensor") || combined.contains("reader") || combined.contains("smartcard") {
        "Lectores y sensores"
    } else {
        "Periféricos oficiales"
    };

    (
        DriverRisk::Safe,
        category.to_string(),
        "Controlador oficial firmado del sistema operativo (bajo riesgo).".to_string(),
    )
}

/// Filtra IDs solicitados aplicando la doble barrera anti-BSOD en backend.
pub fn filter_allowed_driver_ids(
    report: &DriverUpdatesReport,
    requested_ids: &[String],
    tech_unlocked_in_settings: bool,
    include_critical_tech_mode: bool,
) -> (Vec<DriverUpdateItem>, Vec<String>) {
    let allow_critical = tech_unlocked_in_settings && include_critical_tech_mode;
    let wanted: HashSet<&str> = requested_ids.iter().map(|s| s.as_str()).collect();
    let mut allowed = Vec::new();
    let mut blocked = Vec::new();

    for item in &report.safe_drivers {
        if wanted.contains(item.id.as_str()) {
            allowed.push(item.clone());
        }
    }
    for item in &report.critical_drivers {
        if wanted.contains(item.id.as_str()) {
            if allow_critical {
                allowed.push(item.clone());
            } else {
                blocked.push(item.id.clone());
            }
        }
    }

    (allowed, blocked)
}

fn build_driver_item(
    id: String,
    name: String,
    category_hint: &str,
    current_version: Option<String>,
    latest_version: Option<String>,
    source: &str,
) -> DriverUpdateItem {
    let (risk, category, reason) = classify_driver_risk(&name, category_hint, &id);
    let is_critical = risk == DriverRisk::Critical;
    DriverUpdateItem {
        id,
        name,
        category,
        current_version,
        latest_version,
        source: source.to_string(),
        risk,
        blocked_by_anti_bsod: is_critical,
        warning_label: if is_critical {
            Some(CRITICAL_DRIVER_LABEL.to_string())
        } else {
            None
        },
        reason,
        selected: !is_critical,
    }
}

#[cfg(not(target_os = "windows"))]
fn read_linux_ac_online() -> Option<bool> {
    let entries = std::fs::read_dir("/sys/class/power_supply").ok()?;
    let mut saw_ac = false;
    for entry in entries.flatten() {
        let p = entry.path();
        let kind = std::fs::read_to_string(p.join("type"))
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        let name = entry.file_name().to_string_lossy().to_ascii_uppercase();
        if kind == "mains" || name.starts_with("AC") || name.starts_with("ADP") {
            saw_ac = true;
            let online = std::fs::read_to_string(p.join("online"))
                .unwrap_or_default()
                .trim()
                .to_string();
            if online == "1" {
                return Some(true);
            }
        }
    }
    if saw_ac { Some(false) } else { None }
}

/// Parsea la salida JSON de `fwupdmgr get-updates --json`.
pub fn parse_fwupdmgr_updates_json(raw: &str) -> Vec<DriverUpdateItem> {
    let Ok(root) = serde_json::from_str::<Value>(raw) else {
        return Vec::new();
    };
    let Some(devices) = root.get("Devices").and_then(|v| v.as_array()) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for dev in devices {
        let dev_name = dev
            .get("Name")
            .and_then(|v| v.as_str())
            .unwrap_or("Firmware de dispositivo");
        let dev_id = dev
            .get("DeviceId")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim();
        let current_ver = dev
            .get("Version")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        let summary_hint = dev
            .get("Summary")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let Some(releases) = dev.get("Releases").and_then(|v| v.as_array()) else {
            continue;
        };
        let Some(latest_rel) = releases.first() else {
            continue;
        };
        let latest_ver = latest_rel
            .get("Version")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        if dev_id.is_empty() || !security::is_valid_package_id(dev_id) {
            continue;
        }
        // En LVFS casi todo es firmware/BIOS de placa o NVMe -> se fuerza etiqueta delicada si coincide o es System Firmware
        let mut item = build_driver_item(
            dev_id.to_string(),
            format!("{dev_name} (LVFS)"),
            &format!("{summary_hint} firmware"),
            current_ver,
            latest_ver,
            "fwupd",
        );
        // Cualquier actualización de placa/UEFI/firmware debe quedar como delicada anti-BSOD.
        item.risk = DriverRisk::Critical;
        item.blocked_by_anti_bsod = true;
        item.selected = false;
        item.warning_label = Some(CRITICAL_DRIVER_LABEL.to_string());
        out.push(item);
    }
    out
}

fn is_hardware_driver_package(pkg_name: &str) -> bool {
    let lower = pkg_name.to_ascii_lowercase();
    [
        "linux-firmware",
        "iwlwifi",
        "alsa-firmware",
        "alsa-sof-firmware",
        "bluez",
        "cups",
        "hplip",
        "sane-backends",
        "mesa-dri-drivers",
        "mesa-vulkan-drivers",
        "microcode",
        "amd-ucode",
        "intel-ucode",
        "nvidia",
        "akmod-nvidia",
        "realtek",
        "broadcom",
        "mt7xxx",
        "atheros",
    ]
    .iter()
    .any(|pat| lower.contains(pat))
}

#[cfg(not(target_os = "windows"))]
async fn query_linux_drivers(app: &AppHandle) -> Result<DriverUpdatesReport, String> {
    let mut logs = Vec::new();
    let mut safe_drivers = Vec::new();
    let mut critical_drivers = Vec::new();
    let mut seen_ids = HashSet::new();

    // 1. Firmware oficial LVFS (fwupdmgr)
    if let Some(fwupd) = updater::resolve_binary(app, "fwupdmgr") {
        let mut cmd = updater::new_tokio_command(&fwupd);
        cmd.args(["get-updates", "--json"])
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Ok(Ok(out)) = tokio::time::timeout(Duration::from_secs(DRIVER_QUERY_TIMEOUT_SECS), cmd.output()).await {
            let code = out.status.code().unwrap_or(-1);
            logs.push(format!("[fwupdmgr] get-updates --json -> exit={code}"));
            if code == 0 {
                let stdout = String::from_utf8_lossy(&out.stdout);
                for item in parse_fwupdmgr_updates_json(&stdout) {
                    if seen_ids.insert(item.id.clone()) {
                        critical_drivers.push(item);
                    }
                }
            }
        }
    } else {
        logs.push("[fwupdmgr] No disponible en este equipo.".to_string());
    }

    // 2. Paquetes oficiales de hardware (dnf/dnf5 o apt)
    if let Some(dnf) = updater::resolve_binary(app, "dnf5").or_else(|| updater::resolve_binary(app, "dnf")) {
        let is_v5 = dnf
            .file_name()
            .is_some_and(|n| n.to_string_lossy().contains("dnf5"));
        let mut cmd = updater::new_tokio_command(&dnf);
        cmd.args(if is_v5 { ["check-update", "-q"] } else { ["check-update", "--quiet"] })
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Ok(Ok(out)) = tokio::time::timeout(Duration::from_secs(DRIVER_QUERY_TIMEOUT_SECS), cmd.output()).await {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let apps = crate::optimizer::parse_dnf_check_update_output(&stdout);
            for a in apps {
                if is_hardware_driver_package(&a.id)
                    && security::is_valid_package_id(&a.id)
                    && seen_ids.insert(a.id.clone())
                {
                    let item = build_driver_item(
                        a.id,
                        a.name,
                        &a.publisher,
                        Some(a.current_version),
                        Some(a.latest_version),
                        "dnf",
                    );
                    if item.blocked_by_anti_bsod {
                        critical_drivers.push(item);
                    } else {
                        safe_drivers.push(item);
                    }
                }
            }
            logs.push(format!(
                "[dnf] drivers/firmware detectados: {} seguros, {} críticos",
                safe_drivers.len(),
                critical_drivers.len()
            ));
        }
    } else if let Some(apt) = updater::resolve_binary(app, "apt") {
        let mut cmd = updater::new_tokio_command(&apt);
        cmd.args(["list", "--upgradable"])
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Ok(Ok(out)) = tokio::time::timeout(Duration::from_secs(DRIVER_QUERY_TIMEOUT_SECS), cmd.output()).await {
            let stdout = String::from_utf8_lossy(&out.stdout);
            for a in crate::optimizer::parse_apt_upgradable_output(&stdout) {
                if is_hardware_driver_package(&a.id)
                    && security::is_valid_package_id(&a.id)
                    && seen_ids.insert(a.id.clone())
                {
                    let item = build_driver_item(
                        a.id,
                        a.name,
                        &a.publisher,
                        Some(a.current_version),
                        Some(a.latest_version),
                        "apt",
                    );
                    if item.blocked_by_anti_bsod {
                        critical_drivers.push(item);
                    } else {
                        safe_drivers.push(item);
                    }
                }
            }
            logs.push(format!(
                "[apt] drivers/firmware detectados: {} seguros, {} críticos",
                safe_drivers.len(),
                critical_drivers.len()
            ));
        }
    }

    let ac_connected = read_linux_ac_online();
    let total = safe_drivers.len() + critical_drivers.len();
    let summary = if total == 0 {
        "Todos los controladores y firmware oficiales están al día.".to_string()
    } else {
        let ac_note = if !critical_drivers.is_empty() && ac_connected == Some(false) {
            " · Conecta el cargador antes de tocar firmware/BIOS."
        } else {
            ""
        };
        format!(
            "{} actualización(es) segura(s) y {} delicada(s) protegida(s){ac_note}",
            safe_drivers.len(),
            critical_drivers.len()
        )
    };

    Ok(DriverUpdatesReport {
        platform: "linux".to_string(),
        safe_drivers,
        critical_drivers,
        device_issues: Vec::new(),
        ac_connected,
        restore_supported: false,
        official_source_label: "Repositorios oficiales Linux + LVFS (fwupdmgr)".to_string(),
        summary,
        checked_at: storage::format_timestamp_es(),
        raw_logs: logs,
    })
}

#[cfg(target_os = "windows")]
async fn query_windows_drivers(_app: &AppHandle) -> Result<DriverUpdatesReport, String> {
    const PS_QUERY: &str = r#"$ProgressPreference='SilentlyContinue'
$drivers = @()
try {
  $session = New-Object -ComObject Microsoft.Update.Session
  $searcher = $session.CreateUpdateSearcher()
  $res = $searcher.Search("IsInstalled=0 and Type='Driver' and IsHidden=0")
  foreach ($u in $res.Updates) {
    $cats = @()
    foreach ($c in $u.Categories) { $cats += $c.Name }
    $drivers += [PSCustomObject]@{
      id = [string]$u.Identity.UpdateID
      title = [string]$u.Title
      category = ($cats -join ', ')
    }
  }
} catch {}
$issues = @()
try {
  $bad = Get-PnpDevice | Where-Object { $_.Status -ne 'OK' -and $_.Status -ne 'Unknown' } | Select-Object -First 20 FriendlyName, Class, Status, ProblemDescription
  foreach ($d in $bad) {
    $issues += [PSCustomObject]@{
      name = [string]($d.FriendlyName)
      className = [string]($d.Class)
      status = [string]($d.Status)
      detail = [string]($d.ProblemDescription)
    }
  }
} catch {}
[PSCustomObject]@{ drivers = $drivers; issues = $issues } | ConvertTo-Json -Depth 4 -Compress
"#;

    let mut cmd = updater::new_tokio_command(Path::new("powershell.exe"));
    cmd.args([
        "-NoProfile",
        "-NonInteractive",
        "-WindowStyle",
        "Hidden",
        "-Command",
        PS_QUERY,
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());

    let out = tokio::time::timeout(Duration::from_secs(DRIVER_QUERY_TIMEOUT_SECS), cmd.output())
        .await
        .map_err(|_| "Windows Update tardó demasiado en consultar controladores WHQL.".to_string())?
        .map_err(|e| format!("No se pudo consultar Windows Update: {e}"))?;

    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let mut safe_drivers = Vec::new();
    let mut critical_drivers = Vec::new();
    let mut device_issues = Vec::new();

    if let Ok(root) = serde_json::from_str::<Value>(stdout.trim()) {
        if let Some(arr) = root.get("drivers").and_then(|v| v.as_array()) {
            for d in arr {
                let id = d.get("id").and_then(|v| v.as_str()).unwrap_or("").trim();
                let title = d.get("title").and_then(|v| v.as_str()).unwrap_or("").trim();
                let cat = d.get("category").and_then(|v| v.as_str()).unwrap_or("").trim();
                if security::is_valid_guid(id) && !title.is_empty() {
                    let item = build_driver_item(
                        id.to_string(),
                        title.to_string(),
                        cat,
                        None,
                        Some("WHQL oficial".to_string()),
                        "windows_update",
                    );
                    if item.blocked_by_anti_bsod {
                        critical_drivers.push(item);
                    } else {
                        safe_drivers.push(item);
                    }
                }
            }
        }
        if let Some(arr) = root.get("issues").and_then(|v| v.as_array()) {
            for iss in arr {
                let name = iss.get("name").and_then(|v| v.as_str()).unwrap_or("Dispositivo");
                let class_name = iss.get("className").and_then(|v| v.as_str()).unwrap_or("Hardware");
                let status = iss.get("status").and_then(|v| v.as_str()).unwrap_or("Error");
                let detail = iss.get("detail").and_then(|v| v.as_str()).unwrap_or("");
                device_issues.push(DeviceIssueItem {
                    name: name.to_string(),
                    class_name: class_name.to_string(),
                    status: status.to_string(),
                    detail: if detail.is_empty() {
                        format!("Estado del controlador: {status}")
                    } else {
                        detail.to_string()
                    },
                });
            }
        }
    }

    let summary = if safe_drivers.is_empty() && critical_drivers.is_empty() {
        "Todos los controladores WHQL de Windows están al día.".to_string()
    } else {
        format!(
            "{} driver(s) seguro(s) disponible(s) · {} delicado(s) bloqueado(s) anti-BSOD",
            safe_drivers.len(),
            critical_drivers.len()
        )
    };

    let raw_log = format!(
        "[windows_update] exit={:?}, seguros={}, críticos={}, incidencias={}",
        out.status.code(),
        safe_drivers.len(),
        critical_drivers.len(),
        device_issues.len()
    );

    Ok(DriverUpdatesReport {
        platform: "windows".to_string(),
        safe_drivers,
        critical_drivers,
        device_issues,
        ac_connected: None,
        restore_supported: true,
        official_source_label: "Windows Update WHQL oficial (firmado por Microsoft)".to_string(),
        summary,
        checked_at: storage::format_timestamp_es(),
        raw_logs: vec![raw_log],
    })
}

/// Consulta controladores oficiales disponibles sin privilegios elevados.
pub async fn check_driver_updates(
    app: &AppHandle,
    state: &DriverUpdaterState,
) -> Result<DriverUpdatesReport, String> {
    #[cfg(target_os = "windows")]
    let report = query_windows_drivers(app).await?;
    #[cfg(not(target_os = "windows"))]
    let report = query_linux_drivers(app).await?;

    state.store(&report);
    Ok(report)
}

/// Instala únicamente los drivers seguros seleccionados (doble barrera anti-BSOD).
/// En Windows crea obligatoriamente un Punto de Restauración ANTES; si falla, aborta sin instalar.
pub async fn install_safe_drivers(
    app: &AppHandle,
    state: &DriverUpdaterState,
    driver_ids: Vec<String>,
    include_critical_tech_mode: bool,
) -> Result<DriverInstallResult, String> {
    if driver_ids.is_empty() {
        return Err("Selecciona al menos un controlador seguro para instalar.".to_string());
    }
    let report = match state.cached() {
        Some(r) => r,
        None => check_driver_updates(app, state).await?,
    };
    let settings = storage::load_settings(app).unwrap_or_default();
    let (allowed, blocked_ids) = filter_allowed_driver_ids(
        &report,
        &driver_ids,
        settings.technician_unlock_critical_drivers,
        include_critical_tech_mode,
    );

    if allowed.is_empty() {
        return Err(
            "Los controladores seleccionados están protegidos por la barrera anti-BSOD (solo revisables por un técnico)."
                .to_string(),
        );
    }

    #[cfg(target_os = "windows")]
    {
        let valid_guids: Vec<String> = allowed
            .iter()
            .filter(|d| d.source == "windows_update" && security::is_valid_guid(&d.id))
            .map(|d| d.id.clone())
            .collect();
        if valid_guids.is_empty() {
            return Err("No hay identificadores WHQL válidos para instalar.".to_string());
        }

        let dir = storage::app_data_dir(app)?;
        let stamp = storage::new_uid("drv");
        let ps_file = dir.join(format!("{stamp}.ps1"));
        let cfg_file = dir.join(format!("{stamp}.ps1.json"));
        let out_file = dir.join(format!("{stamp}.out.json"));

        let cfg = serde_json::json!({
            "ids": valid_guids,
            "out": out_file.to_string_lossy(),
        });
        std::fs::write(&cfg_file, cfg.to_string())
            .map_err(|e| format!("No se pudo preparar configuración de drivers: {e}"))?;

        const PS_INSTALL: &str = r#"$cfg = Get-Content -LiteralPath ($PSCommandPath + '.json') -Raw | ConvertFrom-Json
$outPath = [string]$cfg.out
$result = @{ restoreCreated = $false; installed = @(); error = '' }
try {
  Checkpoint-Computer -Description 'DTV Care - Antes de drivers' -RestorePointType 'MODIFY_SETTINGS' -ErrorAction Stop
  $result.restoreCreated = $true
} catch {
  $result.error = 'No se pudo crear el Punto de Restauración previo. Por seguridad se detuvo la instalación: ' + $_.Exception.Message
  $result | ConvertTo-Json -Compress | Set-Content -LiteralPath $outPath -Encoding UTF8
  exit 1
}
try {
  $session = New-Object -ComObject Microsoft.Update.Session
  $searcher = $session.CreateUpdateSearcher()
  $search = $searcher.Search("IsInstalled=0 and Type='Driver' and IsHidden=0")
  $toInstall = New-Object -ComObject Microsoft.Update.UpdateColl
  $wanted = @($cfg.ids)
  foreach ($u in $search.Updates) {
    if ($wanted -contains [string]$u.Identity.UpdateID) {
      if (-not $u.EulaAccepted) { $u.AcceptEula() }
      [void]$toInstall.Add($u)
    }
  }
  if ($toInstall.Count -gt 0) {
    $dl = $session.CreateUpdateDownloader()
    $dl.Updates = $toInstall
    [void]$dl.Download()
    $inst = $session.CreateUpdateInstaller()
    $inst.Updates = $toInstall
    $res = $inst.Install()
    for ($i = 0; $i -lt $toInstall.Count; $i++) {
      $ur = $res.GetUpdateResult($i)
      if ($ur.ResultCode -eq 2) {
        $result.installed += [string]$toInstall.Item($i).Identity.UpdateID
      }
    }
  }
} catch {
  $result.error = $_.Exception.Message
}
$result | ConvertTo-Json -Compress | Set-Content -LiteralPath $outPath -Encoding UTF8
"#;
        std::fs::write(&ps_file, PS_INSTALL)
            .map_err(|e| format!("No se pudo escribir script seguro de drivers: {e}"))?;

        let mut cmd = updater::new_tokio_command(Path::new("powershell.exe"));
        cmd.env("DTV_PS_FILE", &ps_file)
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-WindowStyle",
                "Hidden",
                "-Command",
                "$p = $env:DTV_PS_FILE; Start-Process -FilePath powershell.exe -Verb RunAs -WindowStyle Hidden -Wait -ArgumentList @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',$p)",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        let wait_res = tokio::time::timeout(Duration::from_secs(DRIVER_INSTALL_TIMEOUT_SECS), cmd.output()).await;
        let _ = std::fs::remove_file(&ps_file);
        let _ = std::fs::remove_file(&cfg_file);

        let raw_json = std::fs::read_to_string(&out_file).unwrap_or_default();
        let _ = std::fs::remove_file(&out_file);

        if wait_res.is_err() {
            return Err("Tiempo agotado esperando la instalación segura de drivers.".to_string());
        }
        let parsed: Value = serde_json::from_str(raw_json.trim_start_matches('\u{feff}'))
            .unwrap_or(Value::Null);
        let restore_ok = parsed.get("restoreCreated").and_then(|v| v.as_bool()).unwrap_or(false);
        let err_msg = parsed.get("error").and_then(|v| v.as_str()).unwrap_or("").trim();
        let installed_ids: Vec<String> = parsed
            .get("installed")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect())
            .unwrap_or_default();

        if !restore_ok {
            return Err(if err_msg.is_empty() {
                "Autorización UAC cancelada o falló la creación del Punto de Restauración previo. No se instaló ningún controlador."
                    .to_string()
            } else {
                err_msg.to_string()
            });
        }

        let msg = if err_msg.is_empty() {
            format!(
                "Punto de Restauración creado y {} controlador(es) seguro(s) instalado(s).",
                installed_ids.len()
            )
        } else {
            format!(
                "Punto de Restauración creado ({} instalado(s)). Aviso: {err_msg}",
                installed_ids.len()
            )
        };
        let _ = storage::append_history(
            app,
            HistoryEntry {
                id: storage::new_uid("h-drv"),
                date: storage::format_timestamp_es(),
                entry_type: "drivers".to_string(),
                title: "Actualización segura de controladores WHQL".to_string(),
                summary: msg.clone(),
                result: if err_msg.is_empty() { "emerald" } else { "amber" }.to_string(),
                duration_label: "< 1 min".to_string(),
            },
        );
        return Ok(DriverInstallResult {
            success: err_msg.is_empty(),
            restore_point_created: true,
            installed_ids,
            blocked_ids,
            message: msg,
            raw_logs: vec![raw_json],
        });
    }

    #[cfg(not(target_os = "windows"))]
    {
        let pkexec = updater::resolve_binary(app, "pkexec").ok_or_else(|| {
            "No se encontró 'pkexec' para aplicar actualizaciones oficiales de controladores."
                .to_string()
        })?;
        let pkg_ids: Vec<String> = allowed
            .iter()
            .filter(|d| (d.source == "dnf" || d.source == "apt") && security::is_valid_package_id(&d.id))
            .map(|d| d.id.clone())
            .collect();
        let mut logs = Vec::new();
        let mut installed_ids = Vec::new();

        if !pkg_ids.is_empty() {
            let mut cmd = updater::new_tokio_command(&pkexec);
            if let Some(dnf) = updater::resolve_binary(app, "dnf").or_else(|| updater::resolve_binary(app, "dnf5")) {
                cmd.arg(dnf).args(["upgrade", "-y", "--"]).args(&pkg_ids);
            } else if let Some(apt) = updater::resolve_binary(app, "apt-get") {
                cmd.arg(apt).args(["install", "--only-upgrade", "-y", "--"]).args(&pkg_ids);
            } else {
                return Err("No se encontró un gestor oficial compatible (dnf o apt-get).".to_string());
            }
            let out = tokio::time::timeout(Duration::from_secs(DRIVER_INSTALL_TIMEOUT_SECS), cmd.output())
                .await
                .map_err(|_| "Tiempo agotado instalando controladores oficiales.".to_string())?
                .map_err(|e| format!("No se pudo lanzar pkexec: {e}"))?;
            if out.status.code() == Some(126) {
                return Err("Instalación de controladores cancelada por el usuario.".to_string());
            }
            logs.push(format!("[pkexec] exit={:?}", out.status.code()));
            if out.status.success() {
                installed_ids = pkg_ids;
            } else {
                let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                return Err(format!("No se pudieron actualizar los paquetes oficiales: {err}"));
            }
        }

        let msg = if installed_ids.is_empty() {
            "Las actualizaciones LVFS de firmware/BIOS se reservan para revisión asistida con cargador conectado.".to_string()
        } else {
            format!(
                "{} paquete(s) oficial(es) de controladores actualizado(s).",
                installed_ids.len()
            )
        };
        let _ = storage::append_history(
            app,
            HistoryEntry {
                id: storage::new_uid("h-drv"),
                date: storage::format_timestamp_es(),
                entry_type: "drivers".to_string(),
                title: "Actualización segura de controladores (Linux)".to_string(),
                summary: msg.clone(),
                result: "emerald".to_string(),
                duration_label: "< 1 min".to_string(),
            },
        );
        Ok(DriverInstallResult {
            success: true,
            restore_point_created: false,
            installed_ids,
            blocked_ids,
            message: msg,
            raw_logs: logs,
        })
    }
}

/// Abre la herramienta oficial de Restaurar Sistema de Windows (`rstrui.exe`) para deshacer cambios.
pub fn open_system_restore() -> Result<String, String> {
    #[cfg(target_os = "windows")]
    {
        updater::new_std_command(Path::new("rstrui.exe"))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("No se pudo abrir Restaurar sistema (rstrui.exe): {e}"))?;
        Ok("Se ha abierto la herramienta Restaurar sistema de Windows.".to_string())
    }
    #[cfg(not(target_os = "windows"))]
    {
        Err(
            "La restauración gráfica del sistema (rstrui.exe) solo aplica a Windows. En Fedora/Linux puedes elegir el kernel anterior desde el menú de arranque."
                .to_string(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_critical_bsod_drivers_and_allows_safe_peripherals() {
        let (gpu_risk, _, _) = classify_driver_risk("NVIDIA GeForce RTX 4060 Display Driver", "Display", "nvidia-560");
        assert_eq!(gpu_risk, DriverRisk::Critical);

        let (nvme_risk, _, _) = classify_driver_risk("Samsung NVMe Storage Controller", "SCSIAdapter", "nvme-drv");
        assert_eq!(nvme_risk, DriverRisk::Critical);

        let (bios_risk, _, _) = classify_driver_risk("Dell Inc. System Firmware UEFI 1.18", "Firmware", "uefi-1");
        assert_eq!(bios_risk, DriverRisk::Critical);

        let (raid_risk, _, _) = classify_driver_risk("Intel RST SATA RAID Controller", "Storage", "rst-1");
        assert_eq!(raid_risk, DriverRisk::Critical);

        let (audio_risk, audio_cat, _) = classify_driver_risk("Realtek High Definition Audio", "MEDIA", "rtk-audio");
        assert_eq!(audio_risk, DriverRisk::Safe);
        assert_eq!(audio_cat, "Audio");

        let (wifi_risk, _, _) = classify_driver_risk("Intel Wi-Fi 6 AX201 Wireless", "Net", "iwlwifi");
        assert_eq!(wifi_risk, DriverRisk::Safe);

        let (bt_risk, _, _) = classify_driver_risk("Intel Wireless Bluetooth", "Bluetooth", "bluez");
        assert_eq!(bt_risk, DriverRisk::Safe);

        let (printer_risk, _, _) = classify_driver_risk("HP DeskJet Printer Driver", "Printer", "hplip");
        assert_eq!(printer_risk, DriverRisk::Safe);
    }

    #[test]
    fn backend_enforces_double_barrier_for_critical_drivers() {
        let report = DriverUpdatesReport {
            platform: "windows".to_string(),
            safe_drivers: vec![build_driver_item(
                "11111111-1111-1111-1111-111111111111".to_string(),
                "Realtek Audio".to_string(),
                "MEDIA",
                None,
                None,
                "windows_update",
            )],
            critical_drivers: vec![build_driver_item(
                "22222222-2222-2222-2222-222222222222".to_string(),
                "NVIDIA Display Driver".to_string(),
                "Display",
                None,
                None,
                "windows_update",
            )],
            device_issues: vec![],
            ac_connected: None,
            restore_supported: true,
            official_source_label: "WHQL".to_string(),
            summary: String::new(),
            checked_at: String::new(),
            raw_logs: vec![],
        };

        let req = vec![
            "11111111-1111-1111-1111-111111111111".to_string(),
            "22222222-2222-2222-2222-222222222222".to_string(),
        ];

        // Sin modo técnico -> GPU bloqueada
        let (allowed, blocked) = filter_allowed_driver_ids(&report, &req, false, false);
        assert_eq!(allowed.len(), 1);
        assert_eq!(blocked, vec!["22222222-2222-2222-2222-222222222222".to_string()]);

        // Solo flag UI sin settings -> GPU sigue bloqueada
        let (allowed2, blocked2) = filter_allowed_driver_ids(&report, &req, false, true);
        assert_eq!(allowed2.len(), 1);
        assert_eq!(blocked2.len(), 1);

        // Con ambos flags técnicos explícitos -> permitido
        let (allowed3, blocked3) = filter_allowed_driver_ids(&report, &req, true, true);
        assert_eq!(allowed3.len(), 2);
        assert!(blocked3.is_empty());
    }
}
