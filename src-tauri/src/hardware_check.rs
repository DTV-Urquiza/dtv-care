//! Chequeo completo de componentes de hardware en 1 clic (`hardware_check.rs`).
//!
//! Analiza con semáforo Verde (`emerald`) / Ámbar (`amber`) / Rojo (`rose`):
//! 1. Procesador (CPU) y errores críticos (WHEA / sensores).
//! 2. Memoria RAM + prueba rápida y segura de integridad (bloques temporales de 64 MB).
//! 3. Discos Duros / SSD (salud S.M.A.R.T. + espacio crítico < 10 %).
//! 4. Batería real en portátiles (capacidad actual / diseño, ciclos) o aviso neutral en sobremesa.
//! 5. Temperaturas y refrigeración (> 80 °C Ámbar, > 90 °C Rojo).
//! 6. Tarjeta gráfica (GPU).
//! 7. Red, Wi-Fi, Audio, Bluetooth, Webcam y USB.
//!
//! Si cualquier componente marca Ámbar o Rojo, genera automáticamente el aviso comercial
//! y enlace pre-rellenado de WhatsApp para contactar con **DTV Urquiza S.L.** (`657 914 376`).

use std::path::Path;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::Serialize;
use sysinfo::{Components, Disks, System};
use tauri::AppHandle;

use crate::branding;
use crate::health::{self, HealthState, SmartHealthStatus, SmartReport};
use crate::storage::{self, HistoryEntry};
#[cfg(target_os = "windows")]
use crate::updater;

/// Caché en memoria del último chequeo completo de hardware.
#[derive(Default)]
pub struct HardwareCheckState {
    last_report: Arc<Mutex<Option<HardwareCheckReport>>>,
}

impl HardwareCheckState {
    pub fn cached(&self) -> Option<HardwareCheckReport> {
        self.last_report.lock().ok().and_then(|g| g.clone())
    }

    fn store(&self, report: &HardwareCheckReport) {
        if let Ok(mut g) = self.last_report.lock() {
            *g = Some(report.clone());
        }
    }
}

/// Diagnóstico individual de uno de los 7 bloques de hardware.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HardwareComponentStatus {
    /// `"cpu"`, `"ram"`, `"disks"`, `"battery"`, `"thermals"`, `"gpu"`, `"peripherals"`.
    pub id: String,
    pub name: String,
    /// `"emerald"`, `"amber"`, `"rose"` o `"neutral"` (ej. sobremesa sin batería).
    pub level: String,
    pub status_label: String,
    pub summary: String,
    pub metrics: Vec<String>,
    /// Etiqueta corta de fallo mostrada en la tarjeta de llamada a la acción si hay problema.
    pub issue_label: Option<String>,
    pub supports_speaker_test: bool,
}

/// Informe completo de hardware con CTA automático a DTV Urquiza S.L. si algo falla.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HardwareCheckReport {
    /// `"emerald"`, `"amber"` o `"rose"`.
    pub overall_level: String,
    pub has_issues: bool,
    pub cta_title: Option<String>,
    pub issues_list: Vec<String>,
    pub whatsapp_alert_url: String,
    pub components: Vec<HardwareComponentStatus>,
    pub ram_test_passed: bool,
    pub battery_percent: Option<u8>,
    pub max_temp_c: Option<i32>,
    pub checked_at: String,
}

/// Evalúa la salud porcentual de una batería de portátil (`>= 65` verde, `< 65` ámbar, `< 45` rojo).
pub fn classify_battery_health(percent: Option<u8>, has_error: bool, is_laptop: bool) -> (String, String, String, Option<String>) {
    if !is_laptop {
        return (
            "neutral".to_string(),
            "PC de sobremesa".to_string(),
            "PC de sobremesa (sin batería)".to_string(),
            None,
        );
    }
    if has_error {
        return (
            "rose".to_string(),
            "Revisar batería".to_string(),
            "Batería muy desgastada o con fallo de lectura, conviene sustituirla.".to_string(),
            Some("Error en batería del portátil".to_string()),
        );
    }
    match percent {
        Some(pct) if pct < 45 => (
            "rose".to_string(),
            format!("Salud {pct} %"),
            "Batería muy desgastada, conviene sustituirla.".to_string(),
            Some(format!("Batería al {pct} %")),
        ),
        Some(pct) if pct < 65 => (
            "amber".to_string(),
            format!("Salud {pct} %"),
            "Batería con desgaste moderado; la autonomía será inferior a la original.".to_string(),
            Some(format!("Batería al {pct} %")),
        ),
        Some(pct) => (
            "emerald".to_string(),
            format!("Salud {pct} %"),
            "Batería en buen estado de carga y capacidad.".to_string(),
            None,
        ),
        None => (
            "emerald".to_string(),
            "Detectada".to_string(),
            "Batería presente sin datos detallados de capacidad de diseño.".to_string(),
            None,
        ),
    }
}

/// Evalúa la temperatura máxima registrada (`> 80 °C` ámbar, `> 90 °C` rojo).
pub fn classify_thermal_level(max_temp_c: Option<i32>) -> (String, String, String, Option<String>) {
    match max_temp_c {
        Some(t) if t > 90 => (
            "rose".to_string(),
            format!("{t} °C · Crítica"),
            "Sobrecalentamiento: necesita limpieza interna y cambio de pasta térmica.".to_string(),
            Some(format!("Sobrecalentamiento ({t} °C)")),
        ),
        Some(t) if t > 80 => (
            "amber".to_string(),
            format!("{t} °C · Alta"),
            "Temperatura elevada: conviene revisar ventilación y polvo interno.".to_string(),
            Some(format!("Temperatura elevada ({t} °C)")),
        ),
        Some(t) => (
            "emerald".to_string(),
            format!("{t} °C · Normal"),
            "Temperaturas dentro de los márgenes seguros.".to_string(),
            None,
        ),
        None => (
            "emerald".to_string(),
            "Sin alertas".to_string(),
            "No se detectan sensores térmicos en nivel de alarma.".to_string(),
            None,
        ),
    }
}

/// Prueba rápida y segura de integridad RAM: reserva hasta 64 MB en bloques de 8 MB,
/// escribe y verifica patrones alternos de bits (`0xAA55_AA55` / `0x55AA_55AA`) y libera al instante.
pub fn run_safe_ram_integrity_test(available_bytes: u64) -> (bool, usize, String) {
    let target_mb: usize = if available_bytes > 512 * 1024 * 1024 {
        64
    } else if available_bytes > 128 * 1024 * 1024 {
        16
    } else {
        8
    };
    let chunk_mb = 8usize;
    let chunks = (target_mb / chunk_mb).max(1);
    let words_per_chunk = (chunk_mb * 1024 * 1024) / std::mem::size_of::<u32>();

    let mut tested_mb = 0usize;
    for _ in 0..chunks {
        let mut buf: Vec<u32> = Vec::new();
        if buf.try_reserve_exact(words_per_chunk).is_err() {
            return (
                false,
                tested_mb,
                "No se pudo reservar un bloque de prueba de memoria RAM (poca memoria libre)."
                    .to_string(),
            );
        }
        buf.resize(words_per_chunk, 0xAA55_AA55u32);
        if buf.iter().any(|&w| w != 0xAA55_AA55u32) {
            return (
                false,
                tested_mb,
                "Se detectó un fallo de lectura en memoria RAM (patrón 0xAA55AA55).".to_string(),
            );
        }
        for w in &mut buf {
            *w = 0x55AA_55AAu32;
        }
        if buf.iter().any(|&w| w != 0x55AA_55AAu32) {
            return (
                false,
                tested_mb,
                "Se detectó un fallo de lectura en memoria RAM (patrón 0x55AA55AA).".to_string(),
            );
        }
        drop(buf);
        tested_mb += chunk_mb;
    }

    (
        true,
        tested_mb,
        format!("Prueba rápida de {tested_mb} MB superada sin errores de bit."),
    )
}

/// Construye el enlace de WhatsApp con el resumen automático de los fallos detectados.
pub fn build_hardware_whatsapp_url(issues: &[String]) -> String {
    let base_msg = if issues.is_empty() {
        format!(
            "Hola DTV Urquiza, os escribo desde DTV Care v{}. Me gustaría realizar una revisión preventiva de mi equipo.",
            branding::APP_VERSION
        )
    } else {
        format!(
            "Hola DTV Urquiza, DTV Care v{} ha detectado avisos en mi equipo: {}. ¿Podéis revisarlo?",
            branding::APP_VERSION,
            issues.join(" · ")
        )
    };
    format!(
        "{}?text={}",
        branding::WHATSAPP_URL,
        urlencoding::encode(&base_msg)
    )
}

#[cfg(not(target_os = "windows"))]
fn read_linux_battery() -> (bool, Option<u8>, Option<u32>, bool, Vec<String>) {
    let Ok(entries) = std::fs::read_dir("/sys/class/power_supply") else {
        return (false, None, None, false, vec![]);
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if !name.starts_with("BAT") {
            continue;
        }
        let dir = entry.path();
        let read_u64 = |f: &str| -> Option<u64> {
            std::fs::read_to_string(dir.join(f)).ok()?.trim().parse::<u64>().ok()
        };
        let full = read_u64("energy_full").or_else(|| read_u64("charge_full"));
        let design = read_u64("energy_full_design").or_else(|| read_u64("charge_full_design"));
        let cycles = read_u64("cycle_count").map(|c| c as u32);
        let status = std::fs::read_to_string(dir.join("status"))
            .unwrap_or_default()
            .trim()
            .to_string();

        let pct = match (full, design) {
            (Some(f), Some(d)) if d > 0 => Some(((f as f64 / d as f64) * 100.0).round().clamp(0.0, 100.0) as u8),
            _ => None,
        };
        let mut metrics = Vec::new();
        if let Some(p) = pct {
            metrics.push(format!("Salud real: {p} %"));
        }
        if let Some(c) = cycles {
            metrics.push(format!("Ciclos: {c}"));
        }
        if !status.is_empty() {
            metrics.push(format!("Estado: {status}"));
        }
        return (true, pct, cycles, false, metrics);
    }
    (false, None, None, false, vec![])
}

#[cfg(not(target_os = "windows"))]
async fn probe_linux_gpu_and_peripherals() -> (HardwareComponentStatus, HardwareComponentStatus) {
    let mut gpu_lines = Vec::new();
    let mut net_ok = false;
    let mut audio_ok = false;
    let mut usb_count = 0usize;
    let mut bt_found = false;
    let mut cam_found = false;

    if let Ok(out) = tokio::time::timeout(
        Duration::from_secs(4),
        tokio::process::Command::new("lspci")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output(),
    )
    .await
    {
        if let Ok(o) = out {
            let txt = String::from_utf8_lossy(&o.stdout);
            for line in txt.lines() {
                let lower = line.to_ascii_lowercase();
                if lower.contains("vga") || lower.contains("3d controller") || lower.contains("display") {
                    if let Some((_, desc)) = line.split_once(": ") {
                        gpu_lines.push(desc.trim().to_string());
                    }
                }
                if lower.contains("network") || lower.contains("ethernet") || lower.contains("wi-fi") {
                    net_ok = true;
                }
                if lower.contains("audio") {
                    audio_ok = true;
                }
            }
        }
    }

    if let Ok(out) = tokio::time::timeout(
        Duration::from_secs(4),
        tokio::process::Command::new("lsusb")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output(),
    )
    .await
    {
        if let Ok(o) = out {
            let txt = String::from_utf8_lossy(&o.stdout);
            for line in txt.lines() {
                if !line.trim().is_empty() {
                    usb_count += 1;
                }
                let lower = line.to_ascii_lowercase();
                if lower.contains("bluetooth") {
                    bt_found = true;
                }
                if lower.contains("camera") || lower.contains("webcam") || lower.contains("imaging") {
                    cam_found = true;
                }
            }
        }
    }

    if !audio_ok && Path::new("/proc/asound/cards").is_file() {
        audio_ok = std::fs::read_to_string("/proc/asound/cards")
            .map(|c| !c.trim().is_empty() && !c.contains("no soundcards"))
            .unwrap_or(false);
    }

    let gpu_driver_loaded = std::fs::read_dir("/sys/class/drm")
        .ok()
        .map(|entries| {
            entries.flatten().any(|e| {
                let name = e.file_name().to_string_lossy().to_string();
                name.starts_with("card") && !name.contains('-') && e.path().join("device/driver").exists()
            })
        })
        .unwrap_or(true);

    let gpu_model = gpu_lines
        .first()
        .cloned()
        .unwrap_or_else(|| "Gráfica integrada / estándar".to_string());
    let gpu_comp = HardwareComponentStatus {
        id: "gpu".to_string(),
        name: "Tarjeta Gráfica (GPU)".to_string(),
        level: if gpu_driver_loaded { "emerald" } else { "amber" }.to_string(),
        status_label: if gpu_driver_loaded { "Correcta" } else { "Revisar driver" }.to_string(),
        summary: if gpu_driver_loaded {
            format!("{gpu_model} · Controlador cargado y operativo.")
        } else {
            format!("{gpu_model} · No se detecta controlador activo en kernel.")
        },
        metrics: gpu_lines,
        issue_label: if gpu_driver_loaded {
            None
        } else {
            Some("Posible problema de driver en GPU".to_string())
        },
        supports_speaker_test: false,
    };

    let mut perf_metrics = vec![
        format!("Red / Wi-Fi: {}", if net_ok { "Detectada" } else { "Sin detectar" }),
        format!("Audio: {}", if audio_ok { "Operativo" } else { "No detectado" }),
        format!("Bluetooth: {}", if bt_found { "Detectado" } else { "No presente" }),
        format!("Webcam: {}", if cam_found { "Detectada" } else { "No presente" }),
        format!("Controladores USB: {usb_count} dispositivo(s)"),
    ];
    let has_missing_audio_or_net = !net_ok || !audio_ok;
    if has_missing_audio_or_net {
        perf_metrics.push("Revisa las conexiones o el controlador en Mantenimiento → Drivers Seguros.".to_string());
    }
    let periph_comp = HardwareComponentStatus {
        id: "peripherals".to_string(),
        name: "Red, Audio, Bluetooth, Webcam y USB".to_string(),
        level: if has_missing_audio_or_net { "amber" } else { "emerald" }.to_string(),
        status_label: if has_missing_audio_or_net { "Revisar" } else { "Todo correcto" }.to_string(),
        summary: if has_missing_audio_or_net {
            "Alguno de los dispositivos principales (red o audio) no respondió.".to_string()
        } else {
            "Los dispositivos de red, sonido y puertos USB responden con normalidad.".to_string()
        },
        metrics: perf_metrics,
        issue_label: if !audio_ok {
            Some("Tarjeta de sonido no detectada".to_string())
        } else if !net_ok {
            Some("Adaptador de red no detectado".to_string())
        } else {
            None
        },
        supports_speaker_test: true,
    };

    (gpu_comp, periph_comp)
}

#[cfg(target_os = "windows")]
async fn probe_windows_extra_hardware() -> (
    bool,
    bool,
    Option<u8>,
    bool,
    Vec<String>,
    HardwareComponentStatus,
    HardwareComponentStatus,
) {
    const PS_HW: &str = r#"$ProgressPreference='SilentlyContinue'
$whea = 0
try {
  $whea = (Get-WinEvent -FilterHashtable @{LogName='System'; ProviderName='Microsoft-Windows-WHEA-Logger'; StartTime=(Get-Date).AddDays(-7)} -ErrorAction SilentlyContinue | Measure-Object).Count
} catch {}
$bat = @{ present = $false; pct = $null; cycles = $null; err = $false }
try {
  $b = Get-CimInstance Win32_Battery -ErrorAction SilentlyContinue | Select-Object -First 1
  if ($b) {
    $bat.present = $true
    $full = Get-CimInstance -Namespace root\wmi -ClassName BatteryFullChargedCapacity -ErrorAction SilentlyContinue | Select-Object -First 1
    $stat = Get-CimInstance -Namespace root\wmi -ClassName BatteryStaticData -ErrorAction SilentlyContinue | Select-Object -First 1
    $cyc = Get-CimInstance -Namespace root\wmi -ClassName BatteryCycleCount -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($full -and $stat -and $stat.DesignedCapacity -gt 0) {
      $bat.pct = [math]::Round(($full.FullChargedCapacity / $stat.DesignedCapacity) * 100)
    }
    if ($cyc) { $bat.cycles = [int]$cyc.CycleCount }
  }
} catch { $bat.err = $true }
$gpus = @()
try {
  foreach ($g in (Get-CimInstance Win32_VideoController -ErrorAction SilentlyContinue)) {
    $gpus += [PSCustomObject]@{ name = [string]$g.Name; status = [string]$g.Status; code = [int]$g.ConfigManagerErrorCode; drv = [string]$g.DriverVersion }
  }
} catch {}
$badPnp = @()
try {
  foreach ($d in (Get-PnpDevice | Where-Object { $_.Status -ne 'OK' -and $_.Status -ne 'Unknown' } | Select-Object -First 12)) {
    $badPnp += [PSCustomObject]@{ name = [string]$d.FriendlyName; cls = [string]$d.Class; status = [string]$d.Status }
  }
} catch {}
[PSCustomObject]@{ whea = $whea; bat = $bat; gpus = $gpus; badPnp = $badPnp } | ConvertTo-Json -Depth 4 -Compress
"#;

    let mut cmd = updater::new_tokio_command(Path::new("powershell.exe"));
    cmd.args([
        "-NoProfile",
        "-NonInteractive",
        "-WindowStyle",
        "Hidden",
        "-Command",
        PS_HW,
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::null());

    let parsed: serde_json::Value = match tokio::time::timeout(Duration::from_secs(20), cmd.output()).await {
        Ok(Ok(out)) => serde_json::from_slice(&out.stdout).unwrap_or(serde_json::Value::Null),
        _ => serde_json::Value::Null,
    };

    let whea_errors = parsed.get("whea").and_then(|v| v.as_u64()).unwrap_or(0) > 0;
    let bat_present = parsed.pointer("/bat/present").and_then(|v| v.as_bool()).unwrap_or(false);
    let bat_pct = parsed.pointer("/bat/pct").and_then(|v| v.as_u64()).map(|n| n.min(100) as u8);
    let bat_err = parsed.pointer("/bat/err").and_then(|v| v.as_bool()).unwrap_or(false);
    let mut bat_metrics = Vec::new();
    if let Some(p) = bat_pct {
        bat_metrics.push(format!("Salud real: {p} %"));
    }
    if let Some(c) = parsed.pointer("/bat/cycles").and_then(|v| v.as_u64()) {
        bat_metrics.push(format!("Ciclos: {c}"));
    }

    let gpu_arr = parsed.get("gpus").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    let gpu_error = gpu_arr.iter().any(|g| g.get("code").and_then(|v| v.as_i64()).unwrap_or(0) != 0);
    let gpu_names: Vec<String> = gpu_arr
        .iter()
        .map(|g| {
            let n = g.get("name").and_then(|v| v.as_str()).unwrap_or("GPU");
            let drv = g.get("drv").and_then(|v| v.as_str()).unwrap_or("");
            if drv.is_empty() { n.to_string() } else { format!("{n} (v{drv})") }
        })
        .collect();
    let gpu_comp = HardwareComponentStatus {
        id: "gpu".to_string(),
        name: "Tarjeta Gráfica (GPU)".to_string(),
        level: if gpu_error { "rose" } else { "emerald" }.to_string(),
        status_label: if gpu_error { "Error driver" } else { "Correcta" }.to_string(),
        summary: if gpu_error {
            "Windows informa un error en el controlador de vídeo.".to_string()
        } else {
            gpu_names
                .first()
                .cloned()
                .unwrap_or_else(|| "Controlador gráfico activo.".to_string())
        },
        metrics: gpu_names,
        issue_label: if gpu_error {
            Some("Error en tarjeta gráfica (GPU)".to_string())
        } else {
            None
        },
        supports_speaker_test: false,
    };

    let bad_arr = parsed.get("badPnp").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    let periph_metrics: Vec<String> = if bad_arr.is_empty() {
        vec!["Todos los dispositivos PnP figuran con estado OK.".to_string()]
    } else {
        bad_arr
            .iter()
            .map(|d| {
                let n = d.get("name").and_then(|v| v.as_str()).unwrap_or("Dispositivo");
                let c = d.get("cls").and_then(|v| v.as_str()).unwrap_or("Hardware");
                let s = d.get("status").and_then(|v| v.as_str()).unwrap_or("Error");
                format!("{c}: {n} ({s})")
            })
            .collect()
    };
    let periph_comp = HardwareComponentStatus {
        id: "peripherals".to_string(),
        name: "Red, Audio, Bluetooth, Webcam y USB".to_string(),
        level: if bad_arr.is_empty() { "emerald" } else { "amber" }.to_string(),
        status_label: if bad_arr.is_empty() { "Todo correcto" } else { "Avisos PnP" }.to_string(),
        summary: if bad_arr.is_empty() {
            "Wi-Fi, red, sonido, Bluetooth, cámara y puertos USB sin errores.".to_string()
        } else {
            format!(
                "Windows reporta {} dispositivo(s) con incidencias o driver pendiente.",
                bad_arr.len()
            )
        },
        metrics: periph_metrics,
        issue_label: if bad_arr.is_empty() {
            None
        } else {
            Some(format!("{} dispositivo(s) con fallo", bad_arr.len()))
        },
        supports_speaker_test: true,
    };

    (whea_errors, bat_present, bat_pct, bat_err, bat_metrics, gpu_comp, periph_comp)
}

fn severity_rank(level: &str) -> u8 {
    match level {
        "rose" => 2,
        "amber" => 1,
        _ => 0,
    }
}

/// Ejecuta el chequeo completo de los 7 bloques de hardware y almacena el informe en caché.
pub async fn run_hardware_check(
    app: &AppHandle,
    health_state: &HealthState,
    hw_state: &HardwareCheckState,
    allow_smart_elevation: bool,
) -> Result<HardwareCheckReport, String> {
    let smart_report: SmartReport = match health_state.cached_smart_report_fresh(600) {
        Some(cached) => cached,
        None => health::collect_smart_report(app, health_state, allow_smart_elevation).await?,
    };

    let (cpu_info, ram_info, thermal_info, disk_space_warn) = tokio::task::spawn_blocking(move || -> Result<_, String> {
        let mut sys = System::new()
            .map_err(|e| format!("No se pudo inicializar sysinfo: {e}"))?;
        std::thread::sleep(sysinfo::MINIMUM_CPU_UPDATE_INTERVAL);
        sys.refresh_cpu_usage();
        sys.refresh_memory();

        let cpu_model = sys
            .cpus()
            .first()
            .map(|c| c.brand().trim().to_string())
            .filter(|b| !b.is_empty())
            .unwrap_or_else(|| "Procesador".to_string());
        let logical = sys.cpus().len();
        let physical = System::physical_core_count().unwrap_or(logical);
        let freq_mhz = sys.cpus().first().map(|c| c.frequency()).unwrap_or(0);
        let usage = sys.global_cpu_usage().round().clamp(0.0, 100.0) as u8;

        let total_ram_gb = sys.total_memory() as f64 / (1024.0 * 1024.0 * 1024.0);
        let used_ram_gb = sys.used_memory() as f64 / (1024.0 * 1024.0 * 1024.0);
        let avail_ram = sys.available_memory();
        let (ram_ok, tested_mb, ram_msg) = run_safe_ram_integrity_test(avail_ram);

        let mut max_temp: Option<i32> = None;
        let mut sensor_metrics = Vec::new();
        if let Ok(comps) = Components::new_with_refreshed_list() {
            for c in comps.iter() {
                if let Some(t) = c.temperature() {
                    if t > 0.0 && t < 130.0 {
                        let ti = t.round() as i32;
                        max_temp = Some(max_temp.map_or(ti, |cur| cur.max(ti)));
                        if sensor_metrics.len() < 6 {
                            sensor_metrics.push(format!("{}: {ti} °C", c.label()));
                        }
                    }
                }
            }
        }

        let mut low_space_label: Option<String> = None;
        let mut low_space_level = "emerald";
        if let Ok(disks) = Disks::new_with_refreshed_list() {
            for d in disks.iter() {
                let total = d.total_space();
                if total == 0 {
                    continue;
                }
                let fs_name = d.file_system().to_string_lossy().to_ascii_lowercase();
                if matches!(fs_name.as_str(), "tmpfs" | "devtmpfs" | "squashfs" | "overlay") {
                    continue;
                }
                let free_pct = ((d.available_space() as f64 / total as f64) * 100.0).round() as u8;
                let mount = d.mount_point().to_string_lossy().to_string();
                if free_pct < 5 {
                    low_space_level = "rose";
                    low_space_label = Some(format!("Disco {mount} casi lleno ({free_pct} % libre)"));
                } else if free_pct < 10 && low_space_level == "emerald" {
                    low_space_level = "amber";
                    low_space_label = Some(format!("Poco espacio en {mount} ({free_pct} % libre)"));
                }
            }
        }

        Ok((
            (cpu_model, physical, logical, freq_mhz, usage),
            (total_ram_gb, used_ram_gb, ram_ok, tested_mb, ram_msg),
            (max_temp, sensor_metrics),
            (low_space_level, low_space_label),
        ))
    })
    .await
    .map_err(|e| format!("Error interno durante chequeo de hardware: {e}"))??;

    let (cpu_model, physical, logical, freq_mhz, cpu_usage) = cpu_info;
    let (total_ram_gb, used_ram_gb, ram_ok, tested_mb, ram_msg) = ram_info;
    let (max_temp_c, sensor_metrics) = thermal_info;
    let (low_space_level, low_space_label) = disk_space_warn;

    #[cfg(target_os = "windows")]
    let (whea_err, bat_present, bat_pct, bat_err, bat_metrics, gpu_comp, periph_comp) =
        probe_windows_extra_hardware().await;

    #[cfg(not(target_os = "windows"))]
    let (whea_err, bat_present, bat_pct, bat_err, bat_metrics, gpu_comp, periph_comp) = {
        let (present, pct, _cycles, err, metrics) = read_linux_battery();
        let (gpu, periph) = probe_linux_gpu_and_peripherals().await;
        (false, present, pct, err, metrics, gpu, periph)
    };

    let cpu_comp = HardwareComponentStatus {
        id: "cpu".to_string(),
        name: "Procesador (CPU)".to_string(),
        level: if whea_err { "rose" } else { "emerald" }.to_string(),
        status_label: if whea_err { "Errores WHEA" } else { "Correcto" }.to_string(),
        summary: if whea_err {
            "Se registraron errores críticos de hardware del procesador (WHEA) en los últimos 7 días.".to_string()
        } else {
            format!("{cpu_model} funcionando sin errores de hardware.")
        },
        metrics: vec![
            format!("Núcleos: {physical} físicos / {logical} hilos"),
            format!("Frecuencia: {freq_mhz} MHz"),
            format!("Uso actual: {cpu_usage} %"),
        ],
        issue_label: if whea_err {
            Some("Errores críticos de CPU (WHEA)".to_string())
        } else {
            None
        },
        supports_speaker_test: false,
    };

    let ram_comp = HardwareComponentStatus {
        id: "ram".to_string(),
        name: "Memoria RAM".to_string(),
        level: if ram_ok { "emerald" } else { "rose" }.to_string(),
        status_label: if ram_ok { "Integridad OK" } else { "Fallo detectado" }.to_string(),
        summary: ram_msg,
        metrics: vec![
            format!("Capacidad: {:.1} GB totales", total_ram_gb),
            format!("En uso: {:.1} GB", used_ram_gb),
            format!("Test rápido: {tested_mb} MB validados"),
        ],
        issue_label: if ram_ok {
            None
        } else {
            Some("Fallo en test de integridad RAM".to_string())
        },
        supports_speaker_test: false,
    };

    let smart_lvl = smart_report.overall_health;
    let disk_level = if smart_lvl == SmartHealthStatus::Critical || low_space_level == "rose" {
        "rose"
    } else if smart_lvl == SmartHealthStatus::Warning || low_space_level == "amber" {
        "amber"
    } else {
        "emerald"
    };
    let disk_issue = if smart_lvl == SmartHealthStatus::Critical {
        Some("Disco en estado crítico S.M.A.R.T.".to_string())
    } else if smart_lvl == SmartHealthStatus::Warning {
        Some("Desgaste preventivo en disco".to_string())
    } else {
        low_space_label.clone()
    };
    let disk_comp = HardwareComponentStatus {
        id: "disks".to_string(),
        name: "Discos Duros / SSD".to_string(),
        level: disk_level.to_string(),
        status_label: match disk_level {
            "rose" => "Crítico",
            "amber" => "Atención",
            _ => "Saludables",
        }
        .to_string(),
        summary: smart_report.summary_text.clone(),
        metrics: smart_report
            .disks
            .iter()
            .take(3)
            .map(|d| format!("{} · {} % salud · {} °C", d.model, d.health_percent, d.temperature_c))
            .collect(),
        issue_label: disk_issue,
        supports_speaker_test: false,
    };

    let (bat_lvl, bat_status, bat_summary, bat_issue) =
        classify_battery_health(bat_pct, bat_err, bat_present);
    let bat_comp = HardwareComponentStatus {
        id: "battery".to_string(),
        name: "Batería".to_string(),
        level: bat_lvl,
        status_label: bat_status,
        summary: bat_summary,
        metrics: bat_metrics,
        issue_label: bat_issue,
        supports_speaker_test: false,
    };

    let (therm_lvl, therm_status, therm_summary, therm_issue) = classify_thermal_level(max_temp_c);
    let therm_comp = HardwareComponentStatus {
        id: "thermals".to_string(),
        name: "Temperaturas y Refrigeración".to_string(),
        level: therm_lvl,
        status_label: therm_status,
        summary: therm_summary,
        metrics: sensor_metrics,
        issue_label: therm_issue,
        supports_speaker_test: false,
    };

    let components = vec![
        cpu_comp,
        ram_comp,
        disk_comp,
        bat_comp,
        therm_comp,
        gpu_comp,
        periph_comp,
    ];

    let mut overall_level = "emerald";
    let mut issues_list = Vec::new();
    for c in &components {
        if severity_rank(&c.level) > severity_rank(overall_level) {
            overall_level = match c.level.as_str() {
                "rose" => "rose",
                "amber" => "amber",
                _ => overall_level,
            };
        }
        if c.level == "amber" || c.level == "rose" {
            issues_list.push(
                c.issue_label
                    .clone()
                    .unwrap_or_else(|| format!("{}: {}", c.name, c.status_label)),
            );
        }
    }

    let has_issues = !issues_list.is_empty();
    let cta_title = if overall_level == "rose" {
        Some("Hemos detectado un problema en tu equipo — Llámanos para revisarlo".to_string())
    } else if overall_level == "amber" {
        Some("Un componente muestra signos de desgaste — Consúltanos sin compromiso".to_string())
    } else {
        None
    };

    let whatsapp_alert_url = build_hardware_whatsapp_url(&issues_list);
    let report = HardwareCheckReport {
        overall_level: overall_level.to_string(),
        has_issues,
        cta_title,
        issues_list: issues_list.clone(),
        whatsapp_alert_url,
        components,
        ram_test_passed: ram_ok,
        battery_percent: bat_pct,
        max_temp_c,
        checked_at: storage::format_timestamp_es(),
    };

    hw_state.store(&report);
    let _ = storage::append_history(
        app,
        HistoryEntry {
            id: storage::new_uid("h-hw"),
            date: report.checked_at.clone(),
            entry_type: "hardware".to_string(),
            title: "Chequeo Completo de Hardware".to_string(),
            summary: if has_issues {
                format!("Avisos detectados: {}", issues_list.join(" · "))
            } else {
                "Los 7 bloques de hardware superaron la revisión sin incidencias.".to_string()
            },
            result: report.overall_level.clone(),
            duration_label: "< 5 s".to_string(),
        },
    );

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_battery_and_desktop_correctly() {
        let (lvl, _, txt, issue) = classify_battery_health(None, false, false);
        assert_eq!(lvl, "neutral");
        assert!(txt.contains("sobremesa"));
        assert!(issue.is_none());

        let (lvl_ok, _, _, issue_ok) = classify_battery_health(Some(84), false, true);
        assert_eq!(lvl_ok, "emerald");
        assert!(issue_ok.is_none());

        let (lvl_warn, _, _, issue_warn) = classify_battery_health(Some(58), false, true);
        assert_eq!(lvl_warn, "amber");
        assert_eq!(issue_warn.as_deref(), Some("Batería al 58 %"));

        let (lvl_bad, _, txt_bad, issue_bad) = classify_battery_health(Some(41), false, true);
        assert_eq!(lvl_bad, "rose");
        assert!(txt_bad.contains("sustituirla"));
        assert_eq!(issue_bad.as_deref(), Some("Batería al 41 %"));
    }

    #[test]
    fn classifies_thermal_thresholds_correctly() {
        let (ok, _, _, _) = classify_thermal_level(Some(68));
        assert_eq!(ok, "emerald");

        let (warn, _, _, w_issue) = classify_thermal_level(Some(85));
        assert_eq!(warn, "amber");
        assert!(w_issue.unwrap_or_default().contains("85 °C"));

        let (crit, _, crit_txt, c_issue) = classify_thermal_level(Some(94));
        assert_eq!(crit, "rose");
        assert!(crit_txt.contains("pasta térmica"));
        assert!(c_issue.unwrap_or_default().contains("94 °C"));
    }

    #[test]
    fn safe_ram_integrity_test_and_whatsapp_builder() {
        let (ok, mb, msg) = run_safe_ram_integrity_test(1024 * 1024 * 1024);
        assert!(ok);
        assert_eq!(mb, 64);
        assert!(msg.contains("64 MB"));

        let url = build_hardware_whatsapp_url(&[
            "Batería al 41 %".to_string(),
            "Temperatura elevada (89 °C)".to_string(),
        ]);
        assert!(url.starts_with("https://wa.me/34657914376?text="));
        assert!(url.contains("41"));
        assert!(url.contains("89"));
    }
}
