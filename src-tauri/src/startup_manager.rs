//! Gestor seguro de programas al inicio de sesión de usuario (Windows HKCU/Startup y Linux XDG Autostart).
//! Nunca modifica entradas críticas del sistema ni la rama `HKLM` en Windows.

use std::fs;
#[cfg(not(target_os = "windows"))]
use std::path::Path;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;
use tauri::AppHandle;
use tauri_plugin_autostart::ManagerExt;

use crate::storage;

/// Entrada de programa configurada para ejecutarse al iniciar sesión el usuario.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct StartupItem {
    pub id: String,
    pub name: String,
    pub description: String,
    pub command: String,
    /// `"hkcu_run"`, `"startup_folder"` o `"xdg_autostart"`.
    pub source: String,
    pub location_label: String,
    pub enabled: bool,
    pub is_dtv_care: bool,
    pub is_protected: bool,
    pub impact_label: String,
}

/// Listado completo de programas de inicio del usuario y resumen de estado.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StartupListReport {
    pub items: Vec<StartupItem>,
    pub total_count: usize,
    pub enabled_count: usize,
    pub platform: String,
    pub safety_note: String,
}

fn is_dtv_care_entry(id_or_name: &str, command: &str) -> bool {
    let lower_name = id_or_name.to_ascii_lowercase();
    let lower_cmd = command.to_ascii_lowercase();
    lower_name.contains("dtv care")
        || lower_name.contains("dtv-care")
        || lower_name.contains("com.dtvurquiza.dtvcare")
        || lower_cmd.contains("dtv-care")
        || lower_cmd.contains("dtv care")
}

fn is_protected_system_entry(name: &str, command: &str) -> bool {
    let n = name.to_ascii_lowercase();
    let c = command.to_ascii_lowercase();
    n.contains("securityhealth")
        || n.contains("windows defender")
        || c.contains("securityhealthsystray")
        || c.contains("msascuil")
}

fn estimate_impact_label(name: &str, command: &str, is_dtv: bool) -> String {
    if is_dtv {
        return "Protección".to_string();
    }
    let combined = format!("{name} {command}").to_ascii_lowercase();
    if combined.contains("steam")
        || combined.contains("epic")
        || combined.contains("discord")
        || combined.contains("spotify")
        || combined.contains("teams")
        || combined.contains("onedrive")
        || combined.contains("adobe")
        || combined.contains("chrome")
        || combined.contains("edge")
    {
        "Medio".to_string()
    } else {
        "Bajo".to_string()
    }
}

/// Parsea el contenido de un archivo `.desktop` de `~/.config/autostart/` en sección `[Desktop Entry]`.
pub fn parse_desktop_entry(file_name: &str, content: &str) -> Option<StartupItem> {
    let mut in_desktop_entry = false;
    let mut name: Option<String> = None;
    let mut name_es: Option<String> = None;
    let mut comment: Option<String> = None;
    let mut comment_es: Option<String> = None;
    let mut exec_cmd: Option<String> = None;
    let mut hidden_val: Option<bool> = None;
    let mut gnome_enabled: Option<bool> = None;

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_desktop_entry = line == "[Desktop Entry]";
            continue;
        }
        if !in_desktop_entry {
            continue;
        }
        let Some((key, val)) = line.split_once('=') else {
            continue;
        };
        let k = key.trim();
        let v = val.trim();
        match k {
            "Name" => name = Some(v.to_string()),
            "Name[es]" => name_es = Some(v.to_string()),
            "Comment" => comment = Some(v.to_string()),
            "Comment[es]" => comment_es = Some(v.to_string()),
            "Exec" => exec_cmd = Some(v.to_string()),
            "Hidden" => hidden_val = Some(v.eq_ignore_ascii_case("true")),
            "X-GNOME-Autostart-enabled" => {
                gnome_enabled = Some(!v.eq_ignore_ascii_case("false"));
            }
            _ => {}
        }
    }

    let command = exec_cmd.filter(|s| !s.is_empty())?;
    let stem = file_name.strip_suffix(".desktop").unwrap_or(file_name);
    let display_name = name_es.or(name).unwrap_or_else(|| stem.to_string());
    let enabled = !hidden_val.unwrap_or(false) && gnome_enabled.unwrap_or(true);
    let is_dtv = is_dtv_care_entry(file_name, &command) || is_dtv_care_entry(&display_name, &command);
    let is_protected = is_protected_system_entry(&display_name, &command);
    let description = comment_es
        .or(comment)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("Entrada de inicio automático ({file_name})"));

    Some(StartupItem {
        id: format!("xdg:{file_name}"),
        name: display_name.clone(),
        description,
        command: command.clone(),
        source: "xdg_autostart".to_string(),
        location_label: format!("~/.config/autostart/{file_name}"),
        enabled,
        is_dtv_care: is_dtv,
        is_protected,
        impact_label: estimate_impact_label(&display_name, &command, is_dtv),
    })
}

/// Actualiza `Hidden=true/false` (y `X-GNOME-Autostart-enabled` si existe) dentro de `[Desktop Entry]`.
pub fn update_desktop_entry_hidden(content: &str, enabled: bool) -> String {
    let hidden_line = if enabled {
        "Hidden=false"
    } else {
        "Hidden=true"
    };
    let gnome_line = if enabled {
        "X-GNOME-Autostart-enabled=true"
    } else {
        "X-GNOME-Autostart-enabled=false"
    };

    let mut out_lines: Vec<String> = Vec::new();
    let mut in_desktop_entry = false;
    let mut desktop_entry_seen = false;
    let mut hidden_written = false;

    for raw_line in content.lines() {
        let trimmed = raw_line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            if in_desktop_entry && !hidden_written {
                out_lines.push(hidden_line.to_string());
                hidden_written = true;
            }
            in_desktop_entry = trimmed == "[Desktop Entry]";
            if in_desktop_entry {
                desktop_entry_seen = true;
            }
            out_lines.push(raw_line.to_string());
            continue;
        }

        if in_desktop_entry {
            if let Some((key, _)) = trimmed.split_once('=') {
                let k = key.trim();
                if k == "Hidden" {
                    if !hidden_written {
                        out_lines.push(hidden_line.to_string());
                        hidden_written = true;
                    }
                    continue;
                }
                if k == "X-GNOME-Autostart-enabled" {
                    out_lines.push(gnome_line.to_string());
                    continue;
                }
            }
        }

        out_lines.push(raw_line.to_string());
    }

    if !desktop_entry_seen {
        let mut fallback = vec!["[Desktop Entry]".to_string()];
        fallback.extend(out_lines);
        fallback.push(hidden_line.to_string());
        return format!("{}\n", fallback.join("\n"));
    }

    if in_desktop_entry && !hidden_written {
        out_lines.push(hidden_line.to_string());
    }

    let mut joined = out_lines.join("\n");
    joined.push('\n');
    joined
}

/// Decodifica el binario `StartupApproved` de Windows (`0x02`/`0x06` par => habilitado, impar => deshabilitado).
pub fn is_startup_approved_enabled(raw: Option<&[u8]>) -> bool {
    let Some(bytes) = raw else {
        return true;
    };
    if bytes.is_empty() {
        return true;
    }
    (bytes[0] & 1) == 0
}

/// Codifica el valor binario de 12 bytes estándar de Windows `StartupApproved` (`0x02` habilitado / `0x03` + FILETIME deshabilitado).
pub fn encode_startup_approved_value(enabled: bool, unix_secs: u64) -> [u8; 12] {
    let mut buf = [0u8; 12];
    if enabled {
        buf[0] = 0x02;
    } else {
        buf[0] = 0x03;
        // FILETIME: intervalos de 100 ns desde 1601-01-01 (diferencia hasta epoch Unix = 11644473600 s).
        let filetime = unix_secs.saturating_add(11_644_473_600).saturating_mul(10_000_000);
        buf[4..12].copy_from_slice(&filetime.to_le_bytes());
    }
    buf
}

#[cfg(not(target_os = "windows"))]
fn write_text_atomic(path: &Path, content: &str) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("La ruta '{}' no tiene carpeta padre", path.display()))?;
    fs::create_dir_all(parent)
        .map_err(|e| format!("No se pudo crear la carpeta '{}': {e}", parent.display()))?;

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = parent.join(format!(".dtv-startup-{}.{nanos}.tmp", std::process::id()));
    fs::write(&tmp, content.as_bytes())
        .map_err(|e| format!("No se pudo escribir el archivo temporal '{}': {e}", tmp.display()))?;
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!(
            "No se pudo actualizar '{}': {err}",
            path.display()
        ));
    }
    Ok(())
}

#[cfg(not(target_os = "windows"))]
fn xdg_autostart_dir() -> Option<PathBuf> {
    if let Some(cfg) = std::env::var_os("XDG_CONFIG_HOME") {
        let p = PathBuf::from(cfg);
        if !p.as_os_str().is_empty() {
            return Some(p.join("autostart"));
        }
    }
    std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config").join("autostart"))
}

#[cfg(not(target_os = "windows"))]
fn collect_linux_startup_items() -> Result<Vec<StartupItem>, String> {
    let Some(dir) = xdg_autostart_dir() else {
        return Ok(Vec::new());
    };
    if !dir.is_dir() {
        return Ok(Vec::new());
    }

    let entries = fs::read_dir(&dir)
        .map_err(|e| format!("No se pudo leer '{}': {e}", dir.display()))?;

    let mut items = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("desktop") {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let Ok(content) = fs::read_to_string(&path) else {
            continue;
        };
        if let Some(item) = parse_desktop_entry(file_name, &content) {
            items.push(item);
        }
    }

    items.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    Ok(items)
}

#[cfg(target_os = "windows")]
fn windows_startup_folder() -> Option<PathBuf> {
    std::env::var_os("APPDATA").map(|appdata| {
        PathBuf::from(appdata)
            .join("Microsoft")
            .join("Windows")
            .join("Start Menu")
            .join("Programs")
            .join("Startup")
    })
}

#[cfg(target_os = "windows")]
fn collect_windows_startup_items() -> Result<Vec<StartupItem>, String> {
    use winreg::enums::*;
    use winreg::RegKey;

    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let mut items = Vec::new();

    // 1. HKCU\...\Run + StartupApproved\Run
    if let Ok(run_key) = hkcu.open_subkey_with_flags(
        r"Software\Microsoft\Windows\CurrentVersion\Run",
        KEY_READ,
    ) {
        let approved_key = hkcu
            .open_subkey_with_flags(
                r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
                KEY_READ,
            )
            .ok();

        for (name, val) in run_key.enum_values().flatten() {
            let cmd = val.to_string();
            let approved_bytes = approved_key
                .as_ref()
                .and_then(|k| k.get_raw_value(&name).ok())
                .map(|rv| rv.bytes);
            let enabled = is_startup_approved_enabled(approved_bytes.as_deref());
            let is_dtv = is_dtv_care_entry(&name, &cmd);
            let is_protected = is_protected_system_entry(&name, &cmd);

            items.push(StartupItem {
                id: format!("hkcu_run:{name}"),
                name: name.clone(),
                description: if is_dtv {
                    "Protección preventiva y bandeja silenciosa de DTV Care".to_string()
                } else {
                    "Entrada de inicio de usuario en el Registro (HKCU\\Run)".to_string()
                },
                command: cmd.clone(),
                source: "hkcu_run".to_string(),
                location_label: format!("HKCU\\...\\Run\\{name}"),
                enabled,
                is_dtv_care: is_dtv,
                is_protected,
                impact_label: estimate_impact_label(&name, &cmd, is_dtv),
            });
        }
    }

    // 2. Carpeta Startup de usuario + StartupApproved\StartupFolder
    if let Some(startup_dir) = windows_startup_folder() {
        if startup_dir.is_dir() {
            let approved_folder = hkcu
                .open_subkey_with_flags(
                    r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder",
                    KEY_READ,
                )
                .ok();

            if let Ok(entries) = fs::read_dir(&startup_dir) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if !path.is_file() {
                        continue;
                    }
                    let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
                        continue;
                    };
                    if file_name.eq_ignore_ascii_case("desktop.ini") {
                        continue;
                    }
                    let approved_bytes = approved_folder
                        .as_ref()
                        .and_then(|k| k.get_raw_value(file_name).ok())
                        .map(|rv| rv.bytes);
                    let enabled = is_startup_approved_enabled(approved_bytes.as_deref());
                    let display = path
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or(file_name)
                        .to_string();
                    let cmd = path.to_string_lossy().to_string();
                    let is_dtv = is_dtv_care_entry(file_name, &cmd);
                    let is_protected = is_protected_system_entry(&display, &cmd);

                    items.push(StartupItem {
                        id: format!("startup_folder:{file_name}"),
                        name: display.clone(),
                        description: format!("Acceso directo en carpeta Startup ({file_name})"),
                        command: cmd.clone(),
                        source: "startup_folder".to_string(),
                        location_label: format!("Carpeta Inicio ({file_name})"),
                        enabled,
                        is_dtv_care: is_dtv,
                        is_protected,
                        impact_label: estimate_impact_label(&display, &cmd, is_dtv),
                    });
                }
            }
        }
    }

    items.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    Ok(items)
}

/// Lista los programas configurados en el arranque del usuario actual.
pub fn list_startup_items() -> Result<StartupListReport, String> {
    #[cfg(target_os = "windows")]
    let (items, safety_note) = (
        collect_windows_startup_items()?,
        "Solo se muestran entradas de tu usuario (HKCU\\Run y carpeta Inicio); las entradas críticas del sistema permanecen protegidas."
            .to_string(),
    );

    #[cfg(not(target_os = "windows"))]
    let (items, safety_note) = (
        collect_linux_startup_items()?,
        "Lectura y control seguro sobre archivos .desktop en ~/.config/autostart/ mediante Hidden=true/false."
            .to_string(),
    );

    let total_count = items.len();
    let enabled_count = items.iter().filter(|i| i.enabled).count();

    Ok(StartupListReport {
        items,
        total_count,
        enabled_count,
        platform: std::env::consts::OS.to_string(),
        safety_note,
    })
}

/// Activa o desactiva una entrada de inicio de usuario y sincroniza DTV Care si corresponde.
pub fn set_startup_item_enabled(
    app: &AppHandle,
    id: &str,
    enabled: bool,
) -> Result<StartupListReport, String> {
    let report = list_startup_items()?;
    let target = report
        .items
        .iter()
        .find(|item| item.id == id)
        .ok_or_else(|| format!("No se encontró la entrada de inicio '{id}'."))?
        .clone();

    if target.is_protected && !enabled {
        return Err(
            "Esta entrada es un componente de seguridad protegido y no debe deshabilitarse."
                .to_string(),
        );
    }

    if target.is_dtv_care {
        let autostart_res = if enabled {
            app.autolaunch().enable()
        } else {
            app.autolaunch().disable()
        };
        if let Err(err) = autostart_res {
            return Err(format!(
                "No se pudo actualizar el inicio automático de DTV Care: {err}"
            ));
        }
        if let Ok(mut settings) = storage::load_settings(app) {
            settings.auto_start_enabled = enabled;
            let _ = storage::save_settings(app, &settings);
        }
    }

    #[cfg(not(target_os = "windows"))]
    if let Some(file_name) = id.strip_prefix("xdg:") {
        if file_name.contains('/') || file_name.contains('\\') || file_name.contains("..") {
            return Err("Nombre de archivo .desktop inválido.".to_string());
        }
        let dir = xdg_autostart_dir().ok_or_else(|| {
            "No se pudo resolver la carpeta ~/.config/autostart/.".to_string()
        })?;
        let path = dir.join(file_name);
        if let Ok(meta) = fs::symlink_metadata(&path) {
            if meta.file_type().is_symlink() {
                return Err("Por seguridad no se modifican enlaces simbólicos en autostart.".to_string());
            }
            if meta.is_file() {
                let current_content = fs::read_to_string(&path)
                    .map_err(|e| format!("No se pudo leer '{}': {e}", path.display()))?;
                let updated = update_desktop_entry_hidden(&current_content, enabled);
                write_text_atomic(&path, &updated)?;
            }
        }
    }

    #[cfg(target_os = "windows")]
    {
        use winreg::enums::*;
        use winreg::{RegKey, RegValue};

        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let unix_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let raw_bytes = encode_startup_approved_value(enabled, unix_secs);
        let reg_val = RegValue {
            vtype: REG_BINARY,
            bytes: std::borrow::Cow::Borrowed(&raw_bytes),
        };

        if let Some(name) = id.strip_prefix("hkcu_run:") {
            let (approved_key, _) = hkcu
                .create_subkey(
                    r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
                )
                .map_err(|e| format!("No se pudo abrir StartupApproved\\Run: {e}"))?;
            approved_key
                .set_raw_value(name, &reg_val)
                .map_err(|e| format!("No se pudo actualizar estado de '{name}': {e}"))?;
        } else if let Some(file_name) = id.strip_prefix("startup_folder:") {
            let (approved_key, _) = hkcu
                .create_subkey(
                    r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder",
                )
                .map_err(|e| format!("No se pudo abrir StartupApproved\\StartupFolder: {e}"))?;
            approved_key
                .set_raw_value(file_name, &reg_val)
                .map_err(|e| format!("No se pudo actualizar estado de '{file_name}': {e}"))?;
        }
    }

    list_startup_items()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_toggles_linux_desktop_autostart_entry() {
        let sample = "\
[Desktop Entry]
Type=Application
Name=Nextcloud
Comment=Sincronización en segundo plano
Exec=/usr/bin/nextcloud --background
Hidden=false
X-GNOME-Autostart-enabled=true
";
        let parsed = parse_desktop_entry("nextcloud.desktop", sample).expect("parsear desktop");
        assert_eq!(parsed.name, "Nextcloud");
        assert!(parsed.enabled);
        assert!(!parsed.is_dtv_care);

        let disabled_text = update_desktop_entry_hidden(sample, false);
        let disabled = parse_desktop_entry("nextcloud.desktop", &disabled_text)
            .expect("parsear deshabilitado");
        assert!(!disabled.enabled);
        assert!(disabled_text.contains("Hidden=true"));
        assert!(disabled_text.contains("X-GNOME-Autostart-enabled=false"));

        let reenabled_text = update_desktop_entry_hidden(&disabled_text, true);
        let reenabled = parse_desktop_entry("nextcloud.desktop", &reenabled_text)
            .expect("parsear reactivado");
        assert!(reenabled.enabled);
        assert!(reenabled_text.contains("Hidden=false"));
        assert!(reenabled_text.contains("X-GNOME-Autostart-enabled=true"));
    }

    #[test]
    fn encodes_and_decodes_windows_startup_approved_values() {
        assert!(is_startup_approved_enabled(None));
        let enabled_bytes = encode_startup_approved_value(true, 1_760_000_000);
        assert_eq!(enabled_bytes[0], 0x02);
        assert!(is_startup_approved_enabled(Some(&enabled_bytes)));

        let disabled_bytes = encode_startup_approved_value(false, 1_760_000_000);
        assert_eq!(disabled_bytes[0], 0x03);
        assert!(!is_startup_approved_enabled(Some(&disabled_bytes)));
        assert_ne!(&disabled_bytes[4..12], &[0u8; 8]);
    }
}
