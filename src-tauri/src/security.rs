//! Utilidades centrales de blindaje de seguridad (AppSec) para DTV Care v2.1.0.
//!
//! Protege contra inyección de comandos/argumentos, *path traversal*, ataques por enlace
//! simbólico (TOCTOU), sobrescritura de rutas del sistema, redirecciones HTTPS no autorizadas,
//! comparación no constante de secretos, XSS en callback local y fugas de tokens en logs.

use std::fs;
use std::path::{Component, Path};

const ALLOWED_SMART_DEV_TYPES: &[&str] = &[
    "auto",
    "ata",
    "sat",
    "sat,auto",
    "sat,12",
    "sat,16",
    "scsi",
    "nvme",
    "usbcypress",
    "usbjmicron",
    "usbprolific",
    "usbsunplus",
    "sntjmicron",
    "sntrealtek",
    "sntasmedia",
    "marvell",
];

/// Valida de forma estricta un identificador de dispositivo físico de bloque.
pub fn is_valid_block_device(dev: &str) -> bool {
    let trimmed = dev.trim();
    if trimmed.is_empty() || trimmed.len() > 32 {
        return false;
    }
    if trimmed.starts_with('-') || trimmed.contains("..") {
        return false;
    }
    if trimmed
        .chars()
        .any(|c| c.is_whitespace() || matches!(c, ';' | '|' | '$' | '`' | '&' | '>' | '<' | '\'' | '"' | '\0'))
    {
        return false;
    }

    if let Some(rest) = trimmed.strip_prefix("/dev/") {
        return is_valid_unix_dev_suffix(rest);
    }

    if let Some(rest) = trimmed.strip_prefix(r"\\.\PhysicalDrive") {
        return !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit());
    }

    false
}

fn is_valid_unix_dev_suffix(rest: &str) -> bool {
    if let Some(s) = rest.strip_prefix("sd") {
        return !s.is_empty() && s.len() <= 4 && s.bytes().all(|b| b.is_ascii_lowercase());
    }
    if let Some(s) = rest.strip_prefix("hd") {
        return !s.is_empty() && s.len() <= 2 && s.bytes().all(|b| b.is_ascii_lowercase());
    }
    if let Some(s) = rest.strip_prefix("vd") {
        return !s.is_empty() && s.len() <= 4 && s.bytes().all(|b| b.is_ascii_lowercase());
    }
    if let Some(s) = rest.strip_prefix("pd") {
        return !s.is_empty() && s.len() <= 3 && s.bytes().all(|b| b.is_ascii_digit());
    }
    if let Some(s) = rest.strip_prefix("mmcblk") {
        return !s.is_empty() && s.len() <= 4 && s.bytes().all(|b| b.is_ascii_digit());
    }
    if let Some(s) = rest.strip_prefix("nvme") {
        if let Some((ctrl, ns)) = s.split_once('n') {
            return !ctrl.is_empty()
                && !ns.is_empty()
                && ctrl.len() <= 3
                && ns.len() <= 3
                && ctrl.bytes().all(|b| b.is_ascii_digit())
                && ns.bytes().all(|b| b.is_ascii_digit());
        }
        return !s.is_empty() && s.len() <= 3 && s.bytes().all(|b| b.is_ascii_digit());
    }
    false
}

/// Valida un tipo de controlador `-d <tipo>` de `smartctl` contra una lista blanca segura.
pub fn is_valid_smart_dev_type(ty: &str) -> bool {
    let trimmed = ty.trim();
    if trimmed.is_empty() || trimmed.len() > 24 || trimmed.starts_with('-') {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if ALLOWED_SMART_DEV_TYPES.contains(&lower.as_str()) {
        return true;
    }
    // Permite variantes numéricas controladas de `sat,N` o `usb*`
    lower
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b',' | b'+' | b'-'))
        && (lower.starts_with("sat,")
            || lower.starts_with("megaraid,")
            || lower.starts_with("cciss,"))
}

/// Valida un identificador de paquete (`apt`, `dnf`, `flatpak`, `winget`) para evitar inyección de opciones.
pub fn is_valid_package_id(id: &str) -> bool {
    let trimmed = id.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return false;
    }
    if trimmed.starts_with('-') || trimmed.contains("..") {
        return false;
    }
    trimmed.chars().all(|c| {
        c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | ':' | '~' | '@' | '-')
    })
}

/// Valida un identificador GUID / UUID con formato estándar `8-4-4-4-12` hexadecimal.
pub fn is_valid_guid(id: &str) -> bool {
    let parts: Vec<&str> = id.trim().split('-').collect();
    if parts.len() != 5 {
        return false;
    }
    let expected = [8usize, 4, 4, 4, 12];
    parts
        .iter()
        .zip(expected.iter())
        .all(|(part, &len)| part.len() == len && part.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Valida que un nombre de archivo sea un único componente seguro sin separadores ni `..`.
pub fn is_valid_safe_filename(name: &str) -> bool {
    if name.is_empty() || name.len() > 255 {
        return false;
    }
    if name == "." || name == ".." || name.contains("..") {
        return false;
    }
    !name
        .chars()
        .any(|c| c == '/' || c == '\\' || c == '\0' || c.is_control())
}

/// Comprueba si una ruta contiene componentes de *path traversal* (`..`) o bytes nulos.
pub fn has_path_traversal(path: &Path) -> bool {
    if path.as_os_str().to_string_lossy().contains('\0') {
        return true;
    }
    path.components()
        .any(|comp| matches!(comp, Component::ParentDir))
}

/// Verifica mediante `symlink_metadata` que la ruta apunta a un archivo regular (nunca symlink).
pub fn assert_regular_non_symlink(path: &Path) -> Result<fs::Metadata, String> {
    if has_path_traversal(path) {
        return Err("Ruta rechazada por contener secuencia insegura ('..').".to_string());
    }
    let meta = fs::symlink_metadata(path).map_err(|e| {
        format!(
            "No se pudo inspeccionar el archivo '{}' de forma segura: {e}",
            path.display()
        )
    })?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "Operación bloqueada por seguridad: '{}' es un enlace simbólico.",
            path.display()
        ));
    }
    if !meta.is_file() {
        return Err(format!(
            "La ruta '{}' no es un archivo regular.",
            path.display()
        ));
    }
    Ok(meta)
}

/// Comprueba si una ruta pertenece a un directorio crítico del sistema operativo.
pub fn is_protected_system_path(path: &Path) -> bool {
    let raw = path.to_string_lossy().replace('\\', "/");
    let lower = raw.trim_end_matches('/').to_ascii_lowercase();
    if lower.is_empty() {
        return true;
    }

    // Rutas críticas Unix / Linux
    const UNIX_PROTECTED: &[&str] = &[
        "/etc",
        "/usr",
        "/bin",
        "/sbin",
        "/lib",
        "/lib64",
        "/boot",
        "/proc",
        "/sys",
        "/dev",
        "/run",
        "/var/lib",
        "/var/log",
        "/root",
        "/snap",
    ];
    for root in UNIX_PROTECTED {
        if lower == *root || lower.starts_with(&format!("{root}/")) {
            // Excepción legítima: montajes de usuario/USB en Fedora bajo /run/media/
            if *root == "/run" && (lower == "/run/media" || lower.starts_with("/run/media/")) {
                return false;
            }
            return true;
        }
    }

    // Rutas críticas Windows (cualquier letra de unidad)
    let bytes = lower.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let rest = &lower[2..];
        const WIN_PROTECTED: &[&str] = &[
            "/windows",
            "/program files",
            "/program files (x86)",
            "/programdata",
            "/system volume information",
            "/$recycle.bin",
            "/recovery",
        ];
        for root in WIN_PROTECTED {
            if rest == *root || rest.starts_with(&format!("{root}/")) {
                return true;
            }
        }
    }

    false
}

/// Valida la ruta destino al restaurar un archivo desde cuarentena para evitar sobrescritura de SO o symlinks.
pub fn validate_restore_destination(path: &Path) -> Result<(), String> {
    if !path.is_absolute() {
        return Err("La ruta de restauración no es absoluta.".to_string());
    }
    if has_path_traversal(path) {
        return Err("La ruta de restauración contiene secuencias inseguras ('..').".to_string());
    }
    if is_protected_system_path(path) {
        return Err(format!(
            "Por seguridad no se permite restaurar archivos en la ruta del sistema '{}'.",
            path.display()
        ));
    }
    // Verifica que ni siquiera exista un symlink colgante en el destino.
    if fs::symlink_metadata(path).is_ok() {
        return Err(format!(
            "Ya existe un archivo o enlace en '{}'. Muévelo o elimínalo antes de restaurar.",
            path.display()
        ));
    }
    // Verifica que ningún directorio padre existente sea un symlink ni apunte a una ruta protegida.
    for ancestor in path.ancestors().skip(1) {
        if let Ok(meta) = fs::symlink_metadata(ancestor) {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "Por seguridad se bloqueó la restauración porque '{}' es un enlace simbólico.",
                    ancestor.display()
                ));
            }
            if let Ok(canon) = fs::canonicalize(ancestor) {
                if is_protected_system_path(&canon) && canon != Path::new("/") {
                    // Evita caer en subcarpetas críticas tras resolver enlaces/montajes.
                    let raw_anc = ancestor.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
                    if raw_anc != canon.to_string_lossy().replace('\\', "/").to_ascii_lowercase() {
                        return Err(format!(
                            "La carpeta destino '{}' resuelve a una ubicación protegida del sistema.",
                            ancestor.display()
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}

/// Crea un directorio privado (permisos `0o700` en Unix) verificando que no sea un enlace simbólico.
pub fn enforce_private_dir(path: &Path) -> Result<(), String> {
    if has_path_traversal(path) {
        return Err("Directorio rechazado por contener secuencia insegura.".to_string());
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "El directorio '{}' es un enlace simbólico y no es seguro.",
                path.display()
            ));
        }
        if !meta.is_dir() {
            return Err(format!(
                "La ruta '{}' existe pero no es un directorio.",
                path.display()
            ));
        }
    } else {
        fs::create_dir_all(path).map_err(|e| {
            format!(
                "No se pudo crear el directorio privado '{}': {e}",
                path.display()
            )
        })?;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

/// Aplica permisos privados (`0o600` en Unix) verificando que la ruta no sea un enlace simbólico.
pub fn enforce_private_file(path: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(path).map_err(|e| {
        format!(
            "No se pudo comprobar permisos de '{}': {e}",
            path.display()
        )
    })?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "Rechazado por seguridad: '{}' es un enlace simbólico.",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

/// Extrae el host (en minúsculas y sin puerto) de una URL HTTPS estricta, rechazando userinfo `@`.
pub fn extract_https_host(url: &str) -> Result<String, String> {
    let trimmed = url.trim();
    let Some(rest) = trimmed.strip_prefix("https://") else {
        return Err("Solo se permiten conexiones HTTPS verificadas.".to_string());
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err("URL HTTPS inválida o con credenciales embebidas no permitidas.".to_string());
    }
    let host = if authority.starts_with('[') {
        authority
            .split(']')
            .next()
            .unwrap_or("")
            .trim_start_matches('[')
    } else {
        authority.split(':').next().unwrap_or("")
    };
    if host.is_empty()
        || host
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '\\' | '\0' | ';' | '\'' | '"'))
    {
        return Err("Nombre de host HTTPS inválido.".to_string());
    }
    Ok(host.to_ascii_lowercase())
}

/// Valida que una URL use `https://` y pertenezca exactamente a uno de los hosts permitidos.
pub fn validate_https_url(url: &str, allowed_hosts: &[&str]) -> Result<(), String> {
    let host = extract_https_host(url)?;
    if allowed_hosts
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(&host))
    {
        Ok(())
    } else {
        Err(format!(
            "Dominio no autorizado para descarga automática: '{host}'."
        ))
    }
}

/// Comparación en tiempo constante para parámetros `state` OAuth y resúmenes SHA-256.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Escapa caracteres especiales HTML para evitar XSS en la página local de callback OAuth.
pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Recorta mensajes de error HTTP y oculta cualquier posible fuga de tokens Bearer / OAuth / DTV.
pub fn sanitize_error_snippet(raw: &str, max_len: usize) -> String {
    let mut redacted = String::with_capacity(raw.len().min(max_len));
    let mut skip_token = false;
    for token in raw.split_whitespace() {
        let lower = token.to_ascii_lowercase();
        if skip_token {
            redacted.push_str("[REDACTADO] ");
            skip_token = false;
            continue;
        }
        if lower == "bearer" {
            redacted.push_str("Bearer ");
            skip_token = true;
            continue;
        }
        if token.starts_with("ya29.")
            || token.starts_with("eyJ")
            || token.starts_with("dtv_")
            || token.starts_with("1//")
            || lower.contains("access_token=")
            || lower.contains("refresh_token=")
            || lower.contains("id_token=")
        {
            redacted.push_str("[REDACTADO] ");
        } else {
            redacted.push_str(token);
            redacted.push(' ');
        }
        if redacted.chars().count() >= max_len {
            break;
        }
    }
    let trimmed = redacted.trim();
    if trimmed.chars().count() > max_len {
        let cut: String = trimmed.chars().take(max_len).collect();
        format!("{cut}…")
    } else {
        trimmed.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn validates_block_devices_and_blocks_injection() {
        assert!(is_valid_block_device("/dev/sda"));
        assert!(is_valid_block_device("/dev/sdb"));
        assert!(is_valid_block_device("/dev/nvme0"));
        assert!(is_valid_block_device("/dev/nvme0n1"));
        assert!(is_valid_block_device("/dev/mmcblk0"));
        assert!(is_valid_block_device(r"\\.\PhysicalDrive0"));

        assert!(!is_valid_block_device("/dev/sda; rm -rf /"));
        assert!(!is_valid_block_device("/dev/sda$(whoami)"));
        assert!(!is_valid_block_device("/dev/../../etc/passwd"));
        assert!(!is_valid_block_device("-a"));
        assert!(!is_valid_block_device("/dev/sda1"));
        assert!(!is_valid_block_device(""));
    }

    #[test]
    fn validates_smart_types_packages_and_guids() {
        assert!(is_valid_smart_dev_type("nvme"));
        assert!(is_valid_smart_dev_type("sat,auto"));
        assert!(is_valid_smart_dev_type("megaraid,0"));
        assert!(!is_valid_smart_dev_type("-d"));
        assert!(!is_valid_smart_dev_type("sat;id"));

        assert!(is_valid_package_id("org.videolan.VLC"));
        assert!(is_valid_package_id("mesa-vulkan-drivers"));
        assert!(is_valid_package_id("libstdc++6"));
        assert!(!is_valid_package_id("--force"));
        assert!(!is_valid_package_id("pkg;whoami"));
        assert!(!is_valid_package_id("../evil"));

        assert!(is_valid_guid("12345678-1234-5678-9abc-def012345678"));
        assert!(!is_valid_guid("12345678-1234-5678-9abc-zzz012345678"));
        assert!(!is_valid_guid("not-a-guid"));
    }

    #[test]
    fn validates_filenames_and_blocks_traversal_and_system_restore() {
        assert!(is_valid_safe_filename("20261219_eicar_1.dtvq"));
        assert!(!is_valid_safe_filename("../secret.dtvq"));
        assert!(!is_valid_safe_filename("sub/file.dtvq"));
        assert!(!is_valid_safe_filename("file\0.dtvq"));

        assert!(is_protected_system_path(Path::new("/etc/passwd")));
        assert!(is_protected_system_path(Path::new("/usr/bin/ls")));
        assert!(is_protected_system_path(Path::new(r"C:\Windows\System32\cmd.exe")));
        assert!(is_protected_system_path(Path::new(r"C:\Program Files\App\a.exe")));
        assert!(!is_protected_system_path(Path::new("/run/media/pepe/USB/doc.pdf")));

        assert!(validate_restore_destination(Path::new("/etc/passwd")).is_err());
        assert!(validate_restore_destination(Path::new("/tmp/../etc/shadow")).is_err());
        assert!(validate_restore_destination(Path::new("relative/file.txt")).is_err());

        let tmp = std::env::temp_dir().join(format!(
            "dtv-sec-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&tmp).expect("crear tmp");
        let real = tmp.join("real.txt");
        fs::write(&real, b"ok").expect("escribir real");
        assert!(assert_regular_non_symlink(&real).is_ok());

        #[cfg(unix)]
        {
            let link = tmp.join("link.txt");
            std::os::unix::fs::symlink(&real, &link).expect("crear symlink");
            assert!(assert_regular_non_symlink(&link).is_err());
            assert!(validate_restore_destination(&link).is_err());
        }
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn validates_https_hosts_html_escape_and_secret_redaction() {
        let allowed = ["github.com", "objects.githubusercontent.com"];
        assert!(validate_https_url(
            "https://github.com/DTV-Urquiza/dtv-care/releases/latest",
            &allowed
        )
        .is_ok());
        assert!(validate_https_url(
            "http://github.com/DTV-Urquiza/dtv-care",
            &allowed
        )
        .is_err());
        assert!(validate_https_url(
            "https://evil.example.com/payload.exe",
            &allowed
        )
        .is_err());
        assert!(validate_https_url(
            "https://github.com@evil.example.com/payload.exe",
            &allowed
        )
        .is_err());

        assert_eq!(
            escape_html("<script>alert('x')</script>"),
            "&lt;script&gt;alert(&#x27;x&#x27;)&lt;/script&gt;"
        );
        assert!(constant_time_eq(b"abc123", b"abc123"));
        assert!(!constant_time_eq(b"abc123", b"abc124"));
        assert!(!constant_time_eq(b"abc", b"abcd"));

        let sanitized = sanitize_error_snippet(
            "error Bearer secrettoken123 ya29.abc dtv_999 eyJhbGciOi ok",
            120,
        );
        assert!(!sanitized.contains("secrettoken123"));
        assert!(!sanitized.contains("ya29.abc"));
        assert!(!sanitized.contains("dtv_999"));
        assert!(!sanitized.contains("eyJhbGciOi"));
    }
}
