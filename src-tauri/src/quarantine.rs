//! Gestión segura de cuarentena `.dtvq` (ofuscación XOR, SHA-256, restauración y borrado).

use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use chrono::Local;
use sha2::{Digest, Sha256};
use tauri::AppHandle;

use crate::storage::{self, QuarantineItem};

const QUARANTINE_DIR_NAME: &str = "quarantine";
const DTVQ_MAGIC: &[u8; 4] = b"DTVQ";
const DTVQ_VERSION: u8 = 1;
const DTVQ_XOR_KEY: &[u8] = b"DTV-CARE-QUARANTINE-KEY-2026!";
const IO_BUFFER_SIZE: usize = 64 * 1024;

static STAGING_SEQ: AtomicU64 = AtomicU64::new(1);

fn bytes_to_hex(bytes: &[u8]) -> String {
    let mut hex = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

fn sanitize_stem(name: &str) -> String {
    let stem = Path::new(name)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("archivo");
    let cleaned: String = stem
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .take(48)
        .collect();
    if cleaned.is_empty() {
        "archivo".to_string()
    } else {
        cleaned
    }
}

/// Devuelve el directorio `app_data_dir/quarantine` y lo crea si no existe.
pub fn quarantine_dir(app: &AppHandle) -> Result<PathBuf, String> {
    let dir = storage::app_data_dir(app)?.join(QUARANTINE_DIR_NAME);
    fs::create_dir_all(&dir).map_err(|e| {
        format!(
            "No se pudo crear el directorio de cuarentena ({}): {e}",
            dir.display()
        )
    })?;
    Ok(dir)
}

/// Calcula el hash SHA-256 en hexadecimal y el tamaño en bytes leyendo el archivo por bloques.
pub fn compute_sha256_and_size(path: &Path) -> Result<(String, u64), String> {
    let mut file = File::open(path)
        .map_err(|e| format!("No se pudo abrir '{}' para calcular SHA-256: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; IO_BUFFER_SIZE];
    let mut total: u64 = 0;

    loop {
        let read = file
            .read(&mut buf)
            .map_err(|e| format!("Error leyendo '{}' para SHA-256: {e}", path.display()))?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
        total += read as u64;
    }

    let digest = hasher.finalize();
    Ok((bytes_to_hex(&digest), total))
}

/// Mueve un archivo con respaldo automático copia + borrado cuando origen y destino están en distintas unidades o USB.
pub fn move_file_with_fallback(src: &Path, dst: &Path) -> Result<(), String> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent).map_err(|e| {
            format!(
                "No se pudo crear la carpeta destino '{}': {e}",
                parent.display()
            )
        })?;
    }

    if fs::rename(src, dst).is_ok() {
        return Ok(());
    }

    fs::copy(src, dst).map_err(|e| {
        format!(
            "No se pudo copiar '{}' hacia '{}': {e}",
            src.display(),
            dst.display()
        )
    })?;

    if let Err(err) = fs::remove_file(src) {
        let _ = fs::remove_file(dst);
        return Err(format!(
            "Se copió '{}' pero no se pudo eliminar el archivo original: {err}",
            src.display()
        ));
    }

    Ok(())
}

/// Codifica un archivo a formato `.dtvq` con cabecera `DTVQ`, versión y ofuscación XOR en flujo.
pub fn obfuscate_to_dtvq(src: &Path, dst: &Path) -> Result<(), String> {
    let mut input = File::open(src)
        .map_err(|e| format!("No se pudo abrir archivo temporal '{}': {e}", src.display()))?;
    let mut output = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(dst)
        .map_err(|e| format!("No se pudo crear archivo .dtvq '{}': {e}", dst.display()))?;

    let encode_res = (|| -> Result<(), String> {
        let header = [
            DTVQ_MAGIC[0],
            DTVQ_MAGIC[1],
            DTVQ_MAGIC[2],
            DTVQ_MAGIC[3],
            DTVQ_VERSION,
        ];
        output
            .write_all(&header)
            .map_err(|e| format!("Error escribiendo cabecera .dtvq: {e}"))?;

        let mut buf = vec![0u8; IO_BUFFER_SIZE];
        let mut offset: usize = 0;
        let key_len = DTVQ_XOR_KEY.len();

        loop {
            let read = input
                .read(&mut buf)
                .map_err(|e| format!("Error leyendo origen durante ofuscación: {e}"))?;
            if read == 0 {
                break;
            }
            for byte in &mut buf[..read] {
                *byte ^= DTVQ_XOR_KEY[offset % key_len];
                offset = offset.wrapping_add(1);
            }
            output
                .write_all(&buf[..read])
                .map_err(|e| format!("Error escribiendo datos ofuscados .dtvq: {e}"))?;
        }

        output
            .sync_all()
            .map_err(|e| format!("Error sincronizando archivo .dtvq: {e}"))?;
        Ok(())
    })();

    if let Err(err) = encode_res {
        let _ = fs::remove_file(dst);
        return Err(err);
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dst, fs::Permissions::from_mode(0o600));
    }

    Ok(())
}

/// Desofusca un archivo `.dtvq` validando su cabecera y devuelve el SHA-256 resultante.
pub fn deobfuscate_from_dtvq(src: &Path, dst: &Path) -> Result<String, String> {
    let mut input = File::open(src)
        .map_err(|e| format!("No se pudo abrir archivo en cuarentena '{}': {e}", src.display()))?;

    let mut header = [0u8; 5];
    input
        .read_exact(&mut header)
        .map_err(|e| format!("Cabecera .dtvq inválida o incompleta en '{}': {e}", src.display()))?;

    if &header[..4] != DTVQ_MAGIC || header[4] != DTVQ_VERSION {
        return Err(format!(
            "Formato .dtvq no reconocido o versión incompatible en '{}'",
            src.display()
        ));
    }

    let mut output = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(dst)
        .map_err(|e| format!("No se pudo crear archivo restaurado '{}': {e}", dst.display()))?;

    let decode_res = (|| -> Result<String, String> {
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; IO_BUFFER_SIZE];
        let mut offset: usize = 0;
        let key_len = DTVQ_XOR_KEY.len();

        loop {
            let read = input
                .read(&mut buf)
                .map_err(|e| format!("Error leyendo archivo .dtvq: {e}"))?;
            if read == 0 {
                break;
            }
            for byte in &mut buf[..read] {
                *byte ^= DTVQ_XOR_KEY[offset % key_len];
                offset = offset.wrapping_add(1);
            }
            hasher.update(&buf[..read]);
            output
                .write_all(&buf[..read])
                .map_err(|e| format!("Error escribiendo archivo restaurado: {e}"))?;
        }

        output
            .sync_all()
            .map_err(|e| format!("Error sincronizando archivo restaurado: {e}"))?;
        Ok(bytes_to_hex(&hasher.finalize()))
    })();

    if let Err(err) = decode_res {
        let _ = fs::remove_file(dst);
        return Err(err);
    }

    Ok(decode_res?)
}

/// Mueve un archivo infectado a cuarentena en formato `.dtvq` y registra sus metadatos.
pub fn quarantine_file(
    app: &AppHandle,
    source_path: &Path,
    threat_name: &str,
) -> Result<QuarantineItem, String> {
    if !source_path.is_file() {
        return Err(format!(
            "El archivo a aislar no existe o no es un fichero regular: '{}'",
            source_path.display()
        ));
    }

    let q_dir = quarantine_dir(app)?;
    let (sha256, size_bytes) = compute_sha256_and_size(source_path)?;
    let size_kb = if size_bytes == 0 {
        0
    } else {
        size_bytes.div_ceil(1024).max(1)
    };

    let file_name = source_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("archivo_sospechoso")
        .to_string();
    let seq = STAGING_SEQ.fetch_add(1, Ordering::Relaxed);
    let stamp = Local::now().format("%Y%m%d_%H%M%S").to_string();
    let quarantine_file_name = format!("{stamp}_{}_{seq}.dtvq", sanitize_stem(&file_name));

    let staging_path = q_dir.join(format!(".staging_{}_{seq}", std::process::id()));
    let dtvq_path = q_dir.join(&quarantine_file_name);

    move_file_with_fallback(source_path, &staging_path)?;

    if let Err(err) = obfuscate_to_dtvq(&staging_path, &dtvq_path) {
        let _ = move_file_with_fallback(&staging_path, source_path);
        let _ = fs::remove_file(&staging_path);
        return Err(err);
    }

    let _ = fs::remove_file(&staging_path);

    let item = QuarantineItem {
        id: storage::new_uid("q"),
        file_name,
        quarantine_file: quarantine_file_name,
        threat_name: threat_name.trim().to_string(),
        quarantined_at: storage::format_timestamp_es(),
        original_path: source_path.to_string_lossy().to_string(),
        sha256,
        size_kb,
    };

    storage::prepend_quarantine_item(app, item.clone())?;
    Ok(item)
}

/// Devuelve la lista actual de archivos aislados en cuarentena.
pub fn list_quarantine_items(app: &AppHandle) -> Result<Vec<QuarantineItem>, String> {
    storage::load_quarantine(app)
}

/// Restaura un archivo desde cuarentena a su ruta original tras verificar su integridad SHA-256.
pub fn restore_quarantine_item(app: &AppHandle, id: &str) -> Result<QuarantineItem, String> {
    let items = storage::load_quarantine(app)?;
    let item = items
        .into_iter()
        .find(|entry| entry.id == id)
        .ok_or_else(|| format!("No se encontró el elemento '{id}' en cuarentena."))?;

    let q_dir = quarantine_dir(app)?;
    let safe_name = Path::new(&item.quarantine_file)
        .file_name()
        .ok_or_else(|| "Nombre de archivo .dtvq inválido en cuarentena.".to_string())?;
    let dtvq_path = q_dir.join(safe_name);
    if !dtvq_path.is_file() {
        return Err(format!(
            "No existe el archivo aislado '{}' en disco.",
            dtvq_path.display()
        ));
    }

    let original_path = PathBuf::from(&item.original_path);
    if original_path.exists() {
        return Err(format!(
            "Ya existe un archivo en la ruta original '{}'. Muévelo o elimínalo antes de restaurar.",
            original_path.display()
        ));
    }

    if let Some(parent) = original_path.parent() {
        fs::create_dir_all(parent).map_err(|e| {
            format!(
                "No se pudo recrear la carpeta de destino '{}': {e}",
                parent.display()
            )
        })?;
    }

    let seq = STAGING_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_restore = q_dir.join(format!(".restore_{}_{seq}", std::process::id()));
    let restored_sha256 = deobfuscate_from_dtvq(&dtvq_path, &tmp_restore)?;

    if !restored_sha256.eq_ignore_ascii_case(&item.sha256) {
        let _ = fs::remove_file(&tmp_restore);
        return Err("La verificación SHA-256 falló al desofuscar el archivo en cuarentena.".to_string());
    }

    if let Err(err) = move_file_with_fallback(&tmp_restore, &original_path) {
        let _ = fs::remove_file(&tmp_restore);
        return Err(err);
    }

    let _ = fs::remove_file(&dtvq_path);
    storage::remove_quarantine_item_by_id(app, id)?;

    Ok(item)
}

/// Elimina definitivamente un archivo `.dtvq` de cuarentena y su registro en `quarantine.json`.
pub fn delete_quarantine_item(app: &AppHandle, id: &str) -> Result<QuarantineItem, String> {
    let removed = storage::remove_quarantine_item_by_id(app, id)?
        .ok_or_else(|| format!("No se encontró el elemento '{id}' en cuarentena."))?;

    let q_dir = quarantine_dir(app)?;
    if let Some(safe_name) = Path::new(&removed.quarantine_file).file_name() {
        let dtvq_path = q_dir.join(safe_name);
        if dtvq_path.exists() {
            fs::remove_file(&dtvq_path).map_err(|e| {
                format!(
                    "No se pudo eliminar el archivo de cuarentena '{}': {e}",
                    dtvq_path.display()
                )
            })?;
        }
    }

    Ok(removed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn dtvq_obfuscate_and_restore_roundtrip() {
        let temp_dir = std::env::temp_dir().join(format!(
            "dtv-care-q-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&temp_dir).expect("crear temp_dir");

        let original = temp_dir.join("muestra.txt");
        let dtvq = temp_dir.join("muestra.dtvq");
        let restored = temp_dir.join("restored.txt");

        let payload = b"Contenido de prueba DTV Care para validar ofuscacion XOR y SHA-256.";
        fs::write(&original, payload).expect("escribir muestra");

        let (expected_sha, size) = compute_sha256_and_size(&original).expect("sha256 original");
        assert_eq!(size, payload.len() as u64);

        obfuscate_to_dtvq(&original, &dtvq).expect("ofuscar a .dtvq");
        let encoded = fs::read(&dtvq).expect("leer .dtvq");
        assert_eq!(&encoded[..4], DTVQ_MAGIC);
        assert_eq!(encoded[4], DTVQ_VERSION);
        assert_eq!(encoded.len(), payload.len() + 5);
        assert_ne!(&encoded[5..], payload);

        let restored_sha = deobfuscate_from_dtvq(&dtvq, &restored).expect("desofuscar .dtvq");
        assert_eq!(restored_sha, expected_sha);
        assert_eq!(fs::read(&restored).expect("leer restaurado"), payload);

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn sha256_matches_standard_eicar_vector() {
        let temp_dir = std::env::temp_dir().join(format!(
            "dtv-care-eicar-hash-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&temp_dir).expect("crear temp_dir");
        let file_path = temp_dir.join("eicar.txt");
        let eicar = [
            "X5O!P%@AP[4\\PZX54(P^)7CC)7}$",
            "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
        ]
        .concat();
        fs::write(&file_path, eicar.as_bytes()).expect("escribir eicar");

        let (sha, size) = compute_sha256_and_size(&file_path).expect("calcular sha");
        assert_eq!(size, 68);
        assert_eq!(
            sha,
            "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
        );

        let _ = fs::remove_dir_all(&temp_dir);
    }
}
