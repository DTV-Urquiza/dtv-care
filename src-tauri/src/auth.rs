//! Sistema opcional de cuenta de usuario con Google OAuth 2.0 + PKCE,
//! vinculación con `dtvurquiza.com` y almacenamiento seguro de credenciales (`keyring` + bóveda AES-256-GCM).

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use aes_gcm::aead::{Aead, Generate, Key, KeyInit, Nonce as AeadNonce};
use aes_gcm::Aes256Gcm;
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sysinfo::System;
use tauri::{AppHandle, Emitter};
use tauri_plugin_opener::OpenerExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{oneshot, Mutex};

use crate::branding;
use crate::security;
use crate::storage::{self, AppSettings, HistoryEntry};

const ACCOUNT_FILE: &str = "account.json";
const VAULT_FILE: &str = "auth_vault.enc";
const VAULT_SALT_FILE: &str = ".vault_salt";
const KEYRING_USER: &str = "dtv_account_secrets";
const EVENT_AUTH_CHANGED: &str = "auth-state-changed";
const OAUTH_TIMEOUT_SECS: u64 = 180;

/// Estado gestionado para evitar flujos OAuth simultáneos y permitir cancelación desde la UI.
#[derive(Default)]
pub struct AuthFlowState {
    pub in_progress: Arc<AtomicBool>,
    pub cancel_tx: Arc<Mutex<Option<oneshot::Sender<()>>>>,
}

struct AuthFlowGuard(Arc<AtomicBool>);

impl Drop for AuthFlowGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

/// Estado público (sin secretos) de la cuenta vinculada en DTV Care.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountStatus {
    pub linked: bool,
    pub linked_with_web: bool,
    /// `"google"` o `"code"`.
    pub provider: Option<String>,
    pub email: Option<String>,
    pub name: Option<String>,
    pub avatar_url: Option<String>,
    pub google_sub: Option<String>,
    pub device_uuid: String,
    pub device_name: String,
    pub linked_at: Option<String>,
    pub last_synced_at: Option<String>,
    /// `"keyring"`, `"encrypted_vault"` o `"none"`.
    pub storage_backend: String,
    pub google_oauth_configured: bool,
    pub api_base_url: String,
    pub link_portal_url: String,
    pub sync_notice: Option<String>,
}

/// Respuesta devuelta al enviar el informe técnico `.txt` a la cuenta web de DTV Urquiza.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SendReportResult {
    pub sent: bool,
    pub report_id: Option<String>,
    pub message: String,
    pub sent_at: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PersistedAccountMeta {
    pub linked: bool,
    pub linked_with_web: bool,
    pub provider: Option<String>,
    pub email: Option<String>,
    pub name: Option<String>,
    pub avatar_url: Option<String>,
    pub google_sub: Option<String>,
    pub device_uuid: String,
    pub device_name: String,
    pub linked_at: Option<String>,
    pub last_synced_at: Option<String>,
    pub storage_backend: String,
    pub sync_notice: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
struct StoredSecrets {
    pub device_token: Option<String>,
    pub google_access_token: Option<String>,
    pub google_refresh_token: Option<String>,
    pub google_id_token: Option<String>,
}

fn default_device_name(settings: &AppSettings) -> String {
    let custom = settings.device_name.trim();
    if !custom.is_empty() {
        return custom.to_string();
    }
    System::host_name().unwrap_or_else(|_| "Mi Equipo DTV Care".to_string())
}

fn generate_uuid_v4_like() -> Result<String, String> {
    let mut b = <[u8; 16]>::try_generate()
        .map_err(|e| format!("No se pudo generar identificador aleatorio seguro: {e}"))?;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    Ok(format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    ))
}

fn load_or_init_meta(app: &AppHandle, settings: &AppSettings) -> Result<PersistedAccountMeta, String> {
    let path = storage::app_data_dir(app)?.join(ACCOUNT_FILE);
    let mut meta: PersistedAccountMeta = storage::read_json_or_default(&path)?;
    let mut dirty = false;

    if meta.device_uuid.trim().is_empty() {
        meta.device_uuid = generate_uuid_v4_like()?;
        dirty = true;
    }
    let resolved_name = default_device_name(settings);
    if meta.device_name != resolved_name {
        meta.device_name = resolved_name;
        dirty = true;
    }
    if meta.storage_backend.is_empty() {
        meta.storage_backend = "none".to_string();
        dirty = true;
    }

    if dirty {
        storage::write_json_atomic(&path, &meta)?;
    }

    Ok(meta)
}

fn save_meta(app: &AppHandle, meta: &PersistedAccountMeta) -> Result<(), String> {
    let path = storage::app_data_dir(app)?.join(ACCOUNT_FILE);
    storage::write_json_atomic(&path, meta)
}

fn build_account_status(meta: &PersistedAccountMeta, settings: &AppSettings) -> AccountStatus {
    AccountStatus {
        linked: meta.linked,
        linked_with_web: meta.linked_with_web,
        provider: meta.provider.clone(),
        email: meta.email.clone(),
        name: meta.name.clone(),
        avatar_url: meta.avatar_url.clone(),
        google_sub: meta.google_sub.clone(),
        device_uuid: meta.device_uuid.clone(),
        device_name: if meta.device_name.is_empty() {
            default_device_name(settings)
        } else {
            meta.device_name.clone()
        },
        linked_at: meta.linked_at.clone(),
        last_synced_at: meta.last_synced_at.clone(),
        storage_backend: meta.storage_backend.clone(),
        google_oauth_configured: branding::effective_google_client_id(
            settings.google_client_id_override.as_deref(),
        )
        .is_some(),
        api_base_url: branding::effective_dtv_api_base_url(),
        link_portal_url: branding::DTV_LINK_PORTAL_URL.to_string(),
        sync_notice: meta.sync_notice.clone(),
    }
}

fn emit_auth_changed(app: &AppHandle, status: &AccountStatus) {
    let _ = app.emit(EVENT_AUTH_CHANGED, status.clone());
}

/// Calcula el `code_challenge` PKCE (`S256` Base64URL sin padding) según RFC 7636.
pub fn compute_s256_challenge(verifier: &str) -> String {
    let digest = Sha256::digest(verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}

/// Genera `(code_verifier, code_challenge, state)` criptográficamente aleatorios para OAuth 2.0 + PKCE.
pub fn generate_pkce_pair() -> Result<(String, String, String), String> {
    let verifier_bytes = <[u8; 32]>::try_generate()
        .map_err(|e| format!("No se pudo generar code_verifier PKCE: {e}"))?;
    let state_bytes = <[u8; 24]>::try_generate()
        .map_err(|e| format!("No se pudo generar parámetro state OAuth: {e}"))?;

    let verifier = URL_SAFE_NO_PAD.encode(verifier_bytes);
    let challenge = compute_s256_challenge(&verifier);
    let state = URL_SAFE_NO_PAD.encode(state_bytes);
    Ok((verifier, challenge, state))
}

fn derive_vault_key(salt: &[u8; 32], host_label: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"DTV-CARE-VAULT-v2:");
    hasher.update(salt);
    hasher.update(b":");
    hasher.update(branding::APP_IDENTIFIER.as_bytes());
    hasher.update(b":");
    hasher.update(host_label.as_bytes());
    hasher.finalize().into()
}

fn encrypt_vault_payload(key: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>, String> {
    let key_arr = Key::<Aes256Gcm>::from(*key);
    let cipher = Aes256Gcm::new(&key_arr);
    let nonce = AeadNonce::<Aes256Gcm>::try_generate()
        .map_err(|e| format!("No se pudo generar nonce criptográfico: {e}"))?;
    let encrypted = cipher
        .encrypt(&nonce, plaintext)
        .map_err(|_| "Error cifrando bóveda local de credenciales.".to_string())?;
    let mut out = Vec::with_capacity(12 + encrypted.len());
    out.extend_from_slice(nonce.as_slice());
    out.extend_from_slice(&encrypted);
    Ok(out)
}

fn decrypt_vault_payload(key: &[u8; 32], blob: &[u8]) -> Result<Vec<u8>, String> {
    if blob.len() <= 12 {
        return Err("La bóveda cifrada local está dañada o incompleta.".to_string());
    }
    let key_arr = Key::<Aes256Gcm>::from(*key);
    let cipher = Aes256Gcm::new(&key_arr);
    let nonce_bytes: [u8; 12] = blob[..12]
        .try_into()
        .map_err(|_| "Nonce de bóveda inválido.".to_string())?;
    let nonce = AeadNonce::<Aes256Gcm>::from(nonce_bytes);
    cipher
        .decrypt(&nonce, &blob[12..])
        .map_err(|_| "No se pudo verificar ni descifrar la bóveda local de credenciales.".to_string())
}

fn load_or_create_salt(salt_path: &Path) -> Result<[u8; 32], String> {
    if salt_path.is_file() {
        let raw = fs::read(salt_path)
            .map_err(|e| format!("No se pudo leer la semilla de bóveda local: {e}"))?;
        if raw.len() == 32 {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&raw);
            return Ok(arr);
        }
    }

    let salt = <[u8; 32]>::try_generate()
        .map_err(|e| format!("No se pudo crear la semilla aleatoria local: {e}"))?;
    if let Some(parent) = salt_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("No se pudo preparar directorio de bóveda: {e}"))?;
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(salt_path)
        .map_err(|e| format!("No se pudo guardar la semilla de bóveda: {e}"))?;
    file.write_all(&salt)
        .map_err(|e| format!("Error escribiendo semilla de bóveda: {e}"))?;
    let _ = file.sync_all();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(salt_path, fs::Permissions::from_mode(0o600));
    }

    Ok(salt)
}

fn save_secrets_to_vault_dir(dir: &Path, secrets: &StoredSecrets) -> Result<(), String> {
    let salt = load_or_create_salt(&dir.join(VAULT_SALT_FILE))?;
    let host = System::host_name().unwrap_or_else(|_| "dtv-local".to_string());
    let key = derive_vault_key(&salt, &host);
    let plaintext = serde_json::to_vec(secrets)
        .map_err(|e| format!("Error serializando secretos para bóveda: {e}"))?;
    let encrypted = encrypt_vault_payload(&key, &plaintext)?;
    let encoded = B64_STD.encode(encrypted);

    let vault_path = dir.join(VAULT_FILE);
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&vault_path)
        .map_err(|e| format!("No se pudo crear bóveda cifrada local: {e}"))?;
    file.write_all(encoded.as_bytes())
        .map_err(|e| format!("Error escribiendo bóveda cifrada local: {e}"))?;
    let _ = file.sync_all();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&vault_path, fs::Permissions::from_mode(0o600));
    }

    Ok(())
}

fn load_secrets_from_vault_dir(dir: &Path) -> Result<Option<StoredSecrets>, String> {
    let vault_path = dir.join(VAULT_FILE);
    if !vault_path.is_file() {
        return Ok(None);
    }
    let encoded = fs::read_to_string(&vault_path)
        .map_err(|e| format!("No se pudo leer la bóveda cifrada local: {e}"))?;
    let blob = B64_STD
        .decode(encoded.trim())
        .map_err(|_| "Formato de bóveda cifrada inválido.".to_string())?;
    let salt = load_or_create_salt(&dir.join(VAULT_SALT_FILE))?;
    let host = System::host_name().unwrap_or_else(|_| "dtv-local".to_string());
    let key = derive_vault_key(&salt, &host);
    let plaintext = decrypt_vault_payload(&key, &blob)?;
    let secrets: StoredSecrets = serde_json::from_slice(&plaintext)
        .map_err(|e| format!("Credenciales cifradas inválidas: {e}"))?;
    Ok(Some(secrets))
}

fn store_secrets(app: &AppHandle, secrets: &StoredSecrets) -> Result<String, String> {
    let payload = serde_json::to_string(secrets)
        .map_err(|e| format!("Error serializando credenciales: {e}"))?;
    let data_dir = storage::app_data_dir(app)?;
    let vault_path = data_dir.join(VAULT_FILE);

    if let Ok(entry) = keyring::Entry::new(branding::APP_IDENTIFIER, KEYRING_USER) {
        if entry.set_password(&payload).is_ok() {
            let _ = fs::remove_file(&vault_path);
            return Ok("keyring".to_string());
        }
    }

    save_secrets_to_vault_dir(&data_dir, secrets)?;
    Ok("encrypted_vault".to_string())
}

fn load_secrets(app: &AppHandle) -> Result<Option<StoredSecrets>, String> {
    if let Ok(entry) = keyring::Entry::new(branding::APP_IDENTIFIER, KEYRING_USER) {
        if let Ok(raw) = entry.get_password() {
            if let Ok(parsed) = serde_json::from_str::<StoredSecrets>(&raw) {
                return Ok(Some(parsed));
            }
        }
    }

    let data_dir = storage::app_data_dir(app)?;
    load_secrets_from_vault_dir(&data_dir)
}

fn clear_secrets(app: &AppHandle) {
    if let Ok(entry) = keyring::Entry::new(branding::APP_IDENTIFIER, KEYRING_USER) {
        let _ = entry.delete_credential();
    }
    if let Ok(data_dir) = storage::app_data_dir(app) {
        let _ = fs::remove_file(data_dir.join(VAULT_FILE));
    }
}

/// Parsea la petición HTTP GET del callback local `/auth/callback?code=...&state=...` y valida `state` en tiempo constante.
pub fn parse_oauth_callback_request(http_request: &str, expected_state: &str) -> Result<String, String> {
    let first_line = http_request
        .lines()
        .next()
        .ok_or_else(|| "Petición de callback vacía.".to_string())?;
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts
        .next()
        .ok_or_else(|| "Ruta de callback OAuth inválida.".to_string())?;
    if method != "GET" {
        return Err("Método HTTP no permitido en el callback OAuth.".to_string());
    }

    let (path, query) = target
        .split_once('?')
        .ok_or_else(|| "El callback de Google no incluyó parámetros de autorización.".to_string())?;
    if path != "/auth/callback" {
        return Err("Ruta de callback OAuth no autorizada.".to_string());
    }

    let mut code: Option<String> = None;
    let mut state: Option<String> = None;
    let mut oauth_error: Option<String> = None;

    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            let decoded = urlencoding::decode(v)
                .map(|c| c.into_owned())
                .unwrap_or_else(|_| v.to_string());
            match k {
                "code" => code = Some(decoded),
                "state" => state = Some(decoded),
                "error" => oauth_error = Some(decoded),
                _ => {}
            }
        }
    }

    if let Some(err) = oauth_error {
        return Err(format!(
            "Autorización cancelada o denegada por Google ({}).",
            security::sanitize_error_snippet(&err, 64)
        ));
    }

    let received_state = state.ok_or_else(|| {
        "Falta el parámetro de seguridad 'state' en la respuesta de Google.".to_string()
    })?;
    if !security::constant_time_eq(received_state.as_bytes(), expected_state.as_bytes()) {
        return Err(
            "El parámetro de seguridad 'state' no coincide. Por seguridad se anuló el inicio de sesión."
                .to_string(),
        );
    }

    code.filter(|c| !c.is_empty())
        .ok_or_else(|| "Google no devolvió ningún código de autorización válido.".to_string())
}

fn build_callback_html(success: bool, title: &str, message: &str) -> String {
    let accent = if success { "#10b981" } else { "#e11d48" };
    let badge = if success {
        "Sesión iniciada correctamente"
    } else {
        "Error de vinculación"
    };
    let safe_title = security::escape_html(title);
    let safe_message = security::escape_html(message);

    format!(
        r#"<!doctype html>
<html lang="es">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>DTV Care — Vinculación de cuenta</title>
<style>
  body {{ margin:0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background:#f8fafc; color:#0f172a; display:flex; align-items:center; justify-content:center; min-height:100vh; padding:24px; }}
  .card {{ max-width:440px; width:100%; background:#ffffff; border:1px solid #e2e8f0; border-radius:20px; padding:32px; text-align:center; box-shadow:0 16px 36px -12px rgba(15,23,42,.12); }}
  .logo {{ width:58px; height:58px; border-radius:14px; background:{accent}; color:#fff; display:inline-flex; align-items:center; justify-content:center; font-weight:800; font-size:20px; margin-bottom:16px; }}
  .pill {{ display:inline-block; padding:4px 12px; border-radius:999px; font-size:12px; font-weight:600; background:rgba(16,185,129,.12); color:{accent}; margin-bottom:12px; }}
  h1 {{ font-size:20px; margin:0 0 10px; }}
  p {{ font-size:14px; line-height:1.55; color:#475569; margin:0; }}
  .foot {{ margin-top:20px; font-size:12px; color:#94a3b8; }}
</style>
</head>
<body>
  <div class="card">
    <div class="logo">DTV</div><br/>
    <span class="pill">{badge}</span>
    <h1>{safe_title}</h1>
    <p>{safe_message}</p>
    <p class="foot">DTV Care · DTV Urquiza S.L. (Sevilla). Esta pestaña se cerrará automáticamente.</p>
  </div>
  <script>setTimeout(function(){{ window.close(); }}, 2200);</script>
</body>
</html>"#
    )
}

async fn write_http_html(socket: &mut tokio::net::TcpStream, status_line: &str, html: &str) {
    let bytes = html.as_bytes();
    let resp = format!(
        "HTTP/1.1 {status_line}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nContent-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'\r\n\r\n",
        bytes.len()
    );
    let _ = socket.write_all(resp.as_bytes()).await;
    let _ = socket.write_all(bytes).await;
    let _ = socket.flush().await;
}

#[derive(Deserialize)]
struct GoogleTokenResponse {
    access_token: String,
    refresh_token: Option<String>,
    id_token: Option<String>,
}

#[derive(Deserialize)]
struct GoogleUserInfo {
    sub: String,
    email: Option<String>,
    name: Option<String>,
    picture: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DtvWebAuthResponse {
    #[serde(default)]
    ok: bool,
    device_token: Option<String>,
    email: Option<String>,
    name: Option<String>,
    avatar_url: Option<String>,
    message: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DtvWebReportResponse {
    #[serde(default)]
    ok: bool,
    report_id: Option<String>,
    message: Option<String>,
}

fn build_http_client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .user_agent(format!("DTV-Care/{}", branding::APP_VERSION))
        .build()
        .map_err(|e| format!("No se pudo inicializar el cliente HTTP seguro: {e}"))
}

fn preferences_snapshot(settings: &AppSettings) -> serde_json::Value {
    serde_json::json!({
        "theme": settings.theme,
        "autoStartEnabled": settings.auto_start_enabled,
        "startMinimized": settings.start_minimized,
        "realtimeShieldEnabled": settings.realtime_shield_enabled,
        "realtimeAction": settings.realtime_action,
        "usbShield": settings.usb_shield,
        "deviceName": settings.device_name,
    })
}

/// Devuelve el estado actual de la cuenta vinculada sin exponer tokens ni secretos.
pub fn get_account_status(app: &AppHandle) -> Result<AccountStatus, String> {
    let settings = storage::load_settings(app).unwrap_or_default();
    let meta = load_or_init_meta(app, &settings)?;
    Ok(build_account_status(&meta, &settings))
}

/// Cancela un flujo de inicio de sesión con Google OAuth en espera de callback.
pub async fn cancel_google_oauth_login(state: &AuthFlowState) -> bool {
    let tx_opt = {
        let mut guard = state.cancel_tx.lock().await;
        guard.take()
    };
    if let Some(tx) = tx_opt {
        let _ = tx.send(());
        true
    } else {
        false
    }
}

/// Inicia el flujo real OAuth 2.0 + PKCE con Google y sincroniza la cuenta con `dtvurquiza.com`.
pub async fn start_google_oauth_login(
    app: &AppHandle,
    flow_state: &AuthFlowState,
) -> Result<AccountStatus, String> {
    if flow_state
        .in_progress
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Err("Ya hay un inicio de sesión con Google en curso. Completa o cancela la ventana abierta."
            .to_string());
    }
    let _guard = AuthFlowGuard(Arc::clone(&flow_state.in_progress));

    let settings = storage::load_settings(app)?;
    let client_id = branding::effective_google_client_id(
        settings.google_client_id_override.as_deref(),
    )
    .ok_or_else(|| {
        "Falta configurar el Google Client ID OAuth 2.0 en esta compilación. Consulta web-integration/SETUP_GOOGLE_DTV_WEB.md, introduce tu Client ID en Ajustes avanzados o vincula con el código de 6 dígitos desde dtvurquiza.com."
            .to_string()
    })?;

    let (verifier, challenge, oauth_state) = generate_pkce_pair()?;
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("No se pudo abrir el puerto local de callback OAuth: {e}"))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("No se pudo obtener el puerto de callback OAuth: {e}"))?
        .port();
    let redirect_uri = format!("http://127.0.0.1:{port}/auth/callback");

    let auth_url = format!(
        "https://accounts.google.com/o/oauth2/v2/auth?client_id={}&redirect_uri={}&response_type=code&scope={}&code_challenge={}&code_challenge_method=S256&state={}&access_type=offline&prompt=select_account",
        urlencoding::encode(&client_id),
        urlencoding::encode(&redirect_uri),
        urlencoding::encode("openid email profile"),
        urlencoding::encode(&challenge),
        urlencoding::encode(&oauth_state),
    );

    let (cancel_tx, mut cancel_rx) = oneshot::channel::<()>();
    {
        let mut guard = flow_state.cancel_tx.lock().await;
        *guard = Some(cancel_tx);
    }

    app.opener()
        .open_url(&auth_url, None::<&str>)
        .map_err(|e| format!("No se pudo abrir el navegador del sistema para iniciar sesión: {e}"))?;

    let auth_code = tokio::select! {
        _ = &mut cancel_rx => {
            return Err("Inicio de sesión con Google cancelado por el usuario.".to_string());
        }
        _ = tokio::time::sleep(Duration::from_secs(OAUTH_TIMEOUT_SECS)) => {
            return Err("Tiempo de espera agotado esperando la confirmación de Google en el navegador.".to_string());
        }
        accepted = async {
            loop {
                let (mut socket, _) = listener
                    .accept()
                    .await
                    .map_err(|e| format!("Error aceptando callback OAuth local: {e}"))?;
                let mut buf = vec![0u8; 8192];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let first_line = req.lines().next().unwrap_or("");
                if first_line.contains("/favicon.ico") {
                    let _ = socket.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
                    continue;
                }
                match parse_oauth_callback_request(&req, &oauth_state) {
                    Ok(code) => {
                        let html = build_callback_html(
                            true,
                            "¡Cuenta vinculada con DTV Care!",
                            "Ya puedes volver a la aplicación DTV Care. Tu sesión se está terminando de sincronizar de forma segura.",
                        );
                        write_http_html(&mut socket, "200 OK", &html).await;
                        break Ok(code);
                    }
                    Err(err_msg) => {
                        let html = build_callback_html(false, "No se pudo completar el acceso", &err_msg);
                        write_http_html(&mut socket, "400 Bad Request", &html).await;
                        break Err(err_msg);
                    }
                }
            }
        } => accepted?
    };

    {
        let mut guard = flow_state.cancel_tx.lock().await;
        *guard = None;
    }

    let client = build_http_client()?;
    let mut form_params = vec![
        ("client_id", client_id.as_str()),
        ("code", auth_code.as_str()),
        ("code_verifier", verifier.as_str()),
        ("grant_type", "authorization_code"),
        ("redirect_uri", redirect_uri.as_str()),
    ];
    let optional_secret = branding::effective_google_client_secret();
    if let Some(secret) = optional_secret.as_deref() {
        form_params.push(("client_secret", secret));
    }

    let token_resp = client
        .post("https://oauth2.googleapis.com/token")
        .form(&form_params)
        .send()
        .await
        .map_err(|e| format!("Error conectando con Google OAuth2 para validar la sesión: {e}"))?;

    if !token_resp.status().is_success() {
        let code = token_resp.status().as_u16();
        let body = token_resp.text().await.unwrap_or_default();
        return Err(format!(
            "Google rechazó el intercambio del código OAuth (HTTP {code}): {}",
            security::sanitize_error_snippet(&body, 220)
        ));
    }

    let tokens: GoogleTokenResponse = token_resp
        .json()
        .await
        .map_err(|e| format!("Respuesta inválida del servidor de tokens de Google: {e}"))?;

    let user_resp = client
        .get("https://openidconnect.googleapis.com/v1/userinfo")
        .bearer_auth(&tokens.access_token)
        .send()
        .await
        .map_err(|e| format!("No se pudo obtener tu perfil de Google: {e}"))?;

    if !user_resp.status().is_success() {
        return Err(format!(
            "Google no devolvió el perfil de usuario (HTTP {}).",
            user_resp.status().as_u16()
        ));
    }

    let profile: GoogleUserInfo = user_resp
        .json()
        .await
        .map_err(|e| format!("Perfil de usuario Google inválido: {e}"))?;

    let mut meta = load_or_init_meta(app, &settings)?;
    let device_name = default_device_name(&settings);
    let os_name = System::long_os_version().unwrap_or_else(|_| std::env::consts::OS.to_string());
    let api_base = branding::effective_dtv_api_base_url();

    let mut linked_with_web = false;
    let mut web_device_token: Option<String> = None;
    let mut sync_notice: Option<String> = None;

    if let Some(id_token) = tokens.id_token.as_deref() {
        let payload = serde_json::json!({
            "idToken": id_token,
            "sub": profile.sub,
            "email": profile.email,
            "name": profile.name,
            "avatarUrl": profile.picture,
            "deviceUuid": meta.device_uuid,
            "deviceName": device_name,
            "osName": os_name,
            "appVersion": branding::APP_VERSION,
            "preferences": preferences_snapshot(&settings),
        });

        match client
            .post(format!("{api_base}/api/dtv-care/auth/google"))
            .json(&payload)
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => {
                if let Ok(parsed) = resp.json::<DtvWebAuthResponse>().await {
                    if parsed.ok {
                        linked_with_web = true;
                        web_device_token = parsed.device_token;
                    } else {
                        sync_notice = parsed.message;
                    }
                }
            }
            Ok(resp) => {
                let status = resp.status().as_u16();
                if status == 401 || status == 403 {
                    let msg = resp.text().await.unwrap_or_default();
                    return Err(format!(
                        "dtvurquiza.com rechazó la validación de cuenta (HTTP {status}): {}",
                        security::sanitize_error_snippet(&msg, 220)
                    ));
                }
                sync_notice = Some(format!(
                    "Sesión de Google iniciada correctamente, pero el servidor de dtvurquiza.com respondió HTTP {status}. Sube el kit de web-integration/ para completar la sincronización web."
                ));
            }
            Err(err) => {
                sync_notice = Some(format!(
                    "Sesión de Google iniciada en este equipo. No se pudo contactar con dtvurquiza.com ahora mismo ({err})."
                ));
            }
        }
    }

    let backend_used = store_secrets(
        app,
        &StoredSecrets {
            device_token: web_device_token,
            google_access_token: Some(tokens.access_token),
            google_refresh_token: tokens.refresh_token,
            google_id_token: tokens.id_token,
        },
    )?;

    let now = storage::format_timestamp_es();
    meta.linked = true;
    meta.linked_with_web = linked_with_web;
    meta.provider = Some("google".to_string());
    meta.email = profile.email;
    meta.name = profile.name;
    meta.avatar_url = profile.picture;
    meta.google_sub = Some(profile.sub);
    meta.device_name = device_name;
    meta.linked_at = Some(now.clone());
    meta.last_synced_at = if linked_with_web { Some(now.clone()) } else { None };
    meta.storage_backend = backend_used;
    meta.sync_notice = sync_notice;
    save_meta(app, &meta)?;

    let _ = storage::append_history(
        app,
        HistoryEntry {
            id: storage::new_uid("h-auth"),
            date: now,
            entry_type: "account".to_string(),
            title: "Cuenta vinculada con Google".to_string(),
            summary: format!(
                "Equipo '{}' conectado como {}{}",
                meta.device_name,
                meta.email.as_deref().unwrap_or("usuario Google"),
                if linked_with_web {
                    " en dtvurquiza.com"
                } else {
                    " (modo local pendiente de API web)"
                }
            ),
            result: "emerald".to_string(),
            duration_label: "< 1 s".to_string(),
        },
    );

    let status = build_account_status(&meta, &settings);
    emit_auth_changed(app, &status);
    Ok(status)
}

/// Vincula este equipo mediante un código temporal de 6 dígitos generado en `dtvurquiza.com/mi-cuenta/vincular-dtv-care`.
pub async fn link_with_dtv_code(app: &AppHandle, raw_code: &str) -> Result<AccountStatus, String> {
    let clean_code: String = raw_code
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect::<String>()
        .to_ascii_uppercase();

    if clean_code.len() != 6 {
        return Err("Introduce un código válido de 6 caracteres generado en dtvurquiza.com."
            .to_string());
    }

    let settings = storage::load_settings(app)?;
    let mut meta = load_or_init_meta(app, &settings)?;
    let device_name = default_device_name(&settings);
    let os_name = System::long_os_version().unwrap_or_else(|_| std::env::consts::OS.to_string());
    let api_base = branding::effective_dtv_api_base_url();

    let client = build_http_client()?;
    let payload = serde_json::json!({
        "code": clean_code,
        "deviceUuid": meta.device_uuid,
        "deviceName": device_name,
        "osName": os_name,
        "appVersion": branding::APP_VERSION,
        "preferences": preferences_snapshot(&settings),
    });

    let resp = client
        .post(format!("{api_base}/api/dtv-care/auth/link-code"))
        .json(&payload)
        .send()
        .await
        .map_err(|e| format!("No se pudo conectar con {api_base} para validar el código: {e}"))?;

    if !resp.status().is_success() {
        let code = resp.status().as_u16();
        let text = resp.text().await.unwrap_or_default();
        return Err(format!(
            "No se pudo vincular con el código (HTTP {code}): {}",
            security::sanitize_error_snippet(&text, 220)
        ));
    }

    let parsed: DtvWebAuthResponse = resp
        .json()
        .await
        .map_err(|e| format!("Respuesta inválida desde dtvurquiza.com: {e}"))?;

    if !parsed.ok || parsed.device_token.as_deref().unwrap_or("").is_empty() {
        return Err(parsed
            .message
            .unwrap_or_else(|| "El código no es válido o ha caducado.".to_string()));
    }

    let backend_used = store_secrets(
        app,
        &StoredSecrets {
            device_token: parsed.device_token,
            google_access_token: None,
            google_refresh_token: None,
            google_id_token: None,
        },
    )?;

    let now = storage::format_timestamp_es();
    meta.linked = true;
    meta.linked_with_web = true;
    meta.provider = Some("code".to_string());
    meta.email = parsed.email;
    meta.name = parsed.name;
    meta.avatar_url = parsed.avatar_url;
    meta.google_sub = None;
    meta.device_name = device_name;
    meta.linked_at = Some(now.clone());
    meta.last_synced_at = Some(now.clone());
    meta.storage_backend = backend_used;
    meta.sync_notice = None;
    save_meta(app, &meta)?;

    let _ = storage::append_history(
        app,
        HistoryEntry {
            id: storage::new_uid("h-auth"),
            date: now,
            entry_type: "account".to_string(),
            title: "Equipo vinculado con código DTV".to_string(),
            summary: format!(
                "Equipo '{}' vinculado con dtvurquiza.com ({})",
                meta.device_name,
                meta.email.as_deref().unwrap_or("cuenta DTV Urquiza")
            ),
            result: "emerald".to_string(),
            duration_label: "< 1 s".to_string(),
        },
    );

    let status = build_account_status(&meta, &settings);
    emit_auth_changed(app, &status);
    Ok(status)
}

/// Sincroniza el nombre del equipo y las preferencias seleccionadas con `dtvurquiza.com`.
pub async fn sync_account_preferences(app: &AppHandle) -> Result<AccountStatus, String> {
    let settings = storage::load_settings(app)?;
    let mut meta = load_or_init_meta(app, &settings)?;
    if !meta.linked {
        return Err("No hay ninguna cuenta vinculada en este momento.".to_string());
    }

    let secrets = load_secrets(app)?.unwrap_or_default();
    let Some(token) = secrets.device_token else {
        meta.sync_notice = Some(
            "La cuenta está iniciada en local; falta token web de dtvurquiza.com para sincronizar."
                .to_string(),
        );
        save_meta(app, &meta)?;
        let status = build_account_status(&meta, &settings);
        emit_auth_changed(app, &status);
        return Ok(status);
    };

    let api_base = branding::effective_dtv_api_base_url();
    let client = build_http_client()?;
    let payload = serde_json::json!({
        "deviceUuid": meta.device_uuid,
        "deviceName": default_device_name(&settings),
        "appVersion": branding::APP_VERSION,
        "preferences": preferences_snapshot(&settings),
    });

    let resp = client
        .post(format!("{api_base}/api/dtv-care/auth/sync"))
        .bearer_auth(&token)
        .json(&payload)
        .send()
        .await
        .map_err(|e| format!("Error sincronizando preferencias con {api_base}: {e}"))?;

    if !resp.status().is_success() {
        return Err(format!(
            "No se pudieron sincronizar las preferencias (HTTP {}).",
            resp.status().as_u16()
        ));
    }

    let now = storage::format_timestamp_es();
    meta.device_name = default_device_name(&settings);
    meta.last_synced_at = Some(now);
    meta.linked_with_web = true;
    meta.sync_notice = None;
    save_meta(app, &meta)?;

    let status = build_account_status(&meta, &settings);
    emit_auth_changed(app, &status);
    Ok(status)
}

/// Envía el informe técnico enriquecido al área de cliente de `dtvurquiza.com`.
pub async fn send_technical_report(
    app: &AppHandle,
    report_text: &str,
    protection_score: u8,
    smart_level: &str,
    network_label: &str,
    realtime_enabled: bool,
    quarantine_count: usize,
) -> Result<SendReportResult, String> {
    let settings = storage::load_settings(app)?;
    let meta = load_or_init_meta(app, &settings)?;
    if !meta.linked {
        return Err("Vincula primero tu cuenta de Google o código DTV en Ajustes para enviar el informe a tu cuenta."
            .to_string());
    }

    let secrets = load_secrets(app)?.unwrap_or_default();
    let token = secrets.device_token.ok_or_else(|| {
        "Tu sesión actual es solo local porque el endpoint PHP de dtvurquiza.com aún no emitió un token de dispositivo. Sube web-integration/ y vuelve a vincular."
            .to_string()
    })?;

    let api_base = branding::effective_dtv_api_base_url();
    let client = build_http_client()?;
    let payload = serde_json::json!({
        "deviceUuid": meta.device_uuid,
        "deviceName": default_device_name(&settings),
        "appVersion": branding::APP_VERSION,
        "protectionScore": protection_score,
        "smartLevel": smart_level,
        "networkStatus": network_label,
        "realtimeEnabled": realtime_enabled,
        "quarantineCount": quarantine_count,
        "reportText": report_text,
    });

    let resp = client
        .post(format!("{api_base}/api/dtv-care/reports"))
        .bearer_auth(&token)
        .json(&payload)
        .send()
        .await
        .map_err(|e| format!("Error enviando informe técnico a {api_base}: {e}"))?;

    if !resp.status().is_success() {
        let code = resp.status().as_u16();
        let text = resp.text().await.unwrap_or_default();
        return Err(format!(
            "dtvurquiza.com devolvió error al recibir el informe (HTTP {code}): {}",
            security::sanitize_error_snippet(&text, 220)
        ));
    }

    let parsed: DtvWebReportResponse = resp
        .json()
        .await
        .map_err(|e| format!("Respuesta inesperada del servidor de informes: {e}"))?;
    if !parsed.ok {
        return Err(parsed
            .message
            .unwrap_or_else(|| "El servidor no confirmó la recepción del informe.".to_string()));
    }

    let now = storage::format_timestamp_es();
    let _ = storage::append_history(
        app,
        HistoryEntry {
            id: storage::new_uid("h-report"),
            date: now.clone(),
            entry_type: "account".to_string(),
            title: "Informe técnico enviado a dtvurquiza.com".to_string(),
            summary: format!(
                "Informe de '{}' (Puntuación {}/100) guardado en tu cuenta DTV Urquiza",
                meta.device_name, protection_score
            ),
            result: "emerald".to_string(),
            duration_label: "< 1 s".to_string(),
        },
    );

    Ok(SendReportResult {
        sent: true,
        report_id: parsed.report_id,
        message: parsed.message.unwrap_or_else(|| {
            "Informe técnico enviado y guardado en tu cuenta de dtvurquiza.com.".to_string()
        }),
        sent_at: now,
    })
}

/// Cierra la sesión localmente borrando tokens de `keyring` y bóveda cifrada.
pub fn logout_account(app: &AppHandle) -> Result<AccountStatus, String> {
    clear_secrets(app);
    let settings = storage::load_settings(app).unwrap_or_default();
    let mut meta = load_or_init_meta(app, &settings)?;
    meta.linked = false;
    meta.linked_with_web = false;
    meta.provider = None;
    meta.email = None;
    meta.name = None;
    meta.avatar_url = None;
    meta.google_sub = None;
    meta.linked_at = None;
    meta.last_synced_at = None;
    meta.storage_backend = "none".to_string();
    meta.sync_notice = None;
    save_meta(app, &meta)?;

    let status = build_account_status(&meta, &settings);
    emit_auth_changed(app, &status);
    Ok(status)
}

/// Desvincula este equipo tanto en `dtvurquiza.com` (si hay token) como en local.
pub async fn unlink_device(app: &AppHandle) -> Result<AccountStatus, String> {
    let settings = storage::load_settings(app).unwrap_or_default();
    let meta = load_or_init_meta(app, &settings)?;

    if let Ok(Some(secrets)) = load_secrets(app) {
        if let Some(token) = secrets.device_token {
            let api_base = branding::effective_dtv_api_base_url();
            if let Ok(client) = build_http_client() {
                let _ = client
                    .post(format!("{api_base}/api/dtv-care/auth/unlink"))
                    .bearer_auth(&token)
                    .json(&serde_json::json!({ "deviceUuid": meta.device_uuid }))
                    .send()
                    .await;
            }
        }
    }

    let status = logout_account(app)?;
    let _ = storage::append_history(
        app,
        HistoryEntry {
            id: storage::new_uid("h-auth"),
            date: storage::format_timestamp_es(),
            entry_type: "account".to_string(),
            title: "Equipo desvinculado de cuenta DTV".to_string(),
            summary: format!("Se eliminaron las credenciales locales de '{}'", status.device_name),
            result: "amber".to_string(),
            duration_label: "< 1 s".to_string(),
        },
    );
    Ok(status)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn pkce_challenge_matches_rfc7636_s256_vector() {
        // Vector oficial del Apéndice B de RFC 7636
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let expected_challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        assert_eq!(compute_s256_challenge(verifier), expected_challenge);

        let (gen_verifier, gen_challenge, gen_state) =
            generate_pkce_pair().expect("generar par pkce");
        assert_eq!(gen_verifier.len(), 43);
        assert_eq!(gen_challenge, compute_s256_challenge(&gen_verifier));
        assert!(!gen_state.is_empty());
    }

    #[test]
    fn vault_aes256_gcm_roundtrip_and_tamper_detection() {
        let dir = std::env::temp_dir().join(format!(
            "dtv-care-vault-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&dir).expect("crear dir vault");

        let secrets = StoredSecrets {
            device_token: Some("dtv_dev_tok_super_secreto".to_string()),
            google_access_token: Some("ya29.test_access".to_string()),
            google_refresh_token: Some("1//test_refresh".to_string()),
            google_id_token: Some("eyJhbGciOiJSUzI1NiJ9.test".to_string()),
        };

        save_secrets_to_vault_dir(&dir, &secrets).expect("guardar en bóveda cifrada");
        let loaded = load_secrets_from_vault_dir(&dir)
            .expect("leer bóveda")
            .expect("debe existir secreto");
        assert_eq!(loaded, secrets);

        // Verificar que la manipulación del contenido cifrado falla por autenticación GCM.
        let vault_path = dir.join(VAULT_FILE);
        let raw_b64 = fs::read_to_string(&vault_path).expect("leer b64");
        let mut decoded = B64_STD.decode(raw_b64.trim()).expect("decodificar b64");
        let last = decoded.len() - 1;
        decoded[last] ^= 0xff;
        fs::write(&vault_path, B64_STD.encode(decoded)).expect("escribir manipulado");
        assert!(load_secrets_from_vault_dir(&dir).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parses_oauth_callback_and_rejects_mismatched_state() {
        let valid_req = "GET /auth/callback?code=4%2F0AeaYSHTestCode&state=abc123XYZ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
        let code = parse_oauth_callback_request(valid_req, "abc123XYZ").expect("callback válido");
        assert_eq!(code, "4/0AeaYSHTestCode");

        assert!(parse_oauth_callback_request(valid_req, "otro_state").is_err());

        let denied_req = "GET /auth/callback?error=access_denied&state=abc123XYZ HTTP/1.1\r\n\r\n";
        assert!(parse_oauth_callback_request(denied_req, "abc123XYZ").is_err());

        let post_req = "POST /auth/callback?code=abc&state=abc123XYZ HTTP/1.1\r\n\r\n";
        assert!(parse_oauth_callback_request(post_req, "abc123XYZ").is_err());

        let wrong_path = "GET /otro?code=abc&state=abc123XYZ HTTP/1.1\r\n\r\n";
        assert!(parse_oauth_callback_request(wrong_path, "abc123XYZ").is_err());

        let html = build_callback_html(false, "<script>x</script>", "<b>msg</b>");
        assert!(html.contains("&lt;script&gt;x&lt;/script&gt;"));
        assert!(!html.contains("<script>x</script>"));
    }
}
