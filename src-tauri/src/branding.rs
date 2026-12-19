//! Metadatos corporativos, endpoints web y configuración OAuth de DTV Care.
//! Única fuente de verdad en el backend Rust.

use serde::Serialize;

pub const APP_NAME: &str = "DTV Care";
pub const APP_SUBTITLE: &str = "Antivirus y Mantenimiento Inteligente";
pub const APP_VERSION: &str = "2.1.0";
pub const APP_IDENTIFIER: &str = "com.dtvurquiza.dtvcare";
pub const COMPANY_NAME: &str = "DTV Urquiza S.L.";
pub const AUTHOR: &str = "José Guerrero — DTV Urquiza S.L.";
pub const SPECIALTY: &str = "Servicio Técnico de Informática y Electrónica";
pub const ADDRESS: &str = "Calle Urquiza, 3, Local 1, 41003, Sevilla";
pub const WEBSITE_URL: &str = "https://dtvurquiza.com";
pub const PHONE_DISPLAY: &str = "657 914 376";
pub const PHONE_HREF: &str = "tel:+34657914376";
pub const WHATSAPP_URL: &str = "https://wa.me/34657914376";
pub const REPOSITORY_URL: &str = "https://github.com/DTV-Urquiza/dtv-care";
pub const LICENSE: &str = "GNU GPLv3";

/// URL base de la API web de DTV Urquiza (sobrescribible en compilación con `DTV_API_BASE_URL`).
pub const DTV_API_BASE_URL: &str = match option_env!("DTV_API_BASE_URL") {
    Some(url) => url,
    None => "https://dtvurquiza.com",
};

/// Portal web en dtvurquiza.com para generar códigos de vinculación de 6 dígitos.
pub const DTV_LINK_PORTAL_URL: &str = "https://dtvurquiza.com/mi-cuenta/vincular-dtv-care";

/// Client ID OAuth 2.0 Desktop de Google inyectado en tiempo de compilación (opcional).
pub const COMPILE_GOOGLE_CLIENT_ID: Option<&str> = match option_env!("DTV_GOOGLE_CLIENT_ID") {
    Some(val) => Some(val),
    None => option_env!("GOOGLE_CLIENT_ID"),
};

/// Client Secret OAuth opcional para clientes de escritorio si Google Cloud lo requiriese.
pub const COMPILE_GOOGLE_CLIENT_SECRET: Option<&str> = match option_env!("DTV_GOOGLE_CLIENT_SECRET") {
    Some(val) => Some(val),
    None => option_env!("GOOGLE_CLIENT_SECRET"),
};

/// Resuelve el `GOOGLE_CLIENT_ID` efectivo priorizando:
/// 1) Override manual guardado por el administrador/técnico en ajustes,
/// 2) Variable de entorno en tiempo de ejecución (`DTV_GOOGLE_CLIENT_ID` o `GOOGLE_CLIENT_ID`),
/// 3) Valor incrustado en tiempo de compilación.
pub fn effective_google_client_id(custom_override: Option<&str>) -> Option<String> {
    if let Some(val) = custom_override {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }

    for env_key in ["DTV_GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_ID"] {
        if let Ok(val) = std::env::var(env_key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }

    COMPILE_GOOGLE_CLIENT_ID
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Resuelve el `GOOGLE_CLIENT_SECRET` opcional (si fue configurado).
pub fn effective_google_client_secret() -> Option<String> {
    for env_key in ["DTV_GOOGLE_CLIENT_SECRET", "GOOGLE_CLIENT_SECRET"] {
        if let Ok(val) = std::env::var(env_key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }

    COMPILE_GOOGLE_CLIENT_SECRET
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Valida que la URL base de la API web use HTTPS (solo permite loopback HTTP en compilaciones debug).
pub fn is_allowed_api_base_url(url: &str) -> bool {
    let trimmed = url.trim().trim_end_matches('/');
    if trimmed.starts_with("https://") && !trimmed.contains('@') && trimmed.len() > 8 {
        return true;
    }
    #[cfg(debug_assertions)]
    {
        if trimmed.starts_with("http://127.0.0.1") || trimmed.starts_with("http://localhost") {
            return true;
        }
    }
    false
}

/// Resuelve la URL base de la API web (permite override en pruebas locales mediante `DTV_API_BASE_URL`).
pub fn effective_dtv_api_base_url() -> String {
    if let Ok(val) = std::env::var("DTV_API_BASE_URL") {
        let trimmed = val.trim().trim_end_matches('/');
        if !trimmed.is_empty() && is_allowed_api_base_url(trimmed) {
            return trimmed.to_string();
        }
    }
    let compiled = DTV_API_BASE_URL.trim_end_matches('/');
    if is_allowed_api_base_url(compiled) {
        compiled.to_string()
    } else {
        "https://dtvurquiza.com".to_string()
    }
}

/// Estructura serializable con la identidad corporativa de la aplicación.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BrandingInfo {
    pub app_name: &'static str,
    pub subtitle: &'static str,
    pub version: &'static str,
    pub identifier: &'static str,
    pub company: &'static str,
    pub author: &'static str,
    pub specialty: &'static str,
    pub address: &'static str,
    pub website: &'static str,
    pub phone_display: &'static str,
    pub phone_href: &'static str,
    pub whatsapp: &'static str,
    pub repository: &'static str,
    pub license: &'static str,
    pub dtv_api_base_url: &'static str,
    pub dtv_link_portal_url: &'static str,
    pub google_client_id_configured: bool,
}

/// Devuelve los metadatos corporativos vigentes para su uso en el backend o IPC.
pub fn get_branding() -> BrandingInfo {
    BrandingInfo {
        app_name: APP_NAME,
        subtitle: APP_SUBTITLE,
        version: APP_VERSION,
        identifier: APP_IDENTIFIER,
        company: COMPANY_NAME,
        author: AUTHOR,
        specialty: SPECIALTY,
        address: ADDRESS,
        website: WEBSITE_URL,
        phone_display: PHONE_DISPLAY,
        phone_href: PHONE_HREF,
        whatsapp: WHATSAPP_URL,
        repository: REPOSITORY_URL,
        license: LICENSE,
        dtv_api_base_url: DTV_API_BASE_URL,
        dtv_link_portal_url: DTV_LINK_PORTAL_URL,
        google_client_id_configured: effective_google_client_id(None).is_some(),
    }
}
