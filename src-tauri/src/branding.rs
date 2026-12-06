//! Metadatos corporativos y de marca de DTV Care.
//! Única fuente de verdad en el backend Rust.

use serde::Serialize;

pub const APP_NAME: &str = "DTV Care";
pub const APP_SUBTITLE: &str = "Antivirus y Mantenimiento Inteligente";
pub const APP_VERSION: &str = "1.1.0";
pub const APP_IDENTIFIER: &str = "com.dtvurquiza.dtvcare";
pub const COMPANY_NAME: &str = "DTV Urquiza S.L.";
pub const AUTHOR: &str = "José Guerrero — DTV Urquiza S.L.";
pub const SPECIALTY: &str = "Servicio Técnico de Informática y Electrónica";
pub const ADDRESS: &str = "Calle Urquiza, 3, Local 1, 41003, Sevilla";
pub const WEBSITE_URL: &str = "https://dtvurquiza.com";
pub const WHATSAPP_URL: &str = "https://wa.me/34657914376";
pub const REPOSITORY_URL: &str = "https://github.com/DTV-Urquiza/dtv-care";
pub const LICENSE: &str = "GNU GPLv3";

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
    pub whatsapp: &'static str,
    pub repository: &'static str,
    pub license: &'static str,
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
        whatsapp: WHATSAPP_URL,
        repository: REPOSITORY_URL,
        license: LICENSE,
    }
}
