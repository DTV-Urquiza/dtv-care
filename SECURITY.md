# Política y Auditoría de Seguridad de DTV Care

En **DTV Urquiza S.L.** la seguridad de los equipos de nuestros clientes y la transparencia del código open source son prioritarias. Este documento recoge el estado de soporte, los **hallazgos reales y correcciones aplicadas en la auditoría AppSec de v2.1.0**, el modelo de verificación SHA-256, el aislamiento `.dtvq` y cómo reportar vulnerabilidades.

---

## 1. Versiones con soporte

| Versión | Estado de soporte |
| :--- | :--- |
| `2.1.x` | Soporte activo (blindaje AppSec + verificación SHA-256) |
| `2.0.x` | Solo migración recomendada a `2.1.x` |
| `< 2.0.0` | Sin soporte |

---

## 2. Resumen de la Auditoría AppSec aplicada en v2.1.0

| Área auditada | Hallazgo detectado | Corrección aplicada |
| :--- | :--- | :--- |
| **CSP en Tauri v2** | `tauri.conf.json` tenía `csp: null` y `index.html` contenía un script inline. | Script de tema extraído a `public/theme-init.js` y **CSP estricta** activada (`default-src 'self'; script-src 'self'; connect-src 'self' ipc: ...; object-src 'none'; form-action 'none'; frame-ancestors 'none'`). |
| **Permisos y capacidades** | `capabilities/default.json` incluía `shell:default`, `opener:default` y `dialog:default`; `tauri-plugin-shell` estaba sin usar. | Eliminado `tauri-plugin-shell` de `Cargo.toml`, `package.json` y `lib.rs`. `capabilities/default.json` reducido a `core:default`, `autostart:allow-is-enabled`, `dialog:allow-open`, `notification:default` y `opener:allow-open-url` acotado exactamente a `dtvurquiza.com`, `wa.me/34657914376`, `tel:+34657914376`, `github.com/DTV-Urquiza/dtv-care` y `accounts.google.com`. Validación espejo en `src/services/dtvApi.ts`. |
| **Inyección de comandos / argumentos** | `updater.rs` interpolaba paquetes en `sh -c` (`apt-get`) y usaba `curl`/`powershell` para consultar GitHub; `health.rs` interpolaba rutas en PowerShell y carecía de listas blancas estrictas; `scanner.rs`, `optimizer.rs` y `realtime_shield.rs` no usaban `--` antes de rutas/paquetes. | Creado `src-tauri/src/security.rs` con validadores estrictos (`/dev/sd*`, `/dev/nvme*`, tipos S.M.A.R.T., IDs de paquete, GUIDs, nombres de archivo). PowerShell elevado reescrito con script constante + archivo `.json` hermano y `DTV_PS_FILE`. Linux `apt-get` usa `sh -c '... -- "$@"'` con lista blanca. Separador `--` aplicado en invocaciones. Release API migrada a `reqwest` HTTPS con redirecciones restringidas a GitHub. |
| **Cuarentena, limpieza y permisos Unix** | `quarantine.rs` y `optimizer.rs` no validaban `symlink_metadata()` en todos los puntos ni bloqueaban restaurar sobre rutas del sistema; `storage.rs` no aplicaba permisos privados en Linux. | Validación `assert_regular_non_symlink()` y `has_path_traversal()` antes de mover/borrar/restaurar; bloqueo de rutas del sistema (`validate_restore_destination`, preservando `/run/media/*`); comparación SHA-256 en tiempo constante; permisos privados `0o700` (carpetas) y `0o600` (archivos) en `app_data_dir`, `quarantine/`, `updates/` y `settings.json`. |
| **OAuth 2.0 y redacción de secretos** | El callback local no validaba estrictamente `GET /auth/callback`, no escapaba HTML ni enviaba `nosniff`/CSP; no comparaba `state` en tiempo constante; enviaba `accessToken` innecesario a la API web; errores HTTP podían reflejar fragmentos con tokens. | Validación estricta de método/ruta, `constant_time_eq` en `state`, `escape_html` + cabeceras `X-Content-Type-Options: nosniff` y CSP en la página de callback, eliminación de `accessToken` del POST y `sanitize_error_snippet()` para redactar credenciales. |
| **API PHP (`web-integration/`)** | `dtv-care-auth.php` usaba `tokeninfo` por query string GET, no devolvía HTTP 403 ante orígenes CORS no autorizados, omitía `iat` y no protegía contra secuestro de `google_sub`; `dtv-care-reports.php` no comprobaba que `deviceUuid` coincidiera con el token. | Verificación local **RS256 JWKS** contra `https://www.googleapis.com/oauth2/v3/certs` (caché de 1 h, `openssl_verify`, `hash_equals` en `aud`, validación de `iss`/`exp`/`iat`), CORS estricto con 403, cabeceras de seguridad, protección de `google_sub` y enlace `deviceUuid` verificado. PDO 100 % con sentencias preparadas. |
| **Frontend y dependencias** | Revisión completa de `src/` y `npm audit`. | Sin `dangerouslySetInnerHTML`, `eval`, `new Function` ni `innerHTML`. `npm audit`: **0 vulnerabilidades**. |

---

## 3. Verificación criptográfica SHA-256 de actualizaciones

- `.github/workflows/release.yml` ejecuta el job `publish-checksums` tras compilar todos los instaladores, descargando los artefactos (`.exe`, `.msi`, `.deb`, `.AppImage`) y publicando **`SHA256SUMS.txt`** en la misma Release.
- El módulo `src-tauri/src/updater.rs`:
  1. Solo acepta URLs `https://` de los dominios permitidos (`api.github.com`, `github.com`, `objects.githubusercontent.com`).
  2. Descarga instalador + `SHA256SUMS.txt` en `app_data_dir/updates/` (permisos `0o700`/`0o600`).
  3. Verifica el hash SHA-256 byte a byte; **si no coincide, elimina el instalador al instante y aborta con aviso de seguridad**.
  4. Re-verifica el hash SHA-256 justo antes de ejecutar (mitigación TOCTOU).

---

## 4. Barrera anti-BSOD en Drivers Seguros (`driver_updater.rs`)

- Prohibido descargar controladores de terceros: únicamente fuentes oficiales del SO (Windows Update WHQL / Linux LVFS `fwupdmgr` + repos oficiales).
- Los drivers críticos (GPU/Display, almacenamiento NVMe/SATA/RAID, BIOS/UEFI/Firmware) se bloquean en backend mediante **doble barrera** (requiere tanto el ajuste `technician_unlock_critical_drivers` como el flag explícito del modo técnico).
- En Windows crea obligatoriamente un **Punto de Restauración** (`Checkpoint-Computer`) antes de instalar; si falla, **detiene la instalación**.

---

## 5. Formato de Cuarentena (`.dtvq`) y Convivencia con Windows Defender

- **Cuarentena `.dtvq`:** cabecera mágica `DTVQ` + versión `0x01`, ofuscación XOR en flujo (`0600` en Unix) e inventario atómico `quarantine.json` con hash SHA-256 verificado en restauración. Es un mecanismo de **neutralización y contención**, no cifrado con clave privada frente a administradores locales.
- **Convivencia con Windows Defender:** DTV Care opera en espacio de usuario, no registra drivers `minifilter` ni modifica Windows Security Center.

---

## 6. Cómo reportar una vulnerabilidad

- **No abras un Issue público** con detalles explotables.
- Envía un reporte privado en [GitHub Security Advisories](https://github.com/DTV-Urquiza/dtv-care/security/advisories/new) o contacta con **DTV Urquiza S.L.**:
  - Teléfono: **657 914 376** (`tel:+34657914376`)
  - WhatsApp: [https://wa.me/34657914376](https://wa.me/34657914376)
  - Web: [https://dtvurquiza.com](https://dtvurquiza.com)
  - Dirección: Calle Urquiza, 3, Local 1, 41003, Sevilla
