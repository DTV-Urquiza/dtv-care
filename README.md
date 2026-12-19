<p align="center">
  <img src="assets/logo.png" alt="Logotipo oficial de DTV Urquiza S.L. — DTV Care" width="144" height="144" />
</p>

<h1 align="center">DTV Care</h1>

<p align="center">
  <strong>Antivirus y Mantenimiento Inteligente</strong><br />
  Protección automática cero configuración, verificación criptográfica SHA-256, Drivers Seguros anti-pantallazos azules y chequeo completo de hardware para Windows y Linux — <strong>100 % procesado en local</strong>.
</p>

<p align="center">
  <a href="https://github.com/DTV-Urquiza/dtv-care/releases"><img src="https://img.shields.io/badge/versión-v2.1.0-2563eb?style=for-the-badge" alt="Versión v2.1.0" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/licencia-GNU%20GPLv3-0f172a?style=for-the-badge&logo=gnu&logoColor=white" alt="Licencia GNU GPLv3" /></a>
  <a href="https://v2.tauri.app/"><img src="https://img.shields.io/badge/Tauri-v2-24c8db?style=for-the-badge&logo=tauri&logoColor=white" alt="Tauri v2" /></a>
  <a href="https://www.rust-lang.org/"><img src="https://img.shields.io/badge/Rust-2021-ea580c?style=for-the-badge&logo=rust&logoColor=white" alt="Rust" /></a>
  <a href="https://react.dev/"><img src="https://img.shields.io/badge/React-19-0284c7?style=for-the-badge&logo=react&logoColor=white" alt="React" /></a>
  <img src="https://img.shields.io/badge/seguridad-SHA--256%20%2B%20AppSec-059669?style=for-the-badge" alt="SHA-256 + AppSec" />
  <img src="https://img.shields.io/badge/plataforma-Windows%20%26%20Linux-334155?style=for-the-badge" alt="Windows & Linux" />
</p>

---

**DTV Care** es una aplicación de escritorio gratuita y de código abierto (**GNU GPLv3**) desarrollada por **DTV Urquiza S.L.** (*Servicio Técnico de Informática y Electrónica*, Sevilla · **Tel. 657 914 376**). Ofrece una interfaz de nivel comercial (Modo Claro por defecto + Modo Oscuro) pensada para clientes no técnicos, blindada en seguridad y lista para funcionar en **Piloto Automático**.

## Novedades clave en v2.1.0

| Pilar | Capacidades principales | Motor / Módulo |
| :--- | :--- | :--- |
| **Inicio** | Medidor circular animado de **Puntuación de Protección (0–100)**, pastilla de **Piloto Automático**, **Revisión Inteligente en 1 Clic** (stepper visual de 4 fases), cuadrícula Bento 2×3 y alerta directa con teléfono **`657 914 376`**. | `commands.rs` · `health.rs` |
| **Protección** | **Escudo en Tiempo Real cero configuración** (Escritorio, Descargas, Documentos, Imágenes, Vídeos, discos secundarios y USB con auto-escaneo en caliente y degradación segura ante límite `inotify`), análisis Rápido / Completo / Personalizado y *drag & drop*. | `realtime_shield.rs` · `usb_monitor.rs` · `scanner.rs` |
| **Mantenimiento y Hardware** | 6 sub-pestañas modernas: **Chequeo de Hardware** (CPU/WHEA, RAM con test seguro de 64 MB, Discos, Batería, Temperaturas, GPU, Periféricos + prueba de altavoces), **Discos (Salud)** S.M.A.R.T., **Drivers Seguros** (anti-BSOD, solo fuentes oficiales WHQL / LVFS + Punto de Restauración obligatorio), **Limpieza y Programas**, **Inicio del PC** y **Red y Seguridad**. | `hardware_check.rs` · `driver_updater.rs` · `optimizer.rs` |
| **Actividad y Cuarentena** | Registro cronológico con filtros (incluyendo mantenimiento semanal, hardware y drivers) y bóveda de cuarentena reversible **`.dtvq`**. | `quarantine.rs` · `storage.rs` |
| **Ajustes** | 4 controles cotidianos (*Piloto Automático*, *Actualizaciones automáticas SHA-256*, *Tema Claro/Oscuro/Sistema* y *Cuenta Google / dtvurquiza.com*) + bloque desplegable cerrado por defecto **«Opciones avanzadas (para técnicos)»**. | `updater.rs` · `auth.rs` |

---

## Actualización automática verificada por SHA-256

- Cada Release publica **`SHA256SUMS.txt`** generado automáticamente en GitHub Actions con los hashes SHA-256 de `.exe`, `.msi`, `.deb` y `.AppImage`.
- DTV Care comprueba GitHub Releases por HTTPS cada **12 horas** (tras 45 s al arrancar), descarga instalador + `SHA256SUMS.txt` solo desde dominios oficiales de GitHub y **verifica el SHA-256 byte a byte antes de ejecutar nada** (si no coincide, borra el archivo y bloquea la instalación).
- Las firmas de ClamAV se actualizan silenciosamente cada **6 horas** (tras 30 s) y el mantenimiento semanal seguro actualiza `winget` / `flatpak` y limpia temporales cada 7 días.

---

## Instalación

Descarga el instalador oficial desde [GitHub Releases](https://github.com/DTV-Urquiza/dtv-care/releases) y verifica su integridad con `SHA256SUMS.txt`:

- **Windows 10 / 11 (x64):** `.exe` (NSIS, soporta autoactualización silenciosa `/S`) o `.msi` con ClamAV portátil y `smartctl.exe` integrados.
- **Linux (Fedora / RHEL — `.rpm`):** `sudo dnf install "./DTV Care-2.1.0-1.x86_64.rpm"` (declara `clamav`, `clamav-freshclam` y `smartmontools`).
- **Linux (Ubuntu / Debian / Mint — `.deb`):** instalable con doble clic; actualización en 1 clic vía `pkexec apt-get install`.
- **Linux (universal — `.AppImage`):** actualización atómica con copia de respaldo `.bak`.

---

## Blindaje de Seguridad (AppSec)

Consulta [SECURITY.md](SECURITY.md) para ver el detalle completo de la auditoría aplicada en `v2.1.0`:
- Content Security Policy (**CSP**) estricta en Tauri v2 y `capabilities/default.json` mínimo sin `tauri-plugin-shell`.
- Cero inyección de comandos o argumentos (`--` y validadores estrictos en `security.rs`, PowerShell sin interpolación de rutas).
- Protección contra *path traversal*, *symlinks* / TOCTOU y restauración sobre rutas del sistema; permisos Unix privados `0o700` / `0o600`.
- OAuth 2.0 PKCE `S256` con comparación en tiempo constante de `state`, escape HTML en callback y verificación criptográfica **RS256 JWKS** en `web-integration/`.
- `npm audit`: **0 vulnerabilidades**.

---

## Documentación y Wiki

Consulta la **[Wiki oficial de DTV Care](https://github.com/DTV-Urquiza/dtv-care/wiki)**:
- [Inicio](https://github.com/DTV-Urquiza/dtv-care/wiki/Home)
- [Guía de Módulos](https://github.com/DTV-Urquiza/dtv-care/wiki/Guia-de-Modulos)
- [Protección en Tiempo Real y Exclusiones](https://github.com/DTV-Urquiza/dtv-care/wiki/Proteccion-en-Tiempo-Real-y-Exclusiones)
- [Instalación y Primeros Pasos](https://github.com/DTV-Urquiza/dtv-care/wiki/Instalacion-y-Primeros-Pasos)
- [Arquitectura Técnica](https://github.com/DTV-Urquiza/dtv-care/wiki/Arquitectura-Tecnica)
- [Cuenta de Google y Vinculación con DTV Web](https://github.com/DTV-Urquiza/dtv-care/wiki/Cuenta-Google-y-Vinculacion-DTV-Web)
- [Preguntas Frecuentes y Soporte](https://github.com/DTV-Urquiza/dtv-care/wiki/Preguntas-Frecuentes-y-Soporte)

---

## DTV Urquiza S.L. — Soporte Técnico en Sevilla

- **Dirección:** Calle Urquiza, 3, Local 1, 41003, Sevilla
- **Teléfono directo:** **657 914 376** (`tel:+34657914376`)
- **WhatsApp:** [https://wa.me/34657914376](https://wa.me/34657914376)
- **Web oficial:** [https://dtvurquiza.com](https://dtvurquiza.com)
- **Autor:** José Guerrero — DTV Urquiza S.L. · Licencia **GNU GPLv3**
