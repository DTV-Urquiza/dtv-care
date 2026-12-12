<p align="center">
  <img src="assets/logo.png" alt="Logotipo oficial de DTV Urquiza S.L. — DTV Care" width="144" height="144" />
</p>

<h1 align="center">DTV Care</h1>

<p align="center">
  <strong>Antivirus y Mantenimiento Inteligente</strong><br />
  Protección en tiempo real con ClamAV, diagnóstico físico de discos S.M.A.R.T., limpieza segura, red, programas de inicio y cuenta DTV opcional para Windows y Linux — <strong>toda la protección se procesa 100 % en local</strong>.
</p>

<p align="center">
  <a href="https://github.com/DTV-Urquiza/dtv-care/releases"><img src="https://img.shields.io/badge/versión-v2.0.0-10b981?style=for-the-badge" alt="Versión v2.0.0" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/licencia-GNU%20GPLv3-0f172a?style=for-the-badge&logo=gnu&logoColor=white" alt="Licencia GNU GPLv3" /></a>
  <a href="https://v2.tauri.app/"><img src="https://img.shields.io/badge/Tauri-v2-24c8db?style=for-the-badge&logo=tauri&logoColor=white" alt="Tauri v2" /></a>
  <a href="https://www.rust-lang.org/"><img src="https://img.shields.io/badge/Rust-2021-ea580c?style=for-the-badge&logo=rust&logoColor=white" alt="Rust" /></a>
  <a href="https://react.dev/"><img src="https://img.shields.io/badge/React-19-0284c7?style=for-the-badge&logo=react&logoColor=white" alt="React" /></a>
  <img src="https://img.shields.io/badge/privacidad-100%25%20Local-059669?style=for-the-badge" alt="Privacidad 100% Local" />
  <img src="https://img.shields.io/badge/plataforma-Windows%20%26%20Linux-334155?style=for-the-badge" alt="Windows & Linux" />
</p>

---

**DTV Care** es una aplicación de escritorio gratuita y de código abierto (**GNU GPLv3**) desarrollada por **DTV Urquiza S.L.** (*Servicio Técnico de Informática y Electrónica*, Sevilla). Combina un lenguaje claro y semáforos visuales comprensibles para cualquier usuario con motores reales de auditoría de seguridad y salud de hardware.

## Funciones principales

| Módulo | Capacidades clave | Motor / Tecnología |
| :--- | :--- | :--- |
| **Inicio** | **Puntuación de Protección (0–100)**, interruptor rápido del **Escudo en Tiempo Real**, resumen S.M.A.R.T., métricas en vivo y **Revisión Completa en 1 Clic**. | `health.rs` · `sysinfo` |
| **Antivirus** | Tarjeta del **Escudo en Tiempo Real** (carpetas vigiladas, contadores en vivo) y análisis **Rápido**, **Completo** y **Personalizado** con *drag & drop*, progreso y cancelación inmediata. | `notify` · `clamscan` · `clamdscan` · `freshclam` |
| **Escudo en Tiempo Real** | Vigila Descargas, Escritorio, carpetas propias y USB por eventos del SO; *debounce* de 1,5 s, cola única, exclusiones, cuarentena `.dtvq` automática o solo aviso. Convive con Windows Defender. | `realtime_shield.rs` · `usb_monitor.rs` |
| **Cuarentena (`.dtvq`)** | Aislamiento reversible con cabecera `DTVQ`, ofuscación XOR y hash SHA-256; restauración verificada o borrado definitivo. | `quarantine.rs` · `sha2` |
| **Doctor PC** | 5 pestañas: **Discos S.M.A.R.T.**, **Limpieza Segura** (incluye cachés de instaladores y contador histórico), **Actualizador**, **Inicio del PC** y **Red y Seguridad** (semáforo Óptima / Lenta / Sin conexión y auditoría 0–100). | `smartctl` · `startup_manager.rs` · `network_diag.rs` |
| **Historial** | Registro persistente con filtros (escaneos, limpiezas, tiempo real, cuenta…). | `history.json` |
| **Ajustes** | 4 pestañas: *Cuenta y Vinculación*, *Protección en Tiempo Real*, *General y Apariencia* (Claro / Oscuro / Sistema, inicio automático, bandeja) y *Motor y Mantenimiento*. | `tauri-plugin-autostart` |
| **Cuenta DTV (opcional)** | «Continuar con Google» (OAuth 2.0 + PKCE), vinculación con `dtvurquiza.com`, envío del informe técnico a tu cuenta. Tokens en el llavero del sistema. | `auth.rs` · `keyring` · [`web-integration/`](web-integration/) |

---

## Arquitectura resumida

```text
┌───────────────────────────────────────────────────────────────────────────┐
│                         Frontend (React 19 + TS + Tailwind v4)            │
│  Inicio · Antivirus · Doctor PC · Cuarentena · Historial · Ajustes        │
│  Tema Claro/Oscuro/Sistema · Eventos en vivo del Escudo y de la cuenta    │
└──────────────────────────────────┬────────────────────────────────────────┘
                                   │ IPC + Eventos en tiempo real (Tauri v2)
┌──────────────────────────────────▼────────────────────────────────────────┐
│                       Backend Nativo (Rust + Tokio)                       │
│  commands.rs · scanner.rs · quarantine.rs · health.rs · optimizer.rs      │
│  realtime_shield.rs · startup_manager.rs · network_diag.rs · auth.rs      │
│  updater.rs · usb_monitor.rs · storage.rs (JSON atómico) · System Tray    │
└───────────────┬──────────────────┬──────────────────┬─────────────────────┘
                │                  │                  │
        ┌───────▼───────┐  ┌───────▼───────┐  ┌───────▼────────┐
        │   ClamAV      │  │ smartmontools │  │ Gestores OS    │
        │ clamscan      │  │ smartctl      │  │ winget / apt / │
        │ freshclam     │  │ (S.M.A.R.T.)  │  │ dnf / flatpak  │
        └───────────────┘  └───────────────┘  └────────────────┘
```

- **Resolución inteligente de binarios (`updater.rs`):** busca primero en `resource_dir/bin/` (binarios portátiles empaquetados en el instalador Windows) y, como respaldo o en Linux, en el `PATH` del sistema.
- **Almacenamiento local sin telemetría:** toda la configuración (`settings.json`), historial (`history.json`), inventario de cuarentena (`quarantine.json`), firmas (`clamav-db/`) y archivos aislados (`quarantine/*.dtvq`) permanecen exclusivamente en el equipo del usuario.

---

## Instalación

### Usuarios finales (Instaladores oficiales)

Descarga el instalador correspondiente a tu sistema operativo desde la página de [Releases en GitHub](https://github.com/DTV-Urquiza/dtv-care/releases):

- **Windows 10 / 11 (x64):** descarga el instalador `.exe` (NSIS) o `.msi`. Incluye integrados de serie los binarios portátiles oficiales de **ClamAV** (`clamscan.exe`, `freshclam.exe` + DLLs) y **`smartctl.exe`**, sin instalar nada adicional.
- **Linux (Fedora / RHEL — paquete `.rpm`):** incluye automáticamente como dependencias `clamav`, `clamav-freshclam` y `smartmontools` (`sudo dnf install ./DTV.Care-2.0.0-1.x86_64.rpm`).
- **Linux (Ubuntu / Debian / Mint — paquete `.deb`):** haz doble clic en el archivo `.deb` e instálalo desde tu tienda o gestor gráfico de software; declara automáticamente `clamav`, `clamav-freshclam` y `smartmontools` como dependencias.
- **Linux (universal — `.AppImage`):** dale permisos de ejecución y ábrelo; si faltan `clamav`, `clamav-freshclam` o `smartmontools`, pulsa **"Instalar componentes automáticamente"** en **Inicio** (pedirá tu contraseña en ventana gráfica con `pkexec`, sin terminal).
- **Acuerdo de Licencia y Privacidad 100 % Local:** al abrir la app por primera vez solicita aceptar el acuerdo gratuito **GNU GPLv3** y muestra las únicas conexiones transparentes (firmas ClamAV, comprobación de versión en GitHub y enlaces abiertos manualmente por el usuario). No envía telemetría ni sube archivos. Tras aceptar, DTV Care se configura para arrancar con el equipo, de forma minimizada en la bandeja (puedes cambiarlo en Ajustes).

### Compilación desde el código fuente

Consulta los requisitos y pasos detallados en [CONTRIBUTING.md](CONTRIBUTING.md) o en la Wiki. De forma resumida:

```bash
# 1. Instalar dependencias frontend
npm ci

# 2. (Solo Windows o empaquetado portátil Windows) Descargar clamscan, freshclam y smartctl.exe
pwsh -ExecutionPolicy Bypass -File ./scripts/fetch-win-bins.ps1

# 3. Ejecutar en modo desarrollo o generar paquete instalable
npm run tauri dev
npm run tauri build
```

---

## Cuenta de Google y `dtvurquiza.com` (opcional)

Iniciar sesión es **totalmente opcional**: ninguna función de protección lo necesita. Si lo haces, DTV Care abre tu navegador (OAuth 2.0 + PKCE con callback local `127.0.0.1`), vincula el equipo con tu cuenta de cliente y te permite enviar el informe técnico al taller con un clic. El kit para publicar el lado web (SQL, endpoints PHP 8 y guía paso a paso) está en [`web-integration/`](web-integration/SETUP_GOOGLE_DTV_WEB.md).

Para compilar con tu propio Client ID de Google: `DTV_GOOGLE_CLIENT_ID=xxxx.apps.googleusercontent.com npm run tauri build`.

---

## Documentación y Wiki

Toda la documentación ampliada —guía de instalación, explicación paso a paso de cada módulo, arquitectura interna, solución de problemas y preguntas frecuentes— está disponible en la **[Wiki oficial de DTV Care](https://github.com/DTV-Urquiza/dtv-care/wiki)**:

- [Instalación y Primeros Pasos](https://github.com/DTV-Urquiza/dtv-care/wiki/Instalacion-y-Primeros-Pasos)
- [Guía de Módulos](https://github.com/DTV-Urquiza/dtv-care/wiki/Guia-de-Modulos)
- [Arquitectura Técnica](https://github.com/DTV-Urquiza/dtv-care/wiki/Arquitectura-Tecnica)
- [Compilación y Desarrollo](https://github.com/DTV-Urquiza/dtv-care/wiki/Compilacion-y-Desarrollo)
- [Protección en Tiempo Real y Exclusiones](https://github.com/DTV-Urquiza/dtv-care/wiki/Proteccion-en-Tiempo-Real-y-Exclusiones)
- [Cuenta de Google y Vinculación con DTV Web](https://github.com/DTV-Urquiza/dtv-care/wiki/Cuenta-Google-y-Vinculacion-DTV-Web)
- [Preguntas Frecuentes y Soporte](https://github.com/DTV-Urquiza/dtv-care/wiki/Preguntas-Frecuentes-y-Soporte)

---

## Seguridad y Licencia

- Lee [SECURITY.md](SECURITY.md) para conocer cómo convive DTV Care con **Microsoft Windows Defender**, cómo funciona el Escudo en Tiempo Real, el formato de aislamiento **`.dtvq`**, el almacenamiento de sesión con OAuth PKCE y `keyring` y cómo reportar vulnerabilidades.
- Proyecto distribuido bajo licencia **[GNU General Public License v3.0 (GPLv3)](LICENSE)**.

---

## DTV Urquiza S.L. — Soporte Técnico en Sevilla

<p>
  <strong>DTV Urquiza S.L.</strong> · <em>Servicio Técnico de Informática y Electrónica</em><br />
  Dirección del taller: <strong>Calle Urquiza, 3, Local 1, 41003, Sevilla</strong><br />
  Web oficial: <a href="https://dtvurquiza.com">https://dtvurquiza.com</a><br />
  Atención directa por WhatsApp: <a href="https://wa.me/34657914376">https://wa.me/34657914376</a><br />
  Autor: <strong>José Guerrero — DTV Urquiza S.L.</strong>
</p>
