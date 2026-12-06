<p align="center">
  <img src="assets/logo.png" alt="Logotipo oficial de DTV Urquiza S.L. — DTV Care" width="144" height="144" />
</p>

<h1 align="center">DTV Care</h1>

<p align="center">
  <strong>Antivirus y Mantenimiento Inteligente</strong><br />
  Protección preventiva con ClamAV, diagnóstico físico de discos S.M.A.R.T., limpieza segura y actualización de programas para Windows y Linux — <strong>100 % procesado en local</strong>.
</p>

<p align="center">
  <a href="https://github.com/DTV-Urquiza/dtv-care/releases"><img src="https://img.shields.io/badge/versión-v1.2.0-10b981?style=for-the-badge" alt="Versión v1.2.0" /></a>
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
| **Inicio** | Semáforo doble (*Seguridad* y *Salud del equipo*), métricas en vivo de CPU, RAM, discos y **Revisión Completa en 1 Clic** (escaneo rápido + S.M.A.R.T. + cálculo de temporales), más estado de dependencias nativas. | `sysinfo` · Eventos Tauri v2 |
| **Antivirus** | Análisis **Rápido**, **Completo** y **Personalizado** (con selector nativo y *drag & drop* de archivos/carpetas), progreso y registro técnico en vivo, cancelación inmediata, actualización de firmas y **Escudo USB** automático. | `clamscan` · `freshclam` · `usb_monitor` |
| **Cuarentena (`.dtvq`)** | Aislamiento seguro de archivos detectados en formato `.dtvq` (cabecera `DTVQ` + ofuscación XOR en flujo + hash SHA-256), con restauración verificada o eliminación definitiva. | `quarantine.rs` · `sha2` |
| **Doctor PC** | Lectura física de discos **NVMe / SATA SSD / HDD** (temperatura, horas de encendido, desgaste, sectores reasignados/pendientes e incorregibles) con re-lanzamiento elevado (UAC / `pkexec`), **Limpieza Segura en 2 Pasos** y **Actualizador de Programas**. | `smartctl -a -j` · `winget` / `apt` / `dnf` / `flatpak` |
| **Historial** | Registro cronológico persistente (hasta 200 eventos) con filtros por categoría (*Escaneos*, *Limpiezas*, *Actualizaciones*) y buscador instantáneo. | `history.json` (escritura atómica) |
| **Ajustes y Soporte SAT** | Modo oscuro/claro persistente, interruptores de **Escudo USB** y **Minimizar a bandeja**, comprobador de nuevas versiones en GitHub Releases, **Prueba segura EICAR**, modal de soporte directo y exportación de **Informe para el Técnico (`.txt`)**. | `branding.rs` · `tauri-plugin-dialog` |

---

## Arquitectura resumida

```text
┌───────────────────────────────────────────────────────────────────────────┐
│                         Frontend (React 19 + TS + Tailwind v4)            │
│  Inicio · Antivirus · Doctor PC · Cuarentena · Historial · Ajustes        │
└──────────────────────────────────┬────────────────────────────────────────┘
                                   │ IPC + Eventos en tiempo real (Tauri v2)
┌──────────────────────────────────▼────────────────────────────────────────┐
│                       Backend Nativo (Rust + Tokio)                       │
│  commands.rs · scanner.rs · quarantine.rs · health.rs · optimizer.rs      │
│  updater.rs  · usb_monitor.rs · storage.rs (JSON atómico) · System Tray   │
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
- **Linux (Fedora / RHEL — paquete `.rpm`):** incluye automáticamente como dependencias `clamav`, `clamav-freshclam` y `smartmontools` (`sudo dnf install ./DTV.Care_1.2.0_x86_64.rpm`).
- **Linux (Ubuntu / Debian / Mint — paquete `.deb`):** haz doble clic en el archivo `.deb` e instálalo desde tu tienda o gestor gráfico de software; declara automáticamente `clamav`, `clamav-freshclam` y `smartmontools` como dependencias.
- **Linux (universal — `.AppImage`):** dale permisos de ejecución y ábrelo; si faltan `clamav`, `clamav-freshclam` o `smartmontools`, pulsa **"Instalar componentes automáticamente"** en **Inicio** (pedirá tu contraseña en ventana gráfica con `pkexec`, sin terminal).
- **Acuerdo de Licencia y Privacidad 100 % Local:** al abrir la app por primera vez solicita aceptar el acuerdo gratuito **GNU GPLv3** y muestra las únicas conexiones transparentes (firmas ClamAV, comprobación de versión en GitHub y enlaces abiertos manualmente por el usuario). No envía telemetría ni sube archivos.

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

## Documentación y Wiki

Toda la documentación ampliada —guía de instalación, explicación paso a paso de cada módulo, arquitectura interna, solución de problemas y preguntas frecuentes— está disponible en la **[Wiki oficial de DTV Care](https://github.com/DTV-Urquiza/dtv-care/wiki)**:

- [Instalación y Primeros Pasos](https://github.com/DTV-Urquiza/dtv-care/wiki/Instalacion-y-Primeros-Pasos)
- [Guía de Módulos](https://github.com/DTV-Urquiza/dtv-care/wiki/Guia-de-Modulos)
- [Arquitectura Técnica](https://github.com/DTV-Urquiza/dtv-care/wiki/Arquitectura-Tecnica)
- [Compilación y Desarrollo](https://github.com/DTV-Urquiza/dtv-care/wiki/Compilacion-y-Desarrollo)
- [Preguntas Frecuentes y Soporte](https://github.com/DTV-Urquiza/dtv-care/wiki/Preguntas-Frecuentes-y-Soporte)

---

## Seguridad y Licencia

- Lee [SECURITY.md](SECURITY.md) para conocer cómo convive DTV Care con **Microsoft Windows Defender**, cómo funciona el formato de aislamiento **`.dtvq`** y cómo reportar vulnerabilidades.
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
