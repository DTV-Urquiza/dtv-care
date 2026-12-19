# Historial de cambios (Changelog)

Todos los cambios relevantes de **DTV Care** se documentan en este archivo.
El formato sigue la especificación [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/) y este proyecto utiliza [Versionado Semántico (SemVer)](https://semver.org/lang/es/).

## [2.1.0] - 2026-12-19

### Seguridad (Auditoría y Blindaje AppSec)
- **CSP estricta** activada en `src-tauri/tauri.conf.json` (script de tema movido a `public/theme-init.js`).
- **Mínimo privilegio en Tauri v2:** eliminado `tauri-plugin-shell` (sin uso) y restringido `src-tauri/capabilities/default.json` exclusivamente a permisos mínimos y lista blanca exacta de URLs en `opener:allow-open-url` (reflejada también en `src/services/dtvApi.ts`).
- **Nuevo módulo `src-tauri/src/security.rs`:** validadores estrictos contra *command/argument injection* (dispositivos `/dev/sd*`, `/dev/nvme*`, tipos S.M.A.R.T., IDs de paquete, GUIDs, nombres de archivo), *path traversal*, *symlinks*/TOCTOU, protección de rutas del sistema al restaurar cuarentena, permisos Unix `0o700`/`0o600`, comparación en tiempo constante, escape HTML y redacción de tokens en errores.
- **Hardening de `health.rs`, `updater.rs`, `scanner.rs`, `optimizer.rs`, `realtime_shield.rs`, `quarantine.rs`, `startup_manager.rs` y `storage.rs`:** eliminada toda interpolación en `sh -c` y PowerShell, añadido separador `--` antes de rutas/paquetes, y reemplazo de `curl`/`powershell` por cliente `reqwest` HTTPS con política de redirecciones restringida a dominios de GitHub.
- **OAuth y `web-integration/`:** callback estricto `GET /auth/callback` con `state` en tiempo constante, escape HTML y cabeceras `nosniff`/CSP; eliminado `accessToken` innecesario del POST; verificación criptográfica **RS256 JWKS** de Google en `dtv-care-auth.php` con caché de 1 h, prevención de secuestro de cuenta por `google_sub`, validación de `deviceUuid` en `dtv-care-reports.php` y CORS estricto (HTTP 403 ante orígenes no autorizados).
- **`npm audit`:** 0 vulnerabilidades. Detalle completo en `SECURITY.md`.

### Añadido
- **Actualización 100 % automática verificada por SHA-256 (`updater.rs` + `release.yml`):** generación automática de `SHA256SUMS.txt` en cada release, comprobación cada 12 h (45 s tras arrancar), verificación SHA-256 byte a byte (borrando el archivo si falla), autoactualización silenciosa NSIS `/S` en Windows, `pkexec dnf/apt install` o reemplazo atómico `.AppImage` con `.bak` en Linux.
- **Piloto Automático:** firmas ClamAV cada 6 h (30 s tras arrancar) y mantenimiento semanal seguro (`winget upgrade --all` / `flatpak update -y` + limpieza temporal).
- **Escudo en Tiempo Real cero configuración (`realtime_shield.rs` + `usb_monitor.rs`):** vigila automáticamente Escritorio, Descargas, Documentos, Imágenes, Vídeos, particiones secundarias y USB en caliente (con auto-escaneo y degradación segura ante límite `inotify`, preservando `/run/media/*`).
- **Drivers Seguros anti-BSOD (`driver_updater.rs`):** fuentes oficiales exclusivamente (Windows Update WHQL / Linux LVFS `fwupdmgr` + repos). Bloqueo por doble barrera de drivers críticos (GPU, NVMe/SATA/RAID, BIOS/UEFI). Punto de Restauración obligatorio previo en Windows (aborta si falla) y botón para abrir `rstrui.exe`.
- **Chequeo Completo de Hardware (`hardware_check.rs`):** 7 bloques (CPU/WHEA, RAM con test seguro de 64 MB, Discos S.M.A.R.T. + espacio < 10 %, Batería real o aviso neutral de sobremesa, Temperaturas > 80 °C / > 90 °C, GPU y Periféricos con prueba de altavoces Web Audio) y tarjeta CTA con teléfono `657 914 376`, WhatsApp pre-rellenado e informe `.txt`.
- **Teléfono corporativo `657 914 376` (`tel:+34657914376`)** integrado en branding, barra superior, modal de soporte, alertas de hardware/drivers e informes `.txt`.
- **Tests unitarios:** ampliados a 50 tests en Rust cubriendo SHA-256, anti-command-injection, anti-path-traversal, barrera anti-BSOD, hardware/batería/temperaturas/RAM, WhatsApp y selección automática de unidades.

### Cambiado
- **Rediseño integral de interfaz (estándar comercial):** 5 pilares (*Inicio*, *Protección*, *Mantenimiento y Hardware*, *Actividad y Cuarentena*, *Ajustes*), barra superior contextual con pastilla de Piloto Automático y ayuda directa, medidor circular animado, stepper de 4 fases en Revisión Inteligente, cuadrícula Bento y Ajustes simplificados con bloque desplegable *«Opciones avanzadas (para técnicos)»*.

## [2.0.0] - 2026-12-12

### Añadido
- **Escudo en Tiempo Real (`realtime_shield.rs`):** vigilancia por eventos del sistema (`notify`, sin polling) de Descargas, Escritorio, carpetas adicionales y unidades USB recién conectadas. Ignora descargas incompletas (`.crdownload`, `.part`, `.tmp`, `.download`), archivos de más de 50 MB y las **Exclusiones** del usuario; *debounce* de 1,5 s y cola asíncrona única con `clamdscan --fdpass` (si `clamd` responde a `--ping 1`) o `clamscan` con baja prioridad. Notificación nativa, evento a la interfaz, historial y acción configurable: **cuarentena `.dtvq`** (por defecto) o **solo avisar**. Estadísticas en vivo. Nunca modifica Windows Security Center ni Defender.
- **Inicio automático (`tauri-plugin-autostart`)** y ajuste *Iniciar minimizado*: arranque silencioso con `--minimized` en la bandeja, con menú de estado del Escudo, Abrir, Revisión Rápida, Pausar/Reanudar y Salir.
- **Programas al inicio (`startup_manager.rs`):** lectura y activación/desactivación de entradas de usuario (`HKCU\...\Run`, carpeta Inicio y `StartupApproved` en Windows; `~/.config/autostart/*.desktop` con `Hidden` en Linux) sin tocar entradas críticas.
- **Diagnóstico completo de red (`network_diag.rs`):** Internet, latencia (Cloudflare, Google, `dtvurquiza.com`), DNS, IP local, puerta de enlace e interfaces, con semáforo *Óptima / Lenta / Sin conexión* y consejos en español.
- **Auditoría de seguridad y Puntuación de Protección 0–100 (`health.rs`):** firewall, Windows Defender (solo lectura), Escudo en Tiempo Real, antigüedad de firmas y último análisis, con acciones rápidas.
- **Cuenta de Google opcional (`auth.rs`):** OAuth 2.0 + PKCE con callback `127.0.0.1`, vinculación con `dtvurquiza.com` (también por código de 6 dígitos), sesión en `keyring` con bóveda local AES-256-GCM de respaldo, cierre de sesión, desvinculación y envío del informe técnico.
- **Kit `web-integration/`:** `schema.sql`, `api/dtv-care-auth.php`, `api/dtv-care-reports.php` y `SETUP_GOOGLE_DTV_WEB.md`.
- Limpieza Segura: categoría de **cachés de instaladores/paquetes** y contadores históricos de espacio liberado (`storage.rs`).
- Informe técnico `.txt` enriquecido con Puntuación de Protección, Escudo, red, programas al inicio y estado de la cuenta (sin tokens ni contraseñas).

### Cambiado
- **Modo Claro por defecto** con selector Claro / Oscuro / Seguir al sistema.
- Rediseño de **Inicio**, **Antivirus**, **Doctor PC** (5 pestañas) y **Ajustes** (4 pestañas).
- EULA y Política de Privacidad `v2.0.0`: la protección se procesa 100 % en local; iniciar sesión es opcional.

## [1.2.0] - 2026-12-06

### Corregido
- **Actualizador de programas sin entradas inventadas:** el parser de `dnf`/`dnf5` aceptaba cualquier línea con 3 o más palabras cuya primera contuviera un punto, y solo descartaba cabeceras en inglés; así, líneas de `dnf5` en español (progreso de repositorios, «Repositorios cargados.», resúmenes) se mostraban como programas. Además se inventaban versiones (`Instalada`, `Nueva`) y `winget --include-unknown` mostraba filas con versión `Desconocida`. Ahora el parseo es estricto por gestor (`dnf`: exactamente 3 columnas `<pkg>.<arch> <versión> <repo>` con `LC_ALL=C`; `apt`: solo líneas con `[upgradable from:`; `flatpak`: 3 columnas tabuladas; `winget`: tras la línea `---`, con versiones reales y distintas) y no existe ningún dato simulado.

### Cambiado
- **Permisos S.M.A.R.T. mínimos:** eliminado el botón de relanzar la aplicación como administrador. Solo `smartctl` se eleva, bajo demanda y en una única petición (`pkexec sh -c` en Linux; PowerShell oculto con UAC y archivo temporal privado en Windows). Caché de sesión con hora de la última lectura y botón *Volver a comprobar discos*.
- **Arranque y navegación más rápidos:** ya no se lanzan `smartctl` ni el actualizador al abrir la app; la Revisión Completa ejecuta en paralelo análisis, S.M.A.R.T./métricas y cálculo de temporales.
- **Menor consumo:** `sysinfo` reutilizable sin lista de procesos, refresco de CPU/RAM cada 4 s y detenido con la ventana oculta, telemetría fuera del estado raíz de React, búfer circular de 200 líneas de log, Escudo USB dormido cuando está desactivado (5 s de sondeo cuando está activo) y perfil `release` con LTO *thin*.
- **ClamAV más rápido:** progreso IPC limitado a 200 ms, `clamdscan --multiscan --fdpass` si `clamd` responde, límites de tamaño/recursión, `--cross-fs=no`, exclusiones seguras, baja prioridad de CPU y mensaje de carga de firmas.
- Eliminados los datos de demostración (`mockData`) del código de la interfaz.

## [1.1.0] - 2026-12-06

### Añadido
- **Acuerdo de Licencia (EULA gratuito GNU GPLv3) y Política de Privacidad 100 % Local:**
  - Pantalla obligatoria de primera apertura con aceptación explícita (checkbox + botones *Aceptar y continuar* y *Salir*) y bloqueo de conexiones automáticas iniciales hasta aceptar el acuerdo.
  - Persistencia atómica en `settings.json` (`eulaAccepted`, `eulaVersion`, `eulaAcceptedAt`), consultable en todo momento desde **Ajustes → Licencia y Privacidad** o desde la insignia **"100 % Privado · Procesado en local"** de la barra lateral.
- **Logo oficial de DTV Urquiza S.L.:**
  - Integrado en la barra lateral, cabecera del acuerdo de licencia/privacidad, modal de **Soporte DTV Urquiza**, `README.md`, favicon y todos los iconos nativos de aplicación y bandeja regenerados (`npx tauri icon assets/logo.png`).
- **Renovación visual profesional (UI/UX en modo oscuro y claro):**
  - Nueva tarjeta hero en **Inicio** con estado global del equipo a simple vista, botón destacado **Revisión Completa en 1 Clic** y acción directa de actualización de firmas en la tarjeta de dependencias.
  - Tarjetas interactivas de selección de modo de análisis en **Antivirus**, zona *drag & drop* renovada, contador en vivo y aviso claro de errores reales de `clamscan`.

### Corregido
- **Reparación completa de ClamAV (`freshclam` + `clamscan`) en Fedora/Linux y Windows:**
  - Corregido el paquete de actualización en Fedora/DNF de `clamav-update` (inexistente) a `clamav-freshclam`, y añadido `clamav-freshclam` a `bundle.linux.rpm.depends` y `bundle.linux.deb.depends`.
  - Reescritura automática de `app_data_dir/freshclam.conf` con configuración mínima válida para usuario sin privilegios (`DatabaseMirror`, `DatabaseDirectory`, `DNSDatabaseInfo`, `ConnectTimeout`, `ReceiveTimeout`, `Checks`).
  - Invocación corregida de `freshclam` con `--config-file=<ruta> --datadir=<ruta> --stdout` (y `--config-file=<ruta>` al sondear `freshclam --version`), además de parseo de progreso `MiB/MiB` de ClamAV 1.4+.
  - Respaldo automático de solo lectura en Linux a `/var/lib/clamav` cuando `app_data_dir/clamav-db` aún está vacía para permitir análisis desde el minuto 1.
  - Manejo estricto de códigos de salida de `clamscan`: `0` = limpio, `1` = amenaza detectada (nunca error), `2` = error real mostrando `stderr` legible en frontend y acordeón técnico (incluyendo prueba EICAR).

## [1.0.1] - 2026-12-06

### Añadido
- **Instalación automática "cero terminal" en Linux (`.deb` / `.rpm` y `.AppImage`):**
  - Declaradas las dependencias `clamav` y `smartmontools` en `bundle.linux.deb.depends` y `bundle.linux.rpm.depends` dentro de `src-tauri/tauri.conf.json` para que el instalador gráfico instale todo automáticamente al hacer doble clic.
  - Nuevo comando Rust `install_missing_dependencies` que detecta `apt-get`, `dnf` o `pacman` e instala `clamav` y `smartmontools` de forma gráfica mediante `pkexec` (sin abrir terminal), recomprobando el estado al finalizar.
  - Botón **"Instalar componentes automáticamente"** integrado en la tarjeta de dependencias de **Inicio** para usuarios de `.AppImage` en Linux.
- **Preparación automática en la primera apertura (Windows y Linux):**
  - Al iniciar DTV Care por primera vez, si `clamscan` y `freshclam` están disponibles pero aún no hay base de firmas en `app_data_dir/clamav-db`, se ejecuta `freshclam` automáticamente en segundo plano mostrando el aviso *"Preparando protección inicial por primera vez..."* con barra de progreso en **Inicio** (y botón de reintento si no hay conexión).

### Mejorado
- **Empaquetado portátil todo-en-uno en Windows y compilación segura en Linux:**
  - Refuerzo de `scripts/fetch-win-bins.ps1` y `scripts/fetch-win-bins.sh` con copia de certificados `certs/` de ClamAV (si están presentes), respaldo recursivo para `smartctl.exe` y validación obligatoria de DLLs.
  - Paso de verificación de binarios empaquetables (`clamscan.exe`, `freshclam.exe`, `smartctl.exe` y DLLs) y directorio de recursos seguro para Linux en `.github/workflows/release.yml`.
  - Establecimiento de directorio de trabajo y `CVD_CERTS_DIR` en Windows al ejecutar `freshclam` y `clamscan`.

## [1.0.0] - 2026-12-06

### Añadido
- **Interfaz principal (React 19 + TypeScript + Tailwind CSS v4) sobre Tauri v2:**
  - Navegación lateral de 6 vistas en español cercano y accesible: **Inicio**, **Antivirus**, **Doctor PC**, **Cuarentena**, **Historial** y **Ajustes**.
  - Tema oscuro por defecto y tema claro con persistencia automática en `settings.json` y `localStorage`.
  - Semáforos de estado (`emerald` / `amber` / `rose`) y acordeón técnico desplegable para usuarios avanzados y técnicos SAT.
- **Módulo Antivirus (ClamAV):**
  - Análisis **Rápido** (Descargas, Escritorio, Documentos y temporales), **Completo** y **Personalizado** (selector nativo de archivos/carpetas y *drag & drop* nativo Tauri v2).
  - Streaming en tiempo real de archivos inspeccionados, progreso estimado, registro técnico y cancelación inmediata mediante `child.kill()`.
  - Descarga y sincronización oficial de firmas antivirus con `freshclam` y configuración autogenerada en `app_data_dir/freshclam.conf` y `app_data_dir/clamav-db/`.
  - **Verificación segura EICAR** integrada desde Ajustes para validar detección y aislamiento automático.
- **Escudo USB y Bandeja del Sistema:**
  - Monitorización en segundo plano cada 3 segundos de unidades extraíbles (`sysinfo::Disks`) con notificaciones nativas del sistema y acceso rápido al análisis del pendrive.
  - Icono en la bandeja del sistema (*System Tray*) con menú contextual (*Abrir DTV Care*, *Revisión Rápida*, *Salir*) y opción de minimizar al cerrar.
- **Cuarentena segura `.dtvq`:**
  - Aislamiento automático o manual de archivos sospechosos en `app_data_dir/quarantine/` con cabecera mágica `DTVQ` (versión `1`), ofuscación XOR en flujo y cálculo de hash SHA-256.
  - Restauración con validación estricta de integridad SHA-256 o eliminación definitiva desde la vista de Cuarentena.
- **Doctor PC (Salud física, Limpieza y Actualizador):**
  - Lectura de métricas del sistema en vivo (`CPU`, `RAM`, volúmenes y *uptime*) mediante `sysinfo`.
  - Inspección S.M.A.R.T. detallada con `smartctl -a -j` para unidades **NVMe** y **SATA/ATA** (temperatura, horas de uso, desgaste SSD/NVMe, sectores reasignados/pendientes/incorregibles y errores de medio), con respaldo básico de `sysinfo` y botón para relanzar con privilegios elevados (UAC en Windows / `pkexec` en Linux).
  - **Limpieza Segura en 2 Pasos** (*Analizar* antes de *Limpiar*) sobre temporales de usuario, caché de miniaturas, caché de navegadores y papelera, bloqueando rutas sensibles (`cookies`, `passwords`, `Documents`, `Desktop`, etc.) y evitando enlaces simbólicos.
  - **Actualizador nativo de programas** mediante `winget` en Windows y `apt`, `dnf` o `flatpak` en Linux (con comando asistido para actualizaciones con privilegios).
- **Revisión Completa en 1 Clic e Informe Técnico SAT:**
  - Flujo encadenado (Análisis rápido + S.M.A.R.T. + Análisis de temporales) con barra de progreso unificada y registro en `history.json`.
  - Exportación de **Informe para el Técnico (`.txt`)** con diálogo nativo de guardado y contacto directo con **DTV Urquiza S.L.** (Sevilla, web y WhatsApp).
- **Empaquetado, CI/CD y Documentación Open Source:**
  - Scripts `scripts/fetch-win-bins.ps1` y `scripts/fetch-win-bins.sh` para obtener los binarios portátiles de ClamAV y `smartctl.exe` y empaquetarlos en `bundle.resources`.
  - Flujos de GitHub Actions (`ci.yml` y `release.yml`) para compilación cruzada y publicación de instaladores `.msi`/`.exe` (Windows) y `.deb`/`.AppImage` (Linux).
  - Documentación completa en español (`README.md`, `CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md` y plantillas de Issues/PR).
