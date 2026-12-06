# Historial de cambios (Changelog)

Todos los cambios relevantes de **DTV Care** se documentan en este archivo.
El formato sigue la especificación [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/) y este proyecto utiliza [Versionado Semántico (SemVer)](https://semver.org/lang/es/).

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
