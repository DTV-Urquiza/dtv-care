# Historial de cambios (Changelog)

Todos los cambios relevantes de **DTV Care** se documentan en este archivo.
El formato sigue la especificación [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/) y este proyecto utiliza [Versionado Semántico (SemVer)](https://semver.org/lang/es/).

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
