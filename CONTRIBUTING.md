# Guía para contribuir a DTV Care

¡Gracias por tu interés en mejorar **DTV Care**! Este proyecto está mantenido por **DTV Urquiza S.L.** bajo licencia **GNU GPLv3**, y cualquier mejora en estabilidad, compatibilidad de hardware, seguridad o traducción es bienvenida.

---

## Requisitos del entorno de desarrollo

### Herramientas comunes
- **Node.js** 20 LTS o 22 LTS (incluye `npm`).
- **Rust** (`rustup` con toolchain `stable` y `cargo`).
- **Git**.

### Dependencias en Linux (Ubuntu / Debian)
Para compilar Tauri v2 en Linux necesitas las cabeceras de WebKitGTK 4.1 y System Tray:

```bash
sudo apt update
sudo apt install -y \
  libwebkit2gtk-4.1-dev \
  libappindicator3-dev \
  librsvg2-dev \
  patchelf \
  build-essential \
  curl \
  wget \
  file \
  libssl-dev \
  libgtk-3-dev \
  libxdo-dev
```

Para probar en tiempo de ejecución las funciones nativas en Linux, instala también:

```bash
sudo apt install -y clamav smartmontools
```

### Dependencias en Windows (10 / 11 x64)
- **Microsoft C++ Build Tools** (carga de trabajo *Desarrollo para el escritorio con C++*).
- **Microsoft Edge WebView2 Runtime** (incluido por defecto en Windows 11).
- **7-Zip** (`winget install 7zip.7zip`) para extraer `smartctl.exe` al preparar los binarios portátiles.

---

## Puesta en marcha local

1. **Clona el repositorio e instala las dependencias del frontend:**
   ```bash
   git clone https://github.com/DTV-Urquiza/dtv-care.git
   cd dtv-care
   npm ci
   ```

2. **(Opcional en Windows para pruebas con binarios portátiles):**
   ```powershell
   pwsh -ExecutionPolicy Bypass -File ./scripts/fetch-win-bins.ps1
   ```
   Esto colocará `clamscan.exe`, `freshclam.exe`, sus DLLs y `smartctl.exe` en `src-tauri/resources/bin/` (carpeta ignorada por Git para no versionar binarios pesados).

3. **Lanza la aplicación en modo desarrollo:**
   ```bash
   npm run tauri dev
   ```

---

## Comprobaciones obligatorias antes de abrir un Pull Request

Asegúrate de que todo compila y supera las pruebas unitarias sin advertencias ni errores:

```bash
# Compilación estricta de TypeScript y bundle Vite
npm run build

# Verificación de compilación del backend Rust
cd src-tauri
cargo check --all-targets

# Ejecución de la batería de pruebas unitarias
cargo test
```

> **Nota sobre formato y calidad:** ejecuta `cargo fmt --check` y `cargo clippy --all-targets` en `src-tauri/` si modificas código Rust, y mantén los textos visibles de la interfaz y mensajes de error en **español claro y cercano**.

---

## Convenciones del proyecto

- **Idioma de la interfaz y documentación:** Español.
- **Metadatos corporativos:** No dupliques datos de marca ni URLs de contacto en vistas aisladas; utiliza siempre `src/config/branding.ts` en el frontend y `src-tauri/src/branding.rs` en el backend.
- **Seguridad en limpieza y cuarentena:** Cualquier cambio en `optimizer.rs` o `quarantine.rs` debe ir acompañado de pruebas unitarias que garanticen la protección contra symlinks, rutas sensibles y corrupción de archivos.
- **Ramas y commits:** Usa nombres descriptivos (ej. `fix/smartctl-usb-bridge`, `feat/tray-translations`).
- **Licencia:** Al enviar un Pull Request, aceptas que tu contribución quede licenciada bajo **GNU GPLv3** conforme al archivo [LICENSE](LICENSE).

---

¿Dudas técnicas? Abre un *Issue* o contacta con **DTV Urquiza S.L.** en [https://dtvurquiza.com](https://dtvurquiza.com).

## Novedades de v2.0.0 para colaboradores

- **Dependencias nuevas:** `notify`, `keyring`, `aes-gcm`, `reqwest` (con `native-tls`, sin `aws-lc-sys`) y `tauri-plugin-autostart`. En Linux necesitas además `pkg-config` y las cabeceras de `libssl`.
- **Módulos nuevos:** `realtime_shield.rs`, `startup_manager.rs`, `network_diag.rs` y `auth.rs`; cada uno incluye pruebas unitarias (`cargo test`).
- **Google OAuth:** define `DTV_GOOGLE_CLIENT_ID` al compilar (o pega un Client ID en Ajustes → Cuenta). Nunca subas credenciales: `web-integration/api/config.php` está en `.gitignore`.
- **Interfaz:** el tema por defecto es `light`; comprueba siempre tus cambios en Claro y Oscuro.
- **Web:** el kit PHP no tiene pruebas automáticas; sigue `web-integration/SETUP_GOOGLE_DTV_WEB.md` para validarlo con `curl`.
