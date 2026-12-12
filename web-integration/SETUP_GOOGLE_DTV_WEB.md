# Guía de Integración: Google OAuth 2.0 y Web `dtvurquiza.com` (cPanel / Hostinet)

Esta guía detalla paso a paso cómo activar el inicio de sesión con **Google ("Continuar con Google")** en **DTV Care v2.0.0** y desplegar los endpoints PHP 8 + MySQL/MariaDB en **`https://dtvurquiza.com`** (alojamiento Hostinet con cPanel).

> **Importante:** la vinculación con cuenta Google / `dtvurquiza.com` es **100 % opcional** para el usuario final. Todos los análisis antivirus, el Escudo en Tiempo Real y Doctor PC funcionan sin cuenta.

---

## Paso 1 — Crear credenciales OAuth 2.0 en Google Cloud Console

1. Entra en [Google Cloud Console](https://console.cloud.google.com/) con la cuenta corporativa de **DTV Urquiza S.L.**
2. Crea un proyecto nuevo (por ejemplo: **`DTV Care`**) o selecciona el proyecto existente de `dtvurquiza.com`.
3. En el menú lateral ve a **APIs y servicios → Pantalla de consentimiento de OAuth**:
   - **Tipo de usuario:** *Externo*.
   - **Nombre de la aplicación:** `DTV Care`
   - **Logotipo:** sube `assets/logo.png`.
   - **Correo de asistencia y contacto:** correo técnico oficial de `dtvurquiza.com`.
   - **Dominios autorizados:** añade `dtvurquiza.com`.
   - **Permisos (Scopes):** selecciona únicamente `openid`, `.../auth/userinfo.email` y `.../auth/userinfo.profile`.
   - Pulsa **Publicar aplicación** cuando estés listo para clientes externos (en pruebas puedes añadir usuarios de prueba).
4. Ve a **APIs y servicios → Credenciales → + Crear credenciales → ID de cliente de OAuth**:
   - **Tipo de aplicación:** **Aplicación de escritorio** (*Desktop app*). *(Imprescindible: las aplicaciones de escritorio permiten automáticamente el callback loopback `http://127.0.0.1:<puerto_aleatorio>/auth/callback` con PKCE sin abrir puertos fijos).*
   - **Nombre:** `DTV Care Desktop (Windows & Linux)`.
5. Copia el **ID de cliente** generado (formato `1234567890-xxxxxxxx.apps.googleusercontent.com`).
   - *Nota:* Con **OAuth 2.0 + PKCE (`S256`)** en clientes nativos no necesitas exponer secretos en el binario. Si Google Cloud genera un `Client Secret`, puedes omitirlo si usas tipo *Installed/Desktop* o inyectarlo en compilación si tu configuración lo exige.

---

## Paso 2 — Configurar el Client ID en DTV Care

Tienes **tres formas** (en orden de prioridad, de mayor a menor):

1. **En producción (GitHub Actions / compilación oficial):**
   - Ve a tu repositorio `DTV-Urquiza/dtv-care` en GitHub → **Settings → Secrets and variables → Actions**.
   - Añade el secreto / variable de repositorio **`DTV_GOOGLE_CLIENT_ID`** con tu Client ID real (y en el entorno de compilación local expórtalo antes de compilar):
     ```bash
     export DTV_GOOGLE_CLIENT_ID="TU_ID_DE_CLIENTE.apps.googleusercontent.com"
     npm run tauri build
     ```
2. **En pruebas locales sin recompilar:**
   - Lanza DTV Care con la variable de entorno:
     ```bash
     DTV_GOOGLE_CLIENT_ID="TU_ID_DE_CLIENTE.apps.googleusercontent.com" npm run tauri dev
     ```
3. **Desde la propia aplicación (opción para técnicos en Ajustes):**
   - Abre **DTV Care → Ajustes → Cuenta y Vinculación → Configuración avanzada (Google Client ID)** e introduce el Client ID para probarlo en ese equipo al instante.

---

## Paso 3 — Preparar la base de datos MySQL en cPanel (Hostinet)

1. Inicia sesión en **cPanel** de `dtvurquiza.com` → **Bases de datos MySQL**:
   - Crea una base de datos (ejemplo: `dtvurqui_dtvcare`).
   - Crea un usuario MySQL (ejemplo: `dtvurqui_api`) con contraseña robusta y asígnale **Todos los privilegios** sobre esa base de datos.
2. Abre **phpMyAdmin** desde cPanel, selecciona la base `dtvurqui_dtvcare` y en la pestaña **Importar** sube el archivo **`web-integration/schema.sql`**.
   - Se crearán 4 tablas limpias en `utf8mb4_unicode_ci`:
     - `dtv_users`
     - `dtv_linked_devices` *(solo guarda `token_hash` SHA-256, nunca tokens en texto plano)*
     - `dtv_device_reports`
     - `dtv_link_codes` *(códigos temporales de 6 caracteres con caducidad de 15 minutos)*

---

## Paso 4 — Subir los endpoints PHP 8 a `dtvurquiza.com`

1. En el **Administrador de archivos** de cPanel (dentro de `public_html/`), crea la carpeta:
   `public_html/api/dtv-care/`
2. Sube dentro de `public_html/api/dtv-care/` los siguientes archivos de `web-integration/api/`:
   - `.htaccess`
   - `dtv-care-auth.php`
   - `dtv-care-reports.php`
3. Copia `config.example.php` como `public_html/api/dtv-care/config.php` (permisos `0600` o `0640`) y edita:
   - `db_name`, `db_user`, `db_pass`
   - `google_client_id`: exactamente el mismo Client ID Desktop creado en el Paso 1
   - `portal_secret`: una cadena hexadecimal aleatoria de 64 caracteres para proteger la emisión de códigos desde tu página `/mi-cuenta/vincular-dtv-care`.
4. Verifica en cPanel → **Selector de PHP / MultiPHP Manager** que el dominio usa **PHP 8.1 / 8.2 / 8.3** con las extensiones `pdo_mysql`, `curl`, `json` y `mbstring` habilitadas.

---

## Paso 5 — Integrar códigos de 6 dígitos en `/mi-cuenta/vincular-dtv-care`

Cuando un cliente inicie sesión en tu web `https://dtvurquiza.com/mi-cuenta/vincular-dtv-care`, tu plantilla PHP/WordPress solo debe hacer una petición `POST` servidor-a-servidor a:

`https://dtvurquiza.com/api/dtv-care/auth/generate-link-code`

```json
{
  "portalSecret": "TU_PORTAL_SECRET",
  "email": "cliente@correo.com",
  "name": "Nombre del Cliente"
}
```

El endpoint devolverá un código como `K7M9P2` válido durante 15 minutos que el cliente puede introducir directamente en **DTV Care → Ajustes → Cuenta y Vinculación → Vincular con código**.

---

## Paso 6 — Pruebas rápidas con `curl`

### 1. Probar enrutamiento y validación de parámetros en `auth/google`
```bash
curl -i -X POST https://dtvurquiza.com/api/dtv-care/auth/google \
  -H "Content-Type: application/json" \
  -d '{"idToken":"token-de-prueba","deviceUuid":"11111111-1111-4111-8111-111111111111"}'
```
*Respuesta esperada:* `HTTP 401` con `{"ok":false,"message":"Token de Google inválido o expirado."}` (confirma que PHP 8, `.htaccess`, PDO y la verificación contra `oauth2.googleapis.com/tokeninfo` están funcionando).

### 2. Generar un código de 6 dígitos (simulando tu área privada)
```bash
curl -sS -X POST https://dtvurquiza.com/api/dtv-care/auth/generate-link-code \
  -H "Content-Type: application/json" \
  -d '{"portalSecret":"TU_PORTAL_SECRET","email":"prueba@dtvurquiza.com","name":"Equipo Prueba"}'
```
*Respuesta esperada:*
```json
{"ok":true,"code":"H4R8W2","expiresInMinutes":15}
```

### 3. Canjear el código y obtener `deviceToken`
```bash
curl -sS -X POST https://dtvurquiza.com/api/dtv-care/auth/link-code \
  -H "Content-Type: application/json" \
  -d '{
    "code":"H4R8W2",
    "deviceUuid":"22222222-2222-4222-8222-222222222222",
    "deviceName":"PC Taller Prueba",
    "osName":"Fedora Linux",
    "appVersion":"2.0.0"
  }'
```
*Respuesta esperada:*
```json
{"ok":true,"deviceToken":"dtv_...","email":"prueba@dtvurquiza.com","name":"Equipo Prueba","avatarUrl":null,"message":"Equipo vinculado correctamente mediante código temporal."}
```

### 4. Enviar un informe técnico autenticado con Bearer
```bash
curl -sS -X POST https://dtvurquiza.com/api/dtv-care/reports \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer dtv_AQUI_EL_DEVICE_TOKEN" \
  -d '{
    "deviceName":"PC Taller Prueba",
    "appVersion":"2.0.0",
    "protectionScore":100,
    "smartLevel":"emerald",
    "networkStatus":"Óptima",
    "realtimeEnabled":true,
    "quarantineCount":0,
    "reportText":"INFORME DE PRUEBA DTV CARE v2.0.0"
  }'
```
*Respuesta esperada:* `HTTP 201` con `{"ok":true,"reportId":"rep_...","message":"Informe técnico recibido y guardado en tu cuenta de dtvurquiza.com."}`.
