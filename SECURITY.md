# Política de Seguridad de DTV Care

En **DTV Urquiza S.L.** tratamos la seguridad de los equipos de nuestros clientes y de la comunidad open source como una prioridad absoluta. A continuación se detallan el modelo de seguridad de **DTV Care**, su convivencia con otros antivirus, la especificación del aislamiento `.dtvq` y cómo reportar vulnerabilidades.

---

## 1. Versiones con soporte

| Versión | Estado de soporte |
| :--- | :--- |
| `1.0.x` | Soporte activo (parches de seguridad y mantenimiento) |
| `< 1.0.0` | Sin soporte |

---

## 2. Convivencia con Microsoft Windows Defender y otros antivirus

**DTV Care está diseñado para convivir de forma pacífica con Microsoft Windows Defender** (y con la mayoría de soluciones antivirus residentes):

- **Escaneo bajo demanda (sin driver de kernel en conflicto):** DTV Care invoca `clamscan.exe` únicamente cuando el usuario inicia un análisis, ejecuta la *Revisión Completa en 1 Clic*, realiza el test EICAR o analiza un USB detectado. No instala controladores de filtro de sistema de archivos (`minifilter`) ni registra un servicio residente conflictivo que desactive Windows Defender.
- **Posibles avisos al usar la prueba EICAR o actualizar firmas:**
  - Al pulsar **Prueba segura de antivirus (EICAR)** en *Ajustes*, DTV Care genera temporalmente la cadena estándar inofensiva EICAR en la carpeta temporal del sistema (`dtv-care-eicar-test.txt`). Es normal que Windows Defender detecte e intercepte ese archivo temporal al mismo tiempo que `clamscan`. Si Defender bloquea el archivo antes de que ClamAV termine de leerlo, DTV Care lo notificará sin riesgo alguno para el equipo.
  - La base de firmas de ClamAV se almacena en el directorio de datos de usuario (`%APPDATA%\com.dtvurquiza.dtvcare\clamav-db` en Windows o `~/.local/share/com.dtvurquiza.dtvcare/clamav-db` en Linux) en formato comprimido oficial `.cvd`/`.cld`, por lo que no genera falsos positivos al descomprimirse en disco.
  - Si un antivirus de terceros bloquease por error la ejecución de `clamscan.exe` o `freshclam.exe` desde la carpeta de instalación de DTV Care, puedes añadir una exclusión puntual al directorio de recursos de la aplicación tras verificar la procedencia oficial del instalador en GitHub Releases.

---

## 3. Formato de aislamiento en Cuarentena (`.dtvq`)

Cuando `clamscan` detecta una amenaza (o el usuario aísla manualmente un archivo), `src-tauri/src/quarantine.rs` neutraliza el fichero siguiendo un proceso atómico:

1. **Cálculo previo de huella criptográfica:** antes de aislarlo, se calcula el hash **SHA-256** del archivo original leyendo por bloques (`64 KiB`) junto a su tamaño exacto.
2. **Traslado seguro entre volúmenes:** el archivo se mueve a un fichero temporal interno `.staging_*` dentro de `app_data_dir/quarantine/` (con respaldo automático *copia + borrado* cuando el origen está en un pendrive USB u otra partición).
3. **Neutralización en formato `.dtvq`:**
   - **Cabecera (5 bytes):** firma mágica `DTVQ` (4 bytes ASCII) seguida del byte de versión `0x01`.
   - **Carga útil:** todo el contenido del archivo original se transforma mediante **ofuscación XOR en flujo** (`DTV-CARE-QUARANTINE-KEY-2026!`) y se renombra con extensión `.dtvq` (permisos `0600` en sistemas Unix).
   - **Objetivo de seguridad:** impedir que el sistema operativo pueda ejecutar accidentalmente el binario malicioso y evitar que otros motores antivirus sigan disparando alertas en bucle sobre la carpeta de cuarentena.
4. **Inventario y restauración verificada:** los metadatos (`fileName`, `quarantineFile`, `threatName`, `quarantinedAt`, `originalPath`, `sha256`, `sizeKb`) se guardan atómicamente en `quarantine.json`. Al restaurar un archivo:
   - Se valida la cabecera `DTVQ` + versión `1`.
   - Se desofusca a un archivo temporal verificando que el **SHA-256 recalculado coincida exactamente** con el registrado al aislarlo.
   - Se comprueba que no exista ya un archivo en la ruta original para evitar sobrescrituras accidentales.

> **Advertencia técnica transparente:** el formato `.dtvq` es un mecanismo de **neutralización y contención segura**, no un cifrado criptográfico fuerte frente a un atacante con acceso administrativo local al sistema. Nunca compartas archivos `.dtvq` como si estuvieran cifrados con clave privada.

---

## 4. Salvaguardas en Limpieza Segura y Privilegios

- **Limpieza en 2 pasos:** *Doctor PC* nunca borra sin análisis previo ni sigue enlaces simbólicos (`symlink_metadata`).
- **Lista negra estricta (`is_forbidden_path`):** bloquea cualquier ruta que contenga `cookies`, `login data`, `logins.json`, `key4.db`, `bookmarks`, `places.sqlite`, `passwords`, `sessions`, `Documents`/`Documentos` o `Desktop`/`Escritorio`. En Unix, los temporales del sistema se filtran por el UID efectivo del usuario (`UserTempOwnedOnly`).
- **Privilegios elevados bajo demanda:** DTV Care se ejecuta con permisos estándar de usuario. Solo solicita elevación (UAC en Windows o `pkexec` en Linux) cuando el usuario pulsa explícitamente el botón para leer sensores físicos S.M.A.R.T. bloqueados por el sistema operativo.

---

## 5. Escudo en Tiempo Real, cuenta opcional y exclusiones (v2.0.0)

- **Escudo en Tiempo Real:** se basa en eventos del sistema (`notify`) y analiza solo archivos nuevos o modificados en Descargas, Escritorio, carpetas elegidas por el usuario y unidades USB. Todo el análisis se hace **en local** con ClamAV; ningún archivo ni ruta sale del equipo. Usa una cola única (nunca varios `clamscan` a la vez) y baja prioridad de CPU.
- **Coexistencia con Windows Defender:** DTV Care no desactiva ni modifica Defender ni el Centro de seguridad de Windows. La auditoría de seguridad solo **lee** su estado.
- **Exclusiones:** las rutas y extensiones excluidas por el usuario se ignoran tanto en el Escudo como en los análisis manuales. Se guardan en `settings.json`; añade solo lo que conozcas y no excluyas carpetas de descargas.
- **Acción ante amenazas:** cuarentena `.dtvq` automática (reversible) o solo aviso.
- **Cuenta de Google (opcional):** OAuth 2.0 con **PKCE** y callback efímero en `http://127.0.0.1:<puerto>/auth/callback` (valida `state`, se cierra tras un uso). Los tokens se guardan en el **llavero del sistema** (`keyring`); si no existe, en una bóveda local cifrada con AES-256-GCM. Nunca se escriben en `settings.json`, logs ni en el informe técnico.
- **Servidor web (`web-integration/`):** verifica el `id_token` de Google, usa PDO con sentencias preparadas, CORS restringido y las credenciales viven solo en `config.php` (excluido de Git).
- **Programas al inicio:** solo se gestionan entradas del usuario; las entradas protegidas del sistema se muestran en solo lectura.

---

## 6. Cómo reportar una vulnerabilidad

Si descubres una vulnerabilidad de seguridad en DTV Care (escalada de privilegios, inyección de comandos, evasión de rutas prohibidas o fallo en cuarentena):

- **No abras un Issue público** con detalles explotables.
- Envía un reporte privado a través de **GitHub Security Advisories** en el repositorio oficial (`https://github.com/DTV-Urquiza/dtv-care/security/advisories/new`) o contacta directamente con **DTV Urquiza S.L.**:
  - Web: [https://dtvurquiza.com](https://dtvurquiza.com)
  - WhatsApp técnico: [https://wa.me/34657914376](https://wa.me/34657914376)
  - Dirección: Calle Urquiza, 3, Local 1, 41003, Sevilla

Incluye la versión de DTV Care, sistema operativo, pasos para reproducir el problema y el impacto estimado. Responderemos a la mayor brevedad para coordinar la corrección y el aviso público.
