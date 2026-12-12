<?php
/**
 * Endpoint de autenticación y vinculación de dispositivos para DTV Care v2.0.0.
 *
 * Rutas soportadas (vía .htaccess o ?action=...):
 * - POST /api/dtv-care/auth/google
 * - POST /api/dtv-care/auth/generate-link-code
 * - POST /api/dtv-care/auth/link-code
 * - POST /api/dtv-care/auth/sync
 * - POST /api/dtv-care/auth/unlink
 */

declare(strict_types=1);

/**
 * Envía una respuesta JSON estandarizada y finaliza la ejecución.
 */
function json_response(int $status, array $payload): never
{
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store, no-cache, must-revalidate');
    echo json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    exit;
}

/**
 * Carga la configuración y abre una conexión PDO segura con sentencias preparadas nativas.
 */
function load_config_and_pdo(): array
{
    $cfgPath = __DIR__ . '/config.php';
    if (!is_file($cfgPath)) {
        json_response(500, [
            'ok' => false,
            'message' => 'Falta configurar api/config.php en el servidor.',
        ]);
    }
    /** @var array<string, mixed> $cfg */
    $cfg = require $cfgPath;

    $origin = $_SERVER['HTTP_ORIGIN'] ?? '';
    $allowed = is_array($cfg['allowed_origins'] ?? null) ? $cfg['allowed_origins'] : [];
    if ($origin !== '' && in_array($origin, $allowed, true)) {
        header("Access-Control-Allow-Origin: {$origin}");
        header('Vary: Origin');
    }
    header('Access-Control-Allow-Methods: POST, OPTIONS');
    header('Access-Control-Allow-Headers: Content-Type, Authorization');

    if (($_SERVER['REQUEST_METHOD'] ?? '') === 'OPTIONS') {
        http_response_code(204);
        exit;
    }

    if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
        json_response(405, ['ok' => false, 'message' => 'Método HTTP no permitido. Usa POST.']);
    }

    $dsn = sprintf(
        'mysql:host=%s;port=%d;dbname=%s;charset=utf8mb4',
        (string) ($cfg['db_host'] ?? '127.0.0.1'),
        (int) ($cfg['db_port'] ?? 3306),
        (string) ($cfg['db_name'] ?? '')
    );

    try {
        $pdo = new PDO($dsn, (string) ($cfg['db_user'] ?? ''), (string) ($cfg['db_pass'] ?? ''), [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            PDO::ATTR_EMULATE_PREPARES => false,
        ]);
    } catch (PDOException $e) {
        json_response(500, ['ok' => false, 'message' => 'Error de conexión con la base de datos.']);
    }

    return [$cfg, $pdo];
}

/**
 * Lee y decodifica el cuerpo JSON de la petición.
 *
 * @return array<string, mixed>
 */
function read_json_body(): array
{
    $raw = file_get_contents('php://input');
    if ($raw === false || trim($raw) === '') {
        return [];
    }
    if (strlen($raw) > 131072) {
        json_response(413, ['ok' => false, 'message' => 'Cuerpo JSON demasiado grande.']);
    }
    $decoded = json_decode($raw, true);
    if (!is_array($decoded)) {
        json_response(400, ['ok' => false, 'message' => 'JSON malformado.']);
    }
    return $decoded;
}

/**
 * Extrae el token Bearer de la cabecera Authorization compatible con Apache/PHP-FPM.
 */
function extract_bearer_token(): ?string
{
    $header = $_SERVER['HTTP_AUTHORIZATION']
        ?? $_SERVER['REDIRECT_HTTP_AUTHORIZATION']
        ?? '';
    if ($header === '' && function_exists('apache_request_headers')) {
        $headers = apache_request_headers();
        foreach ($headers as $k => $v) {
            if (strcasecmp((string) $k, 'Authorization') === 0) {
                $header = (string) $v;
                break;
            }
        }
    }
    if (preg_match('/^\s*Bearer\s+([A-Za-z0-9._\-]+)\s*$/', $header, $m) === 1) {
        return $m[1];
    }
    return null;
}

/**
 * Verifica el `id_token` oficial de Google usando `oauth2.googleapis.com/tokeninfo`.
 * Valida emisor (`iss`), audiencia (`aud` === `google_client_id`), caducidad (`exp`) y `email_verified`.
 *
 * @return array<string, mixed>
 */
function verify_google_id_token(string $idToken, string $expectedClientId): array
{
    if ($expectedClientId === '' || str_contains($expectedClientId, 'TU_GOOGLE_CLIENT_ID')) {
        json_response(500, [
            'ok' => false,
            'message' => 'El servidor dtvurquiza.com aún no tiene configurado google_client_id en config.php.',
        ]);
    }

    $url = 'https://oauth2.googleapis.com/tokeninfo?id_token=' . rawurlencode($idToken);
    $ch = curl_init($url);
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_TIMEOUT => 10,
        CURLOPT_SSL_VERIFYPEER => true,
        CURLOPT_HTTPHEADER => ['Accept: application/json'],
    ]);
    $body = curl_exec($ch);
    $httpCode = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
    curl_close($ch);

    if ($body === false || $httpCode !== 200) {
        json_response(401, ['ok' => false, 'message' => 'Token de Google inválido o expirado.']);
    }

    $claims = json_decode((string) $body, true);
    if (!is_array($claims)) {
        json_response(401, ['ok' => false, 'message' => 'No se pudieron leer las claims del token Google.']);
    }

    $aud = (string) ($claims['aud'] ?? '');
    $iss = (string) ($claims['iss'] ?? '');
    $exp = (int) ($claims['exp'] ?? 0);
    $emailVerified = filter_var($claims['email_verified'] ?? false, FILTER_VALIDATE_BOOLEAN);
    $sub = trim((string) ($claims['sub'] ?? ''));
    $email = strtolower(trim((string) ($claims['email'] ?? '')));

    if ($aud !== $expectedClientId) {
        json_response(401, ['ok' => false, 'message' => 'El token Google no pertenece a esta aplicación (aud inválido).']);
    }
    if (!in_array($iss, ['accounts.google.com', 'https://accounts.google.com'], true)) {
        json_response(401, ['ok' => false, 'message' => 'Emisor de token Google no autorizado.']);
    }
    if ($exp < time() - 30) {
        json_response(401, ['ok' => false, 'message' => 'El token Google ha caducado.']);
    }
    if (!$emailVerified || $sub === '' || $email === '') {
        json_response(401, ['ok' => false, 'message' => 'La cuenta de Google no tiene un correo verificado válido.']);
    }

    return [
        'sub' => $sub,
        'email' => $email,
        'name' => trim((string) ($claims['name'] ?? '')),
        'avatar_url' => trim((string) ($claims['picture'] ?? '')),
    ];
}

/**
 * Crea o actualiza el registro de dispositivo vinculado y devuelve el nuevo token plano (solo se guarda su SHA-256).
 */
function upsert_linked_device(
    PDO $pdo,
    int $userId,
    string $deviceUuid,
    string $deviceName,
    string $osName,
    string $appVersion,
    array $preferences,
    string $linkedVia
): string {
    $rawToken = 'dtv_' . bin2hex(random_bytes(32));
    $tokenHash = hash('sha256', $rawToken);
    $prefsJson = json_encode($preferences, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES) ?: '{}';

    $stmt = $pdo->prepare(
        'INSERT INTO dtv_linked_devices
            (user_id, device_uuid, device_name, os_name, app_version, token_hash, preferences_json, linked_via, revoked_at, last_synced_at)
         VALUES
            (:user_id, :device_uuid, :device_name, :os_name, :app_version, :token_hash, :prefs, :linked_via, NULL, NOW())
         ON DUPLICATE KEY UPDATE
            user_id = VALUES(user_id),
            device_name = VALUES(device_name),
            os_name = VALUES(os_name),
            app_version = VALUES(app_version),
            token_hash = VALUES(token_hash),
            preferences_json = VALUES(preferences_json),
            linked_via = VALUES(linked_via),
            revoked_at = NULL,
            last_synced_at = NOW()'
    );
    $stmt->execute([
        ':user_id' => $userId,
        ':device_uuid' => $deviceUuid,
        ':device_name' => mb_substr($deviceName, 0, 160),
        ':os_name' => mb_substr($osName, 0, 160),
        ':app_version' => mb_substr($appVersion, 0, 32),
        ':token_hash' => $tokenHash,
        ':prefs' => $prefsJson,
        ':linked_via' => $linkedVia,
    ]);

    return $rawToken;
}

[$cfg, $pdo] = load_config_and_pdo();
$action = strtolower(trim((string) ($_GET['action'] ?? '')));
$input = read_json_body();

switch ($action) {
    case 'google': {
        $idToken = trim((string) ($input['idToken'] ?? ''));
        $deviceUuid = trim((string) ($input['deviceUuid'] ?? ''));
        $deviceName = trim((string) ($input['deviceName'] ?? 'Equipo DTV Care'));
        $osName = trim((string) ($input['osName'] ?? ''));
        $appVersion = trim((string) ($input['appVersion'] ?? '2.0.0'));
        $preferences = is_array($input['preferences'] ?? null) ? $input['preferences'] : [];

        if ($idToken === '' || !preg_match('/^[0-9a-f\-]{36}$/i', $deviceUuid)) {
            json_response(400, ['ok' => false, 'message' => 'Faltan idToken o deviceUuid válido.']);
        }

        $google = verify_google_id_token($idToken, (string) ($cfg['google_client_id'] ?? ''));

        $pdo->beginTransaction();
        try {
            $find = $pdo->prepare('SELECT id FROM dtv_users WHERE google_sub = :sub OR email = :email LIMIT 1');
            $find->execute([':sub' => $google['sub'], ':email' => $google['email']]);
            $existing = $find->fetch();

            if ($existing) {
                $userId = (int) $existing['id'];
                $upd = $pdo->prepare(
                    'UPDATE dtv_users SET google_sub = :sub, email = :email, name = :name, avatar_url = :avatar, last_login_at = NOW() WHERE id = :id'
                );
                $upd->execute([
                    ':sub' => $google['sub'],
                    ':email' => $google['email'],
                    ':name' => $google['name'],
                    ':avatar' => $google['avatar_url'],
                    ':id' => $userId,
                ]);
            } else {
                $ins = $pdo->prepare(
                    'INSERT INTO dtv_users (google_sub, email, name, avatar_url, last_login_at) VALUES (:sub, :email, :name, :avatar, NOW())'
                );
                $ins->execute([
                    ':sub' => $google['sub'],
                    ':email' => $google['email'],
                    ':name' => $google['name'],
                    ':avatar' => $google['avatar_url'],
                ]);
                $userId = (int) $pdo->lastInsertId();
            }

            $deviceToken = upsert_linked_device(
                $pdo,
                $userId,
                $deviceUuid,
                $deviceName !== '' ? $deviceName : 'Equipo DTV Care',
                $osName,
                $appVersion,
                $preferences,
                'google'
            );
            $pdo->commit();
        } catch (Throwable $e) {
            $pdo->rollBack();
            json_response(500, ['ok' => false, 'message' => 'No se pudo registrar la vinculación en base de datos.']);
        }

        json_response(200, [
            'ok' => true,
            'deviceToken' => $deviceToken,
            'email' => $google['email'],
            'name' => $google['name'],
            'avatarUrl' => $google['avatar_url'],
            'message' => 'Equipo vinculado correctamente con dtvurquiza.com.',
        ]);
    }

    case 'generate-link-code': {
        $portalSecret = (string) ($cfg['portal_secret'] ?? '');
        $providedSecret = trim((string) ($input['portalSecret'] ?? ''));
        if ($portalSecret === '' || !hash_equals($portalSecret, $providedSecret)) {
            json_response(403, ['ok' => false, 'message' => 'No autorizado para emitir códigos de vinculación.']);
        }
        $email = strtolower(trim((string) ($input['email'] ?? '')));
        $name = trim((string) ($input['name'] ?? 'Cliente DTV Urquiza'));
        if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
            json_response(400, ['ok' => false, 'message' => 'Correo electrónico de cliente inválido.']);
        }

        $pdo->beginTransaction();
        try {
            $find = $pdo->prepare('SELECT id FROM dtv_users WHERE email = :email LIMIT 1');
            $find->execute([':email' => $email]);
            $row = $find->fetch();
            if ($row) {
                $userId = (int) $row['id'];
            } else {
                $ins = $pdo->prepare('INSERT INTO dtv_users (email, name) VALUES (:email, :name)');
                $ins->execute([':email' => $email, ':name' => $name]);
                $userId = (int) $pdo->lastInsertId();
            }

            // Código alfanumérico fácil de teclear de 6 dígitos (sin caracteres ambiguos 0/O, 1/I)
            $alphabet = '23456789ABCDEFGHJKLMNPQRSTUVWXYZ';
            $code = '';
            for ($i = 0; $i < 6; $i++) {
                $code .= $alphabet[random_int(0, strlen($alphabet) - 1)];
            }
            $codeHash = hash('sha256', $code);

            $insCode = $pdo->prepare(
                'INSERT INTO dtv_link_codes (user_id, code_hash, expires_at) VALUES (:uid, :hash, DATE_ADD(NOW(), INTERVAL 15 MINUTE))'
            );
            $insCode->execute([':uid' => $userId, ':hash' => $codeHash]);
            $pdo->commit();
        } catch (Throwable $e) {
            $pdo->rollBack();
            json_response(500, ['ok' => false, 'message' => 'Error generando código de vinculación.']);
        }

        json_response(200, [
            'ok' => true,
            'code' => $code,
            'expiresInMinutes' => 15,
        ]);
    }

    case 'link-code': {
        $rawCode = strtoupper(preg_replace('/[^A-Za-z0-9]/', '', (string) ($input['code'] ?? '')) ?? '');
        $deviceUuid = trim((string) ($input['deviceUuid'] ?? ''));
        $deviceName = trim((string) ($input['deviceName'] ?? 'Equipo DTV Care'));
        $osName = trim((string) ($input['osName'] ?? ''));
        $appVersion = trim((string) ($input['appVersion'] ?? '2.0.0'));
        $preferences = is_array($input['preferences'] ?? null) ? $input['preferences'] : [];

        if (strlen($rawCode) !== 6 || !preg_match('/^[0-9a-f\-]{36}$/i', $deviceUuid)) {
            json_response(400, ['ok' => false, 'message' => 'Código de 6 caracteres o identificador de equipo inválido.']);
        }

        $codeHash = hash('sha256', $rawCode);
        $pdo->beginTransaction();
        try {
            $stmt = $pdo->prepare(
                'SELECT lc.id AS code_id, u.id AS user_id, u.email, u.name, u.avatar_url
                 FROM dtv_link_codes lc
                 INNER JOIN dtv_users u ON u.id = lc.user_id
                 WHERE lc.code_hash = :hash AND lc.used_at IS NULL AND lc.expires_at > NOW()
                 LIMIT 1 FOR UPDATE'
            );
            $stmt->execute([':hash' => $codeHash]);
            $row = $stmt->fetch();
            if (!$row) {
                $pdo->rollBack();
                json_response(401, ['ok' => false, 'message' => 'El código introducido no existe, ya fue usado o ha caducado.']);
            }

            $mark = $pdo->prepare('UPDATE dtv_link_codes SET used_at = NOW() WHERE id = :id');
            $mark->execute([':id' => (int) $row['code_id']]);

            $deviceToken = upsert_linked_device(
                $pdo,
                (int) $row['user_id'],
                $deviceUuid,
                $deviceName !== '' ? $deviceName : 'Equipo DTV Care',
                $osName,
                $appVersion,
                $preferences,
                'code'
            );
            $pdo->commit();
        } catch (Throwable $e) {
            if ($pdo->inTransaction()) {
                $pdo->rollBack();
            }
            json_response(500, ['ok' => false, 'message' => 'Error validando el código de vinculación.']);
        }

        json_response(200, [
            'ok' => true,
            'deviceToken' => $deviceToken,
            'email' => $row['email'],
            'name' => $row['name'],
            'avatarUrl' => $row['avatar_url'],
            'message' => 'Equipo vinculado correctamente mediante código temporal.',
        ]);
    }

    case 'sync': {
        $token = extract_bearer_token();
        if ($token === null) {
            json_response(401, ['ok' => false, 'message' => 'Falta token Bearer de dispositivo.']);
        }
        $tokenHash = hash('sha256', $token);
        $deviceName = trim((string) ($input['deviceName'] ?? ''));
        $appVersion = trim((string) ($input['appVersion'] ?? '2.0.0'));
        $preferences = is_array($input['preferences'] ?? null) ? $input['preferences'] : [];
        $prefsJson = json_encode($preferences, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES) ?: '{}';

        $stmt = $pdo->prepare(
            'UPDATE dtv_linked_devices
             SET device_name = COALESCE(NULLIF(:device_name, ""), device_name),
                 app_version = :app_version,
                 preferences_json = :prefs,
                 last_synced_at = NOW()
             WHERE token_hash = :token_hash AND revoked_at IS NULL'
        );
        $stmt->execute([
            ':device_name' => mb_substr($deviceName, 0, 160),
            ':app_version' => mb_substr($appVersion, 0, 32),
            ':prefs' => $prefsJson,
            ':token_hash' => $tokenHash,
        ]);

        if ($stmt->rowCount() === 0) {
            // Comprobar si existe el token aunque los datos fueran idénticos
            $check = $pdo->prepare('SELECT id FROM dtv_linked_devices WHERE token_hash = :h AND revoked_at IS NULL LIMIT 1');
            $check->execute([':h' => $tokenHash]);
            if (!$check->fetch()) {
                json_response(401, ['ok' => false, 'message' => 'Sesión de dispositivo no válida o revocada.']);
            }
        }

        json_response(200, ['ok' => true, 'message' => 'Preferencias sincronizadas con dtvurquiza.com.']);
    }

    case 'unlink': {
        $token = extract_bearer_token();
        if ($token === null) {
            json_response(401, ['ok' => false, 'message' => 'Falta token Bearer de dispositivo.']);
        }
        $tokenHash = hash('sha256', $token);
        $stmt = $pdo->prepare('UPDATE dtv_linked_devices SET revoked_at = NOW() WHERE token_hash = :h AND revoked_at IS NULL');
        $stmt->execute([':h' => $tokenHash]);

        json_response(200, ['ok' => true, 'message' => 'Equipo desvinculado de dtvurquiza.com.']);
    }

    default:
        json_response(404, ['ok' => false, 'message' => 'Acción de autenticación no reconocida.']);
}
