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
    header('X-Content-Type-Options: nosniff');
    header('X-Frame-Options: DENY');
    header('Referrer-Policy: no-referrer');
    if ($origin !== '') {
        if (!in_array($origin, $allowed, true)) {
            json_response(403, ['ok' => false, 'message' => 'Origen CORS no autorizado.']);
        }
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
 * Decodifica Base64URL sin padding.
 */
function base64url_decode_strict(string $input): string|false
{
    $remainder = strlen($input) % 4;
    if ($remainder !== 0) {
        $input .= str_repeat('=', 4 - $remainder);
    }
    return base64_decode(strtr($input, '-_', '+/'), true);
}

/**
 * Codifica una longitud ASN.1 DER.
 */
function asn1_encode_length(int $length): string
{
    if ($length < 0x80) {
        return chr($length);
    }
    $bytes = ltrim(pack('N', $length), "\x00");
    return chr(0x80 | strlen($bytes)) . $bytes;
}

/**
 * Convierte un módulo (`n`) y exponente (`e`) RSA de JWKS a formato PEM SubjectPublicKeyInfo.
 */
function rsa_jwk_to_pem(string $nB64u, string $eB64u): ?string
{
    $modulus = base64url_decode_strict($nB64u);
    $exponent = base64url_decode_strict($eB64u);
    if ($modulus === false || $exponent === false || $modulus === '' || $exponent === '') {
        return null;
    }

    if (ord($modulus[0]) > 0x7f) {
        $modulus = "\x00" . $modulus;
    }
    if (ord($exponent[0]) > 0x7f) {
        $exponent = "\x00" . $exponent;
    }

    $modDer = "\x02" . asn1_encode_length(strlen($modulus)) . $modulus;
    $expDer = "\x02" . asn1_encode_length(strlen($exponent)) . $exponent;
    $rsaPubSeq = "\x30" . asn1_encode_length(strlen($modDer . $expDer)) . $modDer . $expDer;
    $bitString = "\x03" . asn1_encode_length(strlen($rsaPubSeq) + 1) . "\x00" . $rsaPubSeq;
    // OID 1.2.840.113549.1.1.1 (rsaEncryption) + NULL
    $algId = "\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00";
    $spki = "\x30" . asn1_encode_length(strlen($algId . $bitString)) . $algId . $bitString;

    return "-----BEGIN PUBLIC KEY-----\n"
        . chunk_split(base64_encode($spki), 64, "\n")
        . "-----END PUBLIC KEY-----\n";
}

/**
 * Obtiene y cachea durante 1 hora las claves públicas JWKS oficiales de Google.
 *
 * @return array<int, array<string, mixed>>
 */
function fetch_google_jwks(bool $forceRefresh = false): array
{
    $cacheFile = rtrim(sys_get_temp_dir(), '/\\') . '/dtv_care_google_jwks_v3.json';
    if (!$forceRefresh && is_file($cacheFile) && (time() - (int) filemtime($cacheFile)) < 3600) {
        $cached = json_decode((string) file_get_contents($cacheFile), true);
        if (is_array($cached) && isset($cached['keys']) && is_array($cached['keys'])) {
            return $cached['keys'];
        }
    }

    $ch = curl_init('https://www.googleapis.com/oauth2/v3/certs');
    if ($ch === false) {
        return [];
    }
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_TIMEOUT => 10,
        CURLOPT_SSL_VERIFYPEER => true,
        CURLOPT_SSL_VERIFYHOST => 2,
        CURLOPT_HTTPHEADER => ['Accept: application/json'],
    ]);
    $body = curl_exec($ch);
    $httpCode = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
    curl_close($ch);

    if ($body === false || $httpCode !== 200) {
        return [];
    }
    $decoded = json_decode((string) $body, true);
    if (!is_array($decoded) || !isset($decoded['keys']) || !is_array($decoded['keys'])) {
        return [];
    }
    @file_put_contents($cacheFile, (string) $body, LOCK_EX);
    return $decoded['keys'];
}

/**
 * Valida las claims estrictas de un `id_token` de Google (`iss`, `aud`, `exp`, `iat`, `email_verified`, `sub`, `email`).
 *
 * @param array<string, mixed> $claims
 * @return array<string, string>
 */
function validate_google_claims(array $claims, string $expectedClientId): array
{
    $aud = (string) ($claims['aud'] ?? '');
    $iss = (string) ($claims['iss'] ?? '');
    $exp = (int) ($claims['exp'] ?? 0);
    $iat = (int) ($claims['iat'] ?? 0);
    $emailVerified = filter_var($claims['email_verified'] ?? false, FILTER_VALIDATE_BOOLEAN);
    $sub = trim((string) ($claims['sub'] ?? ''));
    $email = strtolower(trim((string) ($claims['email'] ?? '')));

    if ($aud === '' || !hash_equals($expectedClientId, $aud)) {
        json_response(401, ['ok' => false, 'message' => 'El token Google no pertenece a esta aplicación (aud inválido).']);
    }
    if (!in_array($iss, ['accounts.google.com', 'https://accounts.google.com'], true)) {
        json_response(401, ['ok' => false, 'message' => 'Emisor de token Google no autorizado.']);
    }
    $now = time();
    if ($exp < $now - 30) {
        json_response(401, ['ok' => false, 'message' => 'El token Google ha caducado.']);
    }
    if ($iat > $now + 60) {
        json_response(401, ['ok' => false, 'message' => 'Marca temporal iat de Google inválida.']);
    }
    if (!$emailVerified || $sub === '' || $email === '' || !filter_var($email, FILTER_VALIDATE_EMAIL)) {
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
 * Verifica criptográficamente el `id_token` RS256 de Google usando JWKS oficiales (`openssl_verify`).
 * Solo usa `tokeninfo` por POST si OpenSSL no está disponible en el hosting.
 *
 * @return array<string, string>
 */
function verify_google_id_token(string $idToken, string $expectedClientId): array
{
    if ($expectedClientId === '' || str_contains($expectedClientId, 'TU_GOOGLE_CLIENT_ID')) {
        json_response(500, [
            'ok' => false,
            'message' => 'El servidor dtvurquiza.com aún no tiene configurado google_client_id en config.php.',
        ]);
    }

    if (function_exists('openssl_verify')) {
        $segments = explode('.', $idToken);
        if (count($segments) !== 3) {
            json_response(401, ['ok' => false, 'message' => 'Formato JWT de Google inválido.']);
        }
        [$headerB64, $payloadB64, $sigB64] = $segments;
        $headerRaw = base64url_decode_strict($headerB64);
        $payloadRaw = base64url_decode_strict($payloadB64);
        $sigRaw = base64url_decode_strict($sigB64);
        if ($headerRaw === false || $payloadRaw === false || $sigRaw === false) {
            json_response(401, ['ok' => false, 'message' => 'Codificación JWT de Google inválida.']);
        }
        $header = json_decode($headerRaw, true);
        $claims = json_decode($payloadRaw, true);
        if (!is_array($header) || !is_array($claims)) {
            json_response(401, ['ok' => false, 'message' => 'Contenido JWT de Google malformado.']);
        }
        if (($header['alg'] ?? '') !== 'RS256') {
            json_response(401, ['ok' => false, 'message' => 'Algoritmo JWT no permitido (se exige RS256).']);
        }
        $kid = (string) ($header['kid'] ?? '');
        if ($kid === '') {
            json_response(401, ['ok' => false, 'message' => 'Falta identificador de clave (kid) en el token Google.']);
        }

        $matchingJwk = null;
        foreach ([false, true] as $forceRefresh) {
            $keys = fetch_google_jwks($forceRefresh);
            foreach ($keys as $jwk) {
                if (($jwk['kid'] ?? '') === $kid && ($jwk['kty'] ?? '') === 'RSA') {
                    $matchingJwk = $jwk;
                    break 2;
                }
            }
        }
        if (!is_array($matchingJwk)) {
            json_response(401, ['ok' => false, 'message' => 'Clave pública de Google no encontrada para verificar firma.']);
        }
        $pem = rsa_jwk_to_pem((string) ($matchingJwk['n'] ?? ''), (string) ($matchingJwk['e'] ?? ''));
        if ($pem === null) {
            json_response(500, ['ok' => false, 'message' => 'No se pudo construir la clave pública RSA de Google.']);
        }
        $signed = $headerB64 . '.' . $payloadB64;
        $verified = openssl_verify($signed, $sigRaw, $pem, OPENSSL_ALGO_SHA256);
        if ($verified !== 1) {
            json_response(401, ['ok' => false, 'message' => 'Firma criptográfica del token Google inválida.']);
        }
        return validate_google_claims($claims, $expectedClientId);
    }

    // Respaldo únicamente si la extensión PHP OpenSSL no existe en el servidor
    $ch = curl_init('https://oauth2.googleapis.com/tokeninfo');
    if ($ch === false) {
        json_response(500, ['ok' => false, 'message' => 'No se pudo inicializar verificación HTTPS de Google.']);
    }
    curl_setopt_array($ch, [
        CURLOPT_POST => true,
        CURLOPT_POSTFIELDS => http_build_query(['id_token' => $idToken]),
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_TIMEOUT => 10,
        CURLOPT_SSL_VERIFYPEER => true,
        CURLOPT_SSL_VERIFYHOST => 2,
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
    return validate_google_claims($claims, $expectedClientId);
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
        $appVersion = trim((string) ($input['appVersion'] ?? '2.1.0'));
        $preferences = is_array($input['preferences'] ?? null) ? $input['preferences'] : [];

        if ($idToken === '' || !preg_match('/^[0-9a-f\-]{36}$/i', $deviceUuid)) {
            json_response(400, ['ok' => false, 'message' => 'Faltan idToken o deviceUuid válido.']);
        }

        $google = verify_google_id_token($idToken, (string) ($cfg['google_client_id'] ?? ''));

        $pdo->beginTransaction();
        try {
            $find = $pdo->prepare('SELECT id, google_sub FROM dtv_users WHERE google_sub = :sub OR email = :email LIMIT 1');
            $find->execute([':sub' => $google['sub'], ':email' => $google['email']]);
            $existing = $find->fetch();

            if ($existing) {
                $existingSub = (string) ($existing['google_sub'] ?? '');
                if ($existingSub !== '' && !hash_equals($existingSub, $google['sub'])) {
                    $pdo->rollBack();
                    json_response(409, ['ok' => false, 'message' => 'El correo electrónico ya está asociado a otra identidad de Google.']);
                }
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
        $appVersion = trim((string) ($input['appVersion'] ?? '2.1.0'));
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
        $appVersion = trim((string) ($input['appVersion'] ?? '2.1.0'));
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
