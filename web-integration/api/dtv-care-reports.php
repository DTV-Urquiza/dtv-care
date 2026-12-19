<?php
/**
 * Endpoint de recepción y consulta de informes técnicos `.txt` para DTV Care v2.0.0.
 *
 * Rutas soportadas:
 * - POST /api/dtv-care/reports  (envía un informe técnico autenticado con Bearer <deviceToken>)
 * - GET  /api/dtv-care/reports  (lista los últimos 20 informes del equipo autenticado)
 */

declare(strict_types=1);

function report_json_response(int $status, array $payload): never
{
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store, no-cache, must-revalidate');
    echo json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    exit;
}

$cfgPath = __DIR__ . '/config.php';
if (!is_file($cfgPath)) {
    report_json_response(500, ['ok' => false, 'message' => 'Falta configurar api/config.php en el servidor.']);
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
        report_json_response(403, ['ok' => false, 'message' => 'Origen CORS no autorizado.']);
    }
    header("Access-Control-Allow-Origin: {$origin}");
    header('Vary: Origin');
}
header('Access-Control-Allow-Methods: GET, POST, OPTIONS');
header('Access-Control-Allow-Headers: Content-Type, Authorization');

$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
if ($method === 'OPTIONS') {
    http_response_code(204);
    exit;
}

$authHeader = $_SERVER['HTTP_AUTHORIZATION']
    ?? $_SERVER['REDIRECT_HTTP_AUTHORIZATION']
    ?? '';
if ($authHeader === '' && function_exists('apache_request_headers')) {
    foreach (apache_request_headers() as $k => $v) {
        if (strcasecmp((string) $k, 'Authorization') === 0) {
            $authHeader = (string) $v;
            break;
        }
    }
}
if (preg_match('/^\s*Bearer\s+([A-Za-z0-9._\-]+)\s*$/', $authHeader, $m) !== 1) {
    report_json_response(401, ['ok' => false, 'message' => 'Falta token Bearer de dispositivo.']);
}
$tokenHash = hash('sha256', $m[1]);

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
    report_json_response(500, ['ok' => false, 'message' => 'Error de conexión con MySQL.']);
}

$devStmt = $pdo->prepare(
    'SELECT id, user_id, device_uuid, device_name FROM dtv_linked_devices WHERE token_hash = :h AND revoked_at IS NULL LIMIT 1'
);
$devStmt->execute([':h' => $tokenHash]);
$device = $devStmt->fetch();
if (!$device) {
    report_json_response(401, ['ok' => false, 'message' => 'Dispositivo no autorizado o desvinculado.']);
}

$deviceId = (int) $device['id'];
$userId = (int) $device['user_id'];

if ($method === 'GET') {
    $listStmt = $pdo->prepare(
        'SELECT report_uid AS reportId, device_name AS deviceName, app_version AS appVersion,
                protection_score AS protectionScore, smart_level AS smartLevel,
                network_status AS networkStatus, realtime_enabled AS realtimeEnabled,
                quarantine_count AS quarantineCount, created_at AS createdAt
         FROM dtv_device_reports
         WHERE user_id = :uid
         ORDER BY created_at DESC
         LIMIT 20'
    );
    $listStmt->execute([':uid' => $userId]);
    report_json_response(200, ['ok' => true, 'reports' => $listStmt->fetchAll()]);
}

if ($method !== 'POST') {
    report_json_response(405, ['ok' => false, 'message' => 'Método no permitido.']);
}

$maxBytes = (int) ($cfg['max_report_bytes'] ?? 262144);
$raw = file_get_contents('php://input');
if ($raw === false || trim($raw) === '') {
    report_json_response(400, ['ok' => false, 'message' => 'Cuerpo de informe vacío.']);
}
if (strlen($raw) > $maxBytes + 8192) {
    report_json_response(413, ['ok' => false, 'message' => 'El informe excede el tamaño máximo permitido (256 KB).']);
}

$data = json_decode($raw, true);
if (!is_array($data)) {
    report_json_response(400, ['ok' => false, 'message' => 'JSON inválido en envío de informe.']);
}

$reportText = (string) ($data['reportText'] ?? '');
if (trim($reportText) === '' || strlen($reportText) > $maxBytes) {
    report_json_response(400, ['ok' => false, 'message' => 'El texto del informe es obligatorio y no debe superar 256 KB.']);
}

// Límite de frecuencia por dispositivo (máx. N informes por hora)
$maxPerHour = max(1, (int) ($cfg['max_reports_per_hour'] ?? 10));
$rateStmt = $pdo->prepare(
    'SELECT COUNT(*) AS cnt FROM dtv_device_reports WHERE device_id = :did AND created_at > DATE_SUB(NOW(), INTERVAL 1 HOUR)'
);
$rateStmt->execute([':did' => $deviceId]);
$recentCount = (int) (($rateStmt->fetch())['cnt'] ?? 0);
if ($recentCount >= $maxPerHour) {
    report_json_response(429, [
        'ok' => false,
        'message' => 'Has alcanzado el límite temporal de envíos de informes (máximo 10 por hora).',
    ]);
}

$providedDeviceUuid = trim((string) ($data['deviceUuid'] ?? ''));
if ($providedDeviceUuid !== '' && !hash_equals((string) $device['device_uuid'], $providedDeviceUuid)) {
    report_json_response(403, ['ok' => false, 'message' => 'El identificador de equipo no coincide con el token de sesión.']);
}

$reportUid = 'rep_' . bin2hex(random_bytes(12));
$deviceName = trim((string) ($data['deviceName'] ?? $device['device_name']));
$appVersion = trim((string) ($data['appVersion'] ?? '2.1.0'));
$score = max(0, min(100, (int) ($data['protectionScore'] ?? 0)));
$smartLevel = in_array((string) ($data['smartLevel'] ?? ''), ['emerald', 'amber', 'rose'], true)
    ? (string) $data['smartLevel']
    : 'emerald';
$networkStatus = mb_substr(trim((string) ($data['networkStatus'] ?? 'Desconocida')), 0, 32);
$realtimeEnabled = filter_var($data['realtimeEnabled'] ?? true, FILTER_VALIDATE_BOOLEAN) ? 1 : 0;
$quarantineCount = max(0, (int) ($data['quarantineCount'] ?? 0));

$ins = $pdo->prepare(
    'INSERT INTO dtv_device_reports
        (user_id, device_id, report_uid, device_name, app_version, protection_score,
         smart_level, network_status, realtime_enabled, quarantine_count, report_text)
     VALUES
        (:uid, :did, :ruid, :dname, :aver, :score, :slevel, :nstat, :rt, :qcnt, :rtext)'
);
$ins->execute([
    ':uid' => $userId,
    ':did' => $deviceId,
    ':ruid' => $reportUid,
    ':dname' => mb_substr($deviceName, 0, 160),
    ':aver' => mb_substr($appVersion, 0, 32),
    ':score' => $score,
    ':slevel' => $smartLevel,
    ':nstat' => $networkStatus,
    ':rt' => $realtimeEnabled,
    ':qcnt' => $quarantineCount,
    ':rtext' => $reportText,
]);

report_json_response(201, [
    'ok' => true,
    'reportId' => $reportUid,
    'message' => 'Informe técnico recibido y guardado en tu cuenta de dtvurquiza.com.',
]);
