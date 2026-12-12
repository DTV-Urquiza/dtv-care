<?php
/**
 * Plantilla de configuración para los endpoints PHP 8 de DTV Care en dtvurquiza.com.
 * Copia este archivo a `config.php` en el servidor y rellena tus credenciales reales.
 * NUNCA subas `config.php` con contraseñas reales a un repositorio público.
 */

declare(strict_types=1);

return [
    // Conexión MySQL / MariaDB en cPanel (Hostinet)
    'db_host' => '127.0.0.1',
    'db_port' => 3306,
    'db_name' => 'dtvurqui_dtvcare',
    'db_user' => 'dtvurqui_api',
    'db_pass' => 'CAMBIA_ESTA_CONTRASENA_SEGURA',

    // Client ID OAuth 2.0 (Aplicación de escritorio) obtenido en Google Cloud Console
    'google_client_id' => 'TU_GOOGLE_CLIENT_ID.apps.googleusercontent.com',

    // Orígenes permitidos para CORS (web dtvurquiza.com + aplicación Tauri)
    'allowed_origins' => [
        'https://dtvurquiza.com',
        'https://www.dtvurquiza.com',
        'http://tauri.localhost',
        'https://tauri.localhost',
        'tauri://localhost',
    ],

    // Clave interna opcional para emitir códigos de 6 dígitos desde tu área privada PHP/WordPress
    'portal_secret' => 'GENERA_UNA_CLAVE_ALEATORIA_DE_64_HEX',

    // Límite máximo de tamaño del informe técnico (256 KB) y límite horario por equipo
    'max_report_bytes' => 262144,
    'max_reports_per_hour' => 10,
];
