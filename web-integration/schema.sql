-- ============================================================================
-- Esquema MySQL / MariaDB para DTV Care v2.0.0 — DTV Urquiza S.L.
-- Compatible con cPanel / phpMyAdmin (Hostinet) — utf8mb4_unicode_ci
-- ============================================================================

SET NAMES utf8mb4;
SET time_zone = '+00:00';

CREATE TABLE IF NOT EXISTS `dtv_users` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `google_sub` VARCHAR(128) NULL,
  `email` VARCHAR(191) NOT NULL,
  `name` VARCHAR(191) NOT NULL DEFAULT '',
  `avatar_url` VARCHAR(512) NULL,
  `role` ENUM('customer', 'technician', 'admin') NOT NULL DEFAULT 'customer',
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  `last_login_at` DATETIME NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_dtv_users_email` (`email`),
  UNIQUE KEY `uq_dtv_users_google_sub` (`google_sub`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `dtv_linked_devices` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `user_id` BIGINT UNSIGNED NOT NULL,
  `device_uuid` CHAR(36) NOT NULL,
  `device_name` VARCHAR(160) NOT NULL,
  `os_name` VARCHAR(160) NOT NULL DEFAULT '',
  `app_version` VARCHAR(32) NOT NULL DEFAULT '2.0.0',
  `token_hash` CHAR(64) NOT NULL,
  `preferences_json` JSON NULL,
  `linked_via` ENUM('google', 'code') NOT NULL DEFAULT 'google',
  `revoked_at` DATETIME NULL,
  `last_synced_at` DATETIME NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_dtv_device_uuid` (`device_uuid`),
  UNIQUE KEY `uq_dtv_device_token_hash` (`token_hash`),
  KEY `idx_dtv_devices_user` (`user_id`),
  CONSTRAINT `fk_dtv_devices_user`
    FOREIGN KEY (`user_id`) REFERENCES `dtv_users` (`id`)
    ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `dtv_device_reports` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `user_id` BIGINT UNSIGNED NOT NULL,
  `device_id` BIGINT UNSIGNED NOT NULL,
  `report_uid` VARCHAR(48) NOT NULL,
  `device_name` VARCHAR(160) NOT NULL,
  `app_version` VARCHAR(32) NOT NULL DEFAULT '2.0.0',
  `protection_score` TINYINT UNSIGNED NOT NULL DEFAULT 0,
  `smart_level` VARCHAR(16) NOT NULL DEFAULT 'emerald',
  `network_status` VARCHAR(32) NOT NULL DEFAULT 'Desconocida',
  `realtime_enabled` TINYINT(1) NOT NULL DEFAULT 1,
  `quarantine_count` INT UNSIGNED NOT NULL DEFAULT 0,
  `report_text` MEDIUMTEXT NOT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_dtv_report_uid` (`report_uid`),
  KEY `idx_dtv_reports_user_created` (`user_id`, `created_at`),
  KEY `idx_dtv_reports_device_created` (`device_id`, `created_at`),
  CONSTRAINT `fk_dtv_reports_user`
    FOREIGN KEY (`user_id`) REFERENCES `dtv_users` (`id`)
    ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT `fk_dtv_reports_device`
    FOREIGN KEY (`device_id`) REFERENCES `dtv_linked_devices` (`id`)
    ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `dtv_link_codes` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `user_id` BIGINT UNSIGNED NOT NULL,
  `code_hash` CHAR(64) NOT NULL,
  `expires_at` DATETIME NOT NULL,
  `used_at` DATETIME NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_dtv_link_code_hash` (`code_hash`),
  KEY `idx_dtv_codes_user` (`user_id`),
  CONSTRAINT `fk_dtv_codes_user`
    FOREIGN KEY (`user_id`) REFERENCES `dtv_users` (`id`)
    ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
