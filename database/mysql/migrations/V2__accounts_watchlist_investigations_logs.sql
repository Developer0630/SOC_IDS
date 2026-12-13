CREATE TABLE IF NOT EXISTS accounts (
    id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(32) NOT NULL,
    email VARCHAR(254) NOT NULL,
    password_hash VARCHAR(100) NOT NULL,
    role VARCHAR(16) NOT NULL,
    enabled TINYINT NOT NULL DEFAULT 1,
    created_at_epoch_ms BIGINT NOT NULL,
    UNIQUE KEY uq_accounts_username (username),
    UNIQUE KEY uq_accounts_email (email),
    CONSTRAINT chk_account_role CHECK (role IN ('ADMIN', 'ANALYST', 'VIEWER')),
    CONSTRAINT chk_account_enabled CHECK (enabled IN (0, 1))
) ENGINE=InnoDB DEFAULT CHARACTER SET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS ip_watchlist (
    id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    network_cidr VARCHAR(49) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    note VARCHAR(1000) NOT NULL,
    created_by BIGINT NOT NULL,
    created_at_epoch_ms BIGINT NOT NULL,
    UNIQUE KEY uq_watchlist_network (network_cidr),
    INDEX idx_watchlist_created (created_at_epoch_ms),
    CONSTRAINT fk_watchlist_account FOREIGN KEY (created_by)
        REFERENCES accounts(id) ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARACTER SET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS alert_investigations (
    alert_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL PRIMARY KEY,
    status VARCHAR(32) NOT NULL,
    note TEXT NULL,
    updated_by BIGINT NOT NULL,
    updated_at_epoch_ms BIGINT NOT NULL,
    INDEX idx_investigation_status (status, updated_at_epoch_ms),
    CONSTRAINT fk_investigation_alert FOREIGN KEY (alert_id)
        REFERENCES intrusion_alerts(id) ON DELETE CASCADE,
    CONSTRAINT fk_investigation_account FOREIGN KEY (updated_by)
        REFERENCES accounts(id) ON DELETE RESTRICT,
    CONSTRAINT chk_investigation_status CHECK
        (status IN ('NEW', 'INVESTIGATING', 'BENIGN', 'FALSE_POSITIVE', 'CONFIRMED_INCIDENT'))
) ENGINE=InnoDB DEFAULT CHARACTER SET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS system_logs (
    id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    occurred_at_epoch_ms BIGINT NOT NULL,
    username VARCHAR(32) NULL,
    event_type VARCHAR(64) NOT NULL,
    severity VARCHAR(16) NOT NULL,
    description VARCHAR(2000) NOT NULL,
    succeeded TINYINT NOT NULL,
    INDEX idx_system_logs_time (occurred_at_epoch_ms, id),
    INDEX idx_system_logs_type (event_type, occurred_at_epoch_ms),
    INDEX idx_system_logs_severity (severity, occurred_at_epoch_ms),
    CONSTRAINT chk_system_log_severity CHECK (severity IN ('INFO', 'WARNING', 'ERROR')),
    CONSTRAINT chk_system_log_succeeded CHECK (succeeded IN (0, 1))
) ENGINE=InnoDB DEFAULT CHARACTER SET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

INSERT IGNORE INTO schema_migrations (version, applied_at_epoch_ms)
VALUES (2, CAST(UNIX_TIMESTAMP(CURRENT_TIMESTAMP(3)) * 1000 AS UNSIGNED));
