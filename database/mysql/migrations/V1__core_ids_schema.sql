CREATE TABLE IF NOT EXISTS schema_migrations (
    version INT NOT NULL PRIMARY KEY,
    applied_at_epoch_ms BIGINT NOT NULL
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS sentinel_data_migrations (
    migration_key CHAR(64) NOT NULL PRIMARY KEY,
    source_path VARCHAR(2048) NOT NULL,
    source_sessions BIGINT NOT NULL,
    source_alerts BIGINT NOT NULL,
    source_rule_configs BIGINT NOT NULL,
    completed_at_epoch_ms BIGINT NOT NULL
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS import_sessions (
    id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL PRIMARY KEY,
    file_name VARCHAR(1024) NOT NULL,
    started_at_epoch_ms BIGINT NOT NULL,
    completed_at_epoch_ms BIGINT NULL,
    status VARCHAR(16) NOT NULL,
    total_records BIGINT NOT NULL DEFAULT 0,
    parsed_packets BIGINT NOT NULL DEFAULT 0,
    unsupported_packets BIGINT NOT NULL DEFAULT 0,
    malformed_packets BIGINT NOT NULL DEFAULT 0,
    alerts_created BIGINT NOT NULL DEFAULT 0,
    error_message TEXT NULL,
    CONSTRAINT chk_import_status CHECK
        (status IN ('RUNNING', 'COMPLETED', 'FAILED', 'CANCELLED', 'INTERRUPTED')),
    CONSTRAINT chk_import_counters CHECK
        (total_records >= 0 AND parsed_packets >= 0 AND unsupported_packets >= 0
            AND malformed_packets >= 0 AND alerts_created >= 0)
) ENGINE=InnoDB DEFAULT CHARACTER SET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS intrusion_alerts (
    id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL PRIMARY KEY,
    import_session_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    timestamp_seconds BIGINT NOT NULL,
    timestamp_nanos INT NOT NULL,
    source_ip VARCHAR(45) NULL,
    destination_ip VARCHAR(45) NULL,
    rule_id VARCHAR(64) NOT NULL,
    rule_name VARCHAR(255) NOT NULL,
    severity VARCHAR(16) NOT NULL,
    description TEXT NOT NULL,
    evidence TEXT NOT NULL,
    status VARCHAR(16) NOT NULL,
    created_at_epoch_ms BIGINT NOT NULL,
    INDEX idx_alerts_timestamp (timestamp_seconds, timestamp_nanos, id),
    INDEX idx_alerts_import_timestamp
        (import_session_id, timestamp_seconds, timestamp_nanos, id),
    INDEX idx_alerts_rule (rule_id),
    INDEX idx_alerts_severity (severity),
    CONSTRAINT fk_alert_import_session FOREIGN KEY (import_session_id)
        REFERENCES import_sessions(id) ON DELETE RESTRICT,
    CONSTRAINT chk_alert_timestamp_nanos CHECK (timestamp_nanos BETWEEN 0 AND 999999999),
    CONSTRAINT chk_alert_severity CHECK
        (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    CONSTRAINT chk_alert_status CHECK (status = 'NEW')
) ENGINE=InnoDB DEFAULT CHARACTER SET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS detection_rule_configs (
    rule_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL PRIMARY KEY,
    threshold BIGINT NOT NULL,
    window_seconds BIGINT NOT NULL,
    enabled TINYINT NOT NULL,
    updated_at_epoch_ms BIGINT NOT NULL,
    CONSTRAINT chk_rule_id CHECK
        (rule_id IN ('PORT_SCAN', 'SYN_RATE', 'ICMP_RATE')),
    CONSTRAINT chk_rule_threshold CHECK (threshold > 0),
    CONSTRAINT chk_rule_window CHECK (window_seconds BETWEEN 1 AND 3600),
    CONSTRAINT chk_rule_enabled CHECK (enabled IN (0, 1))
) ENGINE=InnoDB DEFAULT CHARACTER SET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

INSERT IGNORE INTO schema_migrations (version, applied_at_epoch_ms)
VALUES (1, CAST(UNIX_TIMESTAMP(CURRENT_TIMESTAMP(3)) * 1000 AS UNSIGNED));
