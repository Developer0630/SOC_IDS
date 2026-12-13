CREATE TABLE IF NOT EXISTS incidents (
    id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL PRIMARY KEY,
    incident_code VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    title VARCHAR(255) NOT NULL,
    description TEXT NOT NULL,
    incident_type VARCHAR(64) NOT NULL,
    severity VARCHAR(16) NOT NULL,
    status VARCHAR(32) NOT NULL,
    source_ip VARCHAR(45) NULL,
    destination_ip VARCHAR(45) NULL,
    related_alert_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NULL,
    assigned_analyst_id BIGINT NULL,
    created_by BIGINT NOT NULL,
    created_at_epoch_ms BIGINT NOT NULL,
    updated_at_epoch_ms BIGINT NOT NULL,
    resolved_at_epoch_ms BIGINT NULL,
    UNIQUE KEY uq_incident_code (incident_code),
    UNIQUE KEY uq_incident_related_alert (related_alert_id),
    INDEX idx_incident_severity_status (severity, status),
    INDEX idx_incident_created (created_at_epoch_ms),
    INDEX idx_incident_assigned (assigned_analyst_id),
    CONSTRAINT fk_incident_related_alert FOREIGN KEY (related_alert_id)
        REFERENCES intrusion_alerts(id) ON DELETE RESTRICT,
    CONSTRAINT fk_incident_assigned_account FOREIGN KEY (assigned_analyst_id)
        REFERENCES accounts(id) ON DELETE RESTRICT,
    CONSTRAINT fk_incident_creator_account FOREIGN KEY (created_by)
        REFERENCES accounts(id) ON DELETE RESTRICT,
    CONSTRAINT chk_incident_severity CHECK
        (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')),
    CONSTRAINT chk_incident_status CHECK
        (status IN ('NEW', 'INVESTIGATING', 'RESOLVED', 'FALSE_POSITIVE'))
) ENGINE=InnoDB DEFAULT CHARACTER SET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS incident_notes (
    id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    incident_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    user_id BIGINT NOT NULL,
    content TEXT NOT NULL,
    created_at_epoch_ms BIGINT NOT NULL,
    INDEX idx_incident_note_incident (incident_id, created_at_epoch_ms),
    CONSTRAINT fk_incident_note_incident FOREIGN KEY (incident_id)
        REFERENCES incidents(id) ON DELETE CASCADE,
    CONSTRAINT fk_incident_note_user FOREIGN KEY (user_id)
        REFERENCES accounts(id) ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARACTER SET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS incident_history (
    id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    incident_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    user_id BIGINT NOT NULL,
    action VARCHAR(64) NOT NULL,
    old_value TEXT NULL,
    new_value TEXT NULL,
    created_at_epoch_ms BIGINT NOT NULL,
    INDEX idx_incident_history_incident (incident_id, created_at_epoch_ms),
    CONSTRAINT fk_incident_history_incident FOREIGN KEY (incident_id)
        REFERENCES incidents(id) ON DELETE CASCADE,
    CONSTRAINT fk_incident_history_user FOREIGN KEY (user_id)
        REFERENCES accounts(id) ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARACTER SET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
