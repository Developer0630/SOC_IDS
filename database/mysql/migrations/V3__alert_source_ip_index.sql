CREATE INDEX idx_alerts_source_ip ON intrusion_alerts(source_ip);

INSERT IGNORE INTO schema_migrations (version, applied_at_epoch_ms)
VALUES (3, CAST(UNIX_TIMESTAMP(CURRENT_TIMESTAMP(3)) * 1000 AS UNSIGNED));
