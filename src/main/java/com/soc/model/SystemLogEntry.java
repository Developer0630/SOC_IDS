package com.soc.model;

import java.time.Instant;
import java.util.Objects;
import java.util.Optional;

public record SystemLogEntry(
        long id,
        Instant occurredAt,
        Optional<String> username,
        String eventType,
        SystemLogSeverity severity,
        String description,
        boolean succeeded) {

    public SystemLogEntry {
        if (id < 0) {
            throw new IllegalArgumentException("System log ID cannot be negative.");
        }
        Objects.requireNonNull(occurredAt, "occurredAt");
        username = Objects.requireNonNull(username, "username");
        if (eventType == null || eventType.isBlank()) {
            throw new IllegalArgumentException("System log event type cannot be blank.");
        }
        Objects.requireNonNull(severity, "severity");
        if (description == null || description.isBlank()) {
            throw new IllegalArgumentException("System log description cannot be blank.");
        }
    }
}
