package com.soc.auth;

import com.soc.model.SystemLogEntry;
import com.soc.model.SystemLogSeverity;
import com.soc.persistence.SystemLogRepository;

import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

public final class SystemLogService {
    private final SystemLogRepository repository;

    public SystemLogService(SystemLogRepository repository) {
        this.repository = Objects.requireNonNull(repository, "repository");
    }

    public void record(
            Optional<String> username,
            String eventType,
            SystemLogSeverity severity,
            String description,
            boolean succeeded) {
        String type = Objects.requireNonNullElse(eventType, "").trim();
        String message = Objects.requireNonNullElse(description, "").trim();
        if (!type.matches("[A-Z][A-Z0-9_]{1,63}")) {
            throw new IllegalArgumentException("System log event type must be a stable uppercase identifier.");
        }
        if (message.isBlank() || message.length() > 2_000) {
            throw new IllegalArgumentException("System log description must contain 1–2,000 characters.");
        }
        Optional<String> safeUsername = Objects.requireNonNull(username, "username")
                .map(String::trim)
                .filter(value -> !value.isEmpty());
        safeUsername.ifPresent(value -> {
            if (value.length() > 32) {
                throw new IllegalArgumentException("System log username cannot exceed 32 characters.");
            }
        });
        repository.append(safeUsername, type, Objects.requireNonNull(severity, "severity"), message, succeeded);
    }

    public List<SystemLogEntry> findRecent(
            AuthSession session,
            String search,
            Optional<String> eventType,
            Optional<SystemLogSeverity> severity,
            Optional<Instant> from,
            Optional<Instant> to,
            int limit) {
        Objects.requireNonNull(session, "session").requireRole(UserRole.ADMIN);
        if (limit < 1 || limit > 1_000) {
            throw new IllegalArgumentException("System log query limit must be between 1 and 1,000.");
        }
        if (from.isPresent() && to.isPresent() && from.orElseThrow().isAfter(to.orElseThrow())) {
            throw new IllegalArgumentException("System log start time must not be after end time.");
        }
        return repository.findRecent(
                Objects.requireNonNullElse(search, "").trim(),
                Objects.requireNonNull(eventType, "eventType"),
                Objects.requireNonNull(severity, "severity"),
                Objects.requireNonNull(from, "from"),
                Objects.requireNonNull(to, "to"),
                limit);
    }
}
