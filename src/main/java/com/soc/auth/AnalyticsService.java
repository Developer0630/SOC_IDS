package com.soc.auth;

import com.soc.model.AnalyticsSnapshot;
import com.soc.persistence.AnalyticsRepository;

import java.time.Instant;
import java.util.Objects;
import java.util.Optional;

public final class AnalyticsService {
    private final AnalyticsRepository repository;

    public AnalyticsService(AnalyticsRepository repository) {
        this.repository = Objects.requireNonNull(repository, "repository");
    }

    public AnalyticsSnapshot query(
            AuthSession session,
            Optional<Instant> from,
            Optional<Instant> to,
            int limit) {
        Objects.requireNonNull(session, "session").requireRole(UserRole.ADMIN, UserRole.ANALYST, UserRole.VIEWER);
        Objects.requireNonNull(from, "from");
        Objects.requireNonNull(to, "to");
        if (from.isPresent() && to.isPresent() && from.orElseThrow().isAfter(to.orElseThrow())) {
            throw new IllegalArgumentException("Report start time must not be after end time.");
        }
        if (limit < 1 || limit > 500) {
            throw new IllegalArgumentException("Report result limit must be between 1 and 500.");
        }
        return repository.query(from, to, limit);
    }
}
