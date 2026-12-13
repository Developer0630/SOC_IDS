package com.soc.persistence;

import com.soc.model.SystemLogEntry;
import com.soc.model.SystemLogSeverity;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

public interface SystemLogRepository {
    void append(
            Optional<String> username,
            String eventType,
            SystemLogSeverity severity,
            String description,
            boolean succeeded);

    List<SystemLogEntry> findRecent(
            String search,
            Optional<String> eventType,
            Optional<SystemLogSeverity> severity,
            Optional<Instant> from,
            Optional<Instant> to,
            int limit);
}
