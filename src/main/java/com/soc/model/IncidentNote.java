package com.soc.model;

import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

public record IncidentNote(long id, UUID incidentId, long userId, String username, String content, Instant createdAt) {
    public IncidentNote {
        if (id <= 0) throw new IllegalArgumentException("Note ID must be positive.");
        Objects.requireNonNull(incidentId, "incidentId");
        if (userId <= 0) throw new IllegalArgumentException("User ID must be positive.");
        if (content == null || content.isBlank()) throw new IllegalArgumentException("Note content is required.");
        Objects.requireNonNull(createdAt, "createdAt");
    }
}
