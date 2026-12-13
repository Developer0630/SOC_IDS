package com.soc.model;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

public record IncidentHistory(
        long id,
        UUID incidentId,
        long userId,
        String username,
        String action,
        Optional<String> oldValue,
        Optional<String> newValue,
        Instant createdAt) {
}
