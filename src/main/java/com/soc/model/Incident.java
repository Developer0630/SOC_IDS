package com.soc.model;

import java.time.Instant;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

public record Incident(
        UUID id,
        String incidentCode,
        String title,
        String description,
        String incidentType,
        RiskLevel severity,
        IncidentStatus status,
        Optional<String> sourceIp,
        Optional<String> destinationIp,
        Optional<UUID> relatedAlertId,
        Optional<Long> assignedAnalystId,
        String assignedAnalystName,
        long createdBy,
        String createdByName,
        Instant createdAt,
        Instant updatedAt,
        Optional<Instant> resolvedAt) {

    public Incident {
        Objects.requireNonNull(id, "id");
        if (incidentCode == null || incidentCode.isBlank()) throw new IllegalArgumentException("Incident code is required.");
        if (title == null || title.isBlank()) throw new IllegalArgumentException("Incident title is required.");
        if (description == null || description.isBlank()) throw new IllegalArgumentException("Incident description is required.");
        if (incidentType == null || incidentType.isBlank()) throw new IllegalArgumentException("Incident type is required.");
        Objects.requireNonNull(severity, "severity");
        Objects.requireNonNull(status, "status");
        sourceIp = Objects.requireNonNull(sourceIp, "sourceIp");
        destinationIp = Objects.requireNonNull(destinationIp, "destinationIp");
        relatedAlertId = Objects.requireNonNull(relatedAlertId, "relatedAlertId");
        assignedAnalystId = Objects.requireNonNull(assignedAnalystId, "assignedAnalystId");
        resolvedAt = Objects.requireNonNull(resolvedAt, "resolvedAt");
        Objects.requireNonNull(createdAt, "createdAt");
        Objects.requireNonNull(updatedAt, "updatedAt");
    }
}
