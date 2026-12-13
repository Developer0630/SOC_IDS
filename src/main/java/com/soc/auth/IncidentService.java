package com.soc.auth;

import com.soc.model.Incident;
import com.soc.model.IncidentHistory;
import com.soc.model.IncidentNote;
import com.soc.model.IncidentStats;
import com.soc.model.IncidentStatus;
import com.soc.model.RiskLevel;
import com.soc.persistence.IncidentRepository;

import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

public final class IncidentService {
    private final IncidentRepository repository;

    public IncidentService(IncidentRepository repository) {
        this.repository = Objects.requireNonNull(repository, "repository");
    }

    public Incident createManual(
            AuthSession session,
            String title,
            String description,
            String incidentType,
            RiskLevel severity,
            String sourceIp,
            String destinationIp,
            Long assignedAnalystId) {
        session.requireRole(UserRole.ADMIN, UserRole.ANALYST);
        validateText(title, "Incident title", 255);
        validateText(description, "Incident description", 6000);
        validateText(incidentType, "Incident type", 64);
        Objects.requireNonNull(severity, "severity");
        AuthenticatedUser creator = session.currentUser();
        Long effectiveAssignee = assignedAnalystId == null ? creator.id() : assignedAnalystId;
        String code = "INC-" + Instant.now().toEpochMilli() + "-" + UUID.randomUUID().toString().substring(0, 8).toUpperCase();
        return repository.createManual(
                code,
                title.trim(),
                description.trim(),
                incidentType.trim(),
                severity,
                normalizeOptional(sourceIp),
                normalizeOptional(destinationIp),
                effectiveAssignee,
                creator.id());
    }

    public Incident createFromAlert(AuthSession session, UUID alertId) {
        session.requireRole(UserRole.ADMIN, UserRole.ANALYST);
        Objects.requireNonNull(alertId, "alertId");
        return repository.createFromAlert(alertId, session.currentUser().id());
    }

    public Optional<Incident> findById(AuthSession session, UUID incidentId) {
        session.currentUser();
        Objects.requireNonNull(incidentId, "incidentId");
        return repository.findById(incidentId);
    }

    public IncidentRepository.IncidentPage find(
            AuthSession session,
            String search,
            IncidentStatus status,
            RiskLevel severity,
            Optional<Instant> from,
            Optional<Instant> to,
            int offset,
            int limit) {
        session.currentUser();
        if (offset < 0) throw new IllegalArgumentException("Page offset cannot be negative.");
        if (limit < 1 || limit > 500) throw new IllegalArgumentException("Page size must be between 1 and 500.");
        if (from.isPresent() && to.isPresent() && from.get().isAfter(to.get())) {
            throw new IllegalArgumentException("The from time cannot be after the to time.");
        }
        return repository.find(search, status, severity, from, to, offset, limit);
    }

    public void updateDetails(
            AuthSession session,
            UUID incidentId,
            String title,
            String description,
            RiskLevel severity) {
        session.requireRole(UserRole.ADMIN, UserRole.ANALYST);
        validateText(title, "Incident title", 255);
        validateText(description, "Incident description", 6000);
        Objects.requireNonNull(severity, "severity");
        repository.updateDetails(incidentId, title.trim(), description.trim(), severity, session.currentUser().id());
    }

    public void changeStatus(AuthSession session, UUID incidentId, IncidentStatus status) {
        session.requireRole(UserRole.ADMIN, UserRole.ANALYST);
        Objects.requireNonNull(status, "status");
        repository.changeStatus(incidentId, status, session.currentUser().id());
    }

    public void assignAnalyst(AuthSession session, UUID incidentId, Long analystId) {
        session.requireRole(UserRole.ADMIN, UserRole.ANALYST);
        repository.assignAnalyst(incidentId, analystId, session.currentUser().id());
    }

    public IncidentNote addNote(AuthSession session, UUID incidentId, String content) {
        session.requireRole(UserRole.ADMIN, UserRole.ANALYST);
        validateText(content, "Note content", 6000);
        return repository.addNote(incidentId, session.currentUser().id(), content.trim());
    }

    public List<IncidentHistory> findHistory(AuthSession session, UUID incidentId) {
        session.currentUser();
        return repository.findHistory(incidentId);
    }

    public List<IncidentNote> findNotes(AuthSession session, UUID incidentId) {
        session.currentUser();
        Objects.requireNonNull(incidentId, "incidentId");
        return repository.findNotes(incidentId);
    }

    public IncidentStats stats(AuthSession session) {
        session.currentUser();
        return repository.stats();
    }

    private static String normalizeOptional(String value) {
        if (value == null || value.trim().isEmpty()) return null;
        return value.trim();
    }

    private static void validateText(String value, String name, int maxLength) {
        if (value == null || value.trim().isEmpty()) throw new IllegalArgumentException(name + " is required.");
        if (value.trim().length() > maxLength) throw new IllegalArgumentException(name + " cannot exceed " + maxLength + " characters.");
    }
}
