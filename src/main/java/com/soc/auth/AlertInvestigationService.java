package com.soc.auth;

import com.soc.model.AlertStatus;
import com.soc.persistence.AlertInvestigationRepository;

import java.util.Objects;
import java.util.UUID;
import java.util.Optional;

public final class AlertInvestigationService {
    private final AlertInvestigationRepository repository;

    public AlertInvestigationService(AlertInvestigationRepository repository) {
        this.repository = Objects.requireNonNull(repository, "repository");
    }

    public void update(
            AuthSession session,
            UUID alertId,
            AlertStatus status,
            String note) {
        AuthenticatedUser user = Objects.requireNonNull(session, "session").currentUser();
        session.requireRole(UserRole.ADMIN, UserRole.ANALYST);
        Objects.requireNonNull(alertId, "alertId");
        Objects.requireNonNull(status, "status");
        String normalizedNote = Objects.requireNonNullElse(note, "").trim();
        if (normalizedNote.length() > 5_000) {
            throw new IllegalArgumentException("Investigation note cannot exceed 5,000 characters.");
        }
        repository.update(alertId, status, normalizedNote, user.id());
    }

    public Optional<String> findNote(AuthSession session, UUID alertId) {
        Objects.requireNonNull(session, "session").currentUser();
        return repository.findNote(Objects.requireNonNull(alertId, "alertId"));
    }
}
