package com.soc.persistence;

import com.soc.model.Incident;
import com.soc.model.IncidentHistory;
import com.soc.model.IncidentNote;
import com.soc.model.IncidentStats;
import com.soc.model.IncidentStatus;
import com.soc.model.RiskLevel;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface IncidentRepository {
    Incident createManual(
            String incidentCode,
            String title,
            String description,
            String incidentType,
            RiskLevel severity,
            String sourceIp,
            String destinationIp,
            Long assignedAnalystId,
            long createdBy);

    Incident createFromAlert(UUID alertId, long createdBy);

    Optional<Incident> findById(UUID incidentId);

    IncidentPage find(
            String search,
            IncidentStatus status,
            RiskLevel severity,
            Optional<Instant> from,
            Optional<Instant> to,
            int offset,
            int limit);

    void updateDetails(UUID incidentId, String title, String description, RiskLevel severity, long userId);

    void changeStatus(UUID incidentId, IncidentStatus status, long userId);

    void assignAnalyst(UUID incidentId, Long analystId, long userId);

    IncidentNote addNote(UUID incidentId, long userId, String content);

    List<IncidentNote> findNotes(UUID incidentId);

    List<IncidentHistory> findHistory(UUID incidentId);

    IncidentStats stats();

    record IncidentPage(List<Incident> items, long total) {}
}
