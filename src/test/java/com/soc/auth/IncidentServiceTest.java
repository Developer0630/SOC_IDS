package com.soc.auth;

import com.soc.model.Incident;
import com.soc.model.IncidentHistory;
import com.soc.model.IncidentNote;
import com.soc.model.IncidentStats;
import com.soc.model.IncidentStatus;
import com.soc.model.RiskLevel;
import com.soc.persistence.IncidentRepository;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class IncidentServiceTest {
    @Test
    void viewerCanReadButCannotCreateOrChange() {
        FakeIncidentRepository repository = new FakeIncidentRepository();
        IncidentService service = new IncidentService(repository);
        AuthSession viewer = session(1, "viewer", UserRole.VIEWER);

        assertTrue(service.find(viewer, "", null, null, Optional.empty(), Optional.empty(), 0, 50).items().isEmpty());
        assertThrows(AuthorizationException.class, () -> service.createManual(
                viewer, "Title", "Description", "PORT_SCAN", RiskLevel.HIGH, null, null, null));
        assertThrows(AuthorizationException.class, () -> service.changeStatus(
                viewer, UUID.randomUUID(), IncidentStatus.INVESTIGATING));
        assertThrows(AuthorizationException.class, () ->
                service.assignAnalyst(viewer, UUID.randomUUID(), 2L));
    }

    @Test
    void creatorIsAssignedByDefaultAndAdminCanChooseAnotherAnalyst() {
        FakeIncidentRepository repository = new FakeIncidentRepository();
        IncidentService service = new IncidentService(repository);

        Incident analystIncident = service.createManual(
                session(2, "analyst", UserRole.ANALYST),
                "Analyst incident", "Description", "SYN_RATE",
                RiskLevel.HIGH, null, null, null);
        assertEquals(2L, analystIncident.assignedAnalystId().orElseThrow());

        Incident adminIncident = service.createManual(
                session(10, "admin", UserRole.ADMIN),
                "Admin incident", "Description", "PORT_SCAN",
                RiskLevel.CRITICAL, null, null, null);
        assertEquals(10L, adminIncident.assignedAnalystId().orElseThrow());

        Incident chosenIncident = service.createManual(
                session(10, "admin", UserRole.ADMIN),
                "Chosen incident", "Description", "PORT_SCAN",
                RiskLevel.MEDIUM, null, null, 3L);
        assertEquals(3L, chosenIncident.assignedAnalystId().orElseThrow());
    }

    @Test
    void alertConversionAssignsTheCreatorAndPreservesAssignmentOnDetailsUpdate() {
        FakeIncidentRepository repository = new FakeIncidentRepository();
        IncidentService service = new IncidentService(repository);
        AuthSession analyst = session(2, "analyst", UserRole.ANALYST);
        UUID alertId = UUID.randomUUID();

        Incident incident = service.createFromAlert(analyst, alertId);
        assertEquals(2L, incident.assignedAnalystId().orElseThrow());

        service.updateDetails(analyst, incident.id(),
                "Updated title", "Updated description", RiskLevel.CRITICAL);
        assertEquals(2L, repository.findById(incident.id()).orElseThrow().assignedAnalystId().orElseThrow());
    }

    @Test
    void assigningTheCurrentAnalystDoesNotAddHistory() {
        FakeIncidentRepository repository = new FakeIncidentRepository();
        IncidentService service = new IncidentService(repository);
        AuthSession analyst = session(2, "analyst", UserRole.ANALYST);
        Incident incident = service.createManual(
                analyst, "Incident", "Description", "ICMP_RATE",
                RiskLevel.LOW, null, null, null);
        int historyBefore = repository.historyCount;

        service.assignAnalyst(analyst, incident.id(), 2L);

        assertEquals(historyBefore, repository.historyCount);
    }

    @Test
    void analystCanCreateUpdateStatusAssignAndNote() {
        FakeIncidentRepository repository = new FakeIncidentRepository();
        IncidentService service = new IncidentService(repository);
        AuthSession analyst = session(2, "analyst", UserRole.ANALYST);

        Incident created = service.createManual(
                analyst, "Suspicious traffic", "Repeated SYN packets", "SYN_RATE",
                RiskLevel.HIGH, "198.51.100.20", "203.0.113.10", null);
        assertEquals(IncidentStatus.NEW, created.status());

        service.updateDetails(analyst, created.id(), "Updated title", "Updated description", RiskLevel.CRITICAL);
        assertEquals("Updated title", repository.updatedTitle);

        service.changeStatus(analyst, created.id(), IncidentStatus.INVESTIGATING);
        assertEquals(IncidentStatus.INVESTIGATING, repository.status);

        service.assignAnalyst(analyst, created.id(), 3L);
        assertEquals(3L, repository.assignedAnalystId);

        IncidentNote note = service.addNote(analyst, created.id(), "Reviewed packet evidence");
        assertEquals("Reviewed packet evidence", note.content());
        assertEquals(6, repository.historyCount);
    }

    @Test
    void alertConversionIsRejectedWhenTheAlertIsAlreadyLinked() {
        FakeIncidentRepository repository = new FakeIncidentRepository();
        repository.duplicateAlertId = UUID.randomUUID();
        IncidentService service = new IncidentService(repository);

        assertThrows(IllegalArgumentException.class, () ->
                service.createFromAlert(session(2, "analyst", UserRole.ANALYST),
                        repository.duplicateAlertId));
    }

    private static AuthSession session(long id, String username, UserRole role) {
        return new AuthSession(new AuthenticatedUser(
                id, username, username + "@example.test", role));
    }

    private static final class FakeIncidentRepository implements IncidentRepository {
        private final Map<UUID, Incident> incidents = new java.util.HashMap<>();
        UUID duplicateAlertId;
        String updatedTitle;
        IncidentStatus status;
        Long assignedAnalystId;
        int historyCount;

        @Override
        public Incident createManual(String incidentCode, String title, String description,
                                     String incidentType, RiskLevel severity, String sourceIp,
                                     String destinationIp, Long assignedAnalystId, long createdBy) {
            UUID id = UUID.randomUUID();
            Incident incident = incident(id, incidentCode, title, description, incidentType,
                    severity, IncidentStatus.NEW, sourceIp, destinationIp, null, assignedAnalystId);
            incidents.put(id, incident);
            historyCount++;
            return incident;
        }

        @Override
        public Incident createFromAlert(UUID alertId, long createdBy) {
            if (duplicateAlertId != null && duplicateAlertId.equals(alertId)) {
                throw new IllegalArgumentException("An incident already exists for this alert.");
            }
            UUID id = UUID.randomUUID();
            Incident incident = incident(id, "INC-" + id.toString().substring(0, 8),
                    "Alert incident", "Alert description", "PORT_SCAN",
                    RiskLevel.HIGH, IncidentStatus.NEW, null, null, alertId, createdBy);
            incidents.put(id, incident);
            historyCount++;
            return incident;
        }

        @Override
        public Optional<Incident> findById(UUID incidentId) {
            return Optional.ofNullable(incidents.get(incidentId));
        }

        @Override
        public IncidentPage find(String search, IncidentStatus status, RiskLevel severity,
                                 Optional<Instant> from, Optional<Instant> to, int offset, int limit) {
            return new IncidentPage(List.copyOf(incidents.values()), incidents.size());
        }

        @Override
        public void updateDetails(UUID incidentId, String title, String description,
                                  RiskLevel severity, long userId) {
            updatedTitle = title;
            Incident old = incidents.get(incidentId);
            incidents.put(incidentId, incident(old.id(), old.incidentCode(), title, description,
                    old.incidentType(), severity, old.status(), old.sourceIp().orElse(null),
                    old.destinationIp().orElse(null), old.relatedAlertId().orElse(null),
                    old.assignedAnalystId().orElse(null)));
            historyCount += 2;
        }

        @Override
        public void changeStatus(UUID incidentId, IncidentStatus status, long userId) {
            this.status = status;
            Incident old = incidents.get(incidentId);
            incidents.put(incidentId, incident(old.id(), old.incidentCode(), old.title(), old.description(),
                    old.incidentType(), old.severity(), status, old.sourceIp().orElse(null),
                    old.destinationIp().orElse(null), old.relatedAlertId().orElse(null),
                    old.assignedAnalystId().orElse(null)));
            historyCount++;
        }

        @Override
        public void assignAnalyst(UUID incidentId, Long analystId, long userId) {
            Incident existing = incidents.get(incidentId);
            if (existing != null && java.util.Objects.equals(
                    existing.assignedAnalystId().orElse(null), analystId)) {
                return;
            }
            assignedAnalystId = analystId;
            Incident old = incidents.get(incidentId);
            incidents.put(incidentId, incident(old.id(), old.incidentCode(), old.title(), old.description(),
                    old.incidentType(), old.severity(), old.status(), old.sourceIp().orElse(null),
                    old.destinationIp().orElse(null), old.relatedAlertId().orElse(null), analystId));
            historyCount++;
        }

        @Override
        public IncidentNote addNote(UUID incidentId, long userId, String content) {
            historyCount++;
            return new IncidentNote(1, incidentId, userId, "analyst", content, Instant.now());
        }

        @Override
        public List<IncidentNote> findNotes(UUID incidentId) {
            return List.of();
        }

        @Override
        public List<IncidentHistory> findHistory(UUID incidentId) {
            return List.of();
        }

        @Override
        public IncidentStats stats() {
            Map<IncidentStatus, Long> statuses = new EnumMap<>(IncidentStatus.class);
            Map<RiskLevel, Long> severities = new EnumMap<>(RiskLevel.class);
            return new IncidentStats(incidents.size(), statuses, severities);
        }

        private static Incident incident(UUID id, String code, String title, String description,
                                         String incidentType, RiskLevel severity, IncidentStatus status,
                                         String sourceIp, String destinationIp, UUID relatedAlertId,
                                         Long assignedAnalystId) {
            Instant now = Instant.now();
            return new Incident(id, code, title, description, incidentType, severity, status,
                    Optional.ofNullable(sourceIp), Optional.ofNullable(destinationIp),
                    Optional.ofNullable(relatedAlertId), Optional.ofNullable(assignedAnalystId),
                    assignedAnalystId == null ? null : "analyst",
                    1, "creator", now, now, Optional.empty());
        }
    }
}
