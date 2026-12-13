package com.soc.persistence;

import com.soc.model.Incident;
import com.soc.model.IncidentHistory;
import com.soc.model.IncidentNote;
import com.soc.model.IncidentStats;
import com.soc.model.IncidentStatus;
import com.soc.model.RiskLevel;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Timestamp;
import java.sql.Types;
import java.time.Instant;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

public final class MySqlIncidentRepository implements IncidentRepository {
    private final MySqlDatabase database;

    public MySqlIncidentRepository(MySqlDatabase database) {
        this.database = Objects.requireNonNull(database, "database");
    }

    @Override
    public Incident createManual(
            String incidentCode,
            String title,
            String description,
            String incidentType,
            RiskLevel severity,
            String sourceIp,
            String destinationIp,
            Long assignedAnalystId,
            long createdBy) {
        UUID id = UUID.randomUUID();
        long now = System.currentTimeMillis();
        try (Connection connection = database.openConnection()) {
            connection.setAutoCommit(false);
            try {
                validateAssignee(connection, assignedAnalystId);
                try (PreparedStatement statement = connection.prepareStatement("""
                        INSERT INTO incidents (
                            id, incident_code, title, description, incident_type, severity, status,
                            source_ip, destination_ip, related_alert_id, assigned_analyst_id,
                            created_by, created_at_epoch_ms, updated_at_epoch_ms, resolved_at_epoch_ms
                        ) VALUES (?, ?, ?, ?, ?, ?, 'NEW', ?, ?, NULL, ?, ?, ?, ?, NULL)
                        """)) {
                    bindIncidentInsert(statement, id, incidentCode, title, description, incidentType,
                            severity, sourceIp, destinationIp, assignedAnalystId, createdBy, now);
                    statement.executeUpdate();
                }
                addHistory(connection, id, createdBy, "CREATED", null, "NEW");
                connection.commit();
                return findById(connection, id).orElseThrow();
            } catch (SQLException | RuntimeException exception) {
                rollback(connection, exception);
                throw exception;
            }
        } catch (SQLException exception) {
            throw duplicateOrPersistence("Unable to create incident", exception);
        } catch (RuntimeException exception) {
            throw exception;
        }
    }

    @Override
    public Incident createFromAlert(UUID alertId, long createdBy) {
        Objects.requireNonNull(alertId, "alertId");
        try (Connection connection = database.openConnection()) {
            connection.setAutoCommit(false);
            try {
                try (PreparedStatement duplicate = connection.prepareStatement(
                        "SELECT id FROM incidents WHERE related_alert_id = ? FOR UPDATE")) {
                    duplicate.setString(1, alertId.toString());
                    try (ResultSet result = duplicate.executeQuery()) {
                        if (result.next()) {
                            throw new IllegalArgumentException("An incident already exists for this alert.");
                        }
                    }
                }
                AlertRow alert;
                try (PreparedStatement statement = connection.prepareStatement("""
                        SELECT id, source_ip, destination_ip, rule_id, rule_name, severity, description
                        FROM intrusion_alerts WHERE id = ? FOR UPDATE
                        """)) {
                    statement.setString(1, alertId.toString());
                    try (ResultSet result = statement.executeQuery()) {
                        if (!result.next()) {
                            throw new IllegalArgumentException("The selected alert does not exist.");
                        }
                        alert = new AlertRow(
                                result.getString("rule_id"),
                                result.getString("rule_name"),
                                RiskLevel.valueOf(result.getString("severity")),
                                result.getString("description"),
                                result.getString("source_ip"),
                                result.getString("destination_ip"));
                    }
                }
                UUID incidentId = UUID.randomUUID();
                String code = "INC-" + System.currentTimeMillis() + "-" + incidentId.toString().substring(0, 8).toUpperCase();
                long now = System.currentTimeMillis();
                validateAssignee(connection, createdBy);
                try (PreparedStatement statement = connection.prepareStatement("""
                        INSERT INTO incidents (
                            id, incident_code, title, description, incident_type, severity, status,
                            source_ip, destination_ip, related_alert_id, assigned_analyst_id,
                            created_by, created_at_epoch_ms, updated_at_epoch_ms, resolved_at_epoch_ms
                        ) VALUES (?, ?, ?, ?, ?, ?, 'NEW', ?, ?, ?, ?, ?, ?, ?, NULL)
                        """)) {
                    statement.setString(1, incidentId.toString());
                    statement.setString(2, code);
                    statement.setString(3, alert.ruleName());
                    statement.setString(4, alert.description());
                    statement.setString(5, alert.ruleId());
                    statement.setString(6, alert.severity().name());
                    setNullable(statement, 7, alert.sourceIp());
                    setNullable(statement, 8, alert.destinationIp());
                    statement.setString(9, alertId.toString());
                    statement.setLong(10, createdBy);
                    statement.setLong(11, createdBy);
                    statement.setLong(12, now);
                    statement.setLong(13, now);
                    statement.executeUpdate();
                }
                addHistory(connection, incidentId, createdBy, "CREATED_FROM_ALERT",
                        null, alertId.toString());
                connection.commit();
                return findById(connection, incidentId).orElseThrow();
            } catch (SQLException | RuntimeException exception) {
                rollback(connection, exception);
                throw exception;
            }
        } catch (SQLException exception) {
            throw duplicateOrPersistence("Unable to convert alert to incident", exception);
        }
    }

    @Override
    public Optional<Incident> findById(UUID incidentId) {
        try (Connection connection = database.openConnection()) {
            return findById(connection, incidentId);
        } catch (SQLException exception) {
            throw new PersistenceException("Unable to load incident", exception);
        }
    }

    @Override
    public IncidentPage find(
            String search,
            IncidentStatus status,
            RiskLevel severity,
            Optional<Instant> from,
            Optional<Instant> to,
            int offset,
            int limit) {
        StringBuilder where = new StringBuilder("WHERE 1=1");
        List<Object> parameters = new ArrayList<>();
        if (search != null && !search.trim().isEmpty()) {
            where.append(" AND (i.incident_code LIKE ? OR i.title LIKE ? OR i.description LIKE ?")
                    .append(" OR i.source_ip LIKE ? OR i.destination_ip LIKE ?)");
            String pattern = "%" + search.trim() + "%";
            for (int index = 0; index < 5; index++) parameters.add(pattern);
        }
        if (status != null) {
            where.append(" AND i.status = ?");
            parameters.add(status.name());
        }
        if (severity != null) {
            where.append(" AND i.severity = ?");
            parameters.add(severity.name());
        }
        if (from.isPresent()) {
            where.append(" AND i.created_at_epoch_ms >= ?");
            parameters.add(from.get().toEpochMilli());
        }
        if (to.isPresent()) {
            where.append(" AND i.created_at_epoch_ms <= ?");
            parameters.add(to.get().toEpochMilli());
        }
        try (Connection connection = database.openConnection()) {
            long total;
            try (PreparedStatement statement = connection.prepareStatement(
                    "SELECT COUNT(*) FROM incidents i " + where)) {
                bindParameters(statement, parameters);
                try (ResultSet result = statement.executeQuery()) {
                    result.next();
                    total = result.getLong(1);
                }
            }
            String sql = incidentSelect() + " " + where
                    + " ORDER BY i.created_at_epoch_ms DESC, i.id DESC LIMIT ? OFFSET ?";
            List<Object> queryParameters = new ArrayList<>(parameters);
            queryParameters.add(limit);
            queryParameters.add(offset);
            List<Incident> incidents = new ArrayList<>();
            try (PreparedStatement statement = connection.prepareStatement(sql)) {
                bindParameters(statement, queryParameters);
                try (ResultSet result = statement.executeQuery()) {
                    while (result.next()) incidents.add(readIncident(result));
                }
            }
            return new IncidentPage(List.copyOf(incidents), total);
        } catch (SQLException exception) {
            throw new PersistenceException("Unable to query incidents", exception);
        }
    }

    @Override
    public void updateDetails(UUID incidentId, String title, String description, RiskLevel severity, long userId) {
        executeIncidentUpdate(incidentId, userId, "UPDATED_DETAILS", (connection, incident) -> {
            try (PreparedStatement statement = connection.prepareStatement(
                    "UPDATE incidents SET title = ?, description = ?, severity = ?, updated_at_epoch_ms = ? WHERE id = ?")) {
                long now = System.currentTimeMillis();
                statement.setString(1, title);
                statement.setString(2, description);
                statement.setString(3, severity.name());
                statement.setLong(4, now);
                statement.setString(5, incidentId.toString());
                if (statement.executeUpdate() != 1) throw new SQLException("Incident was not updated.");
            }
            addHistory(connection, incidentId, userId, "SEVERITY_CHANGED",
                    incident.severity().name(), severity.name());
            addHistory(connection, incidentId, userId, "DETAILS_UPDATED",
                    incident.title() + "|" + incident.description(),
                    title + "|" + description);
        });
    }

    @Override
    public void changeStatus(UUID incidentId, IncidentStatus status, long userId) {
        executeIncidentUpdate(incidentId, userId, "STATUS_CHANGED", (connection, incident) -> {
            long now = System.currentTimeMillis();
            Long resolved = status == IncidentStatus.RESOLVED ? now : null;
            try (PreparedStatement statement = connection.prepareStatement(
                    "UPDATE incidents SET status = ?, updated_at_epoch_ms = ?, resolved_at_epoch_ms = ? WHERE id = ?")) {
                statement.setString(1, status.name());
                statement.setLong(2, now);
                if (resolved == null) statement.setNull(3, Types.BIGINT); else statement.setLong(3, resolved);
                statement.setString(4, incidentId.toString());
                if (statement.executeUpdate() != 1) throw new SQLException("Incident status was not changed.");
            }
            addHistory(connection, incidentId, userId, "STATUS_CHANGED",
                    incident.status().name(), status.name());
            if (status == IncidentStatus.RESOLVED) {
                addHistory(connection, incidentId, userId, "RESOLVED", null, "RESOLVED");
            }
        });
    }

    @Override
    public void assignAnalyst(UUID incidentId, Long analystId, long userId) {
        try (Connection connection = database.openConnection()) {
            connection.setAutoCommit(false);
            try {
                validateAssignee(connection, analystId);
                Optional<Incident> incident = findById(connection, incidentId);
                if (incident.isEmpty()) throw new IllegalArgumentException("Incident does not exist.");
                Long oldAssigneeId = incident.get().assignedAnalystId().orElse(null);
                if (java.util.Objects.equals(oldAssigneeId, analystId)) {
                    connection.commit();
                    return;
                }
                String oldName = incident.get().assignedAnalystName();
                try (PreparedStatement statement = connection.prepareStatement(
                        "UPDATE incidents SET assigned_analyst_id = ?, updated_at_epoch_ms = ? WHERE id = ?")) {
                    if (analystId == null) statement.setNull(1, Types.BIGINT);
                    else statement.setLong(1, analystId);
                    statement.setLong(2, System.currentTimeMillis());
                    statement.setString(3, incidentId.toString());
                    if (statement.executeUpdate() != 1) throw new SQLException("Incident was not assigned.");
                }
                String newName = analystId == null ? null : findAccountName(connection, analystId);
                addHistory(connection, incidentId, userId, "ASSIGNED",
                        oldName, newName);
                connection.commit();
            } catch (SQLException | RuntimeException exception) {
                rollback(connection, exception);
                throw exception;
            }
        } catch (SQLException exception) {
            throw new PersistenceException("Unable to assign incident analyst", exception);
        }
    }

    @Override
    public IncidentNote addNote(UUID incidentId, long userId, String content) {
        try (Connection connection = database.openConnection()) {
            connection.setAutoCommit(false);
            try {
                if (findById(connection, incidentId).isEmpty()) throw new IllegalArgumentException("Incident does not exist.");
                long now = System.currentTimeMillis();
                long noteId;
                try (PreparedStatement statement = connection.prepareStatement("""
                        INSERT INTO incident_notes (incident_id, user_id, content, created_at_epoch_ms)
                        VALUES (?, ?, ?, ?)
                        """, Statement.RETURN_GENERATED_KEYS)) {
                    statement.setString(1, incidentId.toString());
                    statement.setLong(2, userId);
                    statement.setString(3, content);
                    statement.setLong(4, now);
                    statement.executeUpdate();
                    try (ResultSet keys = statement.getGeneratedKeys()) {
                        if (!keys.next()) throw new SQLException("Incident note ID was not returned.");
                        noteId = keys.getLong(1);
                    }
                }
                try (PreparedStatement statement = connection.prepareStatement(
                        "UPDATE incidents SET updated_at_epoch_ms = ? WHERE id = ?")) {
                    statement.setLong(1, now);
                    statement.setString(2, incidentId.toString());
                    statement.executeUpdate();
                }
                addHistory(connection, incidentId, userId, "NOTE_ADDED", null, content);
                connection.commit();
                String username = findAccountName(connection, userId);
                return new IncidentNote(noteId, incidentId, userId, username, content, Instant.ofEpochMilli(now));
            } catch (SQLException | RuntimeException exception) {
                rollback(connection, exception);
                throw exception;
            }
        } catch (SQLException exception) {
            throw new PersistenceException("Unable to add incident note", exception);
        }
    }

    @Override
    public List<IncidentHistory> findHistory(UUID incidentId) {
        try (Connection connection = database.openConnection();
             PreparedStatement statement = connection.prepareStatement("""
                     SELECT h.id, h.incident_id, h.user_id, a.username, h.action,
                            h.old_value, h.new_value, h.created_at_epoch_ms
                     FROM incident_history h
                     JOIN accounts a ON a.id = h.user_id
                     WHERE h.incident_id = ?
                     ORDER BY h.created_at_epoch_ms DESC, h.id DESC
                     """)) {
            statement.setString(1, incidentId.toString());
            List<IncidentHistory> history = new ArrayList<>();
            try (ResultSet result = statement.executeQuery()) {
                while (result.next()) {
                    history.add(new IncidentHistory(
                            result.getLong("id"),
                            UUID.fromString(result.getString("incident_id")),
                            result.getLong("user_id"),
                            result.getString("username"),
                            result.getString("action"),
                            Optional.ofNullable(result.getString("old_value")),
                            Optional.ofNullable(result.getString("new_value")),
                            Instant.ofEpochMilli(result.getLong("created_at_epoch_ms"))));
                }
            }
            return List.copyOf(history);
        } catch (SQLException exception) {
            throw new PersistenceException("Unable to load incident history", exception);
        }
    }

    @Override
    public List<IncidentNote> findNotes(UUID incidentId) {
        try (Connection connection = database.openConnection();
             PreparedStatement statement = connection.prepareStatement("""
                     SELECT n.id, n.incident_id, n.user_id, a.username, n.content, n.created_at_epoch_ms
                     FROM incident_notes n
                     JOIN accounts a ON a.id = n.user_id
                     WHERE n.incident_id = ?
                     ORDER BY n.created_at_epoch_ms ASC, n.id ASC
                     """)) {
            statement.setString(1, incidentId.toString());
            List<IncidentNote> notes = new ArrayList<>();
            try (ResultSet result = statement.executeQuery()) {
                while (result.next()) {
                    notes.add(new IncidentNote(
                            result.getLong("id"),
                            UUID.fromString(result.getString("incident_id")),
                            result.getLong("user_id"),
                            result.getString("username"),
                            result.getString("content"),
                            Instant.ofEpochMilli(result.getLong("created_at_epoch_ms"))));
                }
            }
            return List.copyOf(notes);
        } catch (SQLException exception) {
            throw new PersistenceException("Unable to load incident notes", exception);
        }
    }

    @Override
    public IncidentStats stats() {
        try (Connection connection = database.openConnection();
             Statement statement = connection.createStatement();
             ResultSet result = statement.executeQuery("""
                     SELECT
                         COUNT(*) AS total,
                         SUM(status = 'NEW') AS status_new,
                         SUM(status = 'INVESTIGATING') AS status_investigating,
                         SUM(status = 'RESOLVED') AS status_resolved,
                         SUM(status = 'FALSE_POSITIVE') AS status_false_positive,
                         SUM(severity = 'CRITICAL') AS severity_critical,
                         SUM(severity = 'HIGH') AS severity_high,
                         SUM(severity = 'MEDIUM') AS severity_medium,
                         SUM(severity = 'LOW') AS severity_low
                     FROM incidents
                     """)) {
            if (!result.next()) {
                return new IncidentStats(0, new EnumMap<>(IncidentStatus.class), new EnumMap<>(RiskLevel.class));
            }
            Map<IncidentStatus, Long> byStatus = new EnumMap<>(IncidentStatus.class);
            byStatus.put(IncidentStatus.NEW, result.getLong("status_new"));
            byStatus.put(IncidentStatus.INVESTIGATING, result.getLong("status_investigating"));
            byStatus.put(IncidentStatus.RESOLVED, result.getLong("status_resolved"));
            byStatus.put(IncidentStatus.FALSE_POSITIVE, result.getLong("status_false_positive"));
            Map<RiskLevel, Long> bySeverity = new EnumMap<>(RiskLevel.class);
            bySeverity.put(RiskLevel.CRITICAL, result.getLong("severity_critical"));
            bySeverity.put(RiskLevel.HIGH, result.getLong("severity_high"));
            bySeverity.put(RiskLevel.MEDIUM, result.getLong("severity_medium"));
            bySeverity.put(RiskLevel.LOW, result.getLong("severity_low"));
            return new IncidentStats(result.getLong("total"), byStatus, bySeverity);
        } catch (SQLException exception) {
            throw new PersistenceException("Unable to load incident statistics", exception);
        }
    }

    private Optional<Incident> findById(Connection connection, UUID incidentId) throws SQLException {
        if (incidentId == null) return Optional.empty();
        try (PreparedStatement statement = connection.prepareStatement(incidentSelect()
                + " WHERE i.id = ?")) {
            statement.setString(1, incidentId.toString());
            try (ResultSet result = statement.executeQuery()) {
                return result.next() ? Optional.of(readIncident(result)) : Optional.empty();
            }
        }
    }

    private static String incidentSelect() {
        return """
                SELECT i.id, i.incident_code, i.title, i.description, i.incident_type,
                       i.severity, i.status, i.source_ip, i.destination_ip, i.related_alert_id,
                       i.assigned_analyst_id, assigned.username AS assigned_name,
                       i.created_by, creator.username AS created_name,
                       i.created_at_epoch_ms, i.updated_at_epoch_ms, i.resolved_at_epoch_ms
                FROM incidents i
                JOIN accounts creator ON creator.id = i.created_by
                LEFT JOIN accounts assigned ON assigned.id = i.assigned_analyst_id
                """;
    }

    private static Incident readIncident(ResultSet result) throws SQLException {
        Long assignedId = result.getObject("assigned_analyst_id", Long.class);
        Long resolvedMs = result.getObject("resolved_at_epoch_ms", Long.class);
        return new Incident(
                UUID.fromString(result.getString("id")),
                result.getString("incident_code"),
                result.getString("title"),
                result.getString("description"),
                result.getString("incident_type"),
                RiskLevel.valueOf(result.getString("severity")),
                IncidentStatus.valueOf(result.getString("status")),
                Optional.ofNullable(result.getString("source_ip")),
                Optional.ofNullable(result.getString("destination_ip")),
                Optional.ofNullable(result.getString("related_alert_id")).map(UUID::fromString),
                Optional.ofNullable(assignedId),
                result.getString("assigned_name"),
                result.getLong("created_by"),
                result.getString("created_name"),
                Instant.ofEpochMilli(result.getLong("created_at_epoch_ms")),
                Instant.ofEpochMilli(result.getLong("updated_at_epoch_ms")),
                Optional.ofNullable(resolvedMs).map(Instant::ofEpochMilli));
    }

    private static void bindIncidentInsert(
            PreparedStatement statement,
            UUID id,
            String code,
            String title,
            String description,
            String incidentType,
            RiskLevel severity,
            String sourceIp,
            String destinationIp,
            Long assignedAnalystId,
            long createdBy,
            long now) throws SQLException {
        statement.setString(1, id.toString());
        statement.setString(2, code);
        statement.setString(3, title);
        statement.setString(4, description);
        statement.setString(5, incidentType);
        statement.setString(6, severity.name());
        setNullable(statement, 7, sourceIp);
        setNullable(statement, 8, destinationIp);
        if (assignedAnalystId == null) statement.setNull(9, Types.BIGINT);
        else statement.setLong(9, assignedAnalystId);
        statement.setLong(10, createdBy);
        statement.setLong(11, now);
        statement.setLong(12, now);
    }

    private static void setNullable(PreparedStatement statement, int index, String value) throws SQLException {
        if (value == null) statement.setNull(index, Types.VARCHAR); else statement.setString(index, value);
    }

    private static void bindParameters(PreparedStatement statement, List<Object> parameters) throws SQLException {
        for (int index = 0; index < parameters.size(); index++) {
            Object value = parameters.get(index);
            if (value instanceof String text) statement.setString(index + 1, text);
            else if (value instanceof Integer number) statement.setInt(index + 1, number);
            else if (value instanceof Long number) statement.setLong(index + 1, number);
        }
    }

    private void validateAssignee(Connection connection, Long analystId) throws SQLException {
        if (analystId == null) return;
        try (PreparedStatement statement = connection.prepareStatement(
                "SELECT role, enabled FROM accounts WHERE id = ?")) {
            statement.setLong(1, analystId);
            try (ResultSet result = statement.executeQuery()) {
                if (!result.next()) throw new IllegalArgumentException("Assigned analyst does not exist.");
                if (result.getInt("enabled") != 1
                        || !"ANALYST".equals(result.getString("role")) && !"ADMIN".equals(result.getString("role"))) {
                    throw new IllegalArgumentException("Only enabled Analyst or Admin accounts can be assigned.");
                }
            }
        }
    }

    private static String findAccountName(Connection connection, long accountId) throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement(
                "SELECT username FROM accounts WHERE id = ?")) {
            statement.setLong(1, accountId);
            try (ResultSet result = statement.executeQuery()) {
                return result.next() ? result.getString(1) : null;
            }
        }
    }

    private static void addHistory(
            Connection connection,
            UUID incidentId,
            long userId,
            String action,
            String oldValue,
            String newValue) throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement("""
                INSERT INTO incident_history (
                    incident_id, user_id, action, old_value, new_value, created_at_epoch_ms
                ) VALUES (?, ?, ?, ?, ?, ?)
                """)) {
            statement.setString(1, incidentId.toString());
            statement.setLong(2, userId);
            statement.setString(3, action);
            if (oldValue == null) statement.setNull(4, Types.VARCHAR); else statement.setString(4, oldValue);
            if (newValue == null) statement.setNull(5, Types.VARCHAR); else statement.setString(5, newValue);
            statement.setLong(6, System.currentTimeMillis());
            statement.executeUpdate();
        }
    }

    private void executeIncidentUpdate(
            UUID incidentId,
            long userId,
            String unusedAction,
            IncidentUpdate update) {
        try (Connection connection = database.openConnection()) {
            connection.setAutoCommit(false);
            try {
                Optional<Incident> incident = findById(connection, incidentId);
                if (incident.isEmpty()) throw new IllegalArgumentException("Incident does not exist.");
                update.apply(connection, incident.get());
                connection.commit();
            } catch (SQLException | RuntimeException exception) {
                rollback(connection, exception);
                throw exception;
            }
        } catch (SQLException exception) {
            throw new PersistenceException("Unable to update incident", exception);
        }
    }

    private static void rollback(Connection connection, Exception exception) {
        try {
            connection.rollback();
        } catch (SQLException rollbackFailure) {
            exception.addSuppressed(rollbackFailure);
        }
    }

    private static PersistenceException duplicateOrPersistence(String message, SQLException exception) {
        if ("23000".equals(exception.getSQLState())) {
            return new PersistenceException("The incident code or related alert is already in use.", exception);
        }
        return new PersistenceException(message, exception);
    }

    private record AlertRow(
            String ruleId,
            String ruleName,
            RiskLevel severity,
            String description,
            String sourceIp,
            String destinationIp) {}

    @FunctionalInterface
    private interface IncidentUpdate {
        void apply(Connection connection, Incident incident) throws SQLException;
    }
}
