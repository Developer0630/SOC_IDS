package com.soc.persistence;

import com.soc.model.AlertStatus;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

public final class MySqlAlertInvestigationRepository implements AlertInvestigationRepository {
    private final MySqlDatabase database;

    public MySqlAlertInvestigationRepository(MySqlDatabase database) {
        this.database = Objects.requireNonNull(database, "database");
    }

    @Override
    public void update(UUID alertId, AlertStatus status, String note, long updatedByAccountId) {
        Objects.requireNonNull(alertId, "alertId");
        Objects.requireNonNull(status, "status");
        if (updatedByAccountId <= 0) {
            throw new IllegalArgumentException("Updated-by account ID must be positive.");
        }
        try (Connection connection = database.openConnection()) {
            connection.setAutoCommit(false);
            try (PreparedStatement statement = connection.prepareStatement("""
                    INSERT INTO alert_investigations
                        (alert_id, status, note, updated_by, updated_at_epoch_ms)
                    VALUES (?, ?, ?, ?, ?)
                    ON DUPLICATE KEY UPDATE
                        status = VALUES(status),
                        note = VALUES(note),
                        updated_by = VALUES(updated_by),
                        updated_at_epoch_ms = VALUES(updated_at_epoch_ms)
                    """)) {
                statement.setString(1, alertId.toString());
                statement.setString(2, status.name());
                if (note == null || note.isBlank()) {
                    statement.setNull(3, java.sql.Types.VARCHAR);
                } else {
                    statement.setString(3, note);
                }
                statement.setLong(4, updatedByAccountId);
                statement.setLong(5, System.currentTimeMillis());
                statement.executeUpdate();
                connection.commit();
            } catch (SQLException | RuntimeException exception) {
                try {
                    connection.rollback();
                } catch (SQLException rollbackFailure) {
                    exception.addSuppressed(rollbackFailure);
                }
                throw exception;
            }
        } catch (SQLException exception) {
            throw new PersistenceException("Unable to update alert investigation", exception);
        }
    }

    @Override
    public Optional<String> findNote(UUID alertId) {
        Objects.requireNonNull(alertId, "alertId");
        try (Connection connection = database.openConnection();
             PreparedStatement statement = connection.prepareStatement(
                     "SELECT note FROM alert_investigations WHERE alert_id = ?")) {
            statement.setString(1, alertId.toString());
            try (ResultSet result = statement.executeQuery()) {
                if (!result.next()) {
                    return Optional.empty();
                }
                return Optional.ofNullable(result.getString("note"));
            }
        } catch (SQLException exception) {
            throw new PersistenceException("Unable to load alert investigation note", exception);
        }
    }
}
