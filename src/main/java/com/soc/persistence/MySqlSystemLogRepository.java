package com.soc.persistence;

import com.soc.model.SystemLogEntry;
import com.soc.model.SystemLogSeverity;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

public final class MySqlSystemLogRepository implements SystemLogRepository {
    private final MySqlDatabase database;

    public MySqlSystemLogRepository(MySqlDatabase database) {
        this.database = Objects.requireNonNull(database, "database");
    }

    @Override
    public void append(
            Optional<String> username,
            String eventType,
            SystemLogSeverity severity,
            String description,
            boolean succeeded) {
        try (Connection connection = database.openConnection();
             PreparedStatement statement = connection.prepareStatement("""
                     INSERT INTO system_logs
                         (occurred_at_epoch_ms, username, event_type, severity, description, succeeded)
                     VALUES (?, ?, ?, ?, ?, ?)
                     """)) {
            statement.setLong(1, System.currentTimeMillis());
            if (username.isPresent()) {
                statement.setString(2, username.orElseThrow());
            } else {
                statement.setNull(2, java.sql.Types.VARCHAR);
            }
            statement.setString(3, eventType);
            statement.setString(4, severity.name());
            statement.setString(5, description);
            statement.setInt(6, succeeded ? 1 : 0);
            statement.executeUpdate();
        } catch (SQLException exception) {
            throw new PersistenceException("Unable to record system log event", exception);
        }
    }

    @Override
    public List<SystemLogEntry> findRecent(
            String search,
            Optional<String> eventType,
            Optional<SystemLogSeverity> severity,
            Optional<Instant> from,
            Optional<Instant> to,
            int limit) {
        StringBuilder sql = new StringBuilder("""
                SELECT id, occurred_at_epoch_ms, username, event_type, severity, description, succeeded
                FROM system_logs
                WHERE 1 = 1
                """);
        if (!search.isBlank()) {
            sql.append(" AND (username LIKE ? OR event_type LIKE ? OR description LIKE ?)");
        }
        if (eventType.isPresent()) {
            sql.append(" AND event_type = ?");
        }
        if (severity.isPresent()) {
            sql.append(" AND severity = ?");
        }
        if (from.isPresent()) {
            sql.append(" AND occurred_at_epoch_ms >= ?");
        }
        if (to.isPresent()) {
            sql.append(" AND occurred_at_epoch_ms <= ?");
        }
        sql.append(" ORDER BY occurred_at_epoch_ms DESC, id DESC LIMIT ?");

        try (Connection connection = database.openConnection();
             PreparedStatement statement = connection.prepareStatement(sql.toString())) {
            int parameter = 1;
            if (!search.isBlank()) {
                String pattern = "%" + search + "%";
                statement.setString(parameter++, pattern);
                statement.setString(parameter++, pattern);
                statement.setString(parameter++, pattern);
            }
            if (eventType.isPresent()) {
                statement.setString(parameter++, eventType.orElseThrow());
            }
            if (severity.isPresent()) {
                statement.setString(parameter++, severity.orElseThrow().name());
            }
            if (from.isPresent()) {
                statement.setLong(parameter++, from.orElseThrow().toEpochMilli());
            }
            if (to.isPresent()) {
                statement.setLong(parameter++, to.orElseThrow().toEpochMilli());
            }
            statement.setInt(parameter, limit);
            try (ResultSet result = statement.executeQuery()) {
                List<SystemLogEntry> logs = new ArrayList<>();
                while (result.next()) {
                    logs.add(new SystemLogEntry(
                            result.getLong("id"),
                            Instant.ofEpochMilli(result.getLong("occurred_at_epoch_ms")),
                            Optional.ofNullable(result.getString("username")),
                            result.getString("event_type"),
                            SystemLogSeverity.valueOf(result.getString("severity")),
                            result.getString("description"),
                            result.getInt("succeeded") == 1));
                }
                return List.copyOf(logs);
            }
        } catch (SQLException exception) {
            throw new PersistenceException("Unable to query system logs", exception);
        }
    }
}
