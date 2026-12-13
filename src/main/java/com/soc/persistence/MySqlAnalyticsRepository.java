package com.soc.persistence;

import com.soc.model.AnalyticsSnapshot;
import com.soc.model.RiskLevel;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

public final class MySqlAnalyticsRepository implements AnalyticsRepository {
    private final MySqlDatabase database;

    public MySqlAnalyticsRepository(MySqlDatabase database) {
        this.database = Objects.requireNonNull(database, "database");
    }

    @Override
    public AnalyticsSnapshot query(Optional<Instant> from, Optional<Instant> to, int limit) {
        validateRange(from, to);
        if (limit < 1 || limit > 500) {
            throw new IllegalArgumentException("Analytics limit must be between 1 and 500.");
        }
        try (Connection connection = database.openConnection()) {
            connection.setTransactionIsolation(Connection.TRANSACTION_REPEATABLE_READ);
            connection.setAutoCommit(false);
            try {
                long offlineRecords = querySessionRecords(connection, from, to, false);
                long liveRecords = querySessionRecords(connection, from, to, true);
                long totalAlerts = queryAlertCount(connection, from, to);
                Map<RiskLevel, Long> severity = querySeverity(connection, from, to);
                Map<String, Long> rules = queryRules(connection, from, to, limit);
                List<AnalyticsSnapshot.SourceCount> sources = queryTopSources(connection, from, to, limit);
                List<AnalyticsSnapshot.TimeBucketCount> trend = queryTrend(connection, from, to, limit);
                AnalyticsSnapshot snapshot = new AnalyticsSnapshot(
                        from, to, offlineRecords, liveRecords, totalAlerts, severity, rules, sources, trend);
                connection.commit();
                return snapshot;
            } catch (SQLException | RuntimeException exception) {
                try {
                    connection.rollback();
                } catch (SQLException rollbackFailure) {
                    exception.addSuppressed(rollbackFailure);
                }
                throw exception;
            }
        } catch (SQLException exception) {
            throw new PersistenceException("Unable to query analytics from MySQL", exception);
        }
    }

    private static long querySessionRecords(
            Connection connection,
            Optional<Instant> from,
            Optional<Instant> to,
            boolean live) throws SQLException {
        String sourceClause = live ? "file_name LIKE 'LIVE:%'" : "file_name NOT LIKE 'LIVE:%'";
        StringBuilder sql = new StringBuilder(
                "SELECT COALESCE(SUM(parsed_packets), 0) FROM import_sessions WHERE " + sourceClause);
        appendEpochFilter(sql, from, to, "started_at_epoch_ms");
        try (PreparedStatement statement = connection.prepareStatement(sql.toString())) {
            bindEpochFilter(statement, 1, from, to);
            try (ResultSet result = statement.executeQuery()) {
                if (!result.next()) {
                    throw new SQLException("MySQL did not return session record totals.");
                }
                return result.getLong(1);
            }
        }
    }

    private static long queryAlertCount(
            Connection connection,
            Optional<Instant> from,
            Optional<Instant> to) throws SQLException {
        StringBuilder sql = new StringBuilder("SELECT COUNT(*) FROM intrusion_alerts WHERE 1 = 1");
        appendSecondsFilter(sql, from, to);
        try (PreparedStatement statement = connection.prepareStatement(sql.toString())) {
            bindSecondsFilter(statement, 1, from, to);
            try (ResultSet result = statement.executeQuery()) {
                result.next();
                return result.getLong(1);
            }
        }
    }

    private static Map<RiskLevel, Long> querySeverity(
            Connection connection,
            Optional<Instant> from,
            Optional<Instant> to) throws SQLException {
        StringBuilder sql = new StringBuilder(
                "SELECT severity, COUNT(*) AS row_count FROM intrusion_alerts WHERE 1 = 1");
        appendSecondsFilter(sql, from, to);
        sql.append(" GROUP BY severity");
        try (PreparedStatement statement = connection.prepareStatement(sql.toString())) {
            bindSecondsFilter(statement, 1, from, to);
            try (ResultSet result = statement.executeQuery()) {
                Map<RiskLevel, Long> counts = new EnumMap<>(RiskLevel.class);
                while (result.next()) {
                    counts.put(RiskLevel.valueOf(result.getString("severity")), result.getLong("row_count"));
                }
                return counts;
            }
        }
    }

    private static Map<String, Long> queryRules(
            Connection connection,
            Optional<Instant> from,
            Optional<Instant> to,
            int limit) throws SQLException {
        StringBuilder sql = new StringBuilder(
                "SELECT rule_id, COUNT(*) AS row_count FROM intrusion_alerts WHERE 1 = 1");
        appendSecondsFilter(sql, from, to);
        sql.append(" GROUP BY rule_id ORDER BY row_count DESC, rule_id LIMIT ?");
        try (PreparedStatement statement = connection.prepareStatement(sql.toString())) {
            int parameter = bindSecondsFilter(statement, 1, from, to);
            statement.setInt(parameter, limit);
            try (ResultSet result = statement.executeQuery()) {
                Map<String, Long> counts = new LinkedHashMap<>();
                while (result.next()) {
                    counts.put(result.getString("rule_id"), result.getLong("row_count"));
                }
                return counts;
            }
        }
    }

    private static List<AnalyticsSnapshot.SourceCount> queryTopSources(
            Connection connection,
            Optional<Instant> from,
            Optional<Instant> to,
            int limit) throws SQLException {
        StringBuilder sql = new StringBuilder("""
                SELECT source_ip, COUNT(*) AS row_count
                FROM intrusion_alerts
                WHERE source_ip IS NOT NULL
                """);
        appendSecondsFilter(sql, from, to);
        sql.append(" GROUP BY source_ip ORDER BY row_count DESC, source_ip LIMIT ?");
        try (PreparedStatement statement = connection.prepareStatement(sql.toString())) {
            int parameter = bindSecondsFilter(statement, 1, from, to);
            statement.setInt(parameter, limit);
            try (ResultSet result = statement.executeQuery()) {
                List<AnalyticsSnapshot.SourceCount> counts = new ArrayList<>();
                while (result.next()) {
                    counts.add(new AnalyticsSnapshot.SourceCount(
                            result.getString("source_ip"), result.getLong("row_count")));
                }
                return List.copyOf(counts);
            }
        }
    }

    private static List<AnalyticsSnapshot.TimeBucketCount> queryTrend(
            Connection connection,
            Optional<Instant> from,
            Optional<Instant> to,
            int limit) throws SQLException {
        StringBuilder sql = new StringBuilder("""
                SELECT (timestamp_seconds DIV 86400) * 86400 AS day_start, COUNT(*) AS row_count
                FROM intrusion_alerts
                WHERE 1 = 1
                """);
        appendSecondsFilter(sql, from, to);
        sql.append(" GROUP BY day_start ORDER BY day_start DESC LIMIT ?");
        try (PreparedStatement statement = connection.prepareStatement(sql.toString())) {
            int parameter = bindSecondsFilter(statement, 1, from, to);
            statement.setInt(parameter, limit);
            try (ResultSet result = statement.executeQuery()) {
                List<AnalyticsSnapshot.TimeBucketCount> buckets = new ArrayList<>();
                while (result.next()) {
                    buckets.add(new AnalyticsSnapshot.TimeBucketCount(
                            Instant.ofEpochSecond(result.getLong("day_start")),
                            result.getLong("row_count")));
                }
                return List.copyOf(buckets);
            }
        }
    }

    private static void appendEpochFilter(
            StringBuilder sql,
            Optional<Instant> from,
            Optional<Instant> to,
            String column) {
        from.ifPresent(ignored -> sql.append(" AND ").append(column).append(" >= ?"));
        to.ifPresent(ignored -> sql.append(" AND ").append(column).append(" <= ?"));
    }

    private static void appendSecondsFilter(
            StringBuilder sql,
            Optional<Instant> from,
            Optional<Instant> to) {
        from.ifPresent(ignored -> sql.append("""
                 AND (timestamp_seconds > ?
                      OR (timestamp_seconds = ? AND timestamp_nanos >= ?))
                """));
        to.ifPresent(ignored -> sql.append("""
                 AND (timestamp_seconds < ?
                      OR (timestamp_seconds = ? AND timestamp_nanos <= ?))
                """));
    }

    private static int bindEpochFilter(
            PreparedStatement statement,
            int parameter,
            Optional<Instant> from,
            Optional<Instant> to) throws SQLException {
        if (from.isPresent()) {
            statement.setLong(parameter++, from.orElseThrow().toEpochMilli());
        }
        if (to.isPresent()) {
            statement.setLong(parameter++, to.orElseThrow().toEpochMilli());
        }
        return parameter;
    }

    private static int bindSecondsFilter(
            PreparedStatement statement,
            int parameter,
            Optional<Instant> from,
            Optional<Instant> to) throws SQLException {
        if (from.isPresent()) {
            Instant start = from.orElseThrow();
            statement.setLong(parameter++, start.getEpochSecond());
            statement.setLong(parameter++, start.getEpochSecond());
            statement.setInt(parameter++, start.getNano());
        }
        if (to.isPresent()) {
            Instant end = to.orElseThrow();
            statement.setLong(parameter++, end.getEpochSecond());
            statement.setLong(parameter++, end.getEpochSecond());
            statement.setInt(parameter++, end.getNano());
        }
        return parameter;
    }

    private static void validateRange(Optional<Instant> from, Optional<Instant> to) {
        Objects.requireNonNull(from, "from");
        Objects.requireNonNull(to, "to");
        if (from.isPresent() && to.isPresent() && from.orElseThrow().isAfter(to.orElseThrow())) {
            throw new IllegalArgumentException("Analytics start time must not be after end time.");
        }
    }
}
