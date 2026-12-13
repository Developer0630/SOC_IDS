package com.soc.persistence;

import com.soc.model.WatchlistEntry;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

public final class MySqlWatchlistRepository implements WatchlistRepository {
    private final MySqlDatabase database;

    public MySqlWatchlistRepository(MySqlDatabase database) {
        this.database = Objects.requireNonNull(database, "database");
    }

    @Override
    public WatchlistEntry add(
            String networkCidr,
            String note,
            long createdByAccountId,
            String createdByUsername) {
        try (Connection connection = database.openConnection();
             PreparedStatement statement = connection.prepareStatement("""
                     INSERT INTO ip_watchlist (network_cidr, note, created_by, created_at_epoch_ms)
                     VALUES (?, ?, ?, ?)
                     """, Statement.RETURN_GENERATED_KEYS)) {
            statement.setString(1, networkCidr);
            statement.setString(2, note);
            statement.setLong(3, createdByAccountId);
            long createdAt = System.currentTimeMillis();
            statement.setLong(4, createdAt);
            statement.executeUpdate();
            try (ResultSet keys = statement.getGeneratedKeys()) {
                if (!keys.next()) {
                    throw new SQLException("MySQL did not return the new watchlist ID.");
                }
                return new WatchlistEntry(
                        keys.getLong(1), networkCidr, note, createdByUsername, Instant.ofEpochMilli(createdAt));
            }
        } catch (SQLException exception) {
            if ("23000".equals(exception.getSQLState())) {
                throw new PersistenceException(
                        "This IP address or network is already on the watchlist, or the account is unavailable.",
                        exception);
            }
            throw new PersistenceException("Unable to add IP watchlist entry", exception);
        }
    }

    @Override
    public List<WatchlistEntry> find(String search, int limit) {
        if (limit < 1 || limit > 500) {
            throw new IllegalArgumentException("Watchlist query limit must be between 1 and 500.");
        }
        String query = Objects.requireNonNullElse(search, "").trim();
        try (Connection connection = database.openConnection();
             PreparedStatement statement = connection.prepareStatement("""
                     SELECT w.id, w.network_cidr, w.note, a.username, w.created_at_epoch_ms
                     FROM ip_watchlist w
                     JOIN accounts a ON a.id = w.created_by
                     WHERE w.network_cidr LIKE ? OR w.note LIKE ?
                     ORDER BY w.created_at_epoch_ms DESC, w.id DESC
                     LIMIT ?
                     """)) {
            String pattern = "%" + query + "%";
            statement.setString(1, pattern);
            statement.setString(2, pattern);
            statement.setInt(3, limit);
            try (ResultSet result = statement.executeQuery()) {
                List<WatchlistEntry> entries = new ArrayList<>();
                while (result.next()) {
                    entries.add(readEntry(result));
                }
                return List.copyOf(entries);
            }
        } catch (SQLException exception) {
            throw new PersistenceException("Unable to load IP watchlist", exception);
        }
    }

    @Override
    public Optional<WatchlistEntry> findById(long id) {
        try (Connection connection = database.openConnection();
             PreparedStatement statement = connection.prepareStatement("""
                     SELECT w.id, w.network_cidr, w.note, a.username, w.created_at_epoch_ms
                     FROM ip_watchlist w
                     JOIN accounts a ON a.id = w.created_by
                     WHERE w.id = ?
                     """)) {
            statement.setLong(1, id);
            try (ResultSet result = statement.executeQuery()) {
                return result.next() ? Optional.of(readEntry(result)) : Optional.empty();
            }
        } catch (SQLException exception) {
            throw new PersistenceException("Unable to read IP watchlist entry", exception);
        }
    }

    @Override
    public void remove(long id) {
        try (Connection connection = database.openConnection();
             PreparedStatement statement = connection.prepareStatement("DELETE FROM ip_watchlist WHERE id = ?")) {
            statement.setLong(1, id);
            if (statement.executeUpdate() != 1) {
                throw new SQLException("IP watchlist entry was not found.");
            }
        } catch (SQLException exception) {
            throw new PersistenceException("Unable to remove IP watchlist entry", exception);
        }
    }

    private static WatchlistEntry readEntry(ResultSet result) throws SQLException {
        return new WatchlistEntry(
                result.getLong("id"),
                result.getString("network_cidr"),
                result.getString("note"),
                result.getString("username"),
                Instant.ofEpochMilli(result.getLong("created_at_epoch_ms")));
    }
}
