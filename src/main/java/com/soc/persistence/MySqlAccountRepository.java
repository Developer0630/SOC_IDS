package com.soc.persistence;

import com.soc.auth.AccountCredential;
import com.soc.auth.AccountRepository;
import com.soc.auth.AccountSummary;
import com.soc.auth.AuthenticatedUser;
import com.soc.auth.AuthenticationException;
import com.soc.auth.UserRole;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public final class MySqlAccountRepository implements AccountRepository {
    private static final Logger LOGGER = LoggerFactory.getLogger(MySqlAccountRepository.class);
    private static final String BOOTSTRAP_LOCK = "sentinel_noc_admin_bootstrap";
    private static final String ADMIN_ROSTER_LOCK = "sentinel_noc_admin_roster";
    private final MySqlDatabase database;

    public MySqlAccountRepository(MySqlDatabase database) {
        this.database = Objects.requireNonNull(database, "database");
    }

    @Override
    public Optional<AccountCredential> findCredential(String usernameOrEmail) {
        String identity = Objects.requireNonNullElse(usernameOrEmail, "").trim();
        try (Connection connection = database.openConnection();
             PreparedStatement statement = connection.prepareStatement("""
                     SELECT id, username, email, password_hash, role, enabled
                     FROM accounts
                     WHERE username = ? OR email = ?
                     LIMIT 1
                     """)) {
            statement.setString(1, identity);
            statement.setString(2, identity);
            try (ResultSet result = statement.executeQuery()) {
                if (!result.next()) {
                    return Optional.empty();
                }
                return Optional.of(new AccountCredential(
                        readUser(result),
                        result.getString("password_hash"),
                        result.getInt("enabled") == 1));
            }
        } catch (SQLException exception) {
            throw new PersistenceException("Unable to read account credentials", exception);
        }
    }

    @Override
    public AuthenticatedUser create(
            String username,
            String email,
            String passwordHash,
            UserRole role) {
        return create(username, email, passwordHash, role, true);
    }

    @Override
    public AuthenticatedUser create(
            String username,
            String email,
            String passwordHash,
            UserRole role,
            boolean enabled) {
        return insertAccount(username, email, passwordHash, role, enabled);
    }

    @Override
    public AuthenticatedUser createFirstAdministrator(String username, String email, String passwordHash) {
        return createFirstAdministratorIfAbsent(username, email, passwordHash)
                .orElseThrow(() -> new AuthenticationException(
                        "An administrator already exists; bootstrap cannot replace administrator accounts."));
    }

    @Override
    public Optional<AuthenticatedUser> createFirstAdministratorIfAbsent(
            String username,
            String email,
            String passwordHash) {
        try (Connection connection = database.openConnection()) {
            acquireBootstrapLock(connection);
            try {
                connection.setAutoCommit(false);
                try {
                    if (hasAdministrator(connection)) {
                        LOGGER.info("Bootstrap detected an existing ADMIN record; no account was inserted.");
                        connection.commit();
                        return Optional.empty();
                    }
                    AuthenticatedUser user = insertAccount(
                            connection, username, email, passwordHash, UserRole.ADMIN, true);
                    connection.commit();
                    LOGGER.info("Initial ADMIN account committed to MySQL (account id {}).", user.id());
                    return Optional.of(user);
                } catch (SQLException | RuntimeException exception) {
                    rollback(connection, exception);
                    LOGGER.error("Initial administrator transaction failed; rollback was attempted.", exception);
                    throw exception;
                }
            } finally {
                releaseBootstrapLock(connection);
            }
        } catch (SQLException exception) {
            LOGGER.error("Initial administrator persistence operation failed.", exception);
            throw persistenceFailure("Unable to bootstrap the initial administrator", exception);
        }
    }

    @Override
    public boolean hasAdministrator() {
        try (Connection connection = database.openConnection();
             PreparedStatement statement = connection.prepareStatement(
                     "SELECT 1 FROM accounts WHERE role = 'ADMIN' AND enabled = 1 LIMIT 1");
             ResultSet result = statement.executeQuery()) {
            return result.next();
        } catch (SQLException exception) {
            throw new PersistenceException("Unable to check administrator configuration", exception);
        }
    }

    @Override
    public boolean hasAnyAdministrator() {
        try (Connection connection = database.openConnection();
             PreparedStatement statement = connection.prepareStatement(
                     "SELECT 1 FROM accounts WHERE role = 'ADMIN' LIMIT 1");
             ResultSet result = statement.executeQuery()) {
            return result.next();
        } catch (SQLException exception) {
            throw new PersistenceException("Unable to check administrator configuration", exception);
        }
    }

    @Override
    public List<AccountSummary> findAccounts(String search, int limit) {
        if (limit < 1 || limit > 500) {
            throw new IllegalArgumentException("Account query limit must be between 1 and 500.");
        }
        String query = Objects.requireNonNullElse(search, "").trim();
        try (Connection connection = database.openConnection();
             PreparedStatement statement = connection.prepareStatement("""
                     SELECT id, username, email, role, enabled, created_at_epoch_ms
                     FROM accounts
                     WHERE username LIKE ? OR email LIKE ?
                     ORDER BY username
                     LIMIT ?
                     """)) {
            String pattern = "%" + query + "%";
            statement.setString(1, pattern);
            statement.setString(2, pattern);
            statement.setInt(3, limit);
            try (ResultSet result = statement.executeQuery()) {
                List<AccountSummary> accounts = new ArrayList<>();
                while (result.next()) {
                    accounts.add(new AccountSummary(
                            result.getLong("id"),
                            result.getString("username"),
                            result.getString("email"),
                            UserRole.valueOf(result.getString("role")),
                            result.getInt("enabled") == 1,
                            java.time.Instant.ofEpochMilli(result.getLong("created_at_epoch_ms"))));
                }
                return List.copyOf(accounts);
            }
        } catch (SQLException exception) {
            throw new PersistenceException("Unable to query accounts", exception);
        }
    }

    @Override
    public List<AccountSummary> findAssignableAnalysts(int limit) {
        if (limit < 1 || limit > 500) {
            throw new IllegalArgumentException("Assignee query limit must be between 1 and 500.");
        }
        try (Connection connection = database.openConnection();
             PreparedStatement statement = connection.prepareStatement("""
                     SELECT id, username, email, role, enabled, created_at_epoch_ms
                     FROM accounts
                     WHERE enabled = 1 AND role IN ('ANALYST', 'ADMIN')
                     ORDER BY username
                     LIMIT ?
                     """)) {
            statement.setInt(1, limit);
            try (ResultSet result = statement.executeQuery()) {
                List<AccountSummary> accounts = new ArrayList<>();
                while (result.next()) {
                    accounts.add(new AccountSummary(
                            result.getLong("id"),
                            result.getString("username"),
                            result.getString("email"),
                            UserRole.valueOf(result.getString("role")),
                            true,
                            Instant.ofEpochMilli(result.getLong("created_at_epoch_ms"))));
                }
                return List.copyOf(accounts);
            }
        } catch (SQLException exception) {
            throw new PersistenceException("Unable to query assignable analysts", exception);
        }
    }

    @Override
    public void changeRole(long accountId, UserRole role) {
        Objects.requireNonNull(role, "role");
        executeAccountUpdate("Unable to change account role", connection -> {
            String currentRole;
            try (PreparedStatement query = connection.prepareStatement(
                    "SELECT role FROM accounts WHERE id = ? FOR UPDATE")) {
                query.setLong(1, accountId);
                try (ResultSet result = query.executeQuery()) {
                    if (!result.next()) {
                        throw new SQLException("Account does not exist.");
                    }
                    currentRole = result.getString("role");
                }
            }
            if ("ADMIN".equals(currentRole) && role != UserRole.ADMIN
                    && countOtherEnabledAdministrators(connection, accountId) == 0) {
                throw new AuthenticationException("The last enabled administrator cannot be demoted.");
            }
            try (PreparedStatement update = connection.prepareStatement(
                    "UPDATE accounts SET role = ? WHERE id = ?")) {
                update.setString(1, role.name());
                update.setLong(2, accountId);
                if (update.executeUpdate() != 1) {
                    throw new SQLException("Account role was not changed.");
                }
            }
        });
    }

    @Override
    public void setEnabled(long accountId, boolean enabled) {
        executeAccountUpdate("Unable to update account state", connection -> {
            String currentRole;
            try (PreparedStatement query = connection.prepareStatement(
                    "SELECT role FROM accounts WHERE id = ? FOR UPDATE")) {
                query.setLong(1, accountId);
                try (ResultSet result = query.executeQuery()) {
                    if (!result.next()) {
                        throw new SQLException("Account does not exist.");
                    }
                    currentRole = result.getString("role");
                }
            }
            if (!enabled && "ADMIN".equals(currentRole)
                    && countOtherEnabledAdministrators(connection, accountId) == 0) {
                throw new AuthenticationException("The last enabled administrator cannot be disabled.");
            }
            try (PreparedStatement update = connection.prepareStatement(
                    "UPDATE accounts SET enabled = ? WHERE id = ?")) {
                update.setInt(1, enabled ? 1 : 0);
                update.setLong(2, accountId);
                if (update.executeUpdate() != 1) {
                    throw new SQLException("Account state was not changed.");
                }
            }
        });
    }

    private AuthenticatedUser insertAccount(
            String username,
            String email,
            String passwordHash,
            UserRole role,
            boolean enabled) {
        try (Connection connection = database.openConnection()) {
            connection.setAutoCommit(false);
            try {
                AuthenticatedUser account = insertAccount(
                        connection, username, email, passwordHash, role, enabled);
                connection.commit();
                return account;
            } catch (SQLException | RuntimeException exception) {
                rollback(connection, exception);
                if (exception instanceof SQLException sqlException && "23000".equals(sqlException.getSQLState())) {
                    throw new AuthenticationException("Username or email is already registered.", exception);
                }
                throw exception;
            }
        } catch (SQLException exception) {
            if ("23000".equals(exception.getSQLState())) {
                throw new AuthenticationException("Username or email is already registered.", exception);
            }
            throw persistenceFailure("Unable to create account", exception);
        }
    }

    private static AuthenticatedUser insertAccount(
            Connection connection,
            String username,
            String email,
            String passwordHash,
            UserRole role,
            boolean enabled) throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement("""
                INSERT INTO accounts (username, email, password_hash, role, enabled, created_at_epoch_ms)
                VALUES (?, ?, ?, ?, ?, ?)
                """, Statement.RETURN_GENERATED_KEYS)) {
            statement.setString(1, username);
            statement.setString(2, email);
            statement.setString(3, passwordHash);
            statement.setString(4, role.name());
            statement.setInt(5, enabled ? 1 : 0);
            statement.setLong(6, System.currentTimeMillis());
            if (statement.executeUpdate() != 1) {
                throw new SQLException("Account insert did not create one row.");
            }
            try (ResultSet keys = statement.getGeneratedKeys()) {
                if (!keys.next()) {
                    throw new SQLException("MySQL did not return the new account ID.");
                }
                return new AuthenticatedUser(keys.getLong(1), username, email, role);
            }
        } catch (SQLException exception) {
            if ("23000".equals(exception.getSQLState())) {
                throw new AuthenticationException("Username or email is already registered.", exception);
            }
            throw exception;
        }
    }

    private static boolean hasAdministrator(Connection connection) throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement(
                "SELECT 1 FROM accounts WHERE role = 'ADMIN' LIMIT 1");
             ResultSet result = statement.executeQuery()) {
            return result.next();
        }
    }

    private static int countOtherEnabledAdministrators(Connection connection, long accountId)
            throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement("""
                SELECT COUNT(*) FROM accounts
                WHERE role = 'ADMIN' AND enabled = 1 AND id <> ?
                """)) {
            statement.setLong(1, accountId);
            try (ResultSet result = statement.executeQuery()) {
                if (!result.next()) {
                    throw new SQLException("MySQL did not return administrator count.");
                }
                return result.getInt(1);
            }
        }
    }

    private static AuthenticatedUser readUser(ResultSet result) throws SQLException {
        return new AuthenticatedUser(
                result.getLong("id"),
                result.getString("username"),
                result.getString("email"),
                UserRole.valueOf(result.getString("role").toUpperCase(Locale.ROOT)));
    }

    private static void acquireBootstrapLock(Connection connection) throws SQLException {
        acquireNamedLock(connection, BOOTSTRAP_LOCK);
    }

    private static void releaseBootstrapLock(Connection connection) throws SQLException {
        releaseNamedLock(connection, BOOTSTRAP_LOCK);
    }

    private static void acquireNamedLock(Connection connection, String lockName) throws SQLException {
        LOGGER.info("Waiting for MySQL coordination lock '{}'.", lockName);
        try (PreparedStatement statement = connection.prepareStatement("SELECT GET_LOCK(?, 10)")) {
            statement.setString(1, lockName);
            try (ResultSet result = statement.executeQuery()) {
                if (!result.next() || result.getInt(1) != 1) {
                    LOGGER.error("MySQL coordination lock '{}' was not acquired within 10 seconds.", lockName);
                    throw new SQLException("Could not acquire the administrator coordination lock.");
                }
                LOGGER.info("MySQL coordination lock '{}' acquired.", lockName);
            }
        }
    }

    private static void releaseNamedLock(Connection connection, String lockName) throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement("SELECT RELEASE_LOCK(?)")) {
            statement.setString(1, lockName);
            try (ResultSet result = statement.executeQuery()) {
                if (!result.next() || result.getInt(1) != 1) {
                    LOGGER.error("MySQL coordination lock '{}' was not explicitly released.", lockName);
                    throw new SQLException("Could not release the administrator coordination lock.");
                }
                LOGGER.info("MySQL coordination lock '{}' released.", lockName);
            }
        }
    }

    private static void rollback(Connection connection, Throwable originalFailure) {
        try {
            connection.rollback();
        } catch (SQLException rollbackFailure) {
            originalFailure.addSuppressed(rollbackFailure);
        }
    }

    private void executeAccountUpdate(String failureMessage, AccountUpdate update) {
        try (Connection connection = database.openConnection()) {
            acquireNamedLock(connection, ADMIN_ROSTER_LOCK);
            try {
                connection.setAutoCommit(false);
                try {
                    update.run(connection);
                    connection.commit();
                } catch (SQLException | RuntimeException exception) {
                    rollback(connection, exception);
                    throw exception;
                }
            } finally {
                releaseNamedLock(connection, ADMIN_ROSTER_LOCK);
            }
        } catch (SQLException exception) {
            throw persistenceFailure(failureMessage, exception);
        }
    }

    private static PersistenceException persistenceFailure(String message, SQLException cause) {
        return new PersistenceException(message, cause);
    }

    @FunctionalInterface
    private interface AccountUpdate {
        void run(Connection connection) throws SQLException;
    }
}
