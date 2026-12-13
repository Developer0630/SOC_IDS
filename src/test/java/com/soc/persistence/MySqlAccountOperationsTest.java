package com.soc.persistence;

import com.soc.auth.AccountSummary;
import com.soc.auth.AnalyticsService;
import com.soc.auth.AlertInvestigationService;
import com.soc.auth.AuthSession;
import com.soc.auth.AuthenticatedUser;
import com.soc.auth.AuthenticationException;
import com.soc.auth.AuthenticationService;
import com.soc.auth.IpWatchlistService;
import com.soc.auth.IncidentService;
import com.soc.auth.SystemLogService;
import com.soc.auth.UserRole;
import com.soc.auth.AuthorizationException;
import com.soc.model.AlertStatus;
import com.soc.model.IntrusionAlert;
import com.soc.model.RiskLevel;
import com.soc.model.SystemLogSeverity;
import com.soc.model.IncidentStatus;
import com.soc.model.RiskLevel;
import com.soc.model.Incident;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.mindrot.jbcrypt.BCrypt;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@EnabledIfEnvironmentVariable(
        named = "SENTINEL_MYSQL_TEST_URL",
        matches = "jdbc:mysql://[^/]+/[^?]*_test(?:\\?.*)?")
class MySqlAccountOperationsTest {
    private static MySqlDatabase database;
    private static MySqlImportPersistence persistence;
    private static MySqlAccountRepository accountRepository;
    private final String suffix = UUID.randomUUID().toString().replace("-", "").substring(0, 10);
    private final String analystUsername = "analyst_" + suffix;
    private final String adminUsername = "admin_" + suffix;
    private final String managedUsername = "managed_" + suffix;
    private UUID importId;
    private UUID alertId;
    private UUID incidentId;
    private String watchlistNetwork;
    private String bootstrapUsername;

    @BeforeAll
    static void initializeDedicatedTestDatabase() {
        String url = System.getenv("SENTINEL_MYSQL_TEST_URL");
        String username = System.getenv("SENTINEL_MYSQL_TEST_USER");
        String password = System.getenv("SENTINEL_MYSQL_TEST_PASSWORD");
        if (url == null || !url.matches("jdbc:mysql://[^/]+/[^?]*_test(?:\\?.*)?")) {
            throw new IllegalStateException("The MySQL integration URL must target a database ending in _test.");
        }
        if (username == null || username.isBlank() || password == null || password.isBlank()) {
            throw new IllegalStateException("Dedicated MySQL integration credentials are required.");
        }
        database = new MySqlDatabase(new MySqlDatabaseConfig(url, username, password));
        database.initialize();
        persistence = new MySqlImportPersistence(database);
        accountRepository = new MySqlAccountRepository(database);
    }

    @Test
    void incidentLifecyclePersistsNotesHistoryAndStatistics() {
        AuthenticationService authentication = new AuthenticationService(accountRepository);
        AuthenticatedUser analyst = authentication.register(
                analystUsername, analystUsername + "@example.test",
                "ExampleStrongPassword1".toCharArray(), "ExampleStrongPassword1".toCharArray());
        AuthSession analystSession = new AuthSession(analyst);

        IncidentService incidents = new IncidentService(new MySqlIncidentRepository(database));
        Incident incident = incidents.createManual(
                analystSession,
                "Integration incident " + suffix,
                "Created for MySQL incident lifecycle validation",
                "INTEGRATION_TEST",
                RiskLevel.HIGH,
                "198.51.100.99",
                "203.0.113.99",
                null);
        incidentId = incident.id();
        assertEquals(analyst.id(),
                incident.assignedAnalystId().orElseThrow());

        incidents.updateDetails(
                analystSession, incidentId,
                "Updated integration incident",
                "Updated incident description",
                RiskLevel.CRITICAL);
        incidents.changeStatus(analystSession, incidentId, IncidentStatus.INVESTIGATING);
        incidents.addNote(analystSession, incidentId, "Integration investigation note");

        assertEquals(IncidentStatus.INVESTIGATING,
                incidents.findById(analystSession, incidentId).orElseThrow().status());
        assertTrue(incidents.findNotes(analystSession, incidentId).stream()
                .anyMatch(note -> "Integration investigation note".equals(note.content())));
        assertTrue(incidents.findHistory(analystSession, incidentId).stream()
                .anyMatch(history -> "STATUS_CHANGED".equals(history.action())));
        assertTrue(incidents.stats(analystSession).total() >= 1);

        assertThrows(AuthorizationException.class, () ->
                incidents.changeStatus(new AuthSession(new AuthenticatedUser(
                        analyst.id(), analyst.username(), analyst.email(), UserRole.VIEWER)),
                        incidentId, IncidentStatus.RESOLVED));
    }

    @Test
    void persistsAccountsWatchlistInvestigationsLogsAndReportMetrics() {
        assertEquals(3, database.schemaVersion());
        AuthenticationService authentication = new AuthenticationService(accountRepository);
        AuthenticatedUser analyst = authentication.register(
                analystUsername, analystUsername + "@example.test",
                "ExampleStrongPassword1".toCharArray(), "ExampleStrongPassword1".toCharArray());
        AuthenticatedUser admin = accountRepository.create(
                adminUsername, adminUsername + "@example.test", "test-only-hash", UserRole.ADMIN);
        AuthSession analystSession = new AuthSession(analyst);
        AuthSession adminSession = new AuthSession(admin);

        assertThrows(AuthenticationException.class, () -> authentication.register(
                analystUsername, "other_" + suffix + "@example.test",
                "ExampleStrongPassword1".toCharArray(), "ExampleStrongPassword1".toCharArray()));
        List<AccountSummary> roster = authentication.listAccounts(adminSession, suffix, 20);
        assertTrue(roster.stream().anyMatch(account -> account.username().equals(analystUsername)));
        assertEquals(UserRole.VIEWER, authentication.createAccount(
                adminSession,
                managedUsername,
                managedUsername + "@example.test",
                "ExampleStrongPassword1".toCharArray(),
                "ExampleStrongPassword1".toCharArray(),
                UserRole.VIEWER).role());
        assertTrue(BCrypt.checkpw("ExampleStrongPassword1",
                accountRepository.findCredential(managedUsername).orElseThrow().passwordHash()));
        assertTrue(authentication.listAccounts(adminSession, managedUsername, 20).stream()
                .anyMatch(account -> account.username().equals(managedUsername)));

        IpWatchlistService watchlist = new IpWatchlistService(new MySqlWatchlistRepository(database));
        watchlistNetwork = "2001:db8:" + suffix.substring(0, 4) + ":"
                + suffix.substring(4, 8) + "::/64";
        assertEquals(watchlistNetwork, watchlist.add(analystSession, watchlistNetwork, "integration marker").networkCidr());
        assertTrue(watchlist.find(analystSession, watchlistNetwork, 20).stream()
                .anyMatch(entry -> entry.networkCidr().equals(watchlistNetwork)));

        SystemLogService logs = new SystemLogService(new MySqlSystemLogRepository(database));
        String eventMarker = "integration_" + suffix;
        logs.record(Optional.of(analystUsername), "INTEGRATION_TEST", SystemLogSeverity.INFO, eventMarker, true);
        assertTrue(logs.findRecent(adminSession, eventMarker, Optional.of("INTEGRATION_TEST"),
                Optional.empty(), Optional.empty(), Optional.empty(), 20).stream()
                .anyMatch(entry -> entry.description().equals(eventMarker)));

        importId = UUID.randomUUID();
        alertId = UUID.randomUUID();
        ImportSession started = ImportSession.running(importId, "integration.pcap", Instant.now());
        persistence.startImport(started);
        IntrusionAlert alert = new IntrusionAlert(
                alertId, Instant.now(), Optional.of("198.51.100.8"), Optional.of("203.0.113.4"),
                "PORT_SCAN", "Port scan heuristic", RiskLevel.HIGH,
                "Test finding", "Observed metric 8; threshold 5", AlertStatus.NEW, importId);
        ImportSession finished = started.finish(
                ImportSessionStatus.COMPLETED, Instant.now(), 1, 1, 0, 0, 1, Optional.empty());
        persistence.completeImport(finished, List.of(alert));

        AlertInvestigationService investigations = new AlertInvestigationService(
                new MySqlAlertInvestigationRepository(database));
        investigations.update(analystSession, alertId, AlertStatus.INVESTIGATING, "Reviewing test event");
        assertEquals("Reviewing test event",
                investigations.findNote(analystSession, alertId).orElseThrow());
        assertEquals(AlertStatus.INVESTIGATING, persistence.findRecent(20).stream()
                .filter(row -> row.id().equals(alertId)).findFirst().orElseThrow().status());

        AnalyticsService analytics = new AnalyticsService(new MySqlAnalyticsRepository(database));
        var report = analytics.query(
                adminSession,
                Optional.of(Instant.now().minusSeconds(120)),
                Optional.of(Instant.now().plusSeconds(120)),
                20);
        assertTrue(report.offlineRecords() >= 1);
        assertTrue(report.totalAlerts() >= 1);
    }

    @Test
    void concurrentBootstrapAttemptsCreateAtMostOneInitialAdministrator() throws Exception {
        AuthenticationService authentication = new AuthenticationService(accountRepository);
        bootstrapUsername = "bootstrap_" + suffix;
        String bootstrapEmail = bootstrapUsername + "@example.test";
        ExecutorService executor = Executors.newFixedThreadPool(2);
        CountDownLatch start = new CountDownLatch(1);
        try {
            List<Future<Optional<AuthenticatedUser>>> attempts = new ArrayList<>();
            for (int index = 0; index < 2; index++) {
                attempts.add(executor.submit(() -> {
                    if (!start.await(10, TimeUnit.SECONDS)) {
                        throw new IllegalStateException("Concurrent bootstrap test did not start.");
                    }
                    return authentication.bootstrapAdministratorIfAbsent(
                            bootstrapUsername,
                            bootstrapEmail,
                            "ExampleStrongPassword1".toCharArray());
                }));
            }
            start.countDown();
            long created = 0;
            for (Future<Optional<AuthenticatedUser>> attempt : attempts) {
                if (attempt.get(45, TimeUnit.SECONDS).isPresent()) {
                    created++;
                }
            }
            assertTrue(created <= 1, "The MySQL bootstrap lock must prevent duplicate initial admins.");
            assertEquals(created == 1, accountRepository.findCredential(bootstrapUsername).isPresent());
        } finally {
            executor.shutdownNow();
        }
    }

    @AfterEach
    void removeOnlyRowsCreatedByThisTest() throws SQLException {
        if (database == null) {
            return;
        }
        try (Connection connection = database.openConnection()) {
            if (incidentId != null) {
                try (PreparedStatement statement = connection.prepareStatement(
                        "DELETE FROM incidents WHERE id = ?")) {
                    statement.setString(1, incidentId.toString());
                    statement.executeUpdate();
                }
            }
            if (watchlistNetwork != null) {
                try (PreparedStatement statement = connection.prepareStatement(
                        "DELETE FROM ip_watchlist WHERE network_cidr = ?")) {
                    statement.setString(1, watchlistNetwork);
                    statement.executeUpdate();
                }
            }
            if (alertId != null) {
                try (PreparedStatement statement = connection.prepareStatement(
                        "DELETE FROM intrusion_alerts WHERE id = ?")) {
                    statement.setString(1, alertId.toString());
                    statement.executeUpdate();
                }
            }
            if (importId != null) {
                try (PreparedStatement statement = connection.prepareStatement(
                        "DELETE FROM import_sessions WHERE id = ?")) {
                    statement.setString(1, importId.toString());
                    statement.executeUpdate();
                }
            }
            try (PreparedStatement statement = connection.prepareStatement(
                    "DELETE FROM system_logs WHERE description = ?")) {
                statement.setString(1, "integration_" + suffix);
                statement.executeUpdate();
            }
            try (PreparedStatement statement = connection.prepareStatement(
                    "DELETE FROM accounts WHERE username IN (?, ?, ?)")) {
                statement.setString(1, analystUsername);
                statement.setString(2, adminUsername);
                statement.setString(3, managedUsername);
                statement.executeUpdate();
            }
            if (bootstrapUsername != null) {
                try (PreparedStatement statement = connection.prepareStatement(
                        "DELETE FROM accounts WHERE username = ?")) {
                    statement.setString(1, bootstrapUsername);
                    statement.executeUpdate();
                }
            }
        }
    }
}
