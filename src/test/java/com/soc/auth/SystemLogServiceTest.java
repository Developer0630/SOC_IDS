package com.soc.auth;

import com.soc.model.SystemLogEntry;
import com.soc.model.SystemLogSeverity;
import com.soc.persistence.SystemLogRepository;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SystemLogServiceTest {
    @Test
    void restrictsQueriesToAdminsAndValidatesRecordedEventFields() {
        AtomicBoolean queried = new AtomicBoolean();
        SystemLogRepository repository = new SystemLogRepository() {
            @Override
            public void append(
                    Optional<String> username,
                    String eventType,
                    SystemLogSeverity severity,
                    String description,
                    boolean succeeded) {
            }

            @Override
            public List<SystemLogEntry> findRecent(
                    String search,
                    Optional<String> eventType,
                    Optional<SystemLogSeverity> severity,
                    Optional<Instant> from,
                    Optional<Instant> to,
                    int limit) {
                queried.set(true);
                return List.of();
            }
        };
        SystemLogService service = new SystemLogService(repository);

        assertThrows(AuthorizationException.class, () -> service.findRecent(
                session(UserRole.ANALYST), "", Optional.empty(), Optional.empty(),
                Optional.empty(), Optional.empty(), 10));
        assertTrue(!queried.get());
        assertThrows(IllegalArgumentException.class, () -> service.record(
                Optional.empty(), "login", SystemLogSeverity.INFO, "event", true));
        assertThrows(IllegalArgumentException.class, () -> service.record(
                Optional.empty(), "AUTH_LOGIN", SystemLogSeverity.INFO, " ", true));
        assertThrows(IllegalArgumentException.class, () -> service.findRecent(
                session(UserRole.ADMIN), "", Optional.empty(), Optional.empty(),
                Optional.of(Instant.parse("2025-01-02T00:00:00Z")),
                Optional.of(Instant.parse("2025-01-01T00:00:00Z")), 10));
    }

    private static AuthSession session(UserRole role) {
        return new AuthSession(new AuthenticatedUser(1, "operator", "operator@example.test", role));
    }
}
